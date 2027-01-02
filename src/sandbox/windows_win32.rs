//! Low-level Win32 AppContainer process launch and Job Object runner.
//!
//! Compiled strictly on `#[cfg(target_os = "windows")]`. Every kernel boundary step is
//! fail-closed: if AppContainer creation, DACL enforcement, Job Object configuration, or
//! suspended-process job assignment fails, the child is terminated (if created) and an error
//! is returned without ever falling back to unsandboxed execution.

#![cfg(target_os = "windows")]

use std::mem::{size_of, zeroed};
use std::path::Path;
use std::process::ExitCode;
use std::ptr;

use anyhow::{bail, Context, Result};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{DENY_ACCESS, GRANT_ACCESS};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, WinCapabilityInternetClientSid, WinCapabilityPrivateNetworkClientServerSid,
    NO_INHERITANCE, SECURITY_CAPABILITIES, SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_GENERIC_WRITE, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
    JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::shell;

use super::windows::{build_unicode_env_block, quote_windows_cmdline, WindowsSandboxPlan};
use super::windows_acl::{to_wide_nul, AclGuard, AppContainerProfile};
use super::NetworkMode;

pub(super) fn exec_appcontainer(plan: &WindowsSandboxPlan) -> Result<ExitCode> {
    let profile = AppContainerProfile::create_transient()?;
    let mut acl_guard = AclGuard::new(profile.sid());
    apply_plan_acls(&mut acl_guard, plan)?;

    let job = JobObjectGuard::create()?;
    let mut cap_sids = build_network_capabilities(plan.network)?;
    let mut cap_attrs: Vec<SID_AND_ATTRIBUTES> = cap_sids
        .iter_mut()
        .map(|buf| SID_AND_ATTRIBUTES {
            Sid: buf.as_mut_ptr().cast(),
            Attributes: SE_GROUP_ENABLED as u32,
        })
        .collect();
    let mut sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: profile.sid(),
        Capabilities: if cap_attrs.is_empty() {
            ptr::null_mut()
        } else {
            cap_attrs.as_mut_ptr()
        },
        CapabilityCount: cap_attrs.len() as u32,
        Reserved: 0,
    };

    let mut attr_list = ProcThreadAttrList::with_security_capabilities(&mut sec_caps)?;
    let env_block = build_child_env(plan, profile.temp_dir().as_deref());
    let exit_code = spawn_confined_child(plan, &job, &mut attr_list, &env_block)?;

    // Drop order: terminate any leftover child tree before revoking ACLs and deleting profile.
    drop(job);
    drop(acl_guard);
    drop(profile);
    Ok(ExitCode::from(exit_code.min(255) as u8))
}

fn apply_plan_acls(acl_guard: &mut AclGuard, plan: &WindowsSandboxPlan) -> Result<()> {
    // 1. Grant full access on workspace and approved runtime directories first.
    for dir in &plan.allow_write_dirs {
        if dir.exists() {
            acl_guard
                .apply(
                    dir,
                    FILE_ALL_ACCESS,
                    GRANT_ACCESS,
                    SUB_CONTAINERS_AND_OBJECTS_INHERIT,
                )
                .with_context(|| {
                    format!(
                        "failed to grant AppContainer workspace access on {}",
                        dir.display()
                    )
                })?;
        }
    }

    // 2. Apply explicit DENY ACEs after directory grants so explicit DENY overrides inherited ALLOW.
    for denied in &plan.deny_read_paths {
        if denied.exists() {
            let inherit = if denied.is_dir() {
                SUB_CONTAINERS_AND_OBJECTS_INHERIT
            } else {
                NO_INHERITANCE
            };
            acl_guard
                .apply(denied, FILE_ALL_ACCESS, DENY_ACCESS, inherit)
                .with_context(|| {
                    format!(
                        "fail-closed: cannot apply AppContainer read-deny ACE on {}",
                        denied.display()
                    )
                })?;
        }
    }

    let write_deny_mask = FILE_GENERIC_WRITE | DELETE | WRITE_DAC | WRITE_OWNER;
    for protected in &plan.deny_write_paths {
        if protected.exists() {
            acl_guard
                .apply(protected, write_deny_mask, DENY_ACCESS, NO_INHERITANCE)
                .with_context(|| {
                    format!(
                        "fail-closed: cannot apply AppContainer write-deny ACE on {}",
                        protected.display()
                    )
                })?;
        }
    }
    Ok(())
}

fn build_child_env(plan: &WindowsSandboxPlan, ac_temp: Option<&Path>) -> Vec<u16> {
    let wrapped_agent = std::env::var("AGENT_GATE_AGENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| shell::wrapped_agent_name(&plan.command[0]));
    let base: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    let mut overrides = vec![
        (
            "AGENT_GATE_POLICY",
            plan.policy_path.to_string_lossy().into_owned(),
        ),
        ("AGENT_GATE_AGENT", wrapped_agent),
        ("AGENT_GATE_SANDBOX", "1".to_string()),
    ];
    if let Some(tmp) = ac_temp {
        let tmp_str = tmp.to_string_lossy().into_owned();
        overrides.push(("TEMP", tmp_str.clone()));
        overrides.push(("TMP", tmp_str));
    }
    build_unicode_env_block(base, &overrides)
}

fn spawn_confined_child(
    plan: &WindowsSandboxPlan,
    job: &JobObjectGuard,
    attr_list: &mut ProcThreadAttrList,
    env_block: &[u16],
) -> Result<u32> {
    let mut cmdline = to_wide_nul(&quote_windows_cmdline(&plan.command));
    let cwd_w = to_wide_nul(&plan.cwd);

    // SAFETY: STARTUPINFOEXW is zero-initialized with cb set to the exact struct size.
    let mut si: STARTUPINFOEXW = unsafe { zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = std_handle_or_null(STD_INPUT_HANDLE);
    si.StartupInfo.hStdOutput = std_handle_or_null(STD_OUTPUT_HANDLE);
    si.StartupInfo.hStdError = std_handle_or_null(STD_ERROR_HANDLE);
    si.lpAttributeList = attr_list.as_ptr();

    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    let flags = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;

    let created = unsafe {
        CreateProcessW(
            ptr::null(),
            cmdline.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            flags,
            env_block.as_ptr().cast(),
            cwd_w.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    if created == 0 {
        let err = unsafe { GetLastError() };
        bail!(
            "CreateProcessW failed under Windows AppContainer (win32 error {err}) for `{}`",
            plan.command[0]
        );
    }

    let proc_guard = HandleGuard(pi.hProcess);
    let thread_guard = HandleGuard(pi.hThread);

    // Assign to Job Object BEFORE resuming the primary thread (zero race window).
    if unsafe { AssignProcessToJobObject(job.0, proc_guard.0) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe { TerminateProcess(proc_guard.0, 1) };
        bail!("fail-closed: AssignProcessToJobObject failed (win32 error {err})");
    }

    if unsafe { ResumeThread(thread_guard.0) } == u32::MAX {
        let err = unsafe { GetLastError() };
        unsafe { TerminateProcess(proc_guard.0, 1) };
        bail!("fail-closed: ResumeThread failed (win32 error {err})");
    }

    unsafe { WaitForSingleObject(proc_guard.0, INFINITE) };
    let mut exit_code: u32 = 1;
    let _ = unsafe { GetExitCodeProcess(proc_guard.0, &mut exit_code) };
    Ok(exit_code)
}

fn build_network_capabilities(
    mode: NetworkMode,
) -> Result<Vec<[u8; SECURITY_MAX_SID_SIZE as usize]>> {
    match mode {
        NetworkMode::NoNet | NetworkMode::EgressPort(_) => Ok(Vec::new()),
        NetworkMode::Unrestricted => Ok(vec![
            create_well_known_sid(WinCapabilityInternetClientSid)?,
            create_well_known_sid(WinCapabilityPrivateNetworkClientServerSid)?,
        ]),
    }
}

fn create_well_known_sid(
    sid_type: WELL_KNOWN_SID_TYPE,
) -> Result<[u8; SECURITY_MAX_SID_SIZE as usize]> {
    let mut buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut size = buf.len() as u32;
    let ok = unsafe {
        CreateWellKnownSid(
            sid_type,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        bail!("CreateWellKnownSid({sid_type}) failed (win32 error {err})");
    }
    Ok(buf)
}

struct JobObjectGuard(HANDLE);

impl JobObjectGuard {
    fn create() -> Result<Self> {
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            bail!("CreateJobObjectW failed (win32 error {err})");
        }
        let guard = Self(handle);

        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        ext.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        let ok_ext = unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectExtendedLimitInformation,
                (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok_ext == 0 {
            let err = unsafe { GetLastError() };
            bail!("SetInformationJobObject(ExtendedLimit) failed (win32 error {err})");
        }

        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        };
        let ok_ui = unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectBasicUIRestrictions,
                (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        };
        if ok_ui == 0 {
            let err = unsafe { GetLastError() };
            bail!("SetInformationJobObject(BasicUIRestrictions) failed (win32 error {err})");
        }
        Ok(guard)
    }
}

impl Drop for JobObjectGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                TerminateJobObject(self.0, 1);
                CloseHandle(self.0);
            }
        }
    }
}

struct ProcThreadAttrList {
    buf: Vec<usize>,
}

impl ProcThreadAttrList {
    fn with_security_capabilities(caps: &mut SECURITY_CAPABILITIES) -> Result<Self> {
        let mut size: usize = 0;
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size) };
        if size == 0 {
            let err = unsafe { GetLastError() };
            bail!("InitializeProcThreadAttributeList size query failed (win32 error {err})");
        }
        let words = size.div_ceil(size_of::<usize>());
        let mut buf = vec![0usize; words];
        let mut byte_size = words * size_of::<usize>();
        let ok_init = unsafe {
            InitializeProcThreadAttributeList(
                buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST,
                1,
                0,
                &mut byte_size,
            )
        };
        if ok_init == 0 {
            let err = unsafe { GetLastError() };
            bail!("InitializeProcThreadAttributeList failed (win32 error {err})");
        }
        let mut list = Self { buf };
        let ok_upd = unsafe {
            UpdateProcThreadAttribute(
                list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (caps as *mut SECURITY_CAPABILITIES).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok_upd == 0 {
            let err = unsafe { GetLastError() };
            bail!("UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed (win32 error {err})");
        }
        Ok(list)
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST);
        }
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn std_handle_or_null(kind: u32) -> HANDLE {
    let h = unsafe { GetStdHandle(kind) };
    if h == INVALID_HANDLE_VALUE {
        ptr::null_mut()
    } else {
        h
    }
}
