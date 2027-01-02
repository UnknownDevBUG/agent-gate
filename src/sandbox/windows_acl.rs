//! Windows AppContainer profile lifecycle and NTFS DACL guard (`#[cfg(target_os = "windows")]`).
//!
//! Creates a transient per-invocation AppContainer SID, applies explicit ALLOW and DENY ACEs
//! in deterministic order, and revokes every touched ACE + deletes the profile on `Drop`.

#![cfg(target_os = "windows")]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    ACCESS_MODE, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
    DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
};
use windows_sys::Win32::Security::{
    FreeSid, ACE_FLAGS, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;

use crate::audit;

static PROFILE_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) struct AppContainerProfile {
    name_w: Vec<u16>,
    sid: PSID,
    temp_dir: Option<PathBuf>,
}

impl AppContainerProfile {
    pub(super) fn create_transient() -> Result<Self> {
        let seq = PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "agent-gate.sb.{}.{}.{}",
            std::process::id(),
            audit::now_unix(),
            seq
        );
        let name_w = to_wide_nul(&name);
        let display_w = to_wide_nul("agent-gate sandbox");
        let desc_w = to_wide_nul("agent-gate transient AppContainer sandbox");
        let mut sid: PSID = ptr::null_mut();

        let hr = unsafe {
            CreateAppContainerProfile(
                name_w.as_ptr(),
                display_w.as_ptr(),
                desc_w.as_ptr(),
                ptr::null(),
                0,
                &mut sid,
            )
        };
        const HR_ALREADY_EXISTS: i32 = (0x8007_0000u32 | ERROR_ALREADY_EXISTS) as i32;
        if hr == HR_ALREADY_EXISTS {
            let hr2 =
                unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
            if hr2 < 0 || sid.is_null() {
                bail!(
                    "DeriveAppContainerSidFromAppContainerName failed (HRESULT 0x{:08x})",
                    hr2 as u32
                );
            }
        } else if hr < 0 || sid.is_null() {
            bail!(
                "CreateAppContainerProfile failed (HRESULT 0x{:08x})",
                hr as u32
            );
        }

        let temp_dir = resolve_appcontainer_temp_dir(sid);
        Ok(Self {
            name_w,
            sid,
            temp_dir,
        })
    }

    pub(super) fn sid(&self) -> PSID {
        self.sid
    }

    pub(super) fn temp_dir(&self) -> Option<PathBuf> {
        self.temp_dir.clone()
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        if !self.sid.is_null() {
            unsafe { FreeSid(self.sid) };
        }
        unsafe { DeleteAppContainerProfile(self.name_w.as_ptr()) };
    }
}

pub(super) struct AclGuard {
    sid: PSID,
    touched: Vec<PathBuf>,
}

impl AclGuard {
    pub(super) fn new(sid: PSID) -> Self {
        Self {
            sid,
            touched: Vec::new(),
        }
    }

    pub(super) fn apply(
        &mut self,
        path: &Path,
        permissions: u32,
        mode: ACCESS_MODE,
        inheritance: ACE_FLAGS,
    ) -> Result<()> {
        update_file_dacl(path, self.sid, permissions, mode, inheritance)?;
        self.touched.push(path.to_path_buf());
        Ok(())
    }
}

impl Drop for AclGuard {
    fn drop(&mut self) {
        // Revoke in reverse order so DENY overrides are cleared before directory grants.
        for path in self.touched.iter().rev() {
            let _ = update_file_dacl(path, self.sid, 0, REVOKE_ACCESS, NO_INHERITANCE);
        }
    }
}

pub(super) fn to_wide_nul<S: AsRef<OsStr>>(s: S) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

fn resolve_appcontainer_temp_dir(sid: PSID) -> Option<PathBuf> {
    let mut sid_str = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_str) } == 0 || sid_str.is_null() {
        return None;
    }
    let mut folder_ptr = ptr::null_mut();
    let hr = unsafe { GetAppContainerFolderPath(sid_str, &mut folder_ptr) };
    unsafe { LocalFree(sid_str.cast()) };
    if hr < 0 || folder_ptr.is_null() {
        return None;
    }
    let folder = unsafe { wide_ptr_to_path(folder_ptr) };
    unsafe { CoTaskMemFree(folder_ptr.cast()) };
    let temp = folder.join("Temp");
    let _ = std::fs::create_dir_all(&temp);
    Some(temp)
}

fn update_file_dacl(
    path: &Path,
    sid: PSID,
    permissions: u32,
    mode: ACCESS_MODE,
    inheritance: ACE_FLAGS,
) -> Result<()> {
    let path_w = to_wide_nul(path);
    let mut old_dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();

    let status = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        bail!(
            "GetNamedSecurityInfoW failed on {} (win32 error {status})",
            path.display()
        );
    }

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: permissions,
        grfAccessMode: mode,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast(),
        },
    };

    let mut new_dacl: *mut ACL = ptr::null_mut();
    let merge_status = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    if merge_status != ERROR_SUCCESS {
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
        bail!(
            "SetEntriesInAclW failed on {} (win32 error {merge_status})",
            path.display()
        );
    }

    let set_status = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            ptr::null(),
        )
    };
    if !new_dacl.is_null() {
        unsafe { LocalFree(new_dacl.cast()) };
    }
    if !sd.is_null() {
        unsafe { LocalFree(sd) };
    }
    if set_status != ERROR_SUCCESS {
        bail!(
            "SetNamedSecurityInfoW failed on {} (win32 error {set_status})",
            path.display()
        );
    }
    Ok(())
}

unsafe fn wide_ptr_to_path(ptr: *const u16) -> PathBuf {
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    PathBuf::from(String::from_utf16_lossy(slice))
}
