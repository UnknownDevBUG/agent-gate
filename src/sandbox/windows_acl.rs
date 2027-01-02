//! Windows AppContainer profile lifecycle and NTFS DACL guard (`#[cfg(target_os = "windows")]`).
//!
//! Creates a transient per-invocation AppContainer SID. Because Windows `SeAccessCheck`
//! ignores `ACCESS_DENIED_ACE` entries targeting an AppContainer Package SID (`S-1-15-2-*`),
//! secret and read-only files inside an allowed directory are sealed FIRST with
//! `PROTECTED_DACL_SECURITY_INFORMATION` before the workspace grant is applied, and their
//! original DACLs are restored verbatim on `Drop`.

#![cfg(target_os = "windows")]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_ALREADY_EXISTS, ERROR_SUCCESS,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    ACCESS_MODE, EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS,
    SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
    DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, FreeSid, GetSecurityDescriptorControl, WinBuiltinAnyPackageSid, ACE_FLAGS,
    ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE, SE_DACL_PROTECTED,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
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

struct SavedDacl {
    path: PathBuf,
    sd: PSECURITY_DESCRIPTOR,
    dacl: *mut ACL,
    was_protected: bool,
}

impl Drop for SavedDacl {
    fn drop(&mut self) {
        let info = DACL_SECURITY_INFORMATION
            | if self.was_protected {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
        let path_w = to_wide_nul(&self.path);
        unsafe {
            let _ = SetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                info,
                ptr::null_mut(),
                ptr::null_mut(),
                self.dacl,
                ptr::null(),
            );
            if !self.sd.is_null() {
                LocalFree(self.sd);
            }
        }
    }
}

pub(super) struct AclGuard {
    sid: PSID,
    any_pkg_sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    // Sealed files/dirs are restored verbatim after granted directories have our SID revoked.
    sealed: Vec<SavedDacl>,
    granted: Vec<PathBuf>,
}

impl AclGuard {
    pub(super) fn new(sid: PSID) -> Result<Self> {
        let mut any_pkg_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = any_pkg_sid.len() as u32;
        let ok = unsafe {
            CreateWellKnownSid(
                WinBuiltinAnyPackageSid,
                ptr::null_mut(),
                any_pkg_sid.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            bail!("CreateWellKnownSid(WinBuiltinAnyPackageSid) failed (win32 error {err})");
        }
        Ok(Self {
            sid,
            any_pkg_sid,
            sealed: Vec::new(),
            granted: Vec::new(),
        })
    }

    /// Seal a secret file or directory BEFORE workspace grants so inheritance never adds our SID.
    pub(super) fn seal_no_appcontainer(&mut self, path: &Path) -> Result<()> {
        let saved = capture_dacl(path)?;
        let entries = [
            explicit_access(self.sid, 0, REVOKE_ACCESS, NO_INHERITANCE),
            explicit_access(
                self.any_pkg_sid.as_mut_ptr().cast(),
                0,
                REVOKE_ACCESS,
                NO_INHERITANCE,
            ),
        ];
        apply_entries_to_dacl(
            path,
            saved.dacl,
            &entries,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        )?;
        self.sealed.push(saved);
        Ok(())
    }

    /// Seal a policy/hook file as read-only for our AppContainer SID BEFORE workspace grants.
    pub(super) fn seal_read_only(&mut self, path: &Path) -> Result<()> {
        let saved = capture_dacl(path)?;
        let entries = [
            explicit_access(
                self.any_pkg_sid.as_mut_ptr().cast(),
                0,
                REVOKE_ACCESS,
                NO_INHERITANCE,
            ),
            explicit_access(self.sid, FILE_GENERIC_READ, GRANT_ACCESS, NO_INHERITANCE),
        ];
        apply_entries_to_dacl(
            path,
            saved.dacl,
            &entries,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        )?;
        self.sealed.push(saved);
        Ok(())
    }

    /// Grant directory access to our AppContainer SID (sealed children keep `SE_DACL_PROTECTED`).
    pub(super) fn grant_dir(
        &mut self,
        path: &Path,
        permissions: u32,
        inheritance: ACE_FLAGS,
    ) -> Result<()> {
        let saved = capture_dacl(path)?;
        let entries = [explicit_access(
            self.sid,
            permissions,
            GRANT_ACCESS,
            inheritance,
        )];
        let res = apply_entries_to_dacl(path, saved.dacl, &entries, DACL_SECURITY_INFORMATION);
        // Do not auto-restore via SavedDacl; drop() revokes only our explicit ACE cleanly.
        let sd = saved.sd;
        std::mem::forget(saved);
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
        res?;
        self.granted.push(path.to_path_buf());
        Ok(())
    }
}

impl Drop for AclGuard {
    fn drop(&mut self) {
        // 1. Revoke directory grants first so unprotecting sealed children cannot re-inherit our SID.
        for path in self.granted.iter().rev() {
            if let Ok(saved) = capture_dacl(path) {
                let entries = [explicit_access(self.sid, 0, REVOKE_ACCESS, NO_INHERITANCE)];
                let _ =
                    apply_entries_to_dacl(path, saved.dacl, &entries, DACL_SECURITY_INFORMATION);
                let sd = saved.sd;
                std::mem::forget(saved);
                if !sd.is_null() {
                    unsafe { LocalFree(sd) };
                }
            }
        }
        // 2. Restore each sealed file/dir DACL and inheritance state verbatim.
        while let Some(saved) = self.sealed.pop() {
            drop(saved);
        }
    }
}

pub(super) fn to_wide_nul<S: AsRef<OsStr>>(s: S) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

fn explicit_access(
    sid: PSID,
    permissions: u32,
    mode: ACCESS_MODE,
    inheritance: ACE_FLAGS,
) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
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
    }
}

fn capture_dacl(path: &Path) -> Result<SavedDacl> {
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
    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    let was_protected =
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } != 0 {
            (control & SE_DACL_PROTECTED) != 0
        } else {
            false
        };
    Ok(SavedDacl {
        path: path.to_path_buf(),
        sd,
        dacl: old_dacl,
        was_protected,
    })
}

fn apply_entries_to_dacl(
    path: &Path,
    old_dacl: *const ACL,
    entries: &[EXPLICIT_ACCESS_W],
    security_info: u32,
) -> Result<()> {
    let mut new_dacl: *mut ACL = ptr::null_mut();
    let merge_status = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            old_dacl,
            &mut new_dacl,
        )
    };
    if merge_status != ERROR_SUCCESS {
        bail!(
            "SetEntriesInAclW failed on {} (win32 error {merge_status})",
            path.display()
        );
    }
    let path_w = to_wide_nul(path);
    let set_status = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            security_info,
            ptr::null_mut(),
            ptr::null_mut(),
            new_dacl,
            ptr::null(),
        )
    };
    if !new_dacl.is_null() {
        unsafe { LocalFree(new_dacl.cast()) };
    }
    if set_status != ERROR_SUCCESS {
        bail!(
            "SetNamedSecurityInfoW failed on {} (win32 error {set_status})",
            path.display()
        );
    }
    Ok(())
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

unsafe fn wide_ptr_to_path(ptr: *const u16) -> PathBuf {
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    PathBuf::from(String::from_utf16_lossy(slice))
}
