//! NTFS protection for the file keystore.
//!
//! The Unix file store relies on an owner-only directory (`0700`) and key file
//! (`0600`). The Windows equivalent is a DACL that grants access only to the
//! owning account, LocalSystem and the built-in Administrators group, with the
//! DACL protected so a shared parent cannot add inherited access. Key files are
//! created with that descriptor rather than relying on the directory: the
//! documented owner-only guarantee then holds wherever the file is moved.
//!
//! Policy construction and descriptor verification mirror
//! `ax::platform::windows` (same SDDL shape, same acceptance rule). The crate
//! keeps its own copy because `aster-keystore` is a dependency of `ax`, not the
//! reverse.

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::Path;

use crate::{Error, Result};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// LocalSystem, one of the two privileged accounts a private object keeps.
const SYSTEM_SID: &str = "S-1-5-18";
/// Built-in Administrators, the other privileged account.
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// `ACCESS_ALLOWED_ACE_TYPE` and `ACCESS_DENIED_ACE_TYPE` from winnt.h; a deny
/// entry never grants access, so it does not make a file shared.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// A private file: a protected DACL granting only the owner, LocalSystem and
/// Administrators.
fn private_file_sddl(owner_sid: &str) -> String {
    format!("O:{owner_sid}G:{owner_sid}D:P(A;;GA;;;{owner_sid})(A;;GA;;;SY)(A;;GA;;;BA)")
}

/// A private directory: the file policy plus inheritable ACEs.
fn private_directory_sddl(owner_sid: &str) -> String {
    format!(
        "O:{owner_sid}G:{owner_sid}D:P(A;OICI;GA;;;{owner_sid})(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
    )
}

fn win_error(operation: &'static str) -> Error {
    // SAFETY: GetLastError has no preconditions and is read immediately.
    let code = unsafe { GetLastError() };
    Error::Windows { operation, code }
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this guard and closed once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

impl Handle {
    fn into_file(self) -> std::fs::File {
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: the handle is valid, owned, and closed exactly once by the
        // returned File.
        unsafe { std::fs::File::from_raw_handle(this.0 as RawHandle) }
    }
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a LocalAlloc-family call.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn sid_to_string(sid: PSID) -> Result<String> {
    if sid.is_null() {
        return Err(Error::InvalidPrivateState(
            "Windows token has no user SID".into(),
        ));
    }
    let mut raw: *mut u16 = std::ptr::null_mut();
    // SAFETY: sid is a valid SID from a token or descriptor; the returned
    // string is LocalAlloc-owned and released by the guard.
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 {
        return Err(win_error("ConvertSidToStringSidW"));
    }
    let allocation = LocalAllocation(raw.cast());
    if raw.is_null() {
        return Err(Error::InvalidPrivateState(
            "Windows token has no user SID".into(),
        ));
    }
    // SAFETY: raw is a NUL-terminated UTF-16 string; allocation keeps it alive.
    let len = unsafe {
        let mut len = 0usize;
        while *raw.add(len) != 0 {
            len += 1;
        }
        len
    };
    // SAFETY: the same buffer and length were just validated.
    let value = unsafe { std::slice::from_raw_parts(raw, len) };
    let value = String::from_utf16(value)
        .map_err(|_| Error::InvalidPrivateState("SID is not UTF-16".into()))?;
    drop(allocation);
    Ok(value)
}

#[derive(Clone, Copy)]
enum Information {
    User,
    Owner,
}

fn token_information(token: HANDLE, class: Information) -> Result<String> {
    let info_class = match class {
        Information::User => TokenUser,
        Information::Owner => TokenOwner,
    };
    let mut needed = 0u32;
    // The first call intentionally fails with ERROR_INSUFFICIENT_BUFFER and
    // reports the required size.
    // SAFETY: null information with zero length is the documented sizing call.
    unsafe {
        GetTokenInformation(token, info_class, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(Error::InvalidPrivateState(
            "GetTokenInformation sizing failed".into(),
        ));
    }
    // `usize` elements keep the buffer aligned for the embedded pointer
    // fields; a `u8` buffer would only be byte-aligned.
    let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: the buffer is at least `needed` bytes as reported above.
    if unsafe {
        GetTokenInformation(
            token,
            info_class,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(win_error("GetTokenInformation"));
    }
    // SAFETY: the buffer is aligned and holds either TOKEN_USER or
    // TOKEN_OWNER; both begin with the SID pointer.
    let sid = unsafe {
        match class {
            Information::User => (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid,
            Information::Owner => (*(buffer.as_ptr() as *const TOKEN_OWNER)).Owner,
        }
    };
    sid_to_string(sid)
}

/// The process user SID and the SID the token assigns as owner to objects it
/// creates. They differ for an elevated administrator token, whose new objects
/// are owned by BUILTIN\Administrators rather than the user.
fn process_token_strings() -> Result<(String, String)> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; token is written on success.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(win_error("OpenProcessToken"));
    }
    let guard = Handle(token);
    let user = token_information(token, Information::User)?;
    let owner = token_information(token, Information::Owner)?;
    drop(guard);
    Ok((user, owner))
}

fn security_descriptor(sddl: &str) -> Result<LocalAllocation> {
    let sddl = wide(sddl);
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: sddl is NUL-terminated and descriptor is written on success.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(win_error(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        ));
    }
    Ok(LocalAllocation(descriptor))
}

fn security_attributes(descriptor: PSECURITY_DESCRIPTOR) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    }
}

fn open_handle(
    path: &Path,
    access: u32,
    flags: u32,
    creation: u32,
    security: Option<&SECURITY_ATTRIBUTES>,
) -> Result<Handle> {
    let path = wide_path(path);
    let security = security.map_or(std::ptr::null(), |value| value);
    // SAFETY: path is NUL-terminated UTF-16 and security, when present,
    // outlives the call; the returned handle is owned by the guard.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            security,
            creation,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(Handle(handle))
}

fn file_attributes(handle: HANDLE) -> Result<u32> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: handle is live and information is a valid output buffer.
    if unsafe { GetFileInformationByHandle(handle, &mut information) } == 0 {
        return Err(win_error("GetFileInformationByHandle"));
    }
    Ok(information.dwFileAttributes)
}

fn check_private_access(owner: PSID, dacl: *mut ACL) -> Result<()> {
    let owner_sid = sid_to_string(owner)?;
    let (user_sid, default_owner_sid) = process_token_strings()?;
    if !owner_sid.eq_ignore_ascii_case(&user_sid)
        && !owner_sid.eq_ignore_ascii_case(&default_owner_sid)
    {
        return Err(Error::InvalidPrivateState(format!(
            "this key file is owned by {owner_sid}, not by this account"
        )));
    }
    if dacl.is_null() {
        return Err(Error::InvalidPrivateState(
            "this key file has no access control list, so every account can read it".into(),
        ));
    }
    let mut information = ACL_SIZE_INFORMATION::default();
    // SAFETY: dacl is a valid ACL and information is a valid output buffer.
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut information as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(win_error("GetAclInformation"));
    }
    let mut owner_allowed = false;
    for index in 0..information.AceCount {
        let mut entry: *mut c_void = std::ptr::null_mut();
        // SAFETY: dacl is valid and index is below AceCount.
        if unsafe { GetAce(dacl, index, &mut entry) } == 0 {
            return Err(win_error("GetAce"));
        }
        // SAFETY: GetAce returned a pointer to an ACE_HEADER.
        let header = unsafe { &*(entry as *const ACE_HEADER) };
        match header.AceType {
            ACCESS_ALLOWED_ACE_TYPE => {
                // SAFETY: an allow ACE is an ACCESS_ALLOWED_ACE, whose SidStart
                // field is the first byte of the SID.
                let allowed = unsafe { &*(entry as *const ACCESS_ALLOWED_ACE) };
                let sid = std::ptr::addr_of!(allowed.SidStart) as PSID;
                let sid = sid_to_string(sid)?;
                if sid.eq_ignore_ascii_case(&owner_sid) {
                    owner_allowed = true;
                } else if !sid.eq_ignore_ascii_case(&user_sid)
                    && !sid.eq_ignore_ascii_case(&default_owner_sid)
                    && !sid.eq_ignore_ascii_case(SYSTEM_SID)
                    && !sid.eq_ignore_ascii_case(ADMINISTRATORS_SID)
                {
                    return Err(Error::InvalidPrivateState(format!(
                        "this key file grants access to {sid}"
                    )));
                }
            }
            ACCESS_DENIED_ACE_TYPE => {}
            other => {
                return Err(Error::InvalidPrivateState(format!(
                    "this key file has unsupported access entry type {other}"
                )));
            }
        }
    }
    if !owner_allowed {
        return Err(Error::InvalidPrivateState(
            "this key file does not grant access to its owner".into(),
        ));
    }
    Ok(())
}

fn verify_handle(handle: HANDLE) -> Result<()> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: handle is live; the outputs refer into the returned descriptor,
    // which the guard releases after the checks.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(Error::Windows {
            operation: "GetSecurityInfo",
            code: status,
        });
    }
    let _guard = LocalAllocation(descriptor);
    check_private_access(owner, dacl)
}

fn check_regular_file(handle: HANDLE) -> Result<()> {
    let attributes = file_attributes(handle)?;
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(Error::InvalidPrivateState(
            "this key path is a directory".into(),
        ));
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Error::InvalidPrivateState(
            "this key file cannot be a symbolic link or reparse point".into(),
        ));
    }
    Ok(())
}

/// Create a new file with the private descriptor and verify it. An existing
/// path is an error, matching Unix `create_new`.
pub(super) fn create_private_file(path: &Path) -> Result<std::fs::File> {
    let (user_sid, _) = process_token_strings()?;
    let descriptor = security_descriptor(&private_file_sddl(&user_sid))?;
    let security = security_attributes(descriptor.0);
    let handle = open_handle(
        path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        CREATE_NEW,
        Some(&security),
    )?;
    let file = handle.into_file();
    let handle = file.as_raw_handle() as HANDLE;
    check_regular_file(handle)?;
    verify_handle(handle)?;
    Ok(file)
}

/// Apply the private descriptor to a key directory, creating it (and missing
/// ancestors) first. An existing directory is tightened, as the Unix store
/// tightens `0700` on every write.
pub(super) fn set_private_directory(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    let (user_sid, _) = process_token_strings()?;
    let descriptor = security_descriptor(&private_directory_sddl(&user_sid))?;
    let mut present = 0i32;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut defaulted = 0i32;
    // SAFETY: descriptor.0 is a valid security descriptor.
    if unsafe {
        windows_sys::Win32::Security::GetSecurityDescriptorDacl(
            descriptor.0,
            &mut present,
            &mut dacl,
            &mut defaulted,
        )
    } == 0
    {
        return Err(win_error("GetSecurityDescriptorDacl"));
    }
    if present == 0 || dacl.is_null() {
        return Err(Error::InvalidPrivateState(
            "private directory policy has no access control list".into(),
        ));
    }
    let wide = wide_path(path);
    // SAFETY: wide is NUL-terminated UTF-16; dacl points into descriptor,
    // which outlives the call.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(Error::Windows {
            operation: "SetNamedSecurityInfoW",
            code: status,
        });
    }
    check_private_directory(path)
}

/// Verify an existing key file's owner and access control list.
pub(super) fn check_private_file(path: &Path) -> Result<()> {
    let handle = open_handle(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        OPEN_EXISTING,
        None,
    )?;
    check_regular_file(handle.0)?;
    verify_handle(handle.0)
}

/// Verify an existing key directory's owner and access control list.
fn check_private_directory(path: &Path) -> Result<()> {
    let handle = open_handle(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        OPEN_EXISTING,
        None,
    )?;
    let attributes = file_attributes(handle.0)?;
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(Error::InvalidPrivateState(
            "this key path is not a directory".into(),
        ));
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Error::InvalidPrivateState(
            "this key directory cannot be a symbolic link or reparse point".into(),
        ));
    }
    verify_handle(handle.0)
}
