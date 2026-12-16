//! Windows security-descriptor policy, token helpers and private state objects.
//!
//! Private local objects — the named-pipe endpoint, the identity directories
//! and files, and the v1 store — share one DACL policy: full access only to
//! the intended account, LocalSystem and the built-in Administrators group,
//! with no entry for Everyone, authenticated users or Anonymous. A restrictive
//! DACL denies by omission (an explicit Everyone deny would also deny the
//! owner), and `PIPE_REJECT_REMOTE_CLIENTS` keeps the pipe endpoint out of the
//! remote namespace. Directories carry inheritable ACEs; files and pipes carry
//! non-inheritable ACEs, and files and directories use a protected DACL so a
//! shared parent cannot widen access.
//!
//! Policy construction is a pure string transform so it is unit-tested on
//! macOS and Linux as well. Converting that policy into a security descriptor,
//! creating private files and directories, verifying an existing object's
//! owner and DACL, reading token SIDs and impersonating a pipe client are
//! `cfg(windows)`.

use std::path::Path;

use crate::Result;

use super::principal::canonical_sid;

/// LocalSystem, one of the two privileged accounts a private object keeps.
#[cfg(windows)]
const SYSTEM_SID: &str = "S-1-5-18";
/// Built-in Administrators, the other privileged account.
#[cfg(windows)]
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// Full-access ACEs naming only `sid`, LocalSystem and Administrators.
///
/// `OW` is deliberately not used: `OW` resolves to the object owner, and the
/// SDDL owner is set explicitly, but spelling out the SID keeps the DACL
/// identical even if an instance is created with a different owner field.
/// No ACE is emitted for `WD` (Everyone), `AU` (Authenticated Users), `BU`
/// (Built-in Users) or `AN` (Anonymous).
fn private_aces(sid: &str, inheritable: bool) -> String {
    let flags = if inheritable { "OICI" } else { "" };
    format!("(A;{flags};GA;;;{sid})(A;{flags};GA;;;SY)(A;{flags};GA;;;BA)")
}

/// SDDL granting full access to the owner, LocalSystem and Administrators.
pub fn pipe_security_sddl(owner_sid: &str) -> Result<String> {
    let sid = canonical_sid(owner_sid)?;
    Ok(format!("O:{sid}G:{sid}D:{}", private_aces(&sid, false)))
}

/// SDDL for a private state file: a protected DACL (nothing is inherited from
/// a shared parent) granting only the owner, LocalSystem and Administrators.
///
/// This is the NTFS equivalent of a `0600` file. A file created with this
/// descriptor keeps the restriction wherever it is moved, including a
/// directory other accounts can write.
pub fn private_file_sddl(owner_sid: &str) -> Result<String> {
    let sid = canonical_sid(owner_sid)?;
    Ok(format!("O:{sid}G:{sid}D:P{}", private_aces(&sid, false)))
}

/// SDDL for a private state directory: the file policy plus inheritable ACEs,
/// so files and subdirectories created inside start from the same policy.
///
/// This is the NTFS equivalent of a `0700` directory.
pub fn private_directory_sddl(owner_sid: &str) -> Result<String> {
    let sid = canonical_sid(owner_sid)?;
    Ok(format!("O:{sid}G:{sid}D:P{}", private_aces(&sid, true)))
}

/// Stable local pipe name for a configured endpoint path and per-install
/// secret.
///
/// The configured `registration_socket` names the local endpoint on every
/// platform. Windows has no socket path, so the pipe name is a one-way hash of
/// the install's private pipe secret followed by that configured path: it is
/// stable across processes of the same install, reveals no workspace or
/// account text, and stays inside the acceptable pipe-name length. The secret
/// is what stops another account from pre-creating (squatting) the name before
/// the service starts; admission still compares the client token SID and every
/// instance carries a restricted descriptor, so guessing the name alone never
/// grants access.
pub fn pipe_name_for(endpoint: &Path, secret: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(secret);
    hasher.update(endpoint.as_os_str().as_encoded_bytes());
    let digest = hasher.finalize();
    format!(r"\\.\pipe\ax-messaging-{}", hex::encode(&digest[..16]))
}

#[cfg(windows)]
mod ffi {
    use super::*;
    use crate::{Error, ErrorKind};
    use std::ffi::{OsString, c_void};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INVALID_PARAMETER, ERROR_SUCCESS, FILETIME, GENERIC_READ, GENERIC_WRITE,
        GetHandleInformation, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        LocalFree, SetHandleInformation,
    };
    #[cfg(feature = "test-support")]
    use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    #[cfg(feature = "test-support")]
    use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetTokenInformation,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES,
        TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TokenOwner, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_APPEND_DATA,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        OPEN_ALWAYS, OPEN_EXISTING, READ_CONTROL,
    };
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
        RegOpenKeyExW, RegQueryValueExW,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, GetProcessTimes, OpenProcess, OpenProcessToken,
        OpenThreadToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// `ACCESS_ALLOWED_ACE_TYPE` from winnt.h. windows-sys only publishes it
    /// from the unrelated `Win32_System_SystemServices` feature.
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    /// `ACCESS_DENIED_ACE_TYPE` from winnt.h. A deny entry never grants
    /// access, so it does not make an object shared.
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;

    /// Diagnostic wrapper that carries the Win32 error code.
    fn win_error(context: &str) -> Error {
        // SAFETY: GetLastError has no preconditions and is read immediately.
        let code = unsafe { GetLastError() };
        Error::new(
            ErrorKind::Failure,
            format!("{context} failed with Windows error {code}"),
        )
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

    fn sid_to_string(sid: PSID) -> Result<String> {
        if sid.is_null() {
            return Err(Error::new(
                ErrorKind::Failure,
                "Windows token has no user SID",
            ));
        }
        let mut raw: *mut u16 = std::ptr::null_mut();
        // SAFETY: sid is a valid SID from a token query; the returned string is
        // LocalAlloc-owned and released by the guard.
        if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 {
            return Err(win_error("ConvertSidToStringSidW"));
        }
        let allocation = LocalAllocation(raw.cast());
        if raw.is_null() {
            return Err(Error::new(
                ErrorKind::Failure,
                "Windows token has no user SID",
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
            .map_err(|_| Error::new(ErrorKind::Failure, "Windows token SID is not valid UTF-16"))?;
        drop(allocation);
        canonical_sid(&value)
    }

    /// Read the SID stored first in one token information class.
    ///
    /// `TOKEN_USER` and `TOKEN_OWNER` both begin with a single SID pointer
    /// (`User.Sid` and `Owner` respectively), so one sizing call, allocation
    /// and read serves both classes. The caller supplies the class and its
    /// diagnostic label; the checked value is the resulting SID string.
    fn token_information_sid(
        token: HANDLE,
        class: TOKEN_INFORMATION_CLASS,
        label: &str,
    ) -> Result<String> {
        let mut needed = 0u32;
        // The first call intentionally fails with ERROR_INSUFFICIENT_BUFFER and
        // reports the required size.
        // SAFETY: null information with zero length is the documented sizing call.
        unsafe {
            GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(win_error(&format!("GetTokenInformation({label}) sizing")));
        }
        // `usize` elements keep the buffer aligned for the embedded pointer
        // fields; a `u8` buffer would only be byte-aligned.
        let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        // SAFETY: the buffer is at least `needed` bytes as reported above.
        if unsafe {
            GetTokenInformation(
                token,
                class,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(win_error(&format!("GetTokenInformation({label})")));
        }
        // SAFETY: both supported information layouts start with a PSID and the
        // buffer is pointer-aligned.
        let sid = unsafe { *(buffer.as_ptr() as *const PSID) };
        sid_to_string(sid)
    }

    fn token_user_sid(token: HANDLE) -> Result<String> {
        token_information_sid(token, TokenUser, "TokenUser")
    }

    /// SID of the process token that identifies this process.
    pub fn current_token_sid() -> Result<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle; token is written on success.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(win_error("OpenProcessToken"));
        }
        let token = Handle(token);
        token_user_sid(token.0)
    }

    fn token_owner_sid(token: HANDLE) -> Result<String> {
        token_information_sid(token, TokenOwner, "TokenOwner")
    }

    /// SID the token assigns as owner to objects it creates without an
    /// explicit owner. An ordinary user token yields the user; an elevated
    /// administrator token yields BUILTIN\Administrators.
    pub fn current_token_owner_sid() -> Result<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle; token is written on success.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(win_error("OpenProcessToken"));
        }
        let token = Handle(token);
        token_owner_sid(token.0)
    }

    /// SID of another local process's token, used by the client to verify the
    /// named-pipe server. Only query access is requested.
    fn process_token_sid(pid: u32) -> Result<String> {
        // SAFETY: OpenProcess returns an owned handle or null; no inherited handle.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return Err(win_error("OpenProcess(server)"));
        }
        let process = Handle(process);
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: process is a live process handle and token is written on success.
        if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
            return Err(win_error("OpenProcessToken(server)"));
        }
        let token = Handle(token);
        token_user_sid(token.0)
    }

    /// SID of the process that created the server end of a named-pipe handle.
    ///
    /// # Safety
    ///
    /// `pipe` must be a live handle to the server end of a connected named
    /// pipe, and must stay open for the duration of the call.
    pub unsafe fn pipe_server_sid(pipe: HANDLE) -> Result<String> {
        // SAFETY: the caller guarantees a live server-end pipe handle; the
        // contract is forwarded unchanged to `pipe_server_process`.
        Ok(unsafe { pipe_server_process(pipe) }?.1)
    }

    /// Process ID and token SID of the process that created the server end of
    /// a named-pipe handle. The pair is the Windows peer identity: the process
    /// ID locates the session, and the SID proves the same account owns it.
    /// A connected pipe always has a server, so a zero PID is a failure.
    ///
    /// # Safety
    ///
    /// `pipe` must be a live handle to the server end of a connected named
    /// pipe, and must stay open for the duration of the call.
    pub unsafe fn pipe_server_process(pipe: HANDLE) -> Result<(u32, String)> {
        let mut pid = 0u32;
        // SAFETY: pipe is a live pipe handle and pid is written on success.
        if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 {
            return Err(win_error("GetNamedPipeServerProcessId"));
        }
        if pid == 0 {
            return Err(Error::new(
                ErrorKind::Failure,
                "named pipe has no server process",
            ));
        }
        Ok((pid, process_token_sid(pid)?))
    }

    struct Impersonation;

    impl Drop for Impersonation {
        fn drop(&mut self) {
            // SAFETY: reverts this thread's impersonation; safe to call even if
            // the thread is not impersonating.
            unsafe {
                RevertToSelf();
            }
        }
    }

    /// Impersonate the connected pipe client and return its token user SID.
    ///
    /// Windows requires the client to have performed at least one operation on
    /// the pipe before impersonation succeeds, so the local transport reads the
    /// framed request first. The impersonation never crosses an `await`: the
    /// guard is dropped on the same thread before control returns to the async
    /// runtime.
    ///
    /// # Safety
    ///
    /// `pipe` must be a live handle to the server end of a connected named
    /// pipe whose client has completed at least one operation. The call must
    /// not cross an `await` while impersonation is active.
    pub unsafe fn impersonated_client_sid(pipe: HANDLE) -> Result<String> {
        // SAFETY: pipe is the connected server handle.
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            return Err(win_error("ImpersonateNamedPipeClient"));
        }
        let _impersonation = Impersonation;
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentThread returns a pseudo-handle; openasself is TRUE so
        // the thread token is opened directly.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(win_error("OpenThreadToken"));
        }
        let token = Handle(token);
        token_user_sid(token.0)
    }

    /// Owns a LocalAlloc security descriptor until the pipe instance is created.
    pub struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl Drop for OwnedSecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the descriptor came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    /// Convert an SDDL string into a security descriptor.
    pub fn security_descriptor(sddl: &str) -> Result<OwnedSecurityDescriptor> {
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
        Ok(OwnedSecurityDescriptor(descriptor))
    }

    /// `SECURITY_ATTRIBUTES` pointing at a descriptor for pipe creation.
    pub fn attributes(descriptor: &OwnedSecurityDescriptor) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        }
    }

    /// NUL-terminated UTF-16 for a filesystem path.
    fn wide_path(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    impl Handle {
        /// Give the owned handle to a `File`, which closes it on drop.
        fn into_file(self) -> std::fs::File {
            let this = std::mem::ManuallyDrop::new(self);
            // SAFETY: the handle is valid, owned, and closed exactly once by
            // the returned File.
            unsafe { std::fs::File::from_raw_handle(this.0 as RawHandle) }
        }
    }

    /// Open a filesystem object with `CreateFileW`. A missing object is an
    /// error unless `creation` allows it.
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

    fn require_regular_file(attributes: u32) -> Result<()> {
        if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                "private state must be a regular file",
            ));
        }
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                "private state cannot be a symbolic link or reparse point",
            ));
        }
        Ok(())
    }

    fn require_real_directory(attributes: u32) -> Result<()> {
        if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                "private state must be a real directory",
            ));
        }
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                "private state cannot be a symbolic link or reparse point",
            ));
        }
        Ok(())
    }

    /// Reject an access control list that grants any account other than the
    /// object's owner, LocalSystem or Administrators.
    ///
    /// This is the NTFS equivalent of checking `mode & 0o077 == 0`: an allow
    /// entry for anyone else, or a missing DACL (which grants everyone), is a
    /// shared object. A deny entry only removes access and is accepted.
    fn check_private_access(owner: PSID, dacl: *mut ACL) -> Result<()> {
        let owner_sid = sid_to_string(owner)?;
        let current = current_token_sid()?;
        // The process identity and the identity the OS assigns to objects it
        // creates. They differ for an elevated administrator token, whose new
        // objects are owned by BUILTIN\Administrators rather than the user.
        let default_owner = current_token_owner_sid()?;
        let owned_by_this_account = owner_sid.eq_ignore_ascii_case(&current)
            || owner_sid.eq_ignore_ascii_case(&default_owner);
        if !owned_by_this_account {
            return Err(Error::new(
                ErrorKind::Denied,
                format!("private state is owned by {owner_sid}, not by this account"),
            ));
        }
        let allowed_account = |sid: &str| {
            sid.eq_ignore_ascii_case(&owner_sid)
                || sid.eq_ignore_ascii_case(&current)
                || sid.eq_ignore_ascii_case(&default_owner)
                || sid.eq_ignore_ascii_case(SYSTEM_SID)
                || sid.eq_ignore_ascii_case(ADMINISTRATORS_SID)
        };
        if dacl.is_null() {
            return Err(Error::new(
                ErrorKind::Denied,
                "private state has no access control list, so every account can access it",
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
                    // SAFETY: an allow ACE is an ACCESS_ALLOWED_ACE, whose
                    // SidStart field is the first byte of the SID.
                    let allowed = unsafe { &*(entry as *const ACCESS_ALLOWED_ACE) };
                    let sid = std::ptr::addr_of!(allowed.SidStart) as PSID;
                    let sid = sid_to_string(sid)?;
                    if sid.eq_ignore_ascii_case(&owner_sid) {
                        owner_allowed = true;
                    } else if !allowed_account(&sid) {
                        return Err(Error::new(
                            ErrorKind::Denied,
                            format!("private state grants access to {sid}"),
                        ));
                    }
                }
                ACCESS_DENIED_ACE_TYPE => {}
                other => {
                    return Err(Error::new(
                        ErrorKind::Denied,
                        format!("private state has unsupported access entry type {other}"),
                    ));
                }
            }
        }
        if !owner_allowed {
            return Err(Error::new(
                ErrorKind::Denied,
                "private state does not grant access to its owner",
            ));
        }
        Ok(())
    }

    fn verify_handle(handle: HANDLE) -> Result<()> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: handle is live; the outputs refer into the returned
        // descriptor, which the guard releases after the checks.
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
            return Err(win_error("GetSecurityInfo"));
        }
        let _guard = LocalAllocation(descriptor);
        check_private_access(owner, dacl)
    }

    /// Verify that an open file is owner-only (owner, SYSTEM, Administrators),
    /// is a regular file and is not a reparse point.
    pub fn verify_private_file(file: &std::fs::File) -> Result<()> {
        let handle = file.as_raw_handle() as HANDLE;
        require_regular_file(file_attributes(handle)?)?;
        verify_handle(handle)
    }

    /// Open an existing regular file read-only, refusing a symlink or reparse
    /// point. This is the Windows `O_NOFOLLOW` used by bounded reads.
    pub fn open_regular_read(path: &Path) -> Result<std::fs::File> {
        let handle = open_handle(
            path,
            GENERIC_READ,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            OPEN_EXISTING,
            None,
        )?;
        let file = handle.into_file();
        require_regular_file(file_attributes(file.as_raw_handle() as HANDLE)?)?;
        Ok(file)
    }

    /// Open or create a regular file for appending, refusing a symlink or
    /// reparse point. Used for non-secret workspace files such as
    /// `.gitignore`; private state always uses [`open_private_file`].
    pub fn open_regular_append(path: &Path) -> Result<std::fs::File> {
        let handle = open_handle(
            path,
            FILE_APPEND_DATA | GENERIC_READ,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            OPEN_ALWAYS,
            None,
        )?;
        let file = handle.into_file();
        require_regular_file(file_attributes(file.as_raw_handle() as HANDLE)?)?;
        Ok(file)
    }

    /// Open an existing file read-only, refuse a symlink or reparse point and
    /// verify it is private.
    pub fn open_private_read(path: &Path) -> Result<std::fs::File> {
        let file = open_regular_read(path)?;
        verify_private_file(&file)?;
        Ok(file)
    }

    /// Open or create a private read-write file at `path`.
    ///
    /// A newly created file receives the private descriptor atomically, so it
    /// is never briefly visible with an inherited ACL. An existing file is
    /// opened and then verified; a permissive existing file is refused rather
    /// than silently tightened, matching the Unix `0600` check.
    pub fn open_private_file(path: &Path) -> Result<std::fs::File> {
        let sid = current_token_sid()?;
        let descriptor = security_descriptor(&private_file_sddl(&sid)?)?;
        let security = attributes(&descriptor);
        let handle = open_handle(
            path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            OPEN_ALWAYS,
            Some(&security),
        )?;
        let file = handle.into_file();
        verify_private_file(&file)?;
        Ok(file)
    }

    /// Create a new private file. An existing path is an error, never
    /// overwritten.
    pub fn create_private_file_new(path: &Path) -> Result<std::fs::File> {
        let sid = current_token_sid()?;
        let descriptor = security_descriptor(&private_file_sddl(&sid)?)?;
        let security = attributes(&descriptor);
        let handle = open_handle(
            path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            CREATE_NEW,
            Some(&security),
        )?;
        let file = handle.into_file();
        verify_private_file(&file)?;
        Ok(file)
    }

    /// Create `path` and any missing ancestors as private directories.
    ///
    /// An existing path is left alone; the caller verifies it afterwards, so
    /// an existing shared directory is refused instead of silently tightened.
    pub fn create_private_directory(path: &Path) -> Result<()> {
        if std::fs::symlink_metadata(path).is_ok() {
            return Ok(());
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && std::fs::symlink_metadata(parent).is_err()
        {
            create_private_directory(parent)?;
        }
        let sid = current_token_sid()?;
        let descriptor = security_descriptor(&private_directory_sddl(&sid)?)?;
        let security = attributes(&descriptor);
        let path = wide_path(path);
        // SAFETY: path is NUL-terminated UTF-16 and security outlives the call.
        if unsafe { CreateDirectoryW(path.as_ptr(), &security) } == 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                return Ok(());
            }
            return Err(error.into());
        }
        Ok(())
    }

    /// Open a directory and verify ownership and the access control list.
    pub fn verify_private_directory(path: &Path) -> Result<()> {
        let handle = open_handle(
            path,
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            OPEN_EXISTING,
            None,
        )?;
        require_real_directory(file_attributes(handle.0)?)?;
        verify_handle(handle.0)
    }

    /// Spawn a child without leaking this process's standard handles into it.
    ///
    /// A shell pipeline makes the caller's stdout/stderr inheritable. Windows
    /// inherits every inheritable handle unless the parent restricts the set,
    /// so a long-lived daemon spawned from the CLI would keep the caller's pipe
    /// open after the CLI exits and a pipeline or pager would never see EOF.
    /// Rust's `Command` marks the child's own explicit stdio inheritable; the
    /// three ambient handles are cleared here for the duration of the spawn and
    /// restored afterwards.
    pub fn spawn_detached(
        command: &mut std::process::Command,
    ) -> std::io::Result<std::process::Child> {
        use std::os::windows::io::AsRawHandle;

        struct Restore(HANDLE);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: the handle was valid when the inherit flag was
                // cleared and only the flag is restored.
                unsafe {
                    SetHandleInformation(self.0, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                }
            }
        }

        let mut restore = Vec::new();
        for handle in [
            std::io::stdin().as_raw_handle() as HANDLE,
            std::io::stdout().as_raw_handle() as HANDLE,
            std::io::stderr().as_raw_handle() as HANDLE,
        ] {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                continue;
            }
            let mut flags = 0u32;
            // SAFETY: handle is one of this process's standard handles.
            if unsafe { GetHandleInformation(handle, &mut flags) } == 0 {
                continue;
            }
            if flags & HANDLE_FLAG_INHERIT != 0 {
                // SAFETY: clearing only the inherit flag leaves the handle open.
                if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } != 0 {
                    restore.push(Restore(handle));
                }
            }
        }
        let result = command.spawn();
        drop(restore);
        result
    }

    /// Owns a job object handle. Closing the last handle is what makes
    /// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` terminate every process in the job,
    /// so a supervisor crash cannot leave a payload running unobserved.
    pub struct JobObject(HANDLE);

    // SAFETY: Send — a job object handle is a plain kernel handle. The
    // kernel accepts `TerminateJobObject` from any thread, and this guard
    // is the only owner, closing the handle exactly once when the last
    // reference is dropped.
    unsafe impl Send for JobObject {}
    // SAFETY: Sync — a shared reference gives access only to the handle
    // value itself; the kernel accepts the job-object calls from any
    // thread, and the close happens only in Drop, which takes the guard
    // by value, so no shared reference can race the close.
    unsafe impl Sync for JobObject {}

    impl Drop for JobObject {
        fn drop(&mut self) {
            // SAFETY: the handle is owned by this guard and closed once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// Create a kill-on-close job object. Runs launched into it die when the
    /// supervisor exits for any reason, including an abrupt process kill.
    pub fn create_kill_on_close_job() -> Result<JobObject> {
        // SAFETY: null attributes and name request an unnamed, non-inherited job.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(win_error("CreateJobObjectW"));
        }
        let job = JobObject(job);
        // All-zero is the documented empty structure.
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `limits` is a valid structure of the requested class and
        // outlives the call.
        if unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(win_error("SetInformationJobObject(kill-on-close)"));
        }
        Ok(job)
    }

    /// Put a just-spawned payload into the job. Descendants it creates after
    /// this call are members; one created in the interval between `spawn` and
    /// this call can escape, which is the bounded race documented with the
    /// backend's descendant-scope guarantee.
    ///
    /// `process` is an opaque kernel handle, not a Rust pointer: it is only
    /// ever passed to the Win32 API, and Rust memory is never dereferenced
    /// through it.
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn assign_process_to_job(job: &JobObject, process: HANDLE) -> Result<()> {
        // SAFETY: job and process are live handles owned by the caller.
        if unsafe { AssignProcessToJobObject(job.0, process) } == 0 {
            return Err(win_error("AssignProcessToJobObject"));
        }
        Ok(())
    }

    /// Terminate every process currently in the job. This is the cancellation
    /// and execution-deadline primitive; Windows has no portable graceful
    /// signal for a console harness.
    pub fn terminate_job(job: &JobObject, exit_code: u32) -> std::io::Result<()> {
        // SAFETY: job is a live handle owned by the caller.
        if unsafe { TerminateJobObject(job.0, exit_code) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Raw creation-time query outcome for one PID. The two public readers
    /// below differ only in how they render `Time`: the registry-compatible
    /// reader keeps the exact 100 ns ticks, the liveness reader converts them
    /// to Unix milliseconds and distinguishes "gone" from "unreadable".
    enum RawCreation {
        Time(u64),
        Gone,
        Unavailable,
    }

    fn process_creation_raw(pid: u32) -> RawCreation {
        // SAFETY: OpenProcess returns an owned handle or null; no inherited handle.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            // SAFETY: GetLastError has no preconditions and is read immediately.
            let error = unsafe { GetLastError() };
            return if error == ERROR_INVALID_PARAMETER {
                RawCreation::Gone
            } else {
                RawCreation::Unavailable
            };
        }
        let process = Handle(process);
        // All-zero FILETIMEs are valid output slots.
        let (mut creation, mut exit, mut kernel, mut user): (
            FILETIME,
            FILETIME,
            FILETIME,
            FILETIME,
        ) = Default::default();
        // SAFETY: process is a live handle and the four slots are writable.
        if unsafe { GetProcessTimes(process.0, &mut creation, &mut exit, &mut kernel, &mut user) }
            == 0
        {
            return RawCreation::Unavailable;
        }
        RawCreation::Time(
            (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime),
        )
    }

    /// Raw `FILETIME` creation time (100 ns intervals since 1601-01-01) of a
    /// live process, or `None` when it is gone or cannot be queried. Comparing
    /// the creation time with the recorded one detects PID reuse, so a
    /// restarted host never mistakes an unrelated process for a job supervisor
    /// or another process's harness session. Harness registries record this
    /// exact tick value, so the comparison keeps every 100 ns.
    pub fn process_creation_filetime(pid: u32) -> Option<u64> {
        match process_creation_raw(pid) {
            RawCreation::Time(filetime) => Some(filetime),
            RawCreation::Gone | RawCreation::Unavailable => None,
        }
    }

    /// The creation-time query outcome for a PID.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ProcessCreation {
        /// The process exists and its creation time was read, in Unix ms.
        Time(u64),
        /// The process does not exist.
        Gone,
        /// The process may exist but its creation time could not be read.
        Unavailable,
    }

    /// Classify a PID and read its creation time.
    ///
    /// `OpenProcess` fails with `ERROR_INVALID_PARAMETER` for a PID that does
    /// not exist and with `ERROR_ACCESS_DENIED` (or another error) for a live
    /// process the caller cannot open. Only the not-found error proves death;
    /// every other failure is `Unavailable`, which callers treat as possibly
    /// live rather than stale.
    pub fn process_creation_state(pid: u32) -> ProcessCreation {
        match process_creation_raw(pid) {
            RawCreation::Time(filetime) => {
                // FILETIME counts 100 ns intervals since 1601-01-01; the Unix
                // epoch is 11644473600 seconds later.
                ProcessCreation::Time(filetime / 10_000 - 11_644_473_600_000)
            }
            RawCreation::Gone => ProcessCreation::Gone,
            RawCreation::Unavailable => ProcessCreation::Unavailable,
        }
    }

    /// Creation time of a live process in Unix-epoch milliseconds.
    pub fn process_creation_time_ms(pid: u32) -> Option<u64> {
        match process_creation_state(pid) {
            ProcessCreation::Time(ms) => Some(ms),
            ProcessCreation::Gone | ProcessCreation::Unavailable => None,
        }
    }

    /// Creation time of this process, recorded in a job status so a restarted
    /// host can prove the supervisor it observes is the one that wrote it.
    pub fn current_process_creation_time_ms() -> Option<u64> {
        process_creation_time_ms(std::process::id())
    }

    /// The host account's environment `PATH` from the machine and user
    /// registry values, expanded once.
    ///
    /// `Exec` requests normally carry no PATH override, so a bare executable
    /// must resolve where the account's environment puts it. The supervisor's
    /// own process PATH is deliberately not consulted: it is an inherited
    /// daemon environment, not the owner's shell. The machine value precedes
    /// the user value, matching how Windows composes the account PATH.
    pub fn environment_path_from_registry() -> Option<std::ffi::OsString> {
        registry_path()
    }

    /// The fixed environment a supervised payload starts from.
    ///
    /// A payload must not inherit the daemon's environment: an on-demand
    /// daemon is a child of whatever shell started it, and a scheduled task
    /// carries the whole logon-session block. Clearing everything and
    /// supplying nothing is equally wrong, because ordinary programs need
    /// `SystemRoot`, `PATH` and a temp directory to start. This fixed set is
    /// the compromise; every name outside it is dropped even when the daemon
    /// carries it.
    ///
    /// Values come from the account's registry environment (`PATH` still
    /// composes the machine value before the user value). Windows also sets a
    /// few of these per process rather than storing them in the registry, so a
    /// missing value falls back to the supervisor's own block for the fixed
    /// names only. `PATH` and `PATHEXT` never fall back: the daemon's values
    /// are exactly what executable resolution must not trust.
    pub fn payload_environment_from_registry() -> Vec<(OsString, OsString)> {
        let mut values = Vec::new();
        for name in PAYLOAD_ENVIRONMENT_NAMES {
            let value = if name.eq_ignore_ascii_case("PATH") {
                environment_path_from_registry().map(|path| path.to_string_lossy().into_owned())
            } else if let Some(value) = registry_environment_value(name) {
                Some(value)
            } else if REGISTRY_ONLY_NAMES
                .iter()
                .any(|excluded| excluded.eq_ignore_ascii_case(name))
            {
                None
            } else {
                std::env::var(*name).ok()
            };
            if let Some(value) = value
                && !value.is_empty()
            {
                values.push((OsString::from(*name), OsString::from(value)));
            }
        }
        values
    }

    /// Environment names a payload may receive. This is a fixed base, not a
    /// copy of the registry: a name absent here stays absent even when the
    /// account's registry or the daemon's block carries it.
    const PAYLOAD_ENVIRONMENT_NAMES: &[&str] = &[
        "PATH",
        "PATHEXT",
        "ComSpec",
        "SystemRoot",
        "windir",
        "SystemDrive",
        "OS",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "USERNAME",
        "USERDOMAIN",
        "USERDOMAIN_ROAMINGPROFILE",
        "LOGONSERVER",
        "SESSIONNAME",
        "ALLUSERSPROFILE",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "COMMONPROGRAMW6432",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "PROCESSOR_IDENTIFIER",
        "PROCESSOR_LEVEL",
        "PROCESSOR_REVISION",
        "PSModulePath",
    ];

    /// Names whose only trusted source is the registry. Falling back to the
    /// supervisor's block would restore exactly the resolution inputs the
    /// environment clear exists to remove.
    const REGISTRY_ONLY_NAMES: &[&str] = &["PATH", "PATHEXT"];

    const MACHINE_ENVIRONMENT_KEY: &str =
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

    /// One named value from an environment registry key, expanded.
    fn query_environment_value(root: HKEY, subkey: &str, name: &str) -> Option<String> {
        struct Key(HKEY);
        impl Drop for Key {
            fn drop(&mut self) {
                // SAFETY: the key was opened by this function and is closed once.
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
        fn expand(text: &str) -> String {
            let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: the pointer is NUL-terminated UTF-16; a null destination
            // asks for the required size.
            let needed =
                unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), std::ptr::null_mut(), 0) };
            if needed == 0 {
                return text.to_owned();
            }
            let mut out = vec![0u16; needed as usize];
            // SAFETY: out has the size the previous call requested.
            let written =
                unsafe { ExpandEnvironmentStringsW(wide.as_ptr(), out.as_mut_ptr(), needed) };
            if written == 0 || written > needed {
                return text.to_owned();
            }
            out.truncate((written as usize).saturating_sub(1));
            while out.last() == Some(&0) {
                out.pop();
            }
            String::from_utf16(&out).unwrap_or_else(|_| text.to_owned())
        }
        let subkey = wide(subkey);
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: subkey is NUL-terminated UTF-16 and key is writable.
        if unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_READ, &mut key) } != 0 {
            return None;
        }
        let key = Key(key);
        let name = wide(name);
        let mut kind = 0u32;
        let mut size = 0u32;
        // SAFETY: the value name is NUL-terminated; size is writable.
        if unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                std::ptr::null(),
                &mut kind,
                std::ptr::null_mut(),
                &mut size,
            )
        } != 0
            || (kind != REG_SZ && kind != REG_EXPAND_SZ)
            || size == 0
        {
            return None;
        }
        let mut bytes = vec![0u8; size as usize + 2];
        let mut actual = size;
        // SAFETY: bytes has capacity for the requested size.
        if unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                std::ptr::null(),
                &mut kind,
                bytes.as_mut_ptr(),
                &mut actual,
            )
        } != 0
        {
            return None;
        }
        let mut units: Vec<u16> = bytes[..actual as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        Some(expand(&String::from_utf16(&units).ok()?))
    }

    /// Windows composes an account's block as the machine values followed by
    /// the user values, so a user value wins on a duplicate name. The volatile
    /// key holds the profile values the logon session establishes
    /// (`USERPROFILE`, `APPDATA`, ...), which `Environment` does not carry.
    fn registry_environment_value(name: &str) -> Option<String> {
        query_environment_value(HKEY_CURRENT_USER, "Volatile Environment", name)
            .or_else(|| query_environment_value(HKEY_CURRENT_USER, "Environment", name))
            .or_else(|| query_environment_value(HKEY_LOCAL_MACHINE, MACHINE_ENVIRONMENT_KEY, name))
    }

    fn registry_path() -> Option<OsString> {
        let machine = query_environment_value(HKEY_LOCAL_MACHINE, MACHINE_ENVIRONMENT_KEY, "Path")
            .filter(|path| !path.is_empty());
        let user = query_environment_value(HKEY_CURRENT_USER, "Environment", "Path")
            .filter(|path| !path.is_empty());
        let joined = match (machine, user) {
            (Some(machine), Some(user)) => format!("{machine};{user}"),
            (Some(machine), None) => machine,
            (None, Some(user)) => user,
            (None, None) => return None,
        };
        Some(OsString::from(joined))
    }

    /// Replace a path's DACL with a test policy. Only compiled for tests or
    /// the `test-support` feature that ax's dev-dependencies enable.
    #[cfg(feature = "test-support")]
    pub fn apply_sddl_for_test(path: &Path, sddl: &str) -> Result<()> {
        let descriptor = security_descriptor(sddl)?;
        let mut present = 0i32;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = 0i32;
        // SAFETY: descriptor is a valid security descriptor.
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
            return Err(Error::new(
                ErrorKind::Failure,
                "test policy has no access control list",
            ));
        }
        let path = wide_path(path);
        // SAFETY: path is NUL-terminated UTF-16; dacl points into descriptor,
        // which outlives the call.
        let status = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(win_error("SetNamedSecurityInfoW"));
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use ffi::{JobObject, assign_process_to_job, create_kill_on_close_job, terminate_job};
#[cfg(windows)]
pub use ffi::{
    ProcessCreation, attributes as security_attributes, create_private_directory,
    create_private_file_new, current_process_creation_time_ms, current_token_sid,
    impersonated_client_sid, open_private_file, open_private_read, open_regular_append,
    open_regular_read, payload_environment_from_registry, pipe_server_process, pipe_server_sid,
    process_creation_filetime, process_creation_state, process_creation_time_ms,
    security_descriptor, spawn_detached, verify_private_directory,
};
#[cfg(all(windows, feature = "test-support"))]
pub use ffi::{apply_sddl_for_test, environment_path_from_registry, verify_private_file};
