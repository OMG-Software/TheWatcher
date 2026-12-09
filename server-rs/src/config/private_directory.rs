//! Private directories (port of `ensure_private_directory` and
//! `create_private_directory_level` in `common/secure_file.*`, and of the ACL
//! classification in `common/secure_file_acl.hpp`).
//!
//! The directory that holds a secret (the server config with the CURVE secret
//! key) must not be changeable by other users, or a local user could plant or
//! swap the file the server then trusts. The rules:
//!
//! - Missing (every missing level): created private. Windows: a protected,
//!   inheritable DACL for SYSTEM, Administrators and the owner. POSIX: 0700.
//! - Existing: only verified, never rewritten. Unsafe is, on Windows, an owner
//!   other than SYSTEM, Administrators or the current user, or an allow ACE that
//!   grants write, delete, WRITE_DAC or WRITE_OWNER rights to any other account
//!   (Users, Authenticated Users, Everyone, ...); on POSIX, an owner other than
//!   root or the effective user, or group/other write permission.
//! - Ancestors: every existing directory above it, up to the filesystem root
//!   (on the resolved path), is checked too, because whoever can rename or
//!   replace one can swap the directory between the check and the open. POSIX
//!   (like OpenSSH StrictModes): owned by root or the effective user, and not
//!   group- or other-writable unless the sticky bit is set (as on /tmp).
//!   Windows: owned by SYSTEM, Administrators, TrustedInstaller or the current
//!   user, and no other account holds DELETE, FILE_DELETE_CHILD, WRITE_DAC,
//!   WRITE_OWNER or GENERIC_ALL on it; entries that only apply to children are
//!   ignored, and the FILE_ADD_FILE / FILE_ADD_SUBDIRECTORY that Users hold on
//!   C:\ProgramData are fine.
//! - Symbolic links and junctions on the path are judged where they live.
//! - Windows ACL entries are classified fail-closed: allow entries are checked,
//!   deny entries are skipped (they only remove access), and any other entry
//!   type (such as an object-specific allow entry) makes the directory unsafe.
//!
//! Failures are [`SecureFileError`]s naming the directory (and the ancestor,
//! when that is the problem), the reason and how to fix it (fix the
//! permissions, run the installer, or choose a private `--config` path).

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use thewatcher::secure_file::SecureFileError;

/// Which directory is being judged: the one that holds the secret, or one
/// above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirRole {
    /// The directory that holds the secret. Windows: every ACE counts,
    /// inherit-only ones too (they apply to the files created in it), and any
    /// write-type right granted to another account is refused.
    Leaf,
    /// A directory above it. Windows: only entries that apply to the directory
    /// itself count, and only the rights that let an account rename, replace or
    /// re-permission it or a child are refused.
    Ancestor,
}

#[cfg(windows)]
pub use windows_impl::find_unsafe_dacl_entry;

#[cfg(unix)]
use posix_impl as platform;
#[cfg(windows)]
use windows_impl as platform;

fn fix_advice(dir: &Path) -> String {
    #[cfg(windows)]
    {
        format!(
            "Run the installer, or fix it with: icacls \"{}\" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F, or pass --config with a path in a private directory.",
            dir.display()
        )
    }
    #[cfg(unix)]
    {
        format!(
            "Run: chmod 700 '{}' (and chown it to the user that runs the server), or pass --config with a path in a private directory.",
            dir.display()
        )
    }
}

fn refuse(dir: &Path, reason: &str) -> SecureFileError {
    SecureFileError(format!(
        "The directory {} is not private: {reason}. {}",
        dir.display(),
        fix_advice(dir)
    ))
}

/// `ancestor` is a directory above `dir`: whoever can rename or replace it can
/// swap `dir` between the check and the open.
fn refuse_ancestor(dir: &Path, ancestor: &Path, reason: &str) -> SecureFileError {
    #[cfg(windows)]
    let advice = format!(
        "Remove the delete, change-permissions and take-ownership rights that other accounts hold on it (icacls \"{}\"), or pass --config with a path under a directory only you control.",
        ancestor.display()
    );
    #[cfg(unix)]
    let advice = format!(
        "Run: chmod go-w '{}' (or set its sticky bit and own it as root or the user that runs the server), or pass --config with a path under a directory only you control.",
        ancestor.display()
    );
    SecureFileError(format!(
        "The directory {} is not private: its parent directory {} can be replaced by other users ({reason}), so they could swap {} after it is checked. {advice}",
        dir.display(),
        ancestor.display(),
        dir.display()
    ))
}

/// `link` is a symbolic link or junction on the path to `dir`: whoever can
/// retarget or replace it can point the path at a directory of their own.
fn refuse_link(dir: &Path, link: &Path, reason: &str) -> SecureFileError {
    SecureFileError(format!(
        "The directory {} is not private: the link {} on its path can be replaced by other users ({reason}), so they could point it somewhere else after it is checked. Make the link and the directory that holds it writable only by root or the user that runs the server, or pass --config with a path that does not go through it.",
        dir.display(),
        link.display()
    ))
}

/// `start` and every directory above it, as the ancestors of `dir`.
fn check_ancestor_chain(dir: &Path, start: &Path) -> Result<(), SecureFileError> {
    for ancestor in start.ancestors().filter(|path| !path.as_os_str().is_empty()) {
        if let Some(reason) = platform::unsafe_reason(ancestor, DirRole::Ancestor) {
            return Err(refuse_ancestor(dir, ancestor, &reason));
        }
    }
    Ok(())
}

/// The root of `path` (its prefix and root directory), empty for a relative
/// path: what `std::filesystem::path::root_path` returns.
fn root_path(path: &Path) -> PathBuf {
    path.components()
        .take_while(|component| matches!(component, Component::Prefix(_) | Component::RootDir))
        .collect()
}

/// The components of `path` after its root, each as a path of its own.
fn relative_parts(path: &Path) -> impl DoubleEndedIterator<Item = PathBuf> {
    path.components()
        .filter(|component| !matches!(component, Component::Prefix(_) | Component::RootDir))
        .map(|component| PathBuf::from(component.as_os_str()))
        .collect::<Vec<_>>()
        .into_iter()
}

/// Walks `dir` as given (made absolute, not resolved), one component at a time
/// and resolving as the OS does: ".." is the parent of the physical directory
/// reached so far. Every symbolic link or junction on the way is judged where
/// it lives: the directory holding it, and every directory above that, must
/// pass the ancestor check, and the link itself must not be replaceable by
/// other users. The walk then continues from the link's target, so a link to a
/// link is covered. The directories of the final target chain are checked by
/// the caller.
fn check_links_on_path(dir: &Path) -> Result<(), SecureFileError> {
    const MAX_LINKS: u32 = 40;
    let absolute =
        std::path::absolute(dir).map_err(|error| refuse(dir, &format!("its path cannot be made absolute: {error}")))?;

    let mut current = root_path(&absolute);
    let mut pending: VecDeque<PathBuf> = relative_parts(&absolute).collect();

    let mut links_followed = 0;
    while let Some(part) = pending.pop_front() {
        if part.as_os_str().is_empty() || part == Path::new(".") {
            continue;
        }
        if part == Path::new("..") {
            if let Some(parent) = current.parent() {
                current = parent.to_path_buf();
            }
            continue;
        }
        let candidate = current.join(&part);
        if !platform::is_link(&candidate) {
            current = candidate;
            continue;
        }
        links_followed += 1;
        if links_followed > MAX_LINKS {
            return Err(refuse(dir, "its path goes through too many links"));
        }

        if let Err(error) = check_ancestor_chain(dir, &current) {
            return Err(refuse_link(
                dir,
                &candidate,
                &format!("it lives in a directory that other users can change: {error}"),
            ));
        }
        if let Some(reason) = platform::unsafe_link_reason(&candidate, &current) {
            return Err(refuse_link(dir, &candidate, &reason));
        }

        let Some(target) = platform::link_target(&candidate) else {
            return Err(refuse_link(dir, &candidate, "its target cannot be read"));
        };
        // Continue from the target: its own components go in front of what is left.
        let has_prefix = matches!(target.components().next(), Some(Component::Prefix(_)));
        if has_prefix {
            current = root_path(&target);
        } else if target.has_root() {
            current = root_path(&current);
        }
        for part in relative_parts(&target).rev() {
            pending.push_front(part);
        }
    }
    Ok(())
}

/// `path` with its symbolic links and junctions resolved as far as it exists,
/// and the part that does not exist appended unchanged (like
/// `std::filesystem::weakly_canonical`). On Windows the `\\?\` form that
/// `canonicalize` returns is turned back into an ordinary path.
fn weakly_canonical(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut existing = absolute;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let resolved = loop {
        match fs::canonicalize(&existing) {
            Ok(resolved) => break resolved,
            // A level that is missing, or one this user cannot open (owner-only
            // ACL), is resolved through its parent.
            Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) => {
                let Some(name) = existing.file_name().map(std::ffi::OsStr::to_os_string) else {
                    return Err(error);
                };
                tail.push(name);
                if !existing.pop() {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
    };
    let mut result = simplify_verbatim(resolved);
    for name in tail.into_iter().rev() {
        result.push(name);
    }
    Ok(result)
}

/// Turns `\\?\C:\x` into `C:\x` and `\\?\UNC\server\share` into
/// `\\server\share`; every other path is returned as it is.
fn simplify_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            let mut chars = rest.chars();
            if matches!((chars.next(), chars.next()), (Some(letter), Some(':')) if letter.is_ascii_alphabetic()) {
                return PathBuf::from(rest);
            }
        }
    }
    path
}

/// `dir` with every symlink and junction resolved.
fn resolve_for_check(dir: &Path) -> Result<PathBuf, SecureFileError> {
    weakly_canonical(dir).map_err(|error| refuse(dir, &format!("its path cannot be resolved: {error}")))
}

/// Creates one private directory level (POSIX mode 0700; Windows protected
/// ACL). Never follows a link: a symlink or junction already at `dir` is
/// refused, and an existing real directory is left as it is.
pub fn create_private_directory_level(dir: &Path) -> Result<(), SecureFileError> {
    platform::create_level(dir)
}

/// Makes sure `dir`, which will hold a secret, cannot be changed by other
/// users, so nobody can pre-create it, plant a file in it or swap one the
/// process then trusts. See the module documentation for the rules.
pub fn ensure_private_directory(dir: &Path) -> Result<(), SecureFileError> {
    // Levels that do not exist yet, deepest first.
    let missing: Vec<&Path> = dir
        .ancestors()
        .take_while(|level| !level.as_os_str().is_empty() && !level.exists())
        .collect();

    // Nothing is created until the deepest existing level passes the checks its
    // children will get as an ancestor: otherwise a link another user planted on
    // the path would make the server create directories inside its target first
    // and only then refuse.
    if let Some(shallowest) = missing.last() {
        let existing = std::path::absolute(shallowest)
            .ok()
            .and_then(|absolute| absolute.parent().map(Path::to_path_buf))
            .unwrap_or_default();
        check_links_on_path(&existing)?;
        check_ancestor_chain(dir, &resolve_for_check(&existing)?)?;
    }

    // Each missing level is created private.
    for level in missing.iter().rev() {
        platform::create_level(level)?;
    }

    if let Some(reason) = platform::unsafe_reason(dir, DirRole::Leaf) {
        return Err(refuse(dir, &reason));
    }

    // A path that goes through a symbolic link or junction is judged where each
    // link lives, not only where it leads.
    check_links_on_path(dir)?;

    // Every existing ancestor of the resolved path, from the parent up to the
    // root: whoever can rename or replace one of them can swap `dir` between
    // this check and the open.
    let resolved = resolve_for_check(dir)?;
    check_ancestor_chain(dir, resolved.parent().unwrap_or(Path::new("")))
}

#[cfg(unix)]
mod posix_impl {
    use std::fs::{self, OpenOptions, Permissions};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use thewatcher::secure_file::SecureFileError;

    use super::DirRole;

    const GROUP_OTHER_WRITE: u32 = 0o022;
    const STICKY: u32 = 0o1000;

    fn effective_uid() -> u32 {
        // SAFETY: geteuid has no arguments and cannot fail.
        unsafe { libc::geteuid() }
    }

    /// Why `dir` is not safe for `role`, or `None` when it is.
    pub fn unsafe_reason(dir: &Path, role: DirRole) -> Option<String> {
        let info = match fs::metadata(dir) {
            Ok(info) => info,
            Err(error) => return Some(format!("it cannot be inspected: {error}")),
        };
        if !info.is_dir() {
            return Some("it is not a directory".to_string());
        }
        if info.uid() != 0 && info.uid() != effective_uid() {
            return Some(format!(
                "it is owned by user id {}, not by root or the user running the server",
                info.uid()
            ));
        }
        if info.mode() & GROUP_OTHER_WRITE == 0 {
            return None;
        }
        // A sticky ancestor (such as /tmp) only lets users rename their own
        // entries; the entry below it is held to the owner rule on its own.
        if role == DirRole::Ancestor && info.mode() & STICKY != 0 {
            return None;
        }
        Some(if role == DirRole::Ancestor {
            "it is writable by its group or by other users and does not have the sticky bit".to_string()
        } else {
            "it is writable by its group or by other users".to_string()
        })
    }

    pub fn is_link(path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|info| info.file_type().is_symlink())
    }

    /// Why the link itself could be replaced by other users. In a directory only
    /// its owner can write to, only that owner (checked as an ancestor) can
    /// replace it. In a group/other-writable (sticky) directory the entry's owner
    /// can, so the link must be owned by root or the user running the server.
    pub fn unsafe_link_reason(link: &Path, container: &Path) -> Option<String> {
        let dir_info = match fs::metadata(container) {
            Ok(info) => info,
            Err(error) => return Some(format!("its directory cannot be inspected: {error}")),
        };
        if dir_info.mode() & GROUP_OTHER_WRITE == 0 {
            return None;
        }
        let info = match fs::symlink_metadata(link) {
            Ok(info) => info,
            Err(error) => return Some(format!("it cannot be inspected: {error}")),
        };
        if info.uid() != 0 && info.uid() != effective_uid() {
            return Some(format!(
                "it is owned by user id {}, not by root or the user running the server",
                info.uid()
            ));
        }
        None
    }

    pub fn link_target(link: &Path) -> Option<PathBuf> {
        fs::read_link(link).ok()
    }

    /// Creates one private level (mode 0700). The mode is only changed on a
    /// directory this call created, and always through a descriptor opened
    /// without following links, so a link that appears at the path is refused
    /// and never chmodded.
    pub fn create_level(dir: &Path) -> Result<(), SecureFileError> {
        let created = match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(error) => {
                return Err(SecureFileError(format!("Cannot create {}: {error}", dir.display())));
            }
        };
        // Fails for a symlink or anything that is not a directory.
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)
            .map_err(|error| {
                SecureFileError(format!(
                    "Cannot open {} as a directory without following links: {error}",
                    dir.display()
                ))
            })?;
        // mkdir applies the umask; make the mode exact. An existing directory is
        // judged by the checks that follow, not rewritten.
        if created {
            handle
                .set_permissions(Permissions::from_mode(0o700))
                .map_err(|error| SecureFileError(format!("Cannot restrict {}: {error}", dir.display())))?;
        }
        Ok(())
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::{Path, PathBuf};

    use thewatcher::secure_file::SecureFileError;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
        GetNamedSecurityInfoW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
        GetLengthSid, GetTokenInformation, INHERIT_ONLY_ACE, LookupAccountSidW, OWNER_SECURITY_INFORMATION, PSID,
        SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinCreatorOwnerSid,
        WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
        GetFileAttributesW, OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::DirRole;

    const ERROR_SUCCESS: u32 = 0;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;

    // ACE types (winnt.h); named here so the SystemServices feature is not needed.
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;
    const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
    const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
    const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 12;

    /// Rights that let an account rename, replace or re-permission a directory
    /// or one of its children, which is what an ancestor must not allow. Adding
    /// a file or subdirectory is not among them: C:\ and C:\ProgramData grant it
    /// to Users.
    const REPLACE_RIGHTS: u32 = DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

    /// Rights that let an account change what is in the directory or who may.
    const WRITE_LIKE_RIGHTS: u32 = FILE_ADD_FILE
        | FILE_ADD_SUBDIRECTORY
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | FILE_DELETE_CHILD
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL;

    /// The SID of NT SERVICE\TrustedInstaller, which owns parts of the system drive.
    const TRUSTED_INSTALLER_SID: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    /// The protected DACL of a directory this module creates: SYSTEM,
    /// Administrators and the owner get full control, inherited by files and
    /// subfolders; nobody else.
    const PRIVATE_DIRECTORY_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";

    fn wide(text: &OsStr) -> Vec<u16> {
        text.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn last_error() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    /// Memory the security APIs allocate; released with `LocalFree` on drop.
    struct LocalMemory(*mut core::ffi::c_void);

    impl Drop for LocalMemory {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer came from a security API whose
                // documentation says to release it with LocalFree, and it is
                // freed only here.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn well_known_sid(kind: WELL_KNOWN_SID_TYPE) -> Result<Vec<u8>, String> {
        let mut sid = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: `sid` holds SECURITY_MAX_SID_SIZE bytes, the size passed; the
        // domain SID is optional (null).
        let ok = unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) };
        if ok == 0 {
            return Err(format!("Cannot build a well-known SID (error {})", last_error()));
        }
        sid.truncate(size as usize);
        Ok(sid)
    }

    /// The SID of the user this process runs as.
    fn current_user_sid() -> Result<Vec<u8>, String> {
        let mut raw: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo handle of the current process is always valid and
        // `raw` is a valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
            return Err(format!("Cannot open the process token (error {})", last_error()));
        }
        // SAFETY: OpenProcessToken succeeded, so `raw` is a handle nothing else
        // owns; OwnedHandle takes over closing it.
        let token = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
        let token_handle = token.as_raw_handle() as HANDLE;
        let mut size = 0u32;
        // SAFETY: a null buffer of length 0 only asks for the required size.
        unsafe { GetTokenInformation(token_handle, TokenUser, std::ptr::null_mut(), 0, &mut size) };
        if size == 0 {
            return Err(format!("Cannot read the process user (error {})", last_error()));
        }
        // 8-byte units keep the buffer aligned for TOKEN_USER.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: `buffer` holds at least `size` bytes.
        let ok = unsafe { GetTokenInformation(token_handle, TokenUser, buffer.as_mut_ptr().cast(), size, &mut size) };
        if ok == 0 {
            return Err(format!("Cannot read the process user (error {})", last_error()));
        }
        // SAFETY: GetTokenInformation filled the aligned buffer with a TOKEN_USER
        // whose SID lies inside it; the SID is copied before the buffer is dropped.
        let sid = unsafe {
            let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
            let length = GetLengthSid(user.User.Sid) as usize;
            std::slice::from_raw_parts(user.User.Sid.cast::<u8>(), length).to_vec()
        };
        Ok(sid)
    }

    fn trusted_installer_sid() -> Result<Vec<u8>, String> {
        let text = wide(OsStr::new(TRUSTED_INSTALLER_SID));
        let mut raw: PSID = std::ptr::null_mut();
        // SAFETY: `text` is NUL-terminated; `raw` is a valid out pointer.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut raw) } == 0 {
            return Err(format!(
                "Cannot build the TrustedInstaller SID (error {})",
                last_error()
            ));
        }
        let guard = LocalMemory(raw);
        // SAFETY: `raw` is a valid SID allocated by the call above and still owned by the guard.
        let sid = unsafe { std::slice::from_raw_parts(raw.cast::<u8>(), GetLengthSid(raw) as usize).to_vec() };
        drop(guard);
        Ok(sid)
    }

    /// "DOMAIN\name" when the SID resolves, the SID string otherwise.
    fn describe_sid(sid: PSID) -> String {
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let mut name_size = name.len() as u32;
        let mut domain_size = domain.len() as u32;
        let mut usage: SID_NAME_USE = 0;
        // SAFETY: both buffers are as long as the sizes passed, `sid` is a valid
        // SID and the system name is optional (null).
        let resolved = unsafe {
            LookupAccountSidW(
                std::ptr::null(),
                sid,
                name.as_mut_ptr(),
                &mut name_size,
                domain.as_mut_ptr(),
                &mut domain_size,
                &mut usage,
            )
        };
        if resolved != 0 {
            let name = String::from_utf16_lossy(&name[..name_size as usize]);
            let domain = String::from_utf16_lossy(&domain[..domain_size as usize]);
            return format!("{domain}\\{name}");
        }
        let mut text: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is a valid SID and `text` is a valid out pointer.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } != 0 {
            let guard = LocalMemory(text.cast());
            // SAFETY: the call returned a NUL-terminated wide string that the
            // guard keeps alive; every read stays at or before the terminator.
            let length = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
            // SAFETY: `length` characters were just counted inside the string.
            let described = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
            drop(guard);
            return described;
        }
        "an unknown account".to_string()
    }

    fn same(a: PSID, b: &[u8]) -> bool {
        // SAFETY: both are valid SIDs; EqualSid only reads them.
        unsafe { EqualSid(a, b.as_ptr().cast_mut().cast()) != 0 }
    }

    /// Returns why `dacl` (owned by `owner`) is not safe for `role`, or `None`
    /// when it is. Fails closed:
    /// - a null DACL (everybody has full access) is refused;
    /// - allow and callback-allow entries are checked against the role's rights;
    /// - deny entries (plain, callback, object, callback-object) are skipped,
    ///   since they can only remove access;
    /// - any other entry type, such as an object-specific allow entry, is
    ///   refused because it cannot be checked.
    ///
    /// Trusted trustees are SYSTEM, Administrators, TrustedInstaller (ancestor
    /// only), CREATOR OWNER, OWNER RIGHTS, the current user and `owner`.
    ///
    /// # Safety
    /// `dacl` must be null or point at a valid ACL, and `owner` must be null or
    /// point at a valid SID, both alive for the call.
    pub unsafe fn find_unsafe_dacl_entry(dacl: *const ACL, owner: PSID, role: DirRole) -> Option<String> {
        // A missing DACL means everybody has full access.
        if dacl.is_null() {
            return Some("it has no access control list, so every user has full access".to_string());
        }
        let ancestor = role == DirRole::Ancestor;
        let sids = (|| -> Result<_, String> {
            Ok((
                well_known_sid(WinLocalSystemSid)?,
                well_known_sid(WinBuiltinAdministratorsSid)?,
                well_known_sid(WinCreatorOwnerSid)?,
                // OWNER RIGHTS (S-1-3-4): rights of whoever owns the directory, which the caller checks.
                well_known_sid(WinCreatorOwnerRightsSid)?,
                current_user_sid()?,
                trusted_installer_sid()?,
            ))
        })();
        // Cannot tell who is who: fail closed.
        let (system, admins, creator_owner, owner_rights, user, trusted_installer) = match sids {
            Ok(sids) => sids,
            Err(reason) => return Some(reason),
        };
        let refused_rights = if ancestor { REPLACE_RIGHTS } else { WRITE_LIKE_RIGHTS };

        // SAFETY: the caller guarantees `dacl` points at a valid ACL.
        let ace_count = u32::from(unsafe { (*dacl).AceCount });
        for index in 0..ace_count {
            let mut ace_raw: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: `index` is below the ACE count; `ace_raw` is a valid out pointer.
            if unsafe { GetAce(dacl, index, &mut ace_raw) } == 0 {
                return Some("its access control list cannot be read".to_string());
            }
            // SAFETY: GetAce returned a pointer to an ACE inside the ACL; every ACE
            // starts with an ACE_HEADER (read unaligned, as ACEs are only 4-byte aligned).
            let header = unsafe { ace_raw.cast::<ACE_HEADER>().read_unaligned() };
            // An ancestor is judged on what applies to it; the secret's directory
            // also on inherit-only entries, which apply to the files created in it.
            if ancestor && u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            match header.AceType {
                // Plain and callback allow entries share one layout: read the mask below.
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {}
                // Deny entries can only remove access.
                ACCESS_DENIED_ACE_TYPE
                | ACCESS_DENIED_CALLBACK_ACE_TYPE
                | ACCESS_DENIED_OBJECT_ACE_TYPE
                | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => continue,
                // Object-specific allow entries and anything newer: fail closed.
                other => {
                    return Some(format!(
                        "it has an access control entry of type {other} that cannot be checked"
                    ));
                }
            }
            // SAFETY: an allowed ACE (plain or callback) has the ACCESS_ALLOWED_ACE layout.
            let mask = unsafe { ace_raw.cast::<ACCESS_ALLOWED_ACE>().read_unaligned() }.Mask;
            // SAFETY: the trustee SID starts at SidStart, 8 bytes into the ACE.
            let trustee: PSID = unsafe { ace_raw.cast::<u8>().add(8) }.cast();
            if mask & refused_rights == 0 {
                continue;
            }
            // SAFETY: `owner` is null or a valid SID (caller's contract).
            let is_owner = !owner.is_null() && unsafe { EqualSid(trustee, owner) } != 0;
            if same(trustee, &system)
                || same(trustee, &admins)
                || same(trustee, &creator_owner)
                || same(trustee, &owner_rights)
                || same(trustee, &user)
                || (ancestor && same(trustee, &trusted_installer))
                || is_owner
            {
                continue;
            }
            return Some(format!(
                "{} is allowed to {}",
                describe_sid(trustee),
                if ancestor {
                    "delete, rename or change the permissions of it"
                } else {
                    "write to it"
                }
            ));
        }
        None
    }

    /// Why a directory with this owner and DACL is not safe for `role`, or
    /// `None` when it is.
    fn judge_security(owner: PSID, dacl: *const ACL, role: DirRole) -> Option<String> {
        let ancestor = role == DirRole::Ancestor;
        let trusted_owner = (|| -> Result<bool, String> {
            if owner.is_null() {
                return Ok(false);
            }
            Ok(same(owner, &well_known_sid(WinLocalSystemSid)?)
                || same(owner, &well_known_sid(WinBuiltinAdministratorsSid)?)
                || same(owner, &current_user_sid()?)
                || (ancestor && same(owner, &trusted_installer_sid()?)))
        })();
        match trusted_owner {
            Err(reason) => return Some(reason),
            Ok(true) => {}
            Ok(false) => {
                let who = if owner.is_null() {
                    "nobody".to_string()
                } else {
                    describe_sid(owner)
                };
                return Some(format!(
                    "it is owned by {who}{}",
                    if ancestor {
                        ", not by SYSTEM, Administrators, TrustedInstaller or the user running the server"
                    } else {
                        ", not by SYSTEM, Administrators or the user running the server"
                    }
                ));
            }
        }
        // SAFETY: `dacl` and `owner` come from GetNamedSecurityInfoW/GetSecurityInfo
        // and stay alive until the caller frees the descriptor, after this returns.
        unsafe { find_unsafe_dacl_entry(dacl, owner, role) }
    }

    /// Why `dir` is not safe for `role`, or `None` when it is.
    pub fn unsafe_reason(dir: &Path, role: DirRole) -> Option<String> {
        let path = wide(dir.as_os_str());
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `path` is NUL-terminated; the out pointers are valid; the
        // group and SACL outputs are not requested (null).
        let status = unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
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
            return Some(format!("its permissions cannot be read (error {status})"));
        }
        let _descriptor = LocalMemory(descriptor);
        judge_security(owner, dacl, role)
    }

    /// True for a symbolic link or a junction (any reparse point on a path component).
    pub fn is_link(path: &Path) -> bool {
        if fs::symlink_metadata(path).is_ok_and(|info| info.file_type().is_symlink()) {
            return true;
        }
        let wide_path = wide(path.as_os_str());
        // SAFETY: `wide_path` is NUL-terminated and outlives the call.
        let attributes = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
        attributes != u32::MAX && attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    /// Why the link itself could be replaced or retargeted by other users: its
    /// own owner and DACL are judged like an ancestor's. Opened with
    /// `FILE_FLAG_OPEN_REPARSE_POINT` so the link is read, not its target.
    pub fn unsafe_link_reason(link: &Path, _container: &Path) -> Option<String> {
        let path = wide(link.as_os_str());
        // SAFETY: `path` is NUL-terminated and outlives the call.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Some(format!("its permissions cannot be read (error {})", last_error()));
        }
        // SAFETY: `handle` is a valid handle that nothing else owns; OwnedHandle
        // takes over closing it.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) };
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: the handle is open with READ_CONTROL; the out pointers are valid.
        let status = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle() as HANDLE,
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
            return Some(format!("its permissions cannot be read (error {status})"));
        }
        let _descriptor = LocalMemory(descriptor);
        judge_security(owner, dacl, DirRole::Ancestor)
    }

    /// Where the link points, as a path the walk can continue from.
    pub fn link_target(link: &Path) -> Option<PathBuf> {
        let target = fs::read_link(link).ok()?;
        // Junctions and some links report the NT namespace form (backslash, two
        // question marks, backslash) or the Win32 extended form (backslash x2,
        // question mark, backslash).
        let text = target.to_string_lossy();
        for prefix in [r"\??\", r"\\?\"] {
            if let Some(rest) = text.strip_prefix(prefix) {
                return Some(match rest.strip_prefix(r"UNC\") {
                    Some(unc) => PathBuf::from(format!(r"\\{unc}")),
                    None => PathBuf::from(rest),
                });
            }
        }
        Some(target)
    }

    /// Creates one directory with a protected DACL: SYSTEM, Administrators and
    /// the owner get full control, inherited by files and subfolders; nobody else.
    pub fn create_level(dir: &Path) -> Result<(), SecureFileError> {
        let sddl = wide(OsStr::new(PRIVATE_DIRECTORY_SDDL));
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; the out pointer is valid; the size
        // out parameter is optional (null).
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(SecureFileError(format!(
                "Cannot build the security descriptor for {}",
                dir.display()
            )));
        }
        let descriptor = LocalMemory(descriptor);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let path = wide(dir.as_os_str());
        // SAFETY: `path` is NUL-terminated and `attributes` points at a live
        // descriptor; both outlive the call.
        if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
            let error = last_error();
            if error != ERROR_ALREADY_EXISTS {
                return Err(SecureFileError(format!(
                    "Cannot create {} (error {error})",
                    dir.display()
                )));
            }
            // An existing level is judged by the checks that follow; a link there is never accepted.
            if is_link(dir) {
                return Err(SecureFileError(format!(
                    "Cannot create {}: a link is already there",
                    dir.display()
                )));
            }
        }
        Ok(())
    }
}
