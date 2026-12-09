//! Owner-only files and private directories (port of the parts of
//! `common/secure_file.*` and `common/secure_file_acl.hpp` the agent uses):
//! the config file holds the CURVE secret key.
//!
//! The agent only needs `write_private_file_atomic`; the server also uses
//! `create_private_file_atomic` and `remove_stale_temp_files` for its admin's
//! first password. `ensure_private_directory`
//! and the ACL classifier are used by the C++ server alone, so they are not
//! ported.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A private file could not be written. The message names the path and the
/// operating system error (the C++ code's std::runtime_error).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SecureFileError(pub String);

/// Attempts at finding an unused temporary name before giving up.
const MAX_TEMP_ATTEMPTS: u32 = 16;

/// Atomically replaces `target` with `content`. The data is written to an
/// owner-only temporary file in the same directory (0600 on Linux; a
/// protected DACL for SYSTEM, Administrators and the owner on Windows),
/// flushed to stable storage and then renamed over `target`, so a crash or
/// full disk can never leave a truncated file and the secret is never
/// readable by other users. On failure the temporary file is removed and the
/// previous `target` is left in place.
pub fn write_private_file_atomic(target: &Path, content: &[u8]) -> Result<(), SecureFileError> {
    let temp = write_temp_file(target, content)?;
    replace_file(temp.path(), target)?;
    temp.keep();
    Ok(())
}

/// Creates `target` with `content` unless something is already at that path,
/// and says whether it did. The content goes to an owner-only temporary file
/// first, as for `write_private_file_atomic`, which then takes the name
/// `target` in one step that fails when the name is taken. So a reader never
/// sees the file half-written, and of several processes creating it at once
/// exactly one does: the others get `Ok(false)` and the winner's file is left
/// as it is. No temporary file is left behind either way.
pub fn create_private_file_atomic(target: &Path, content: &[u8]) -> Result<bool, SecureFileError> {
    let temp = write_temp_file(target, content)?;
    match move_if_absent(temp, target) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(SecureFileError(format!("Cannot create {}: {error}", target.display()))),
    }
}

/// A temporary file that is deleted on drop unless `keep` is called.
struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl TempFile {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// The file was renamed away; there is nothing left to delete.
    fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            // Best effort: the error that got us here is the one to report.
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// The temporary name beside `target`: `<file name>.tmp.<16 hex digits>`.
fn temp_path(target: &Path, suffix: u64) -> PathBuf {
    let mut name: OsString = target.file_name().unwrap_or(OsStr::new("config")).to_os_string();
    name.push(format!(".tmp.{suffix:016x}"));
    match target.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(name),
        _ => PathBuf::from(name),
    }
}

/// Removes the temporary files beside `target` that a write stopped before
/// renaming into place (the process died between the two), and returns their
/// paths. Only regular files named as [`temp_path`] names them, and last
/// written more than `older_than` ago, are removed: a younger one may belong
/// to a write still going on in another process. A file that cannot be
/// inspected or removed is left; a missing directory has none to remove.
pub fn remove_stale_temp_files(target: &Path, older_than: Duration) -> Result<Vec<PathBuf>, SecureFileError> {
    let Some(file_name) = target.file_name().and_then(OsStr::to_str) else {
        return Ok(Vec::new());
    };
    let prefix = format!("{file_name}.tmp.");
    let dir = match target.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(SecureFileError(format!("Cannot list {}: {error}", dir.display()))),
    };
    let now = SystemTime::now();
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|name| name.strip_prefix(prefix.as_str())) else {
            continue;
        };
        if suffix.len() != 16 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let path = entry.path();
        // symlink_metadata: a link of that name is not one of ours.
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        let stale = metadata
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > older_than);
        if metadata.is_file() && stale && fs::remove_file(&path).is_ok() {
            removed.push(path);
        }
    }
    Ok(removed)
}

fn random_suffix() -> Result<u64, SecureFileError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|error| {
        SecureFileError(format!(
            "The operating system's random number generator failed: {error}"
        ))
    })?;
    Ok(u64::from_le_bytes(bytes))
}

/// Creates the owner-only temporary file beside `target` and writes `content`
/// to stable storage. Creation uses create-new semantics, so a temporary file
/// cannot be pre-planted.
fn write_temp_file(target: &Path, content: &[u8]) -> Result<TempFile, SecureFileError> {
    let mut last_error = None;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let path = temp_path(target, random_suffix()?);
        match create_private_file(&path) {
            Ok(mut file) => {
                // From here the guard removes the file on any failure.
                let temp = TempFile::new(path);
                file.write_all(content)
                    .and_then(|()| file.sync_all())
                    .map_err(|error| SecureFileError(format!("Failed writing {}: {error}", temp.path().display())))?;
                return Ok(temp);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => last_error = Some(error),
            Err(error) => return Err(cannot_create(target, &error)),
        }
    }
    let error = last_error.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::AlreadyExists));
    Err(cannot_create(target, &error))
}

fn cannot_create(target: &Path, error: &std::io::Error) -> SecureFileError {
    SecureFileError(format!(
        "Cannot create temporary file beside {}: {error}",
        target.display()
    ))
}

fn cannot_replace(target: &Path, error: &std::io::Error) -> SecureFileError {
    SecureFileError(format!("Cannot replace {}: {error}", target.display()))
}

#[cfg(target_os = "linux")]
fn create_private_file(path: &Path) -> std::io::Result<File> {
    use std::fs::{OpenOptions, Permissions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    // O_EXCL | O_CREAT with mode 0600; std opens with O_CLOEXEC.
    let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    // Explicit 0600 in case the umask removed bits we need (fchmod).
    if let Err(error) = file.set_permissions(Permissions::from_mode(0o600)) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn replace_file(temp: &Path, target: &Path) -> Result<(), SecureFileError> {
    fs::rename(temp, target).map_err(|error| cannot_replace(target, &error))
}

/// link(2) never replaces `target`: it fails with EEXIST when the name is
/// taken. The file then has both names until `temp` drops and removes the
/// temporary one, on success and failure alike. Every file system that can
/// hold an owner-only file (create_private_file sets 0600) has hard links.
#[cfg(target_os = "linux")]
fn move_if_absent(temp: TempFile, target: &Path) -> std::io::Result<()> {
    fs::hard_link(temp.path(), target)
}

#[cfg(windows)]
mod windows_impl {
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
    use std::path::Path;

    use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, MOVEFILE_REPLACE_EXISTING,
        MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    /// Owner-only from creation, independent of the parent directory ACL:
    /// protected DACL (no inheritance) granting full access to SYSTEM,
    /// Administrators and the file's owner (OWNER RIGHTS).
    const PRIVATE_FILE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";

    fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
        text.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// A security descriptor allocated by the system; freed on drop.
    struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl SecurityDescriptor {
        fn from_sddl(sddl: &str) -> io::Result<Self> {
            let sddl = wide(std::ffi::OsStr::new(sddl));
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: `sddl` is NUL-terminated and outlives the call; the out
            // pointer is valid; the size out parameter is optional (null).
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(descriptor))
        }
    }

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            // SAFETY: the descriptor was allocated by the call above, whose
            // documentation says to release it with LocalFree, and it is
            // freed only here.
            unsafe { LocalFree(self.0) };
        }
    }

    pub fn create_private_file(path: &Path) -> io::Result<File> {
        let descriptor = SecurityDescriptor::from_sddl(PRIVATE_FILE_SDDL)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let path = wide(path.as_os_str());
        // SAFETY: `path` is NUL-terminated and `attributes` points at a live
        // descriptor; both outlive the call. CREATE_NEW fails if the name
        // exists, so a temp file cannot be pre-planted.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_NONE,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `handle` is a valid file handle that nothing else owns;
        // OwnedHandle takes over closing it.
        let owned = unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) };
        Ok(File::from(owned))
    }

    /// Atomic replace without deleting the old file first. MoveFileExW keeps
    /// the temp file's DACL when it replaces the target.
    pub fn replace_file(temp: &Path, target: &Path) -> io::Result<()> {
        let temp = wide(temp.as_os_str());
        let target = wide(target.as_os_str());
        // SAFETY: both paths are NUL-terminated and outlive the call.
        let ok = unsafe {
            MoveFileExW(
                temp.as_ptr(),
                target.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Atomic move that never replaces `target`: without
    /// MOVEFILE_REPLACE_EXISTING, MoveFileExW fails with
    /// ERROR_ALREADY_EXISTS when the name is taken. The moved file keeps the
    /// temp file's DACL.
    pub fn move_if_absent(temp: &Path, target: &Path) -> io::Result<()> {
        let temp = wide(temp.as_os_str());
        let target = wide(target.as_os_str());
        // SAFETY: both paths are NUL-terminated and outlive the call.
        let ok = unsafe { MoveFileExW(temp.as_ptr(), target.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
fn create_private_file(path: &Path) -> std::io::Result<File> {
    windows_impl::create_private_file(path)
}

#[cfg(windows)]
fn replace_file(temp: &Path, target: &Path) -> Result<(), SecureFileError> {
    windows_impl::replace_file(temp, target).map_err(|error| cannot_replace(target, &error))
}

/// The temporary file was moved to `target`: there is nothing left to delete.
/// On failure `temp` drops and removes it.
#[cfg(windows)]
fn move_if_absent(temp: TempFile, target: &Path) -> std::io::Result<()> {
    windows_impl::move_if_absent(temp.path(), target)?;
    temp.keep();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_a_target_when_a_temp_path_is_built_then_it_sits_beside_it_with_a_16_digit_suffix() {
        let path = temp_path(Path::new("dir/TheWatcherAgent.conf"), 0xabc);
        assert_eq!(path, Path::new("dir").join("TheWatcherAgent.conf.tmp.0000000000000abc"));
    }

    #[test]
    fn given_a_bare_file_name_when_a_temp_path_is_built_then_it_stays_relative() {
        let path = temp_path(Path::new("agent.conf"), 1);
        assert_eq!(path, Path::new("agent.conf.tmp.0000000000000001"));
    }

    fn names_in(dir: &Path) -> Vec<OsString> {
        let mut names: Vec<OsString> = fs::read_dir(dir)
            .expect("list the directory")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn given_no_file_when_one_is_created_atomically_then_it_holds_the_content_and_nothing_else_is_left() {
        // GIVEN a directory without the file
        let dir = tempfile::tempdir().expect("scratch directory");
        let target = dir.path().join("secret.txt");

        // WHEN it is created
        let created = create_private_file_atomic(&target, b"first\n").expect("create");

        // THEN it was, with the content, and no temporary file is left beside it
        assert!(created);
        assert_eq!(fs::read(&target).expect("read"), b"first\n");
        assert_eq!(names_in(dir.path()), [OsString::from("secret.txt")]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "mode {mode:o}");
        }
    }

    #[test]
    fn given_a_file_when_one_is_created_atomically_then_it_is_left_unchanged_and_false_is_returned() {
        // GIVEN a file that is already there
        let dir = tempfile::tempdir().expect("scratch directory");
        let target = dir.path().join("secret.txt");
        fs::write(&target, b"theirs\n").expect("write the existing file");

        // WHEN another is created at the same path
        let created = create_private_file_atomic(&target, b"ours\n").expect("create");

        // THEN nothing was created: the file keeps its content and no temporary file is left
        assert!(!created);
        assert_eq!(fs::read(&target).expect("read"), b"theirs\n");
        assert_eq!(names_in(dir.path()), [OsString::from("secret.txt")]);
    }
}
