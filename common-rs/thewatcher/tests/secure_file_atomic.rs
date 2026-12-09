//! Behaviour of `secure_file::write_private_file_atomic` (port of the
//! behaviour in `common/secure_file.cpp` the agent config relies on).

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use tempfile::TempDir;
#[cfg(windows)]
use thewatcher::secure_file::create_private_file_atomic;
use thewatcher::secure_file::{remove_stale_temp_files, write_private_file_atomic};

/// Names of the entries in `dir` other than `keep`.
fn other_entries(dir: &Path, keep: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .expect("read_dir")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path != keep)
        .map(|path| path.file_name().expect("name").to_string_lossy().into_owned())
        .collect()
}

#[test]
fn given_no_target_when_written_then_the_file_holds_the_content_and_no_temp_file_remains() {
    // GIVEN a directory without the target
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("secret.conf");

    // WHEN content is written atomically
    write_private_file_atomic(&target, b"KEY=VALUE\n").expect("write");

    // THEN the file holds it and nothing else is left in the directory
    assert_eq!(fs::read(&target).expect("read"), b"KEY=VALUE\n");
    assert!(other_entries(dir.path(), &target).is_empty());
}

#[test]
fn given_an_existing_target_when_written_then_it_is_replaced() {
    // GIVEN a target with old content
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("secret.conf");
    fs::write(&target, "old content that is longer than the new one").expect("seed");

    // WHEN new content is written
    write_private_file_atomic(&target, b"new").expect("write");

    // THEN only the new content remains
    assert_eq!(fs::read(&target).expect("read"), b"new");
    assert!(other_entries(dir.path(), &target).is_empty());
}

#[test]
fn given_empty_content_when_written_then_an_empty_file_is_created() {
    // GIVEN a directory
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("empty.conf");

    // WHEN nothing is written
    write_private_file_atomic(&target, b"").expect("write");

    // THEN an empty file exists
    assert_eq!(fs::metadata(&target).expect("metadata").len(), 0);
}

#[test]
fn given_a_directory_as_target_when_written_then_it_fails_and_leaves_no_temp_file() {
    // GIVEN a target that is a directory, so the rename cannot succeed
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("secret.conf");
    fs::create_dir(&target).expect("mkdir");

    // WHEN content is written
    let result = write_private_file_atomic(&target, b"data");

    // THEN it fails, the directory is untouched and no temporary file is left (issue #149)
    let error = result.expect_err("must fail");
    assert!(error.to_string().contains("Cannot replace"), "{error}");
    assert!(target.is_dir());
    assert!(other_entries(dir.path(), &target).is_empty());
}

#[test]
fn given_a_missing_directory_when_written_then_it_fails() {
    // GIVEN a target whose directory does not exist
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("missing").join("secret.conf");

    // WHEN content is written
    let result = write_private_file_atomic(&target, b"data");

    // THEN it fails and names the problem
    let error = result.expect_err("must fail");
    assert!(error.to_string().contains("Cannot create temporary file"), "{error}");
}

/// Writes `name` in `dir`, last modified `age` ago.
fn file_aged(dir: &Path, name: &str, age: Duration) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, "a password that never reached an account").expect("write");
    let file = fs::File::options().write(true).open(&path).expect("open");
    file.set_modified(SystemTime::now() - age)
        .expect("set the modification time");
    path
}

#[test]
fn given_temp_files_left_beside_a_target_when_stale_ones_are_removed_then_only_old_temp_files_of_that_target_go() {
    // GIVEN the target, a temp file of it left an hour ago, one written just
    // now (a write that may still be going on), and files that only look alike
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("secret.txt");
    fs::write(&target, "current").expect("write target");
    let hour = Duration::from_secs(3600);
    let orphan = file_aged(dir.path(), "secret.txt.tmp.00000000deadbeef", hour);
    let in_flight = file_aged(dir.path(), "secret.txt.tmp.0123456789abcdef", Duration::ZERO);
    let not_hex = file_aged(dir.path(), "secret.txt.tmp.not-a-hex-value!", hour);
    let too_short = file_aged(dir.path(), "secret.txt.tmp.abc", hour);
    let other_target = file_aged(dir.path(), "other.txt.tmp.00000000deadbeef", hour);

    // WHEN the temp files older than a minute are removed
    let removed = remove_stale_temp_files(&target, Duration::from_secs(60)).expect("remove");

    // THEN only the old temp file of that target is gone
    assert_eq!(removed, vec![orphan.clone()]);
    assert!(!orphan.exists());
    for kept in [&target, &in_flight, &not_hex, &too_short, &other_target] {
        assert!(kept.exists(), "{} was removed", kept.display());
    }
}

#[test]
fn given_no_directory_when_stale_temp_files_are_removed_then_there_is_nothing_to_remove() {
    // GIVEN a target in a directory that does not exist
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("missing").join("secret.txt");

    // WHEN stale temp files are removed
    let removed = remove_stale_temp_files(&target, Duration::from_secs(60)).expect("no error");

    // THEN none were
    assert!(removed.is_empty());
}

#[test]
fn given_a_planted_temp_like_file_when_written_repeatedly_then_it_is_left_untouched() {
    // GIVEN a pre-planted file that looks like a temp file
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("secret.conf");
    let planted = dir.path().join("secret.conf.tmp.0000000000000000");
    fs::write(&planted, "planted").expect("plant");

    // WHEN writing many times
    for round in 0..20 {
        write_private_file_atomic(&target, format!("round {round}").as_bytes()).expect("write");
    }

    // THEN the planted file is untouched
    assert_eq!(fs::read(&planted).expect("read"), b"planted");
}

#[cfg(unix)]
#[test]
fn given_a_written_file_when_its_mode_is_inspected_then_only_the_owner_can_read_and_write_it() {
    use std::os::unix::fs::PermissionsExt;

    // GIVEN a file written over an existing, more permissive one
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("secret.conf");
    fs::write(&target, "old").expect("seed");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod");

    // WHEN it is replaced
    write_private_file_atomic(&target, b"secret").expect("write");

    // THEN the mode is 0600
    let mode = fs::metadata(&target).expect("metadata").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// The DACL of `path` as SDDL, read back from the file system.
#[cfg(windows)]
fn dacl_sddl(path: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `name` is NUL-terminated and outlives the call; the out pointers
    // that are not null point at locals, and the descriptor it allocates is
    // freed with LocalFree below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    assert_eq!(status, 0, "GetNamedSecurityInfoW failed for {}", path.display());

    let mut text: *mut u16 = null_mut();
    let mut length = 0u32;
    // SAFETY: `descriptor` came from GetNamedSecurityInfoW above; `text` and
    // `length` are locals, and the string it allocates is freed below.
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            &mut length,
        )
    };
    let sddl = (converted != 0).then(|| {
        // SAFETY: on success `text` holds `length` UTF-16 units, the last a NUL.
        let units = unsafe { std::slice::from_raw_parts(text, length as usize) };
        String::from_utf16_lossy(units).trim_end_matches('\0').to_string()
    });
    // SAFETY: both were allocated by the calls above with LocalAlloc, and
    // nothing refers to them after this.
    unsafe {
        LocalFree(text.cast());
        LocalFree(descriptor.cast());
    }
    sddl.expect("ConvertSecurityDescriptorToStringSecurityDescriptorW failed")
}

/// Asserts that `path`'s DACL inherits nothing and lets only SYSTEM,
/// Administrators and the file's owner in.
#[cfg(windows)]
fn assert_private_dacl(path: &Path) {
    let sddl = dacl_sddl(path);
    let body = sddl.strip_prefix("D:").unwrap_or_else(|| panic!("no DACL in {sddl}"));
    let (flags, aces) = body.split_at(body.find('(').unwrap_or(body.len()));
    assert!(
        flags.contains('P'),
        "the DACL is not protected from inheritance: {sddl}"
    );
    let mut aces: Vec<&str> = aces.split_inclusive(')').collect();
    aces.sort_unstable();
    assert_eq!(
        aces,
        ["(A;;FA;;;BA)", "(A;;FA;;;OW)", "(A;;FA;;;SY)"],
        "unexpected DACL {sddl}"
    );
}

#[cfg(windows)]
#[test]
fn given_a_written_file_when_its_dacl_is_inspected_then_only_system_administrators_and_its_owner_can_open_it() {
    // GIVEN a file written over an existing one that inherited its folder's DACL
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("secret.conf");
    fs::write(&target, "old").expect("seed");

    // WHEN it is replaced
    write_private_file_atomic(&target, b"secret").expect("write");

    // THEN its DACL is protected and names only SYSTEM, Administrators and the owner
    assert_private_dacl(&target);
}

#[cfg(windows)]
#[test]
fn given_a_file_created_only_if_absent_when_its_dacl_is_inspected_then_only_system_administrators_and_its_owner_can_open_it()
 {
    // GIVEN a directory without the target, as for the first admin password
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("initial-admin-password.txt");

    // WHEN it is created only if absent
    assert!(create_private_file_atomic(&target, b"secret").expect("create"));

    // THEN its DACL is protected and names only SYSTEM, Administrators and the owner
    assert_private_dacl(&target);
}
