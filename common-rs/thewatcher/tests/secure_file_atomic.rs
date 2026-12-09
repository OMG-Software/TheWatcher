//! Behaviour of `secure_file::write_private_file_atomic` (port of the
//! behaviour in `common/secure_file.cpp` the agent config relies on).

use std::fs;
use std::path::Path;

use tempfile::TempDir;
use thewatcher::secure_file::write_private_file_atomic;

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
