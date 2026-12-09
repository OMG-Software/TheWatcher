//! The built-in admin's first password (ADR-0016).
//!
//! A new database creates the built-in `thewatcher` account with a random
//! password, never with the published default. Until that password is
//! changed it is kept in [`FILE_NAME`], in the config's directory. That
//! directory is as private as the config, which holds the CURVE secret key.
//!
//! - `--init-config` writes a new password there when it creates a config
//!   whose database does not exist yet, and the installers show it from there.
//! - The server uses the file's password when it creates the account, and
//!   writes a new one there first when there is none ([`read_or_write_new`]).
//! - The store records the hash the account was created with
//!   ([`INITIAL_ADMIN_PASSWORD_HASH_SETTING`]). While the account still has
//!   that hash, a sign-in must replace the password (`api::login`).
//! - The file is deleted when a sign-in replaces the password, and at every
//!   start when it no longer holds the account's password ([`reconcile`]).
//!
//! The file holds the password and a line break, nothing else, so a script
//! can read it and an administrator can write one before the first start.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use thewatcher::log_settings::LogLevel;
use thewatcher::secure_file::{create_private_file_atomic, remove_stale_temp_files, write_private_file_atomic};

use crate::sodium;
use crate::store::{INITIAL_ADMIN_PASSWORD_HASH_SETTING, Store, StoreResult};
use crate::validation::limits;

/// The file the first password is kept in, in the config's directory.
pub const FILE_NAME: &str = "initial-admin-password.txt";

/// The characters a generated password is made of: lower-case letters and
/// digits without `l`, `o`, `0` and `1`, which are easily misread. There are
/// 32 of them, so the low five bits of a random byte pick one evenly.
const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
const _: () = assert!(ALPHABET.len() == 32);

/// Six groups of four characters of five bits each: 120 random bits.
const GROUPS: usize = 6;
const GROUP_LENGTH: usize = 4;

/// The account the store creates (`bootstrap_defaults`).
const ADMIN_USERNAME: &str = "thewatcher";

/// The first password could not be read, written or deleted, or the file
/// holds no usable password. The message names the file.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct InitialPasswordError(String);

/// [`FILE_NAME`] in the directory of `config_path`.
pub fn path_beside_config(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(directory) => directory.join(FILE_NAME),
        None => PathBuf::from(FILE_NAME),
    }
}

/// A new random password: six groups of four characters from [`ALPHABET`],
/// joined by hyphens, such as `k7mx-q2pa-...`. Easy to read out and to type,
/// and 120 bits strong.
pub fn generate() -> Result<String, InitialPasswordError> {
    let mut bytes = [0u8; GROUPS * GROUP_LENGTH];
    sodium::random_bytes(&mut bytes)
        .map_err(|error| InitialPasswordError(format!("Cannot generate a password: {error}")))?;
    let groups: Vec<String> = bytes
        .chunks(GROUP_LENGTH)
        .map(|group| {
            group
                .iter()
                .map(|byte| char::from(ALPHABET[usize::from(byte & 0x1f)]))
                .collect()
        })
        .collect();
    Ok(groups.join("-"))
}

/// The password in `path`, or `None` when there is no file. Whitespace around
/// it is ignored, so a line break or a blank line from an editor does no
/// harm. A file that holds no usable password is an error: empty, longer than
/// a password may be, on more than one line, with a NUL, or not UTF-8.
pub fn read(path: &Path) -> Result<Option<String>, InitialPasswordError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(InitialPasswordError(format!("Cannot read {}: {error}", path.display())));
        }
    };
    let text = String::from_utf8(bytes).map_err(|_| unusable(path, "it is not UTF-8 text"))?;
    let password = text.trim();
    if password.is_empty() {
        return Err(unusable(path, "it is empty"));
    }
    if password.len() > limits::PASSWORD_BYTES {
        return Err(unusable(
            path,
            &format!("it is longer than {} bytes", limits::PASSWORD_BYTES),
        ));
    }
    if password.contains(['\r', '\n']) {
        return Err(unusable(path, "it has more than one line"));
    }
    if password.contains('\0') {
        return Err(unusable(path, "it contains a NUL character"));
    }
    Ok(Some(password.to_string()))
}

fn unusable(path: &Path, why: &str) -> InitialPasswordError {
    InitialPasswordError(format!(
        "{} does not hold a usable password ({why}); delete it to have a new one generated",
        path.display()
    ))
}

/// Writes a new password to `path`, replacing any file there, and returns it.
/// The file is written whole or not at all, and only its owner can read it
/// (0600 on Linux; SYSTEM, Administrators and the owner on Windows).
pub fn write_new(path: &Path) -> Result<String, InitialPasswordError> {
    let password = generate()?;
    write_private_file_atomic(path, format!("{password}\n").as_bytes()).map_err(|error| {
        InitialPasswordError(format!(
            "Cannot write the first admin password to {}: {error}",
            path.display()
        ))
    })?;
    Ok(password)
}

/// For the store, when it creates the built-in admin: the password in `path`,
/// or a new one written there first. Either way the file holds the password
/// the account is created with, and the log says where it is.
pub fn read_or_write_new(path: &Path) -> Result<String, InitialPasswordError> {
    match read(path)? {
        Some(password) => {
            notice_created_with_the_file(path);
            Ok(password)
        }
        None => create_or_adopt(path),
    }
}

/// Writes a new password to `path` only if no file is there, in one step,
/// and returns the password the file then holds. A process that shares the
/// file (a server whose config is in the same directory, starting on another
/// new database) may write one between `read` finding none and this: its
/// password is used then, so every admin created from the file gets the one
/// the file holds. Two servers on the same database never get this far
/// together: its bootstrap transaction serialises them, and the second finds
/// the admin made.
fn create_or_adopt(path: &Path) -> Result<String, InitialPasswordError> {
    let password = generate()?;
    let created = create_private_file_atomic(path, format!("{password}\n").as_bytes()).map_err(|error| {
        InitialPasswordError(format!(
            "Cannot write the first admin password to {}: {error}",
            path.display()
        ))
    })?;
    if created {
        notice(&format!(
            "The built-in admin thewatcher is created with a generated password, written to {}: \
             the first sign-in must replace it",
            path.display()
        ));
        return Ok(password);
    }
    let theirs = read(path)?.ok_or_else(|| {
        InitialPasswordError(format!(
            "{} was written by another process and deleted again; start again to have a new one generated",
            path.display()
        ))
    })?;
    notice_created_with_the_file(path);
    Ok(theirs)
}

fn notice_created_with_the_file(path: &Path) {
    notice(&format!(
        "The built-in admin thewatcher is created with the password in {}: \
         the first sign-in must replace it",
        path.display()
    ));
}

/// Deletes `path`. `Ok(false)` when there was no file.
pub fn delete(path: &Path) -> Result<bool, InitialPasswordError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(InitialPasswordError(format!(
            "Cannot delete {}: {error}",
            path.display()
        ))),
    }
}

/// At every start, once the store is open. The file at `path` is kept only
/// while the built-in admin still has the password it was created with and the
/// file holds that password. Otherwise the file describes no password anyone
/// can use, and is deleted: the password was changed (perhaps through another
/// server sharing the database), or the file was written for another
/// database. The recorded hash is forgotten once the password has changed.
///
/// Temporary files a write of the password left beside `path` when it was
/// stopped before renaming one into place are deleted too. Their password
/// never reached an account: the file is written before the account is made.
///
/// Only store errors are returned. A file that cannot be read or deleted is
/// logged: the account works without it.
pub fn reconcile(store: &dyn Store, path: &Path) -> StoreResult<()> {
    remove_unfinished_writes(path);
    let recorded = store.get_setting(INITIAL_ADMIN_PASSWORD_HASH_SETTING, "")?;
    let current = store
        .get_user_by_username(ADMIN_USERNAME)?
        .map(|user| user.password_hash);
    let unchanged = !recorded.is_empty() && current.as_deref() == Some(recorded.as_str());
    if !recorded.is_empty() && !unchanged {
        store.set_setting(INITIAL_ADMIN_PASSWORD_HASH_SETTING, "")?;
    }
    let password = match read(path) {
        Ok(None) => return Ok(()),
        Ok(Some(password)) => Some(password),
        Err(error) => {
            log::warn!("{error}");
            None
        }
    };
    if unchanged
        && password
            .as_deref()
            .is_some_and(|password| sodium::verify_password(&recorded, password))
    {
        notice(&format!(
            "The built-in admin thewatcher still has its first password, which is in {} until it is replaced",
            path.display()
        ));
        return Ok(());
    }
    let why = if recorded.is_empty() || unchanged {
        "it does not hold the first password of the built-in admin thewatcher"
    } else {
        "the built-in admin thewatcher has replaced its first password"
    };
    match delete(path) {
        Ok(true) => notice(&format!("Deleted {}: {why}", path.display())),
        Ok(false) => {}
        Err(error) => log::warn!("{error}"),
    }
    Ok(())
}

/// A temporary file a write takes a moment to rename: one older than this was
/// left by a write that stopped, not one still going on in another process.
const UNFINISHED_WRITE_AGE: Duration = Duration::from_secs(60);

/// Deletes the temporary files of writes of `path` that never finished.
fn remove_unfinished_writes(path: &Path) {
    match remove_stale_temp_files(path, UNFINISHED_WRITE_AGE) {
        Ok(removed) => {
            for file in removed {
                notice(&format!(
                    "Deleted {}: left by a write of {} that did not finish",
                    file.display(),
                    path.display()
                ));
            }
        }
        Err(error) => log::warn!("{error}"),
    }
}

/// Deletes `path` once the built-in admin has replaced its first password at
/// sign-in. A failure is logged: the file then goes at the next start.
pub fn delete_once_replaced(path: &Path) {
    match delete(path) {
        Ok(true) => notice(&format!(
            "Deleted {}: the built-in admin thewatcher has replaced its first password",
            path.display()
        )),
        Ok(false) => {}
        Err(error) => log::warn!("{error}; it is deleted at the next start"),
    }
}

/// Notices are written whatever the configured level, as the server's own are.
fn notice(message: &str) {
    thewatcher::logging::install().write(LogLevel::Notice, "server", message);
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALPHABET: &str = "abcdefghijkmnpqrstuvwxyz23456789";

    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("scratch directory");
        let path = dir.path().join(FILE_NAME);
        (dir, path)
    }

    #[test]
    fn given_a_config_path_when_the_password_file_is_placed_then_it_is_beside_the_config() {
        // GIVEN a config in some directory
        let config = Path::new("some").join("dir").join("TheWatcherServer.conf");

        // WHEN the password file is placed
        let file = path_beside_config(&config);

        // THEN it is in the same directory
        assert_eq!(file, Path::new("some").join("dir").join(FILE_NAME));
    }

    #[test]
    fn given_the_generator_when_a_password_is_made_then_it_is_six_groups_of_four_without_look_alikes() {
        // GIVEN the generator
        // WHEN a password is made
        let password = generate().expect("a password");

        // THEN it is six groups of four characters from the alphabet, joined by hyphens. The
        // failure messages leave the password out, as everything but the installers does.
        let groups: Vec<&str> = password.split('-').collect();
        assert!(groups.len() == GROUPS, "the password is not six groups");
        assert!(
            groups
                .iter()
                .all(|group| group.len() == GROUP_LENGTH && group.chars().all(|c| ALPHABET.contains(c))),
            "a group is not four characters from the alphabet"
        );
    }

    #[test]
    fn given_the_generator_when_two_passwords_are_made_then_they_differ() {
        // GIVEN the generator
        // WHEN two passwords are made
        let (first, second) = (generate().unwrap(), generate().unwrap());

        // THEN they differ
        assert_ne!(first, second);
    }

    #[test]
    fn given_the_alphabet_when_its_size_is_counted_then_a_random_byte_maps_onto_it_evenly() {
        // GIVEN the alphabet the generator draws from
        // WHEN its size is counted
        // THEN it has 32 distinct characters, so the low five bits of a random byte pick one evenly
        let mut characters: Vec<char> = ALPHABET.chars().collect();
        characters.dedup();
        assert_eq!(characters.len(), 32);
        assert_eq!(super::ALPHABET, ALPHABET.as_bytes());
    }

    #[test]
    fn given_no_file_when_it_is_read_then_there_is_no_password() {
        // GIVEN no password file
        let (_dir, path) = scratch();

        // WHEN it is read
        // THEN there is no password
        assert_eq!(read(&path).unwrap(), None);
    }

    #[test]
    fn given_a_file_with_a_line_break_when_it_is_read_then_the_password_is_the_line() {
        // GIVEN a file holding a password and a line break, as an editor saves it
        let (_dir, path) = scratch();
        std::fs::write(&path, "chosen-by-hand\r\n").unwrap();

        // WHEN it is read
        // THEN the password is the line without the break
        assert_eq!(read(&path).unwrap().as_deref(), Some("chosen-by-hand"));
    }

    #[test]
    fn given_a_file_that_is_empty_too_long_on_two_lines_or_holds_a_nul_when_it_is_read_then_it_is_refused_naming_the_file()
     {
        // GIVEN files that hold no usable password
        for content in ["", "  \n", &"x".repeat(257), "two\nlines\n", "with\0nul"] {
            let (_dir, path) = scratch();
            std::fs::write(&path, content).unwrap();

            // WHEN one is read
            let error = read(&path).expect_err("not a usable password");

            // THEN it is refused, naming the file
            assert!(error.to_string().contains(&path.display().to_string()), "{error}");
        }
    }

    #[test]
    fn given_no_file_when_one_is_read_or_written_then_a_new_password_is_written_and_read_back() {
        // GIVEN no password file
        let (_dir, path) = scratch();

        // WHEN the password is read, or written when there is none
        let password = read_or_write_new(&path).unwrap();

        // THEN a new password is written, and reading again gives the same one
        assert_eq!(read(&path).unwrap().as_deref(), Some(password.as_str()));
        assert_eq!(read_or_write_new(&path).unwrap(), password);
    }

    #[test]
    fn given_a_file_when_a_new_password_is_written_then_it_replaces_the_old_one() {
        // GIVEN a file with an old password
        let (_dir, path) = scratch();
        std::fs::write(&path, "old-one\n").unwrap();

        // WHEN a new password is written
        let password = write_new(&path).unwrap();

        // THEN the file holds the new one, on a line of its own
        assert_ne!(password, "old-one");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{password}\n"));
    }

    #[cfg(unix)]
    #[test]
    fn given_no_file_when_a_new_password_is_written_then_only_its_owner_can_read_it() {
        use std::os::unix::fs::PermissionsExt;

        // GIVEN no password file
        let (_dir, path) = scratch();

        // WHEN a new password is written
        write_new(&path).unwrap();

        // THEN the file is 0600
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode {mode:o}");
    }

    #[test]
    fn given_a_file_or_none_when_it_is_deleted_then_it_is_gone_and_the_answer_says_whether_it_was_there() {
        // GIVEN a password file
        let (_dir, path) = scratch();
        std::fs::write(&path, "to-go\n").unwrap();

        // WHEN it is deleted, twice
        // THEN the first deletes it and the second finds nothing
        assert!(delete(&path).unwrap());
        assert!(!path.exists());
        assert!(!delete(&path).unwrap());
    }

    #[test]
    fn given_a_file_another_process_wrote_after_none_was_found_when_this_one_creates_it_then_it_uses_that_password() {
        // GIVEN a file that another process wrote after this one found none
        let (_dir, path) = scratch();
        std::fs::write(&path, "theirs\n").unwrap();

        // WHEN this one goes on to create the file
        let password = create_or_adopt(&path).expect("a password");

        // THEN it uses the password in the file, which is left as it was
        assert!(password == "theirs", "the password in the file was not used");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "theirs\n");
    }

    #[test]
    fn given_no_file_when_many_callers_ask_for_the_password_at_once_then_they_all_get_the_one_the_file_holds() {
        // GIVEN no file, and callers that share it, released together: servers whose configs
        // share a directory, starting on new databases at the same moment
        let (_dir, path) = scratch();
        let callers = 16;
        let barrier = std::sync::Barrier::new(callers);

        // WHEN each asks for the password its admin is created with
        let passwords: Vec<String> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..callers)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        read_or_write_new(&path).expect("a password")
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("caller"))
                .collect()
        });

        // THEN they all get the same one, and it is the one the file holds
        let in_file = read(&path).expect("read").expect("a file");
        assert!(
            passwords.iter().all(|password| *password == in_file),
            "a caller got a password that is not the one in the file"
        );
    }
}
