//! `ensure_private_directory`: the directory that holds a secret (the server
//! config with the CURVE secret key) must not be writable by other users, or a
//! local user could plant or swap the file the server then trusts. Every
//! existing ancestor must also be unable to rename or replace it (port of
//! `common_tests/private_directory_test.cpp`).
//!
//! Where the scratch tree lives matters: every existing ancestor of a checked
//! directory is checked too, so it must sit under directories with clean
//! permissions, not under a per-user temp directory whose ACLs the machine
//! controls. Windows: %ProgramData% (Users can create folders there, and it
//! passes the ancestor check on a stock install). POSIX: the cargo target
//! directory, whose ancestors are the developer's or CI runner's own (never a
//! shared temp directory). The exception is a test run as root, which rightly
//! refuses ancestors that another user owns: the system temp directory is
//! root-owned and sticky, which the check accepts, and the scratch root is
//! created 0700 below it.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use thewatcher_server::config::private_directory::{create_private_directory_level, ensure_private_directory};

/// A scratch tree that is removed when the test ends.
struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "thewatcher-private-dir-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let root = scratch_base().join(name);
        create_private_directory_level(&root).expect("create the scratch root");
        Self { root }
    }

    /// A fresh, empty directory called `name` inside the scratch root.
    fn parent(&self, name: &str) -> PathBuf {
        let dir = self.root.join(name);
        fs::create_dir_all(&dir).expect("create the scratch directory");
        dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        restore_access(&self.root);
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(windows)]
fn scratch_base() -> PathBuf {
    PathBuf::from(std::env::var_os("PROGRAMDATA").expect("PROGRAMDATA is set"))
}

#[cfg(unix)]
fn scratch_base() -> PathBuf {
    // SAFETY: geteuid has no arguments and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return std::env::temp_dir();
    }
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
}

/// The text of the error `ensure_private_directory` gives for `dir`; fails the
/// test when it accepts the directory.
fn refusal_message(dir: &Path) -> String {
    match ensure_private_directory(dir) {
        Ok(()) => panic!("the unsafe directory was accepted: {}", dir.display()),
        Err(error) => error.to_string(),
    }
}

#[cfg(windows)]
mod windows_helpers {
    use std::path::Path;
    use std::process::{Command, Stdio};

    /// Runs `icacls <arguments>` and returns whether it succeeded.
    pub fn icacls(arguments: &[&str]) -> bool {
        Command::new("icacls")
            .args(arguments)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    /// Grants the Users group (S-1-5-32-545) write access, inherited by files and subfolders.
    pub fn grant_users_write(dir: &Path) {
        assert!(icacls(&[&dir.to_string_lossy(), "/grant", "*S-1-5-32-545:(OI)(CI)W"]));
    }

    /// Makes a junction `link` to `target`.
    pub fn make_junction(link: &Path, target: &Path) -> bool {
        Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    pub fn user_name() -> String {
        std::env::var("USERNAME").expect("USERNAME is set")
    }
}

/// Gives the current user access back so a test directory can be cleaned up.
#[cfg(windows)]
fn restore_access(root: &Path) {
    let user = format!("{}:(OI)(CI)F", windows_helpers::user_name());
    windows_helpers::icacls(&[&root.to_string_lossy(), "/grant:r", &user, "/T", "/C", "/Q"]);
}

#[cfg(unix)]
fn restore_access(root: &Path) {
    // Directories a test made unreadable would block remove_dir_all.
    fn open_up(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    open_up(&entry.path());
                }
            }
        }
    }
    open_up(root);
}

#[test]
fn given_a_path_whose_last_directory_is_missing_when_ensured_then_it_is_created_and_a_second_call_accepts_it() {
    // GIVEN a path whose last directory does not exist
    let scratch = Scratch::new();
    let dir = scratch.parent("private-dir-missing").join("TheWatcher");

    // WHEN ensure_private_directory is called
    ensure_private_directory(&dir).expect("created private");

    // THEN the directory exists and a second call accepts it
    assert!(dir.is_dir());
    ensure_private_directory(&dir).expect("accepted again");
}

#[test]
fn given_a_created_private_directory_when_this_user_creates_a_file_in_it_then_it_succeeds() {
    // GIVEN a private directory created by ensure_private_directory
    let scratch = Scratch::new();
    let dir = scratch.parent("private-dir-probe").join("TheWatcher");
    ensure_private_directory(&dir).expect("created private");

    // WHEN this user creates a file in it
    let result = fs::write(dir.join("probe.txt"), "probe");

    // THEN a file can still be created in it
    assert!(result.is_ok());
}

#[test]
fn given_a_path_with_several_missing_levels_when_ensured_then_every_level_is_created_and_passes() {
    // GIVEN a path with several missing levels
    let scratch = Scratch::new();
    let dir = scratch.parent("private-dir-nested").join("a").join("b").join("c");

    // WHEN ensure_private_directory is called
    ensure_private_directory(&dir).expect("created private");

    // THEN every level is created and the result passes the check
    assert!(dir.is_dir());
    ensure_private_directory(&dir).expect("accepted again");
}

#[test]
fn given_a_private_directory_opened_to_other_users_when_ensured_then_it_is_refused_with_a_message_that_says_how_to_fix_it()
 {
    // GIVEN a private directory that is then opened up to other users
    let scratch = Scratch::new();
    let dir = scratch.parent("private-dir-open").join("conf");
    ensure_private_directory(&dir).expect("created private");
    open_up_to_other_users(&dir);

    // WHEN ensure_private_directory is called
    let message = refusal_message(&dir);

    // THEN it fails with an error that names the directory and says how to fix it
    assert!(message.contains(&dir.display().to_string()), "{message}");
    #[cfg(windows)]
    assert!(message.contains("icacls"), "{message}");
    #[cfg(unix)]
    assert!(message.contains("chmod"), "{message}");
    assert!(message.contains("--config"), "{message}");
}

#[test]
fn given_a_private_directory_opened_to_other_users_when_ensured_repeatedly_then_it_is_never_repaired_behind_the_callers_back()
 {
    // GIVEN a private directory that is then opened up to other users
    let scratch = Scratch::new();
    let dir = scratch.parent("private-dir-open-twice").join("conf");
    ensure_private_directory(&dir).expect("created private");
    open_up_to_other_users(&dir);

    // WHEN ensure_private_directory is called twice
    // THEN both calls fail: the permissions were not rewritten
    assert!(ensure_private_directory(&dir).is_err());
    assert!(ensure_private_directory(&dir).is_err());
}

#[cfg(windows)]
fn open_up_to_other_users(dir: &Path) {
    windows_helpers::grant_users_write(dir);
}

#[cfg(unix)]
fn open_up_to_other_users(dir: &Path) {
    set_mode(dir, 0o777);
}

#[cfg(unix)]
fn set_mode(dir: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(mode)).expect("chmod");
}

#[cfg(unix)]
fn mode_bits(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
}

#[cfg(windows)]
mod windows_scenarios {
    use thewatcher_server::config::private_directory::{DirRole, ensure_private_directory, find_unsafe_dacl_entry};
    use windows_sys::Win32::Security::{
        ACL, ACL_REVISION_DS, AddAccessAllowedAceEx, AddAccessAllowedObjectAce, AddAccessDeniedAce,
        CONTAINER_INHERIT_ACE, CreateWellKnownSid, InitializeAcl, OBJECT_INHERIT_ACE, SECURITY_MAX_SID_SIZE,
        WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalSystemSid, WinWorldSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS, FILE_DELETE_CHILD,
    };

    use super::windows_helpers::{grant_users_write, icacls, make_junction, user_name};
    use super::{Scratch, refusal_message};

    const INHERIT_ONLY_ACE: u8 = 8;
    const GENERIC_ALL: u32 = 0x1000_0000;

    #[test]
    fn given_the_acl_the_installer_sets_on_the_config_directory_when_ensured_then_it_is_accepted() {
        // GIVEN a directory with the installer's ACL: Administrators and SYSTEM full control, nothing inherited
        let scratch = Scratch::new();
        let dir = scratch.parent("private-dir-installer").join("TheWatcher");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let dir_text = dir.to_string_lossy().into_owned();
        assert!(icacls(&[
            &dir_text,
            "/inheritance:r",
            "/remove:g",
            "*S-1-5-32-545",
            "*S-1-5-11",
            "*S-1-1-0",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
        ]));

        // WHEN ensured
        let result = ensure_private_directory(&dir);

        // THEN it is accepted
        assert!(result.is_ok(), "{result:?}");
        // Give the current user access back so the test directory can be cleaned up.
        assert!(icacls(&[&dir_text, "/grant:r", &format!("{}:(OI)(CI)F", user_name())]));
    }

    #[test]
    fn given_a_parent_granting_everyone_delete_child_when_a_directory_below_it_is_ensured_then_the_error_names_the_ancestor_and_the_account()
     {
        // GIVEN a parent directory whose DACL grants Everyone FILE_DELETE_CHILD
        let scratch = Scratch::new();
        let parent = scratch.parent("private-dir-ancestor-delete-child");
        assert!(icacls(&[&parent.to_string_lossy(), "/grant", "*S-1-1-0:(DC)"]));

        // WHEN ensure_private_directory is called on a directory below it
        let message = refusal_message(&parent.join("conf"));

        // THEN the error names the ancestor and the account
        assert!(message.contains(&parent.display().to_string()), "{message}");
        assert!(message.contains("Everyone"), "{message}");
    }

    #[test]
    fn given_parents_granting_users_delete_or_write_dac_when_directories_below_are_ensured_then_each_is_refused_naming_its_own_ancestor()
     {
        // GIVEN one parent that grants Users DELETE and another that grants Users WRITE_DAC
        let scratch = Scratch::new();
        let delete_parent = scratch.parent("private-dir-ancestor-delete");
        let dac_parent = scratch.parent("private-dir-ancestor-write-dac");
        assert!(icacls(&[
            &delete_parent.to_string_lossy(),
            "/grant",
            "*S-1-5-32-545:(D)"
        ]));
        assert!(icacls(&[
            &dac_parent.to_string_lossy(),
            "/grant",
            "*S-1-5-32-545:(WDAC)"
        ]));

        // WHEN a directory below each is ensured
        // THEN both are refused, each naming its own ancestor
        assert!(refusal_message(&delete_parent.join("conf")).contains(&delete_parent.display().to_string()));
        assert!(refusal_message(&dac_parent.join("conf")).contains(&dac_parent.display().to_string()));
    }

    #[test]
    fn given_a_parent_granting_users_add_file_and_add_subdirectory_like_programdata_when_a_directory_below_is_ensured_then_it_is_accepted()
     {
        // GIVEN a parent that grants Users add-file and add-subdirectory, like C:\ProgramData, plus child-only entries
        let scratch = Scratch::new();
        let parent = scratch.parent("private-dir-ancestor-programdata");
        let parent_text = parent.to_string_lossy().into_owned();
        assert!(icacls(&[
            &parent_text,
            "/grant",
            "*S-1-5-32-545:(RX)",
            "*S-1-5-32-545:(CI)(WD,AD,WEA,WA)"
        ]));
        // Entries that only apply to children, like CREATOR OWNER and Authenticated Users on C:\.
        assert!(icacls(&[&parent_text, "/grant", "*S-1-1-0:(OI)(CI)(IO)(DC,D,WDAC,WO)"]));

        // WHEN a directory below it is ensured
        // THEN it is accepted
        let result = ensure_private_directory(&parent.join("conf"));
        assert!(result.is_ok(), "{result:?}");
    }

    fn make_sid(kind: WELL_KNOWN_SID_TYPE) -> Vec<u8> {
        let mut sid = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: `sid` holds SECURITY_MAX_SID_SIZE bytes, the size passed.
        let ok = unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) };
        assert_ne!(ok, 0);
        sid
    }

    /// An ACL built in memory, so a test does not depend on what the file system accepts.
    struct MemoryAcl {
        // 8-byte units keep the buffer aligned for ACL.
        buffer: Vec<u64>,
    }

    impl MemoryAcl {
        fn new() -> Self {
            let mut acl = Self {
                buffer: vec![0u64; 128],
            };
            // SAFETY: the buffer is 1024 bytes and aligned for an ACL.
            let ok = unsafe { InitializeAcl(acl.acl(), 1024, ACL_REVISION_DS) };
            assert_ne!(ok, 0);
            acl
        }

        fn acl(&mut self) -> *mut ACL {
            self.buffer.as_mut_ptr().cast()
        }

        fn allow(&mut self, sid: &[u8], mask: u32, flags: u8) {
            // SAFETY: the ACL was initialised in a buffer with room for a few entries;
            // `sid` is a valid SID.
            let ok = unsafe {
                AddAccessAllowedAceEx(
                    self.acl(),
                    ACL_REVISION_DS,
                    u32::from(flags),
                    mask,
                    sid.as_ptr().cast_mut().cast(),
                )
            };
            assert_ne!(ok, 0);
        }

        fn deny(&mut self, sid: &[u8], mask: u32) {
            // SAFETY: as in `allow`.
            let ok = unsafe { AddAccessDeniedAce(self.acl(), ACL_REVISION_DS, mask, sid.as_ptr().cast_mut().cast()) };
            assert_ne!(ok, 0);
        }

        fn allow_object(&mut self, sid: &[u8], mask: u32) {
            let object_type = windows_sys::core::GUID {
                data1: 0x1234_5678,
                data2: 0x1234,
                data3: 0x1234,
                data4: [1, 2, 3, 4, 5, 6, 7, 8],
            };
            // SAFETY: as in `allow`; `object_type` outlives the call.
            let ok = unsafe {
                AddAccessAllowedObjectAce(
                    self.acl(),
                    ACL_REVISION_DS,
                    0,
                    mask,
                    &object_type,
                    std::ptr::null(),
                    sid.as_ptr().cast_mut().cast(),
                )
            };
            assert_ne!(ok, 0);
        }
    }

    fn judge(acl: &mut MemoryAcl, owner: &[u8], role: DirRole) -> Option<String> {
        // SAFETY: the ACL and the owner SID are valid and alive for the call.
        unsafe { find_unsafe_dacl_entry(acl.acl(), owner.as_ptr().cast_mut().cast(), role) }
    }

    #[test]
    fn given_an_acl_with_an_object_specific_allow_entry_for_everyone_when_judged_then_both_roles_refuse_it_naming_the_entry_type()
     {
        // GIVEN an ACL with an object-specific allow entry for Everyone
        let system = make_sid(WinLocalSystemSid);
        let everyone = make_sid(WinWorldSid);
        let mut acl = MemoryAcl::new();
        acl.allow(&system, FILE_ALL_ACCESS, 0);
        acl.allow_object(&everyone, FILE_ALL_ACCESS);

        // WHEN judged for the secret's directory and for an ancestor
        for role in [DirRole::Leaf, DirRole::Ancestor] {
            let reason = judge(&mut acl, &system, role).expect("refused");

            // THEN it is refused, naming the entry type
            assert!(reason.contains("an access control entry of type"), "{reason}");
            assert!(reason.contains("cannot be checked"), "{reason}");
        }
    }

    #[test]
    fn given_an_acl_whose_only_unusual_entry_is_a_deny_entry_when_judged_then_it_is_skipped() {
        // GIVEN an ACL whose only unusual entry is a deny entry
        let system = make_sid(WinLocalSystemSid);
        let admins = make_sid(WinBuiltinAdministratorsSid);
        let everyone = make_sid(WinWorldSid);
        let mut acl = MemoryAcl::new();
        acl.deny(&everyone, FILE_ALL_ACCESS);
        acl.allow(&system, FILE_ALL_ACCESS, 0);
        acl.allow(&admins, FILE_ALL_ACCESS, 0);

        // WHEN judged
        // THEN it is skipped, because a deny entry can only remove access
        for role in [DirRole::Leaf, DirRole::Ancestor] {
            assert_eq!(judge(&mut acl, &system, role), None);
        }
    }

    #[test]
    fn given_a_missing_dacl_when_judged_then_both_roles_refuse_it() {
        // GIVEN a missing DACL
        let system = make_sid(WinLocalSystemSid);

        // WHEN judged
        // THEN it is refused for both roles
        for role in [DirRole::Leaf, DirRole::Ancestor] {
            // SAFETY: a null DACL is allowed; the owner SID is valid.
            let reason = unsafe { find_unsafe_dacl_entry(std::ptr::null(), system.as_ptr().cast_mut().cast(), role) };
            assert!(reason.is_some());
        }
    }

    #[test]
    fn given_an_inherit_only_delete_child_entry_for_everyone_when_judged_then_the_leaf_check_refuses_it_and_the_ancestor_check_accepts_it()
     {
        // GIVEN an ACL granting Everyone FILE_DELETE_CHILD through an inherit-only entry
        let system = make_sid(WinLocalSystemSid);
        let everyone = make_sid(WinWorldSid);
        let inherit = (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8;
        let mut acl = MemoryAcl::new();
        acl.allow(&system, FILE_ALL_ACCESS, inherit);
        acl.allow(&everyone, FILE_DELETE_CHILD, inherit | INHERIT_ONLY_ACE);

        // THEN the leaf check refuses it and the ancestor check accepts it
        assert!(judge(&mut acl, &system, DirRole::Leaf).is_some());
        assert_eq!(judge(&mut acl, &system, DirRole::Ancestor), None);
    }

    #[test]
    fn given_everyone_may_add_files_and_subdirectories_when_judged_then_the_ancestor_check_accepts_it_and_the_leaf_check_refuses_it()
     {
        // GIVEN an ACL granting Everyone FILE_ADD_FILE and FILE_ADD_SUBDIRECTORY on the directory itself
        let system = make_sid(WinLocalSystemSid);
        let everyone = make_sid(WinWorldSid);
        let mut acl = MemoryAcl::new();
        acl.allow(&system, FILE_ALL_ACCESS, 0);
        acl.allow(&everyone, FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY, 0);

        // THEN the ancestor check accepts it and the leaf check refuses it
        assert_eq!(judge(&mut acl, &system, DirRole::Ancestor), None);
        assert!(judge(&mut acl, &system, DirRole::Leaf).is_some());
    }

    #[test]
    fn given_everyone_holds_generic_all_when_judged_then_the_ancestor_check_refuses_it() {
        // GIVEN an ACL granting Everyone GENERIC_ALL on the directory itself
        let system = make_sid(WinLocalSystemSid);
        let everyone = make_sid(WinWorldSid);
        let mut acl = MemoryAcl::new();
        acl.allow(&system, FILE_ALL_ACCESS, 0);
        acl.allow(&everyone, GENERIC_ALL, 0);

        // THEN the ancestor check refuses it, naming the account
        let reason = judge(&mut acl, &system, DirRole::Ancestor).expect("refused");
        assert!(reason.contains("Everyone"), "{reason}");
    }

    #[test]
    fn given_a_junction_in_a_directory_granting_users_modify_when_the_path_through_it_is_ensured_then_it_is_refused_naming_the_junction()
     {
        // GIVEN a private directory reached through a junction inside a directory that grants Users modify rights
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-junction-target").join("conf");
        ensure_private_directory(&target).expect("created private");
        let loose = scratch.parent("private-dir-junction-loose");
        assert!(icacls(&[&loose.to_string_lossy(), "/grant", "*S-1-5-32-545:(OI)(CI)M"]));
        let link = loose.join("link");
        assert!(make_junction(&link, &target));
        // The junction's own ACL is private (/L: the link itself, not its target), so
        // only the directory it lives in is wrong.
        assert!(icacls(&[
            &link.to_string_lossy(),
            "/L",
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:F",
            "*S-1-5-18:F",
            &format!("{}:F", user_name()),
        ]));

        // WHEN ensure_private_directory is called with the path through the junction
        let message = refusal_message(&link);

        // THEN it is refused and the error says it is not private and names the junction
        assert!(message.contains("is not private"), "{message}");
        assert!(message.contains(&link.display().to_string()), "{message}");
    }

    #[test]
    fn given_a_junction_in_a_clean_directory_when_the_path_through_it_is_ensured_then_it_is_accepted() {
        // GIVEN the same junction in a clean directory
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-junction2-target").join("conf");
        ensure_private_directory(&target).expect("created private");
        let clean = scratch.parent("private-dir-junction2-clean");
        assert!(icacls(&[
            &clean.to_string_lossy(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
            &format!("{}:(OI)(CI)F", user_name()),
        ]));
        let link = clean.join("link");
        assert!(make_junction(&link, &target));

        // WHEN ensured
        let result = ensure_private_directory(&link);

        // THEN it is accepted
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn given_a_junction_in_a_directory_others_can_change_when_a_path_with_missing_levels_below_it_is_ensured_then_it_is_refused_and_nothing_is_created_in_the_target()
     {
        // GIVEN a link in a directory other users can change, pointing at a clean target
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-nocreate-target");
        let loose = scratch.parent("private-dir-nocreate-loose");
        let link = loose.join("link");
        assert!(icacls(&[&loose.to_string_lossy(), "/grant", "*S-1-5-32-545:(OI)(CI)M"]));
        assert!(make_junction(&link, &target));
        // The junction's own ACL is private (/L: the link itself), so only its directory is wrong.
        assert!(icacls(&[
            &link.to_string_lossy(),
            "/L",
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:F",
            "*S-1-5-18:F",
            &format!("{}:F", user_name()),
        ]));

        // WHEN ensure_private_directory is called for a path with missing levels below the link
        let message = refusal_message(&link.join("new").join("inner"));

        // THEN it is refused as not private
        assert!(message.contains("is not private"), "{message}");
        // AND no missing level was created inside the link's target
        assert!(!target.join("new").exists());
    }

    #[test]
    fn given_a_junction_at_the_level_about_to_be_created_when_the_level_is_created_then_it_is_refused_and_the_target_acl_is_not_rewritten()
     {
        use thewatcher_server::config::private_directory::create_private_directory_level;

        // GIVEN a link at the level about to be created, pointing at an existing directory
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-create-link-target");
        let holder = scratch.parent("private-dir-create-link-holder");
        let link = holder.join("level");
        // The target is open to Users; creating through the junction must not rewrite its ACL.
        grant_users_write(&target);
        assert!(make_junction(&link, &target));

        // WHEN the level is created
        let result = create_private_directory_level(&link);

        // THEN it fails and the target was not changed: still open to Users
        assert!(result.is_err());
        assert!(ensure_private_directory(&target).is_err());
    }
}

#[test]
fn given_a_clean_path_with_missing_levels_when_ensured_then_the_levels_are_created_and_pass_the_check() {
    // GIVEN a clean path with missing levels
    let scratch = Scratch::new();
    let dir = scratch.parent("private-dir-create-clean").join("new").join("inner");

    // WHEN ensure_private_directory is called
    ensure_private_directory(&dir).expect("created private");

    // THEN the levels are still created and the result passes the check
    assert!(dir.is_dir());
    ensure_private_directory(&dir).expect("accepted again");
}

#[test]
fn given_a_path_that_does_not_exist_when_one_level_is_created_then_it_is_created_and_private() {
    // GIVEN a path that does not exist
    let scratch = Scratch::new();
    let dir = scratch.parent("private-dir-create-plain").join("level");

    // WHEN the level is created
    create_private_directory_level(&dir).expect("created");

    // THEN the level is created and is private
    assert!(dir.is_dir());
    ensure_private_directory(&dir).expect("accepted");
}

#[test]
fn given_an_existing_real_directory_when_one_level_is_created_then_it_is_left_as_it_is() {
    // GIVEN an existing real directory
    let scratch = Scratch::new();
    let dir = scratch.parent("private-dir-level-existing");

    // WHEN the level is created
    // THEN it succeeds without touching the directory
    create_private_directory_level(&dir).expect("existing directory is fine");
}

#[cfg(unix)]
mod posix_scenarios {
    use std::fs;
    use std::os::unix::fs::symlink;

    use thewatcher_server::config::private_directory::{create_private_directory_level, ensure_private_directory};

    use super::{Scratch, mode_bits, refusal_message, set_mode};

    #[test]
    fn given_a_parent_writable_by_its_group_or_by_others_without_the_sticky_bit_when_a_directory_below_is_ensured_then_the_error_names_the_ancestor()
     {
        // GIVEN a parent directory writable by its group, or by other users, without the sticky bit
        let scratch = Scratch::new();
        let group_parent = scratch.parent("private-dir-ancestor-group");
        let other_parent = scratch.parent("private-dir-ancestor-other");
        set_mode(&group_parent, 0o770);
        set_mode(&other_parent, 0o707);

        // WHEN ensure_private_directory is called on a directory below it
        let group_message = refusal_message(&group_parent.join("conf"));
        let other_message = refusal_message(&other_parent.join("conf"));

        // THEN the error names the ancestor
        assert!(
            group_message.contains(&group_parent.display().to_string()),
            "{group_message}"
        );
        assert!(
            other_message.contains(&other_parent.display().to_string()),
            "{other_message}"
        );
    }

    #[test]
    fn given_a_writable_grandparent_with_a_private_parent_below_it_when_ensured_then_it_is_refused_because_every_ancestor_is_checked()
     {
        // GIVEN a writable grandparent with a private parent below it
        let scratch = Scratch::new();
        let grandparent = scratch.parent("private-dir-ancestor-grandparent");
        let parent = grandparent.join("parent");
        fs::create_dir_all(&parent).expect("mkdir");
        set_mode(&parent, 0o700);
        set_mode(&grandparent, 0o702);

        // THEN it is refused, because every ancestor up to the root is checked
        assert!(refusal_message(&parent.join("conf")).contains(&grandparent.display().to_string()));
    }

    #[test]
    fn given_a_sticky_world_writable_parent_owned_by_this_user_when_a_directory_below_is_ensured_then_it_is_accepted() {
        // GIVEN a parent directory with mode 1777 owned by this user
        let scratch = Scratch::new();
        let parent = scratch.parent("private-dir-ancestor-sticky");
        set_mode(&parent, 0o1777);

        // THEN a private directory below it is accepted
        ensure_private_directory(&parent.join("conf")).expect("accepted, like /tmp");
    }

    #[test]
    fn given_the_same_parent_without_the_sticky_bit_when_a_directory_below_is_ensured_then_it_is_refused() {
        // GIVEN a parent directory with mode 0777
        let scratch = Scratch::new();
        let parent = scratch.parent("private-dir-ancestor-unsticky");
        set_mode(&parent, 0o777);

        // THEN it is refused
        assert!(ensure_private_directory(&parent.join("conf")).is_err());
    }

    #[test]
    fn given_a_tree_of_0755_directories_when_a_directory_below_is_ensured_then_it_is_accepted() {
        // GIVEN a nested tree of 0755 directories, like /usr/local/etc
        let scratch = Scratch::new();
        let etc = scratch.parent("private-dir-ancestor-default").join("etc");
        fs::create_dir_all(&etc).expect("mkdir");
        set_mode(&etc, 0o755);

        // THEN the directory created below it is accepted
        ensure_private_directory(&etc.join("thewatcher")).expect("accepted");
    }

    #[test]
    fn given_a_symlink_in_a_directory_other_users_can_write_when_the_path_through_it_is_ensured_then_it_is_refused_naming_the_link_and_its_directory()
     {
        // GIVEN a private directory reached through a symlink that lives in a directory other users can write to
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-link-target").join("conf");
        ensure_private_directory(&target).expect("created private");
        let loose = scratch.parent("private-dir-link-loose");
        set_mode(&loose, 0o777);
        let link = loose.join("link");
        symlink(&target, &link).expect("symlink");

        // WHEN ensure_private_directory is called with the path through the link
        let message = refusal_message(&link);

        // THEN it is refused and the error names the link's directory and says it is not private
        assert!(message.contains("is not private"), "{message}");
        assert!(message.contains(&link.display().to_string()), "{message}");
        assert!(message.contains(&loose.display().to_string()), "{message}");
    }

    #[test]
    fn given_a_symlink_in_a_writable_directory_when_a_further_component_follows_it_then_it_is_refused_too() {
        // GIVEN a private directory with an inner directory, reached through a symlink in a writable directory
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-link-inner-target").join("conf");
        ensure_private_directory(&target).expect("created private");
        let loose = scratch.parent("private-dir-link-inner-loose");
        set_mode(&loose, 0o777);
        let link = loose.join("link");
        symlink(&target, &link).expect("symlink");
        fs::create_dir_all(target.join("inner")).expect("mkdir");
        set_mode(&target.join("inner"), 0o700);

        // WHEN the path goes through the link and then a further component
        // THEN it is refused too
        assert!(ensure_private_directory(&link.join("inner")).is_err());
    }

    #[test]
    fn given_a_link_to_a_link_where_only_the_first_lives_in_a_writable_directory_when_ensured_then_it_is_refused() {
        // GIVEN a link to a link, where only the first link lives in a writable directory
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-link2-target").join("conf");
        ensure_private_directory(&target).expect("created private");
        let clean = scratch.parent("private-dir-link2-clean");
        let loose = scratch.parent("private-dir-link2-loose");
        set_mode(&loose, 0o777);
        symlink(&target, clean.join("second")).expect("symlink");
        symlink(clean.join("second"), loose.join("first")).expect("symlink");

        // THEN it is refused
        assert!(ensure_private_directory(&loose.join("first")).is_err());
    }

    #[test]
    fn given_a_link_in_a_clean_directory_when_ensured_then_it_is_accepted_also_with_a_dot_dot_component_after_it() {
        // GIVEN the same link in a clean directory
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-link3-target").join("conf");
        ensure_private_directory(&target).expect("created private");
        let clean = scratch.parent("private-dir-link3-clean");
        let link = clean.join("link");
        symlink(&target, &link).expect("symlink");

        // THEN it is accepted, also with a '..' component after it
        ensure_private_directory(&link).expect("accepted");
        ensure_private_directory(&link.join("..").join("conf")).expect("accepted with ..");
    }

    #[test]
    fn given_a_link_in_a_sticky_world_writable_directory_owned_by_this_user_when_ensured_then_it_is_accepted() {
        // GIVEN a link in a sticky world-writable directory, owned by this user
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-link4-target").join("conf");
        ensure_private_directory(&target).expect("created private");
        let sticky = scratch.parent("private-dir-link4-sticky");
        set_mode(&sticky, 0o1777);
        symlink(&target, sticky.join("link")).expect("symlink");

        // THEN it is accepted, because only its owner can rename it
        ensure_private_directory(&sticky.join("link")).expect("accepted");
    }

    #[test]
    fn given_a_symlink_in_a_directory_others_can_change_when_a_path_with_missing_levels_below_it_is_ensured_then_it_is_refused_and_nothing_is_created_in_the_target()
     {
        // GIVEN a link in a directory other users can change, pointing at a clean target
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-nocreate-target");
        let loose = scratch.parent("private-dir-nocreate-loose");
        let link = loose.join("link");
        set_mode(&loose, 0o777);
        symlink(&target, &link).expect("symlink");

        // WHEN ensure_private_directory is called for a path with missing levels below the link
        let message = refusal_message(&link.join("new").join("inner"));

        // THEN it is refused as not private
        assert!(message.contains("is not private"), "{message}");
        // AND no missing level was created inside the link's target
        assert!(!target.join("new").exists());
    }

    #[test]
    fn given_a_symlink_at_the_level_about_to_be_created_when_the_level_is_created_then_it_is_refused_and_the_target_mode_is_unchanged()
     {
        // GIVEN a link at the level about to be created, pointing at an existing 0755 directory
        let scratch = Scratch::new();
        let target = scratch.parent("private-dir-create-link-target");
        let holder = scratch.parent("private-dir-create-link-holder");
        let link = holder.join("level");
        set_mode(&target, 0o755);
        symlink(&target, &link).expect("symlink");

        // WHEN the level is created
        let result = create_private_directory_level(&link);

        // THEN it fails and the target was not changed
        assert!(result.is_err());
        assert_eq!(mode_bits(&target), 0o755);
    }

    #[test]
    fn given_directories_with_different_modes_when_ensured_then_0700_and_0755_are_accepted_and_group_or_other_write_is_refused()
     {
        // GIVEN directories with different modes
        let scratch = Scratch::new();
        let parent = scratch.parent("private-dir-modes");
        let owner_only = parent.join("owner-only");
        let readable = parent.join("readable");
        let group_write = parent.join("group-write");
        let other_write = parent.join("other-write");
        for dir in [&owner_only, &readable, &group_write, &other_write] {
            fs::create_dir_all(dir).expect("mkdir");
        }
        set_mode(&owner_only, 0o700);
        set_mode(&readable, 0o755);
        set_mode(&group_write, 0o720);
        set_mode(&other_write, 0o702);

        // THEN 0700 and 0755 are accepted, group or other write is refused
        ensure_private_directory(&owner_only).expect("0700");
        ensure_private_directory(&readable).expect("0755");
        assert!(ensure_private_directory(&group_write).is_err());
        assert!(ensure_private_directory(&other_write).is_err());
    }

    #[test]
    fn given_a_missing_directory_when_ensured_then_the_new_directory_is_0700() {
        // GIVEN a missing directory
        let scratch = Scratch::new();
        let created = scratch.parent("private-dir-created-mode").join("created");

        // WHEN ensured
        ensure_private_directory(&created).expect("created private");

        // THEN a newly created directory is 0700
        assert_eq!(mode_bits(&created) & 0o077, 0);
    }

    #[test]
    fn given_the_existing_default_config_parents_when_ensured_then_each_is_accepted() {
        // GIVEN the existing /etc and /usr/local/etc
        // THEN each is accepted, so / /usr and /usr/local pass as ancestors
        for path in ["/etc", "/usr/local/etc"] {
            if std::path::Path::new(path).is_dir() {
                ensure_private_directory(std::path::Path::new(path)).expect(path);
            }
        }
    }
}

#[cfg(windows)]
#[test]
fn given_a_new_directory_directly_under_programdata_when_ensured_then_it_is_created_private_and_accepted() {
    // GIVEN a new directory directly under %ProgramData%
    let dir = scratch_base().join("TheWatcher-ancestor-probe-test");
    let _ = fs::remove_dir_all(&dir);

    // THEN it is created private and accepted, so C:\ProgramData and C:\ pass as ancestors
    let result = ensure_private_directory(&dir);
    let _ = fs::remove_dir_all(&dir);
    assert!(result.is_ok(), "{result:?}");
}
