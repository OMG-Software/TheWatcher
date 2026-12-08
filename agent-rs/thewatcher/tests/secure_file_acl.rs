//! The DACL on files written by `write_private_file_atomic` (Windows).
//!
//! The C++ code creates the temporary file with the protected DACL
//! `D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)`: full access for SYSTEM,
//! Administrators and OWNER RIGHTS, nothing inherited.
#![cfg(windows)]

use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use tempfile::TempDir;
use thewatcher::secure_file::write_private_file_atomic;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

/// Frees a `LocalAlloc`ed block when dropped.
struct LocalBlock(*mut core::ffi::c_void);

impl Drop for LocalBlock {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a Win32 call that documents LocalFree
        // as the release function, and it is freed exactly once, here.
        unsafe { LocalFree(self.0) };
    }
}

/// The DACL of `path` as an SDDL string.
fn dacl_sddl(path: &Path) -> String {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated and outlives the call; the out
    // pointer is valid; unused out parameters are null as documented.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    assert_eq!(status, ERROR_SUCCESS, "GetNamedSecurityInfoW");
    let _descriptor_guard = LocalBlock(descriptor);

    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: `descriptor` is the valid descriptor returned above and still
    // owned by the guard; the out pointer is valid.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "ConvertSecurityDescriptorToStringSecurityDescriptorW");
    let _text_guard = LocalBlock(text.cast());

    // SAFETY: on success `text` points at a NUL-terminated UTF-16 string
    // that stays valid until the guard frees it.
    let units = unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(text, len)
    };
    String::from_utf16(units).expect("sddl is utf-16")
}

fn assert_private_dacl(sddl: &str) {
    assert!(sddl.starts_with("D:P"), "DACL must be protected: {sddl}");
    for trustee in ["SY", "BA", "OW"] {
        assert!(sddl.contains(&format!(";;;{trustee})")), "{trustee} missing: {sddl}");
    }
    assert_eq!(sddl.matches("(A;").count(), 3, "exactly three allow entries: {sddl}");
    assert_eq!(sddl.matches(";;FA;;;").count(), 3, "all three get full access: {sddl}");
    for other in ["BU", "WD", "AU", "IU", "AN"] {
        assert!(
            !sddl.contains(&format!(";;;{other})")),
            "{other} must not appear: {sddl}"
        );
    }
}

#[test]
fn given_a_new_file_when_written_then_the_dacl_is_protected_and_grants_only_system_admins_and_owner() {
    // GIVEN a directory
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("secret.conf");

    // WHEN a private file is written
    write_private_file_atomic(&target, b"secret").expect("write");

    // THEN the DACL is the one the C++ code builds
    assert_private_dacl(&dacl_sddl(&target));
}

#[test]
fn given_an_existing_file_when_replaced_then_the_dacl_is_still_the_private_one() {
    // GIVEN an existing file with an inherited (open) DACL
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("secret.conf");
    fs::write(&target, "old").expect("seed");

    // WHEN it is replaced atomically
    write_private_file_atomic(&target, b"secret").expect("write");

    // THEN the temp file's DACL survived the rename
    assert_private_dacl(&dacl_sddl(&target));
}
