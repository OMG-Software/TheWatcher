//! Loads libsystemd at runtime (ADR-0017), for the systemd journal as a log
//! source and for the login sessions of systemd-logind. The agent never links
//! it, so it still starts where there is none (Alpine, many containers).

use std::ffi::{CStr, c_void};

/// `libsystemd.so.0`, or why it could not be loaded. The library is never
/// closed, so a function found in it is valid for the life of the process.
pub(in crate::collectors) fn open_library() -> Result<*mut c_void, String> {
    // SAFETY: a NUL-terminated library name.
    let handle = unsafe { libc::dlopen(c"libsystemd.so.0".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Err(format!("cannot load libsystemd.so.0: {}", dl_error()));
    }
    Ok(handle)
}

fn dl_error() -> String {
    // SAFETY: dlerror returns null or a NUL-terminated message that stays
    // valid until the next dl call on this thread; it is copied at once.
    let message = unsafe { libc::dlerror() };
    if message.is_null() {
        return "unknown error".to_string();
    }
    // SAFETY: non-null, so a NUL-terminated string (see above).
    unsafe { CStr::from_ptr(message) }.to_string_lossy().into_owned()
}

/// The function `name` in the library `handle`, or `None` when it has none.
///
/// # Safety
/// `handle` comes from `dlopen`, and `F` is the function pointer type of the C
/// function `name`.
pub(in crate::collectors) unsafe fn symbol<F: Copy>(handle: *mut c_void, name: &CStr) -> Option<F> {
    const { assert!(size_of::<F>() == size_of::<*mut c_void>()) };
    // SAFETY: `handle` is a loaded library and `name` is NUL-terminated.
    let address = unsafe { libc::dlsym(handle, name.as_ptr()) };
    // SAFETY: a non-null address is the function `name`, of type `F` (the caller's promise).
    (!address.is_null()).then(|| unsafe { std::mem::transmute_copy::<*mut c_void, F>(&address) })
}

/// As [`symbol`], for a function its caller cannot do without.
///
/// # Safety
/// As for [`symbol`].
pub(in crate::collectors) unsafe fn required<F: Copy>(handle: *mut c_void, name: &CStr) -> Result<F, String> {
    // SAFETY: passed on from the caller.
    unsafe { symbol(handle, name) }.ok_or_else(|| format!("libsystemd.so.0 has no {}", name.to_string_lossy()))
}
