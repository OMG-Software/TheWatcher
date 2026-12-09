//! Builds libzmq from source (zeromq-src) with CURVE, linked against the
//! libsodium that libsodium-sys-stable provides.
//!
//! Upstream zmq-sys passes no libsodium to zeromq-src, and zeromq-src then
//! compiles libzmq without ZMQ_HAVE_CURVE. The agent's data plane is CURVE
//! encrypted, so this script hands zeromq-src a libsodium location.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build/main.rs");
    println!("cargo:rerun-if-env-changed=PROFILE");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    let include = sodium_include_dir(required_path("DEP_SODIUM_INCLUDE"));
    // libsodium-sys-stable already emits the link search path and link-lib for
    // libsodium itself; zeromq-src only repeats the search path. Its MSVC
    // branch reports no lib directory, so any existing directory will do there.
    let lib = env::var_os("DEP_SODIUM_LIB").map_or_else(|| out_dir.clone(), PathBuf::from);

    let staged_include = stage_sodium_headers(&include, &out_dir).expect("failed to stage the libsodium headers");

    zeromq_src::Build::new()
        .with_libsodium(Some(zeromq_src::LibLocation::new(lib, staged_include)))
        .build();
}

/// A directory libsodium-sys-stable reported through its `links` metadata.
fn required_path(name: &str) -> PathBuf {
    match env::var_os(name) {
        Some(value) => PathBuf::from(value),
        None => panic!(
            "{} is not set: libsodium-sys-stable did not report where libsodium is. \
             Do not set SODIUM_LIB_DIR for this build; let libsodium-sys-stable build or fetch libsodium.",
            name
        ),
    }
}

/// The directory that really holds `sodium.h`.
///
/// For its prebuilt MSVC library libsodium-sys-stable 1.24 reports
/// `<install>/include`, but the zip it unpacks puts the headers in
/// `<install>/libsodium/include`; look there when the reported one is wrong.
fn sodium_include_dir(reported: PathBuf) -> PathBuf {
    if reported.join("sodium.h").is_file() {
        return reported;
    }
    let prebuilt = reported.with_file_name("libsodium").join("include");
    if prebuilt.join("sodium.h").is_file() {
        return prebuilt;
    }
    panic!("no sodium.h in {} or {}", reported.display(), prebuilt.display());
}

/// Copies the libsodium headers into OUT_DIR in the layout zeromq-src expects,
/// and returns the include directory to give it.
///
/// Two adjustments, both needed only because the library is linked statically:
/// - zeromq-src (on MSVC) copies `<include>/../../../builds/msvc/version.h`
///   over `<include>/sodium/version.h`, a path only a libsodium source tree
///   has. The staged tree is `<out>/sodium/src/libsodium/include`, with the
///   real version.h also placed at `<out>/sodium/builds/msvc/version.h`.
/// - Without SODIUM_STATIC, libsodium's export.h declares every function
///   `__declspec(dllimport)` on MSVC, and the static link then fails. The
///   staged export.h defines it first; on other targets it changes nothing
///   that matters (it only drops the visibility attribute).
fn stage_sodium_headers(include: &Path, out_dir: &Path) -> io::Result<PathBuf> {
    let root = out_dir.join("sodium");
    let staged_include = root.join("src").join("libsodium").join("include");
    if root.exists() {
        fs::remove_dir_all(&root)?;
    }
    copy_dir(include, &staged_include)?;

    let version_h = staged_include.join("sodium").join("version.h");
    let msvc_dir = root.join("builds").join("msvc");
    fs::create_dir_all(&msvc_dir)?;
    fs::copy(&version_h, msvc_dir.join("version.h"))?;

    let export_h = staged_include.join("sodium").join("export.h");
    let original = fs::read_to_string(&export_h)?;
    fs::write(
        &export_h,
        format!("/* Added by common-rs/vendor/zmq-sys: libsodium is linked statically. */\n#ifndef SODIUM_STATIC\n#define SODIUM_STATIC 1\n#endif\n{original}"),
    )?;
    Ok(staged_include)
}

fn copy_dir(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}
