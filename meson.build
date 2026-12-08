project(
  'thewatcher',
  ['c', 'cpp'],
  version: '0.11.1',
  default_options: [
    'cpp_std=c++20',
    'default_library=static',
    'prefer_static=true',
    'warning_level=3',
    'werror=true',
    'libcbor:warning_level=0',
    'libcbor:werror=false',
    'sqlite3:warning_level=0',
    'sqlite3:werror=false',
    'nlohmann_json:warning_level=0',
    'nlohmann_json:werror=false',
    'cpp-httplib:warning_level=0',
    'cpp-httplib:werror=false',
    'catch2:warning_level=0',
    'catch2:werror=false',
    'cppzmq:warning_level=0',
    'cppzmq:werror=false',
    'libsodium:warning_level=0',
    'libsodium:werror=false',
    'libzmq:warning_level=0',
    'libzmq:werror=false',
    # Third-party test suites must not run under `meson test` (#126).
    'catch2:tests=false',
    'cppzmq:tests=disabled',
    'force_fallback_for=libcbor,sqlite3,nlohmann_json,cpp-httplib,catch2-with-main,cppzmq',
  ],
)

cpp = meson.get_compiler('cpp')
root_inc = include_directories('.')
third_party_default_options = [
  'warning_level=0',
  'werror=false',
]

add_project_arguments(
  '-DCBOR_BUILD_STATIC=1',
  language: ['c', 'cpp'],
)

# meson.build is the single source of truth for the version (#127). The
# binaries report it through common/version.hpp.
add_project_arguments(
  '-DTHEWATCHER_VERSION="@0@"'.format(meson.project_version()),
  language: 'cpp',
)

if host_machine.system() == 'windows'
  # Prevent <windows.h> from defining min/max as macros; target Win10+ APIs.
  add_project_arguments(
    '-DNOMINMAX',
    '-D_WIN32_WINNT=0x0A00',
    '-DWIN32_LEAN_AND_MEAN',
    language: ['c', 'cpp'],
  )
endif

# libc++ (default on the BSDs and macOS) still gates std::jthread /
# std::stop_token behind -fexperimental-library even though the
# implementation has shipped. Gate the flag on compiler acceptance so it
# is a no-op on libstdc++/gcc.
if host_machine.system() in ['freebsd', 'netbsd', 'openbsd', 'dragonfly', 'darwin']
  if cpp.has_argument('-fexperimental-library')
    add_project_arguments('-fexperimental-library', language: 'cpp')
  endif
endif

thread_dep = dependency('threads')

platform_deps = [thread_dep]

if host_machine.system() == 'windows'
  platform_deps += declare_dependency(link_args: [
    'ws2_32.lib',
    'iphlpapi.lib',
    'shell32.lib',
    'advapi32.lib',
    'pdh.lib',
    'psapi.lib',
  ])
endif

# Local static deps: subprojects/<name>.wrap downloads source archives and builds
# the libraries in this build tree. System/vcpkg packages are not used (the only
# opt-in exception is -Dsystem_zeromq=true below).
cbor_dep   = dependency('libcbor',          fallback: ['libcbor',       'libcbor_dep'],
                        default_options: third_party_default_options)
sqlite_dep = dependency('sqlite3',          fallback: ['sqlite3',       'sqlite3_dep'],
                        default_options: third_party_default_options)
json_dep   = dependency('nlohmann_json',    fallback: ['nlohmann_json', 'nlohmann_json_dep'],
                        default_options: third_party_default_options)
# cpp-httplib's meson_options.txt defaults `tls`, `zstd`, and `brotli` to
# `auto`, so on a host with libssl-dev / libzstd-dev / libbrotli-dev it
# silently links those libraries into our server. We use plain HTTP only
# (REST API is internal, HTTPS termination is a deployment concern), and
# the auto-discovered OpenSSL is what drags libjitterentropy.a in on
# Ubuntu 24.04+ where libcrypto.a gained that transitive dep.
http_dep   = dependency('cpp-httplib',      fallback: ['cpp-httplib',   'cpp_httplib_dep'],
                        default_options: third_party_default_options +
                          ['tls=disabled', 'zstd=disabled', 'brotli=disabled'])
catch2_dep = dependency('catch2-with-main', fallback: ['catch2',        'catch2_with_main_dep'],
                        default_options: third_party_default_options)

# libzmq + libsodium are built as local static subprojects by default, which
# is the documented and CI-tested configuration. -Dsystem_zeromq=true opts in
# to the pkg-config packages instead (for distro packaging); it fails loudly
# when they are missing or too old rather than silently falling back.
if get_option('system_zeromq')
  # CURVE needs libzmq 4.x built with libsodium; 1.0.18 is the oldest
  # libsodium providing every primitive in common/crypto.
  zmq_system    = dependency('libzmq',    version: '>=4.3.2',   static: false, method: 'pkg-config')
  sodium_system = dependency('libsodium', version: '>=1.0.18', static: false, method: 'pkg-config')
  sodium_dep = sodium_system
  zmq_dep    = declare_dependency(dependencies: [zmq_system, sodium_system])
  meson.override_dependency('libzmq',  zmq_dep)
  meson.override_dependency('zeromq',  zmq_dep)
else
  libsodium_project = subproject(
    'libsodium',
    default_options: third_party_default_options + ['default_library=static'],
  )
  sodium_dep = libsodium_project.get_variable('libsodium_dep')
  libsodium_cmake_include_path = meson.current_build_dir() / 'subprojects' / 'zeromq-4.3.5' / 'libsodium-include'

  python = import('python').find_installation()
  run_command(
    python,
    files('scripts/copy_headers.py'),
    meson.current_build_dir() / 'subprojects' / 'libsodium-1.0.20',
    libsodium_cmake_include_path,
    check: true,
  )

  cmake = import('cmake')
  libzmq_options = cmake.subproject_options()
  libzmq_options.set_override_option('warning_level', '0')
  libzmq_options.set_override_option('werror', 'false')
  libzmq_options.add_cmake_defines({
    'BUILD_SHARED': 'OFF',
    'BUILD_STATIC': 'ON',
    'BUILD_TESTS': 'OFF',
    'ENABLE_CURVE': 'ON',
    'WITH_LIBSODIUM': 'ON',
    'WITH_LIBSODIUM_STATIC': 'ON',
    # WSS transport is unused -- TheWatcher's wire crypto is CURVE over
    # libsodium. (libzmq's TLS uses GnuTLS, not OpenSSL; this is not
    # what stops OpenSSL being linked. See the cpp-httplib block above
    # for the actual control point.)
    'WITH_TLS': 'OFF',
    'CMAKE_POSITION_INDEPENDENT_CODE': 'ON',
    'CMAKE_POLICY_VERSION_MINIMUM': '3.5',
    'ENABLE_PRECOMPILED': 'OFF',
    'SODIUM_INCLUDE_DIRS': libsodium_cmake_include_path,
    'SODIUM_LIBRARIES': libsodium_project.get_variable('libsodium_library_path'),
  })
  libzmq_project = cmake.subproject('libzmq', options: libzmq_options)
  zmq_dep = declare_dependency(
    dependencies: [
      libzmq_project.dependency('libzmq-static'),
      sodium_dep,
    ],
  )
  meson.override_dependency('libzmq', zmq_dep)
  meson.override_dependency('zeromq', zmq_dep)

endif

# zmq.hpp comes from cppzmq, never from libzmq's own package. The wrap's
# meson.build resolves its libzmq dependency to zmq_dep via the override above.
cppzmq_dep = dependency('cppzmq', fallback: ['cppzmq', 'cppzmq_dep'],
                        default_options: third_party_default_options)

subdir('common')
subdir('agent/collectors')
subdir('agent')
subdir('server')

subdir('common_tests')
subdir('agent_tests')
subdir('server_tests')
subdir('integration_tests')

# Lock rule (docs/development.md): every lock is held through an RAII wrapper,
# so a bare lock()/unlock() call outside a justified raii-lock-exception fails
# the test run on every platform. The checker's own tests run first.
lint_python = import('python').find_installation()
test('raii_locks_checker', lint_python,
  args: [files('scripts/check_raii_locks_test.py')],
  suite: 'lint',
)
test('raii_locks', lint_python,
  args: [files('scripts/check_raii_locks.py'), meson.project_source_root()],
  suite: 'lint',
)

# Rolling-release tooling (docs/releases.md): the helper the release workflow
# calls, plus the safety properties of .github/workflows/release.yml. Run on
# its own with `meson test --suite release`.
test('release_tool', lint_python,
  args: [files('scripts/release/release_tool_test.py')],
  suite: 'release',
)
# The helper every Linux package runs to set the service up (docs/releases.md),
# tested against a fake root with stand-in commands.
test('service_setup', lint_python,
  args: [files('scripts/release/service_setup_test.py')],
  suite: 'release',
)
# Its FreeBSD counterpart: the pkg-script helper and the rc.d scripts.
test('freebsd_setup', lint_python,
  args: [files('scripts/release/freebsd_setup_test.py')],
  suite: 'release',
)

# Repository-level checks. Both run under `meson test --suite thewatcher`.
python_exe = find_program('python3', 'python', required: false)
if python_exe.found()
  test(
    'version_consistency',
    python_exe,
    args: [files('scripts/check_version_consistency.py')],
  )
  test(
    'cli_version',
    python_exe,
    # The C++ agent; the Rust server is checked by the Rust CI jobs.
    args: [files('scripts/check_binary_version.py'), meson.project_version(), 'agent'],
    # The script resolves fixed names relative to the build root.
    workdir: meson.project_build_root(),
    depends: [agent_exe],
  )
  # The checker itself, run against scratch trees: each file it reads (including
  # the Rust workspace's Cargo.toml and Cargo.lock) is rejected when it differs.
  test(
    'version_consistency_checker',
    python_exe,
    args: [files('scripts/check_version_consistency_test.py')],
  )
  # The ADR register (docs/adr) is true: numbering, status, date, sections, and an
  # index that matches the records.
  test(
    'adr_register',
    python_exe,
    args: [files('scripts/check_adr.py'), meson.project_source_root()],
  )
  # The checker itself: each way a register can be wrong is rejected, and a very
  # long index row does not slow it down.
  test(
    'adr_checker',
    python_exe,
    args: [files('scripts/check_adr_test.py')],
  )
  # Package scripts and the Windows installers create the first config with
  # --init-config and rerun it on every upgrade (docs/releases.md).
  test(
    'cli_init_config',
    python_exe,
    # With no target the script checks the C++ agent.
    args: [files('scripts/check_init_config.py')],
    workdir: meson.project_build_root(),
    depends: [agent_exe],
  )
endif
