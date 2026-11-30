server_config_test = executable(
  'server_config_test',
  ['config_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_config_dep, catch2_dep, cbor_dep, platform_deps],
)
test('server_config', server_config_test)

store_test = executable(
  'store_test',
  ['store_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_store_dep, catch2_dep, sqlite_dep, platform_deps],
)
# Every SqliteStore(":memory:") hashes the default admin password, so the
# suite is slow under load; meson's 30s default timed out on busy machines.
test('store', store_test, timeout: 120)

status_engine_test = executable(
  'status_engine_test',
  ['status_engine_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_store_dep, catch2_dep, cbor_dep, sqlite_dep, platform_deps],
)
test('status_engine', status_engine_test)

runbook_indicator_test = executable(
  'runbook_indicator_test',
  ['runbook_indicator_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_store_dep, catch2_dep, cbor_dep, sqlite_dep, platform_deps],
)
test('runbook_indicator', runbook_indicator_test)

webhook_security_test = executable(
  'webhook_security_test',
  ['webhook_security_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_store_dep, catch2_dep, platform_deps],
)
test('webhook_security', webhook_security_test)

notification_worker_test = executable(
  'notification_worker_test',
  ['notification_worker_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_store_dep, catch2_dep, platform_deps],
)
test('notification_worker', notification_worker_test)

alert_pipeline_test = executable(
  'alert_pipeline_test',
  ['alert_pipeline_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_store_dep, catch2_dep, cbor_dep, sqlite_dep, platform_deps],
)
test('alert_pipeline', alert_pipeline_test)

report_generator_test = executable(
  'report_generator_test',
  ['report_generator_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_store_dep, catch2_dep, cbor_dep, sqlite_dep, platform_deps],
)
test('report_generator', report_generator_test)

router_send_test = executable(
  'router_send_test',
  ['router_send_test.cpp'],
  include_directories: root_inc,
  dependencies: [cppzmq_dep, catch2_dep, platform_deps],
)
test('router_send', router_send_test)

zap_handler_test = executable(
  'zap_handler_test',
  ['zap_handler_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, cppzmq_dep, sodium_dep, platform_deps],
)
test('zap_handler', zap_handler_test)

server_lifecycle_test = executable(
  'server_lifecycle_test',
  ['server_lifecycle_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, cppzmq_dep, sqlite_dep, platform_deps],
)
test('server_lifecycle', server_lifecycle_test, is_parallel: false)

server_transport_test = executable(
  'server_transport_test',
  ['server_transport_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, cppzmq_dep, sqlite_dep, platform_deps],
)
test('server_transport', server_transport_test, is_parallel: false)

zap_identity_test = executable(
  'zap_identity_test',
  ['zap_identity_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, cppzmq_dep, sodium_dep, platform_deps],
)
test('zap_identity', zap_identity_test, is_parallel: false)

server_enrollment_security_test = executable(
  'server_enrollment_security_test',
  ['server_enrollment_security_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, cppzmq_dep, sqlite_dep, sodium_dep, platform_deps],
)
# The tests wait out real 10-second enrollment rate-limit windows, so the
# suite needs a longer timeout than meson's 30s default.
test('server_enrollment_security', server_enrollment_security_test, timeout: 300, is_parallel: false)

login_rate_limit_test = executable(
  'login_rate_limit_test',
  ['login_rate_limit_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, http_dep, cppzmq_dep, sqlite_dep, platform_deps],
)
# Also in the 'timing' suite: it asserts wall-clock rate-limit windows, so the
# sanitizer CI job runs it separately (--no-suite timing / --suite timing).
# Argon2 verifications and real window expiries need more than the 30s default.
test('login_rate_limit', login_rate_limit_test, timeout: 120, is_parallel: false, suite: 'timing')

net_helpers_test = executable(
  'net_helpers_test',
  ['net_helpers_test.cpp'],
  include_directories: root_inc,
  dependencies: [catch2_dep, cppzmq_dep, platform_deps],
)
test('net_helpers', net_helpers_test)

api_server_test = executable(
  'api_server_test',
  ['api_server_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, http_dep, cppzmq_dep, sqlite_dep, platform_deps],
)
test('api_server', api_server_test, is_parallel: false)

api_validation_test = executable(
  'api_validation_test',
  ['api_validation_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, http_dep, cppzmq_dep, sqlite_dep, platform_deps],
)
# Like the other suites that log in through the HTTP API, it runs real Argon2 hashes: the
# default 30 s is too little once the sanitizer CI job slows everything down.
test('api_validation', api_validation_test, is_parallel: false, timeout: 120)

api_authorization_test = executable(
  'api_authorization_test',
  ['api_access_test.cpp', 'api_authorization_matrix_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, http_dep, cppzmq_dep, sqlite_dep, sodium_dep, platform_deps],
)
# Runs about 10 s alone and builds one server per role; leave headroom for a loaded CI host.
test('api_authorization', api_authorization_test, is_parallel: false, timeout: 120)

store_user_guard_test = executable(
  'store_user_guard_test',
  ['store_user_guard_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_store_dep, catch2_dep, sqlite_dep, platform_deps],
)
test('store_user_guard', store_user_guard_test)

server_config_permissions_test = executable(
  'server_config_permissions_test',
  ['server_config_permissions_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_config_dep, catch2_dep, platform_deps],
)
test('server_config_permissions', server_config_permissions_test)

if libpq_dep.found()
  # PostgreSQL tests pick the server from THEWATCHER_POSTGRES_TEST_DSN in the
  # environment `meson test` runs in (see docs/development.md). With no server
  # they exit 77, which meson reports as SKIP; THEWATCHER_REQUIRE_POSTGRES=1
  # turns an unreachable server into a failure (CI sets it).
  store_postgres_test = executable(
    'store_postgres_test',
    ['store_postgres_test.cpp', 'postgres_test_main.cpp'],
    cpp_args: ['-DHAVE_LIBPQ'],
    include_directories: root_inc,
    dependencies: [server_store_dep, catch2_dep, platform_deps],
  )
  test('store_postgres', store_postgres_test, timeout: 300)

  # store_test.cpp again, with every TestStore a PostgresStore in its own schema.
  store_postgres_suite_test = executable(
    'store_postgres_suite_test',
    ['store_test.cpp', 'postgres_test_main.cpp'],
    cpp_args: ['-DHAVE_LIBPQ', '-DTHEWATCHER_STORE_TEST_POSTGRES'],
    include_directories: root_inc,
    dependencies: [server_store_dep, catch2_dep, sqlite_dep, platform_deps],
  )
  test('store_postgres_suite', store_postgres_suite_test, timeout: 600)
endif

auth_sessions_test = executable(
  'auth_sessions_test',
  ['auth_sessions_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, http_dep, cppzmq_dep, sqlite_dep, sodium_dep, platform_deps],
)
# Like login_rate_limit, these scenarios run real Argon2 hashes and
# verifications through the HTTP API (about 17 s on a 16-core machine), which is
# more than meson's 30s default allows on two-core CI runners and the FreeBSD VM.
test('auth_sessions', auth_sessions_test, timeout: 120, is_parallel: false)

store_concurrency_test = executable(
  'store_concurrency_test',
  ['store_concurrency_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_store_dep, catch2_dep, sqlite_dep, platform_deps],
)
test('store_concurrency', store_concurrency_test)

data_plane_hardening_test = executable(
  'data_plane_hardening_test',
  ['data_plane_hardening_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, cppzmq_dep, json_dep, platform_deps],
)
test('data_plane_hardening', data_plane_hardening_test)

dsn_redaction_test = executable(
  'dsn_redaction_test',
  ['dsn_redaction_test.cpp'],
  include_directories: root_inc,
  dependencies: [catch2_dep, platform_deps],
)
test('dsn_redaction', dsn_redaction_test)

command_ack_test = executable(
  'command_ack_test',
  ['command_ack_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_store_dep, catch2_dep, sqlite_dep, platform_deps],
)
test('command_ack', command_ack_test)

server_uninstall_order_test = executable(
  'server_uninstall_order_test',
  ['server_uninstall_order_test.cpp'],
  include_directories: root_inc,
  dependencies: [catch2_dep, platform_deps],
)
test(
  'server_uninstall_order',
  server_uninstall_order_test,
  env: {'THEWATCHER_SERVER_EXE': server_exe.full_path()},
  depends: server_exe,
)

view_config_test = executable(
  'view_config_test',
  ['view_config_test.cpp'],
  include_directories: root_inc,
  dependencies: [catch2_dep, json_dep, platform_deps],
)
test('view_config', view_config_test)

user_management_test = executable(
  'user_management_test',
  ['user_management_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, http_dep, cppzmq_dep, sqlite_dep, sodium_dep, platform_deps],
)
# Each leaf of the file-backed scenarios reopens a database, which is slow under WSL.
test('user_management', user_management_test, timeout: 120, is_parallel: false)

peer_address_test = executable(
  'peer_address_test',
  ['peer_address_test.cpp'],
  include_directories: root_inc,
  dependencies: [server_dep, common_dep, catch2_dep, http_dep, cppzmq_dep, sqlite_dep, sodium_dep, platform_deps],
)
test('peer_address', peer_address_test, is_parallel: false)
