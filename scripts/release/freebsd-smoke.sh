#!/bin/sh
# Prove the FreeBSD packages set their services up on a real FreeBSD host.
#
# Called by .github/workflows/release.yml inside the FreeBSD VM, as root, after
# freebsd-package.sh has written the packages to release-out/. The VM has an
# init system, so unlike the Linux smoke test (smoke-install.sh, run in a
# container) this checks that the services are really running.
#
# Covers: install (user, config, rc.conf, running service), the agent finishing
# its setup, removal (stopped, config and user kept) and reinstall (running
# again, config unchanged).

set -eu

fail() {
    printf 'freebsd-smoke: %s\n' "$*" >&2
    diagnose
    exit 1
}

# Prints why a service is down. The CI log is the only place this VM's state
# survives, and without it a "not running" failure cannot be told apart from a
# server that crashes at start. Every command is best-effort: diagnostics must
# never hide the failure they describe.
diagnose() {
    (
        set +e
        printf -- '--- freebsd-smoke diagnostics ---\n'
        ps -axww -o pid,user,etime,command | grep -i '[t]hewatcher'
        for name in thewatcher_server thewatcher_agent; do
            printf '%s: ' "${name}"
            service "${name}" onestatus 2>&1
            ls -l "/var/run/${name}.pid" 2>&1
        done
        ls -ld /usr/local/etc/thewatcher /usr/local/etc/thewatcher-agent /var/db/thewatcher 2>&1
        ls -l /usr/local/etc/thewatcher /usr/local/etc/thewatcher-agent 2>&1
        for log in /usr/local/etc/thewatcher/TheWatcherServer.log /usr/local/etc/thewatcher-agent/TheWatcherAgent.log; do
            printf -- '--- tail of %s ---\n' "${log}"
            tail -n 40 "${log}" 2>&1
        done
        printf -- '--- /var/log/messages (TheWatcher and daemon) ---\n'
        grep -iE 'thewatcher|daemon' /var/log/messages 2>&1 | tail -n 20
        # Run the server in the foreground as the service user: a startup error
        # (config, permissions, a busy port) is printed on the console.
        printf -- '--- the server run in the foreground for 5 seconds ---\n'
        timeout 5 su -m thewatcher -c "/usr/local/bin/TheWatcherServer --config ${server_conf:-/usr/local/etc/thewatcher/TheWatcherServer.conf}" 2>&1 | head -n 40
    ) || true
}

server_conf=/usr/local/etc/thewatcher/TheWatcherServer.conf
agent_conf=/usr/local/etc/thewatcher-agent/TheWatcherAgent.conf
# One helper per package, so that both can be installed together.
server_helper=/usr/local/libexec/thewatcher/service-setup-server
agent_helper=/usr/local/libexec/thewatcher/service-setup-agent

# The agent needs a server address, which an installer cannot know. pkg may not
# pass the environment on to its scripts; the helper is run again below if so.
THEWATCHER_SERVER=localhost
ENROLLMENT_TOKEN=smoke-token
export THEWATCHER_SERVER ENROLLMENT_TOKEN

# Waits up to 20 seconds for a service to be running (or not running).
wait_for() {
    wanted=$1
    service_name=$2
    i=0
    while [ "${i}" -lt 20 ]; do
        if service "${service_name}" onestatus >/dev/null 2>&1; then
            [ "${wanted}" = running ] && return 0
        else
            [ "${wanted}" = stopped ] && return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}

# pkg kills every process a package script leaves running, so the packages enable
# the services but cannot leave them running. Starting them is the administrator's
# step, and the smoke test does the same.
ensure_started() {
    service "$1" onestatus >/dev/null 2>&1 || service "$1" start || fail "could not start $1"
}

pkg add release-out/thewatcher-server-*.pkg release-out/thewatcher-agent-*.pkg

# ── Installed ─────────────────────────────────────────────────────────────────
for user in thewatcher thewatcher-agent; do
    id "${user}" >/dev/null 2>&1 || fail "the service user ${user} was not created"
done

if [ ! -f "${agent_conf}" ]; then
    printf 'freebsd-smoke: the install did not see THEWATCHER_SERVER; finishing the agent setup with the helper\n'
    "${agent_helper}" agent setup
fi

# Owner and octal mode.
expect_owner_and_mode() {
    found="$(stat -f '%Su %Lp' "$1")"
    [ "${found}" = "$2" ] || fail "$1 is '${found}', expected '$2'"
}
expect_owner_and_mode /usr/local/etc/thewatcher "thewatcher 700"
expect_owner_and_mode "${server_conf}" "thewatcher 600"
expect_owner_and_mode /var/db/thewatcher "thewatcher 750"
expect_owner_and_mode /usr/local/etc/thewatcher-agent "thewatcher-agent 700"
expect_owner_and_mode "${agent_conf}" "thewatcher-agent 600"

grep -q '^API_HOST=127.0.0.1$' "${server_conf}" || fail "the server API is not limited to loopback"
grep -Eq '^ENROLLMENT_TOKEN=[0-9a-f]{48}$' "${server_conf}" || fail "the server config has no generated enrollment token"
grep -Eq '^SERVER_SECRET_KEY=.{40}$' "${server_conf}" || fail "the server config has no CURVE secret key"
grep -q '^DB_PATH=/var/db/thewatcher/thewatcher.db$' "${server_conf}" || fail "the database is not in /var/db/thewatcher"
grep -q '^THEWATCHER_SERVER=localhost$' "${agent_conf}" || fail "the agent config has no server address"

[ "$(sysrc -n thewatcher_server_enable)" = YES ] || fail "thewatcher_server_enable is not YES in rc.conf"
[ "$(sysrc -n thewatcher_agent_enable)" = YES ] || fail "thewatcher_agent_enable is not YES in rc.conf"

# ── Running ───────────────────────────────────────────────────────────────────
ensure_started thewatcher_server
ensure_started thewatcher_agent
wait_for running thewatcher_server || fail "the server service is not running"
wait_for running thewatcher_agent || fail "the agent service is not running"
# `onestatus` only proves that the supervisor runs: it writes its pid file before
# it starts the server, which then needs a moment to bind its ports. Retry the
# probe for a bounded time instead of failing a valid install on one early try.
wait_for_port() {
    i=0
    while [ "${i}" -lt 30 ]; do
        nc -z -w 2 127.0.0.1 "$1" >/dev/null 2>&1 && return 0
        sleep 1
        i=$((i + 1))
    done
    return 1
}
wait_for_port 8080 || fail "the server API does not answer on 127.0.0.1:8080 after 30 seconds"

# An upgrade must leave the config alone: it holds the CURVE secret key.
before="$(cksum <"${server_conf}")"
"${server_helper}" server setup
[ "$(cksum <"${server_conf}")" = "${before}" ] || fail "running the setup again changed the server config"
wait_for running thewatcher_server || fail "the server service is not running after the setup was run again"

# ── Installed over itself ─────────────────────────────────────────────────────
# pkg runs the old package's pre-deinstall during an upgrade, so a package that stopped the
# service there left every upgraded service down: post-install cannot start it again, because
# pkg ends what a script leaves running. `pkg add -f` takes the same path for a package that
# is installed already.
pkg add -f release-out/thewatcher-server-*.pkg release-out/thewatcher-agent-*.pkg
wait_for running thewatcher_server || fail "the server service is not still running after the packages were installed over themselves"
wait_for running thewatcher_agent || fail "the agent service is not still running after the packages were installed over themselves"
[ "$(cksum <"${server_conf}")" = "${before}" ] || fail "installing over the packages changed the server config"

# ── Removed ───────────────────────────────────────────────────────────────────
pkg delete -y thewatcher-server thewatcher-agent
if pgrep -f 'TheWatcher(Server|Agent)' >/dev/null 2>&1; then
    fail "a TheWatcher process is still running after the packages were removed"
fi
[ -f "${server_conf}" ] || fail "removing the package deleted the server config"
[ -f "${agent_conf}" ] || fail "removing the package deleted the agent config"
id thewatcher >/dev/null 2>&1 || fail "removing the package deleted the service user"

# ── Installed again ───────────────────────────────────────────────────────────
# The config, the key pair and the rc.conf choice were kept, so the service comes
# back with the same identity.
pkg add release-out/thewatcher-server-*.pkg release-out/thewatcher-agent-*.pkg
[ "$(cksum <"${server_conf}")" = "${before}" ] || fail "reinstalling changed the server config"
ensure_started thewatcher_server
ensure_started thewatcher_agent
wait_for running thewatcher_server || fail "the server service did not start after reinstalling"
wait_for running thewatcher_agent || fail "the agent service did not start after reinstalling"

# Leave nothing running. A service that is still up can hold the session's output open, and the
# job then waits for it until the job times out (the first complete run did, for 75 minutes,
# after everything above had passed).
service thewatcher_server onestop >/dev/null 2>&1 || true
service thewatcher_agent onestop >/dev/null 2>&1 || true

printf 'freebsd-smoke: ok\n'
