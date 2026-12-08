#!/bin/sh
# Prove the FreeBSD agent package sets its service up on a real FreeBSD host.
#
# Called by .github/workflows/release.yml inside the FreeBSD VM, as root, after
# freebsd-package.sh has written the package to release-out/. FreeBSD releases
# the agent only (there is no server package; docs/adr/0010). The VM has an
# init system, so unlike the Linux smoke test (smoke-install.sh, run in a
# container) this checks that the services are really running.
#
# Covers: install (user, config, rc.conf, running service), the agent finishing
# its setup, removal (stopped, config and user kept) and reinstall (running
# again, config unchanged). The agent connects to a server that is not here, so
# running means the service is up, not that it is enrolled anywhere.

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
        printf '%s: ' thewatcher_agent
        service thewatcher_agent onestatus 2>&1
        ls -l /var/run/thewatcher_agent.pid 2>&1
        ls -ld /usr/local/etc/thewatcher-agent 2>&1
        ls -l /usr/local/etc/thewatcher-agent 2>&1
        printf -- '--- tail of %s ---\n' "${agent_log}"
        tail -n 40 "${agent_log}" 2>&1
        printf -- '--- /var/log/messages (TheWatcher and daemon) ---\n'
        grep -iE 'thewatcher|daemon' /var/log/messages 2>&1 | tail -n 20
        # Run the agent in the foreground as the service user: a startup error
        # (config, permissions) is printed on the console.
        printf -- '--- the agent run in the foreground for 5 seconds ---\n'
        timeout 5 su -m thewatcher-agent -c "/usr/local/bin/TheWatcherAgent --config ${agent_conf}" 2>&1 | head -n 40
    ) || true
}

agent_conf=/usr/local/etc/thewatcher-agent/TheWatcherAgent.conf
agent_log=/usr/local/etc/thewatcher-agent/TheWatcherAgent.log
agent_helper=/usr/local/libexec/thewatcher/service-setup-agent

# The agent needs a server address, which an installer cannot know. pkg may not
# pass the environment on to its scripts; the helper is run again below if so.
# Nothing listens there: the smoke test checks the service, not the connection.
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

pkg add release-out/thewatcher-agent-*.pkg

# ── Installed ─────────────────────────────────────────────────────────────────
id thewatcher-agent >/dev/null 2>&1 || fail "the service user thewatcher-agent was not created"

if [ ! -f "${agent_conf}" ]; then
    printf 'freebsd-smoke: the install did not see THEWATCHER_SERVER; finishing the agent setup with the helper\n'
    "${agent_helper}" agent setup
fi

# Owner and octal mode.
expect_owner_and_mode() {
    found="$(stat -f '%Su %Lp' "$1")"
    [ "${found}" = "$2" ] || fail "$1 is '${found}', expected '$2'"
}
expect_owner_and_mode /usr/local/etc/thewatcher-agent "thewatcher-agent 700"
expect_owner_and_mode "${agent_conf}" "thewatcher-agent 600"

grep -q '^THEWATCHER_SERVER=localhost$' "${agent_conf}" || fail "the agent config has no server address"

[ "$(sysrc -n thewatcher_agent_enable)" = YES ] || fail "thewatcher_agent_enable is not YES in rc.conf"

# ── Running ───────────────────────────────────────────────────────────────────
ensure_started thewatcher_agent
wait_for running thewatcher_agent || fail "the agent service is not running"

# An upgrade must leave the config alone: it holds the agent's CURVE secret key.
before="$(cksum <"${agent_conf}")"
"${agent_helper}" agent setup
[ "$(cksum <"${agent_conf}")" = "${before}" ] || fail "running the setup again changed the agent config"
wait_for running thewatcher_agent || fail "the agent service is not running after the setup was run again"

# ── Installed over itself ─────────────────────────────────────────────────────
# pkg runs the old package's pre-deinstall during an upgrade, so a package that stopped the
# service there left every upgraded service down: post-install cannot start it again, because
# pkg ends what a script leaves running. `pkg add -f` takes the same path for a package that
# is installed already.
pkg add -f release-out/thewatcher-agent-*.pkg
wait_for running thewatcher_agent || fail "the agent service is not still running after the package was installed over itself"
[ "$(cksum <"${agent_conf}")" = "${before}" ] || fail "installing over the package changed the agent config"

# ── Removed ───────────────────────────────────────────────────────────────────
pkg delete -y thewatcher-agent
if pgrep -f 'TheWatcherAgent' >/dev/null 2>&1; then
    fail "a TheWatcher process is still running after the package was removed"
fi
[ -f "${agent_conf}" ] || fail "removing the package deleted the agent config"
id thewatcher-agent >/dev/null 2>&1 || fail "removing the package deleted the service user"

# ── Installed again ───────────────────────────────────────────────────────────
# The config, the key pair and the rc.conf choice were kept, so the service comes
# back with the same identity.
pkg add release-out/thewatcher-agent-*.pkg
[ "$(cksum <"${agent_conf}")" = "${before}" ] || fail "reinstalling changed the agent config"
ensure_started thewatcher_agent
wait_for running thewatcher_agent || fail "the agent service did not start after reinstalling"

# Leave nothing running. A service that is still up can hold the session's output open, and the
# job then waits for it until the job times out (the first complete run did, for 75 minutes,
# after everything above had passed).
service thewatcher_agent onestop >/dev/null 2>&1 || true

printf 'freebsd-smoke: ok\n'
