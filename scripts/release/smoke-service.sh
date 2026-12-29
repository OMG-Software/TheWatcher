#!/bin/sh
# Prove an installed Linux package set its service up.
#
# Called by .github/workflows/release.yml right after smoke-install.sh, in the
# same clean container of the package's distro:
#   docker run ... --env THEWATCHER_SERVER=localhost --env ENROLLMENT_TOKEN=smoke-token \
#     <image> sh -c 'sh /release/smoke-install.sh && sh /release/smoke-service.sh'
#
# Installing is meant to leave a configured, enabled service behind. A container
# has no running init system, so the install does not start the services; this
# checks what it left, then runs each binary as its service user to prove that
# the generated config and its permissions work.
#
# Environment (also given to the install, for the package managers that pass it
# on to the install scripts):
#   THEWATCHER_SERVER   the server address the agent package is set up with
#   ENROLLMENT_TOKEN    the enrollment token the agent package is set up with

set -eu

: "${THEWATCHER_SERVER:?THEWATCHER_SERVER is required}"
: "${ENROLLMENT_TOKEN:?ENROLLMENT_TOKEN is required}"
# One helper per package, so that both can be installed together.
server_helper=/usr/lib/thewatcher/service-setup-server
agent_helper=/usr/lib/thewatcher/service-setup-agent
server_conf=/etc/thewatcher/TheWatcherServer.conf
agent_conf=/etc/thewatcher-agent/TheWatcherAgent.conf

fail() {
    printf 'smoke-service: %s\n' "$*" >&2
    exit 1
}

for helper in "${server_helper}" "${agent_helper}"; do
    [ -x "${helper}" ] || fail "${helper} is missing from the packages"
done

for user in thewatcher thewatcher-agent; do
    id "${user}" >/dev/null 2>&1 || fail "the service user ${user} was not created"
done

# An install leaves a marker while it is in progress and removes it when it finishes.
# One left behind would make every later upgrade run as a first install. It lives in a
# directory only root can write, not in the config directory the service user owns.
for marker in /var/lib/thewatcher-setup/server.incomplete /var/lib/thewatcher-setup/agent.incomplete; do
    [ ! -e "${marker}" ] || fail "the install did not finish: ${marker} is still there"
done

# Not every package manager passes the environment on to the install scripts.
# Running the helper again finishes the setup, which is also what the message
# printed for an agent without a server address tells an administrator to do.
if ! "${agent_helper}" agent configured; then
    printf 'smoke-service: the install did not see THEWATCHER_SERVER; finishing the agent setup with the helper\n'
    "${agent_helper}" agent install
fi

# Owner and octal mode; GNU and busybox stat both take -c.
expect_owner_and_mode() {
    found="$(stat -c '%U %a' "$1")"
    [ "${found}" = "$2" ] || fail "$1 is '${found}', expected '$2'"
}
expect_owner_and_mode /etc/thewatcher "thewatcher 700"
expect_owner_and_mode "${server_conf}" "thewatcher 600"
# The built-in admin's first password (ADR-0016): a first install writes it beside the
# config, and the server reads it as its own user when it creates the database.
expect_owner_and_mode /etc/thewatcher/initial-admin-password.txt "thewatcher 600"
expect_owner_and_mode /var/lib/thewatcher "thewatcher 750"
expect_owner_and_mode /etc/thewatcher-agent "thewatcher-agent 700"
expect_owner_and_mode "${agent_conf}" "thewatcher-agent 600"
expect_owner_and_mode /var/log/thewatcher "thewatcher 750"
expect_owner_and_mode /var/log/thewatcher-agent "thewatcher-agent 750"

grep -q '^API_HOST=127.0.0.1$' "${server_conf}" || fail "the server API is not limited to loopback"
# Each tenant's enrollment token is in the database, not the config (ADR-0021).
if grep -q '^ENROLLMENT_TOKEN=' "${server_conf}"; then
    fail "the server config sets ENROLLMENT_TOKEN, which the database's per-tenant tokens replaced"
fi
grep -Eq '^SERVER_PUBLIC_KEY=.{40}$' "${server_conf}" || fail "the server config has no CURVE public key"
grep -Eq '^SERVER_SECRET_KEY=.{40}$' "${server_conf}" || fail "the server config has no CURVE secret key"
grep -q '^DB_PATH=/var/lib/thewatcher/thewatcher.db$' "${server_conf}" || fail "the database is not in /var/lib/thewatcher"
# -Fx: the whole line, compared literally. A host such as [2001:db8::1] or a token such as
# abc[123] is not a regular expression, and a dotted name must not match another value.
grep -Fqx "THEWATCHER_SERVER=${THEWATCHER_SERVER}" "${agent_conf}" || fail "the agent config has no server address"
grep -Fqx "ENROLLMENT_TOKEN=${ENROLLMENT_TOKEN}" "${agent_conf}" || fail "the agent config has no enrollment token"

# The package ships a systemd unit or an OpenRC script, depending on its format.
if [ -f /usr/lib/systemd/system/thewatcher-server.service ]; then
    # Without systemctl (most containers) there is nothing to enable, and the
    # helper warned about it. With it, enabling works without a running systemd.
    if command -v systemctl >/dev/null 2>&1; then
        for service in thewatcher-server thewatcher-agent; do
            systemctl is-enabled --quiet "${service}" ||
                [ -L "/etc/systemd/system/multi-user.target.wants/${service}.service" ] ||
                fail "${service} is not enabled"
        done
    fi
elif [ -f /etc/init.d/thewatcher-server ]; then
    for service in thewatcher-server thewatcher-agent; do
        [ -e "/etc/runlevels/default/${service}" ] || fail "${service} is not in the default OpenRC runlevel"
    done
else
    fail "the server package has no service definition"
fi

# Run a binary as its service user in the background, for at most `seconds`, and
# keep what it printed. timeout stops it then (exit 124), which is the normal end.
# The pid of the background job is left in $!.
start_as() {
    service_user=$1
    seconds=$2
    output=$3
    shift 3
    if command -v runuser >/dev/null 2>&1; then
        timeout "${seconds}" runuser -u "${service_user}" -- "$@" >"${output}" 2>&1 &
    elif command -v su >/dev/null 2>&1; then
        # busybox (Alpine): no runuser; su -s overrides the nologin shell.
        timeout "${seconds}" su -s /bin/sh "${service_user}" -c "exec $*" >"${output}" 2>&1 &
    elif command -v chroot >/dev/null 2>&1; then
        # A minimal Fedora or Rocky image has neither runuser nor su (the first CI run
        # failed on exactly that). GNU coreutils' chroot can switch user: chroot to / changes
        # nothing but the account the command runs as.
        timeout "${seconds}" chroot "--userspec=${service_user}:${service_user}" / "$@" >"${output}" 2>&1 &
    else
        fail "no way to run a command as ${service_user}: none of runuser, su or chroot is installed"
    fi
}

# True when something listens on a TCP port, given the port and the tables to look
# in (/proc/net/tcp and /proc/net/tcp6). Each line is one socket: the local address
# as HEXIP:HEXPORT and, after the remote address, the state, where 0A is LISTEN. It
# needs no extra tool: ss, nc and curl are missing from minimal images.
#
# The server is waited for this way, and not by watching its output for "Running",
# because the logger flushes only NOTICE and above at once (common/SingleLog.hpp):
# an INFO line stays in a buffer while stdout is a file, so the wait would fail on a
# healthy server. Its output is complete once it has exited, which is when it is read.
is_listening() {
    hex_port="$(printf '%04X' "$1")"
    shift
    for table in "$@"; do
        grep -Eq "^ *[0-9]+: [0-9A-F]+:${hex_port} [0-9A-F]+:[0-9A-F]+ 0A " "${table}" 2>/dev/null && return 0
    done
    return 1
}

# Waits up to `seconds` for a port to be listening.
wait_for_listen() {
    i=0
    while [ "${i}" -lt "$2" ]; do
        is_listening "$1" /proc/net/tcp /proc/net/tcp6 && return 0
        sleep 1
        i=$((i + 1))
    done
    return 1
}

# The server and the agent have to talk to each other for this to mean anything:
# an agent that was stopped while its enrollment was still being set up can print
# "Running" without ever having reached a server. So the server runs as thewatcher
# with the generated config, the agent runs as thewatcher-agent with its own, and
# what is checked is that the server received the agent's enrollment request (which
# it only logs after the enrollment token matches) and that the agent saw it pending.
# 50 seconds: up to 20 for the port to open, about 10 to prepare the agent, and the
# agent's own 20-second budget, so a slow start does not stop the server before the agent
# reaches it.
start_as thewatcher 50 /tmp/smoke-server.out /usr/bin/TheWatcherServer --config "${server_conf}" --log-dir /var/log/thewatcher
server_job=$!
if ! wait_for_listen 5556 20; then
    # Stop it first: its output is only complete once it has exited.
    kill "${server_job}" 2>/dev/null || true
    wait "${server_job}" || true
    cat /tmp/smoke-server.out >&2
    cat /var/log/thewatcher/TheWatcherServer.log >&2 2>/dev/null || true
    fail "the server did not listen on the enrollment port as thewatcher with the generated config"
fi

# The server made the global tenant's token with its database (ADR-0021). Read it
# the headless way, with the server's CLI as the service user, while the server runs,
# and give it to the agent. cat > keeps the file's owner and mode, which sed -i or mv
# would not.
start_as thewatcher 10 /tmp/smoke-token.out /usr/bin/TheWatcherServer --print-enrollment-token --config "${server_conf}"
if ! wait "$!"; then
    cat /tmp/smoke-token.out >&2
    fail "--print-enrollment-token could not read the global tenant's enrollment token"
fi
server_token="$(cat /tmp/smoke-token.out)"
printf '%s\n' "${server_token}" | grep -Eqx '[0-9a-f]{48}' ||
    fail "--print-enrollment-token printed something other than a token: ${server_token}"
agent_config_copy="$(mktemp)"
sed "s/^ENROLLMENT_TOKEN=.*/ENROLLMENT_TOKEN=${server_token}/" "${agent_conf}" >"${agent_config_copy}"
cat "${agent_config_copy}" >"${agent_conf}"
rm -f "${agent_config_copy}"

# 20 seconds, not 10: starting the agent and the enrollment exchange both fit in one
# window, and a slow runner must not kill it before it prints "Enrollment pending".
start_as thewatcher-agent 20 /tmp/smoke-agent.out /usr/bin/TheWatcherAgent --config "${agent_conf}" --log-dir /var/log/thewatcher-agent
agent_job=$!
wait "${agent_job}" || true
kill "${server_job}" 2>/dev/null || true
wait "${server_job}" || true

if ! grep -q 'Enrollment request agent_id=' /tmp/smoke-server.out; then
    cat /tmp/smoke-server.out /tmp/smoke-agent.out >&2
    fail "the server never received an enrollment request from the agent"
fi
if grep -Eq 'Enrollment rejected: (no|unknown) enrollment token' /tmp/smoke-server.out; then
    fail "the server rejected the agent's enrollment token"
fi
if ! grep -q 'Enrollment pending' /tmp/smoke-agent.out; then
    cat /tmp/smoke-agent.out >&2
    fail "the agent was not told its enrollment is pending approval"
fi

for log in /var/log/thewatcher/TheWatcherServer.log /var/log/thewatcher-agent/TheWatcherAgent.log; do
    [ -s "${log}" ] || fail "${log} was not written"
done

# An upgrade must leave the config alone: it holds the CURVE secret key, and a
# new one would force every agent to enroll again.
before="$(cksum <"${server_conf}")"
"${server_helper}" server upgrade
[ "$(cksum <"${server_conf}")" = "${before}" ] || fail "an upgrade changed the server config"

printf 'smoke-service: ok\n'
