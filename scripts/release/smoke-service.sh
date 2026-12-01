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
helper=/usr/lib/thewatcher/service-setup
server_conf=/etc/thewatcher/TheWatcherServer.conf
agent_conf=/etc/thewatcher-agent/TheWatcherAgent.conf

fail() {
    printf 'smoke-service: %s\n' "$*" >&2
    exit 1
}

[ -x "${helper}" ] || fail "${helper} is missing from the packages"

for user in thewatcher thewatcher-agent; do
    id "${user}" >/dev/null 2>&1 || fail "the service user ${user} was not created"
done

# Not every package manager passes the environment on to the install scripts.
# Running the helper again finishes the setup, which is also what the message
# printed for an agent without a server address tells an administrator to do.
if [ ! -f "${agent_conf}" ]; then
    printf 'smoke-service: the install did not see THEWATCHER_SERVER; finishing the agent setup with the helper\n'
    "${helper}" agent install
fi

# Owner and octal mode; GNU and busybox stat both take -c.
expect_owner_and_mode() {
    found="$(stat -c '%U %a' "$1")"
    [ "${found}" = "$2" ] || fail "$1 is '${found}', expected '$2'"
}
expect_owner_and_mode /etc/thewatcher "thewatcher 700"
expect_owner_and_mode "${server_conf}" "thewatcher 600"
expect_owner_and_mode /var/lib/thewatcher "thewatcher 750"
expect_owner_and_mode /etc/thewatcher-agent "thewatcher-agent 700"
expect_owner_and_mode "${agent_conf}" "thewatcher-agent 600"

grep -q '^API_HOST=127.0.0.1$' "${server_conf}" || fail "the server API is not limited to loopback"
grep -Eq '^ENROLLMENT_TOKEN=[0-9a-f]{48}$' "${server_conf}" || fail "the server config has no generated enrollment token"
grep -Eq '^SERVER_PUBLIC_KEY=.{40}$' "${server_conf}" || fail "the server config has no CURVE public key"
grep -Eq '^SERVER_SECRET_KEY=.{40}$' "${server_conf}" || fail "the server config has no CURVE secret key"
grep -q '^DB_PATH=/var/lib/thewatcher/thewatcher.db$' "${server_conf}" || fail "the database is not in /var/lib/thewatcher"
grep -q "^THEWATCHER_SERVER=${THEWATCHER_SERVER}\$" "${agent_conf}" || fail "the agent config has no server address"
grep -q "^ENROLLMENT_TOKEN=${ENROLLMENT_TOKEN}\$" "${agent_conf}" || fail "the agent config has no enrollment token"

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

# Run a binary as its service user for a few seconds and keep what it printed.
# timeout exits 124 when it had to stop the command, which is the normal end here.
run_as() {
    service_user=$1
    seconds=$2
    output=$3
    shift 3
    if command -v runuser >/dev/null 2>&1; then
        timeout "${seconds}" runuser -u "${service_user}" -- "$@" >"${output}" 2>&1 || true
    else
        # busybox (Alpine): no runuser; su -s overrides the nologin shell.
        timeout "${seconds}" su -s /bin/sh "${service_user}" -c "exec $*" >"${output}" 2>&1 || true
    fi
}

run_as thewatcher 8 /tmp/smoke-server.out /usr/bin/TheWatcherServer --config "${server_conf}"
if ! grep -q 'Running' /tmp/smoke-server.out; then
    cat /tmp/smoke-server.out >&2
    fail "the server did not start as thewatcher with the generated config"
fi
run_as thewatcher-agent 5 /tmp/smoke-agent.out /usr/bin/TheWatcherAgent --config "${agent_conf}"
if ! grep -q 'Running' /tmp/smoke-agent.out; then
    cat /tmp/smoke-agent.out >&2
    fail "the agent did not start as thewatcher-agent with its config"
fi

# An upgrade must leave the config alone: it holds the CURVE secret key, and a
# new one would force every agent to enroll again.
before="$(cksum <"${server_conf}")"
"${helper}" server upgrade
[ "$(cksum <"${server_conf}")" = "${before}" ] || fail "an upgrade changed the server config"

printf 'smoke-service: ok\n'
