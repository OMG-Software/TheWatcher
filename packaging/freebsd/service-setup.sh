#!/bin/sh
# Set the installed TheWatcher component up as an rc.d service on FreeBSD.
#
# Installed by each package as /usr/local/libexec/thewatcher/service-setup-<component>
# (a copy per package: the two are installed side by side, and pkg refuses a file
# that two packages own) and called by the pkg scripts of the server and agent
# packages (see scripts/release/release_tool.py):
#
#   service-setup-<component> server|agent setup   post-install: user,
#                                      directories, config, rc.conf, start
#   service-setup-<component> server|agent stop    stop the service, by hand
#
# The package's own post-deinstall script stops the service when the package is
# removed: the files, this helper among them, are gone by then, so it signals the
# supervisor in the pid file instead (see release_tool.py). Nothing stops the
# service during an upgrade. pkg-script(5): an upgrade runs the new pre-install, the
# old pre-deinstall, replaces the files and runs the new post-install, never the old
# post-deinstall; and a service stopped before post-install cannot be started again
# from it (see below).
#
# pkg runs its old and new scripts in an order that differs between versions. So
# `setup` decides from state and not from which script called it:
#
#   * The service user is created if it is missing, the directories and config if
#     they are missing; nothing that exists is changed.
#   * thewatcher_<component>_enable in rc.conf is the administrator's choice. It
#     is set to YES only when it has never been set (a first install, or an
#     upgrade from a package that never set the service up). YES or NO that is
#     already there is kept, so a service the administrator disabled stays down.
#   * When it is YES the service is started, or restarted if it is running so it
#     picks up the new binary. The package scripts set THEWATCHER_NO_START=1
#     (see below), so only a run by hand does this.
#   `stop` leaves rc.conf, the config and the user in place, so installing the
#   package again and starting the service brings it back.
#
# pkg runs a package script as the reaper of every process the script leaves behind
# and kills them all when the script returns, whatever daemon(8) or nohup did. A
# service started from post-install is therefore dead before the install ends. The
# package scripts set THEWATCHER_NO_START=1, which makes `setup` enable the service
# and say how to start it, and leave a running service alone; the administrator (or
# the smoke test) starts it with `service <name> start` once pkg has finished. An
# upgrade therefore leaves a running service running, on the binary it was started
# from, and says how to restart it onto the new one (pkg does that itself when
# HANDLE_RC_SCRIPTS is YES; the default is NO).
#
# The agent needs the address of the server, which only the administrator knows:
#   THEWATCHER_SERVER=<host>   host name or IP address of the TheWatcher server
#   ENROLLMENT_TOKEN=<token>   the server's ENROLLMENT_TOKEN, if it sets one
# are read from the environment, or an existing config is used. Without either,
# the agent is enabled but not started, and the message printed says how to
# finish. pkg may not pass the environment to its scripts, so run
#   THEWATCHER_SERVER=YOUR_SERVER /usr/local/libexec/thewatcher/service-setup-agent agent setup
# after the install, or write the config first.
#
# Failing to create the user, directories or config is fatal. Failing to start the
# service only warns, so a jail or an image build can still install the package.
#
# Plain POSIX sh. THEWATCHER_ROOT prefixes every absolute path so the tests can
# run it against a scratch directory.

set -eu

usage() {
    echo "usage: $0 server|agent setup|stop" >&2
    exit 2
}

[ $# -eq 2 ] || usage
component=$1
action=$2

case "${component}" in
    server)
        service=thewatcher_server
        user=thewatcher
        binary_name=TheWatcherServer
        config_dir=/usr/local/etc/thewatcher
        config_name=TheWatcherServer.conf
        data_dir=/var/db/thewatcher
        comment="TheWatcher server"
        ;;
    agent)
        service=thewatcher_agent
        user=thewatcher-agent
        binary_name=TheWatcherAgent
        config_dir=/usr/local/etc/thewatcher-agent
        config_name=TheWatcherAgent.conf
        data_dir=
        comment="TheWatcher agent"
        ;;
    *) usage ;;
esac
case "${action}" in
    setup | stop) ;;
    *) usage ;;
esac

# The copy of this helper that this component's package installs.
helper_path="/usr/local/libexec/thewatcher/service-setup-${component}"
root="${THEWATCHER_ROOT:-}"
binary="${root}/usr/local/bin/${binary_name}"
conf_dir="${root}${config_dir}"
conf="${conf_dir}/${config_name}"
rcvar="${service}_enable"

say() { echo "${service}: $*"; }
warn() { echo "${service}: warning: $*" >&2; }
die() {
    echo "${service}: $*" >&2
    exit 1
}

service_running() {
    service "${service}" onestatus >/dev/null 2>&1
}

# The administrator's rc.conf value, empty when the variable is unset or empty. The
# lookup is scoped to the service so that rc.conf.d/<service> counts, as it does for
# rc.d itself. sysrc fails (and complains) for an unknown variable.
rc_value() {
    sysrc -s "${service}" -n "${rcvar}" 2>/dev/null || true
}

# True when the variable has any value, an empty one included: an administrator who
# wrote ${rcvar}="" made a choice that is not the same as never having set it.
rc_defined() {
    sysrc -s "${service}" -n "${rcvar}" >/dev/null 2>&1
}

rc_enabled() {
    case "$(rc_value)" in
        [Yy][Ee][Ss] | [Tt][Rr][Uu][Ee] | [Oo][Nn] | 1) return 0 ;;
        *) return 1 ;;
    esac
}

ensure_user() {
    if id "${user}" >/dev/null 2>&1; then
        return 0
    fi
    say "creating the system user ${user}"
    # A group that already exists is fine; a real failure shows up in useradd.
    pw groupadd -n "${user}" >/dev/null 2>&1 || true
    pw useradd -n "${user}" -g "${user}" -c "${comment}" -d /nonexistent -s /usr/sbin/nologin ||
        die "could not create the user ${user}"
}

# Creates the config with the binary's own --init-config, which writes the CURVE
# key pair and the secure defaults and never overwrites an existing file. The
# server always gets one. The agent needs the server's address, so without
# THEWATCHER_SERVER (and without a config already in place) it gets none.
create_config() {
    if [ "${component}" = server ]; then
        # The real path, not the THEWATCHER_ROOT-prefixed one: it is written into the config.
        "${binary}" --init-config --config "${conf}" --db-path "${data_dir}/thewatcher.db" ||
            die "could not create ${config_dir}/${config_name}"
        return 0
    fi
    if [ -z "${THEWATCHER_SERVER:-}" ]; then
        return 0
    fi
    if [ -n "${ENROLLMENT_TOKEN:-}" ]; then
        "${binary}" --init-config --config "${conf}" --server-host "${THEWATCHER_SERVER}" \
            --enrollment-token "${ENROLLMENT_TOKEN}" || die "could not create ${config_dir}/${config_name}"
    else
        "${binary}" --init-config --config "${conf}" --server-host "${THEWATCHER_SERVER}" ||
            die "could not create ${config_dir}/${config_name}"
    fi
}

# The server accepts a config directory owned by root or by the user it runs as,
# so while --init-config runs as root the directory is root's; it is handed over
# afterwards.
prepare_files() {
    mkdir -p "${conf_dir}"
    if [ -n "${data_dir}" ]; then
        mkdir -p "${root}${data_dir}"
        chmod 0750 "${root}${data_dir}"
    fi
    # The service user owns this directory from an earlier run, so it could swap the
    # config for a symbolic link between the check and the chmod below, and root would
    # then change the mode of whatever the link names. Taking the directory back first
    # makes the check hold. Its mode is set only after that: set first, the owner could
    # still make it writable (0777) in the gap, and the new owner would keep that mode.
    chown root:wheel "${conf_dir}"
    chmod 0700 "${conf_dir}"
    if [ -L "${conf}" ]; then
        warn "${config_dir}/${config_name} is a symbolic link; its mode was not changed. Replace it with a regular file"
    else
        if [ ! -e "${conf}" ]; then
            create_config
        fi
        if [ -e "${conf}" ]; then
            chmod 0600 "${conf}"
        fi
    fi
    chown -R "${user}:${user}" "${conf_dir}"
    if [ -n "${data_dir}" ]; then
        chown -R "${user}:${user}" "${root}${data_dir}"
    fi
}

# $1 is how far the service got: "enabled, but not started" unless something else is said.
tell_agent_how_to_finish() {
    say "${1:-enabled, but not started}: no server address is set."
    echo "  To finish, run this with your server's address (and its enrollment token, if it has one):"
    echo "    THEWATCHER_SERVER=YOUR_SERVER ENROLLMENT_TOKEN=YOUR_TOKEN ${helper_path} ${component} setup"
    echo "  or create ${config_dir}/${config_name} with a line THEWATCHER_SERVER=YOUR_SERVER (and a line"
    echo "  ENROLLMENT_TOKEN=YOUR_TOKEN if the server has an enrollment token) and run:"
    echo "    service ${service} onestart"
}

do_setup() {
    ensure_user
    prepare_files

    enable_failed=
    if ! rc_defined; then
        if sysrc "${rcvar}=YES" >/dev/null; then
            say "enabled in rc.conf (${rcvar}=YES)"
        else
            enable_failed=1
            warn "could not set ${rcvar}=YES in rc.conf; enable it with: sysrc ${rcvar}=YES"
        fi
    fi

    if [ -n "${enable_failed}" ]; then
        # A read-only rc.conf (an image build, a restricted jail): nothing was recorded. It is
        # neither enabled nor something an administrator chose to disable, and a service that
        # is not enabled is not started. An agent still has to be told how to finish.
        if [ ! -e "${conf}" ]; then
            tell_agent_how_to_finish "not started"
        fi
    elif ! rc_enabled; then
        say "disabled in rc.conf (${rcvar}); start it with: service ${service} onestart"
    elif [ ! -e "${conf}" ]; then
        tell_agent_how_to_finish
    elif [ -n "${THEWATCHER_NO_START:-}" ]; then
        # Under pkg: a service started here would be killed when the script returns.
        if service_running; then
            say "running; restart it onto the new version with: service ${service} restart"
        else
            say "enabled, not started (pkg ends processes a package script leaves running); start it with: service ${service} start"
        fi
    elif service_running; then
        service "${service}" restart || warn "could not restart ${service}"
    else
        service "${service}" start || warn "could not start ${service}; see: service ${service} start"
    fi
}

do_stop() {
    if service_running; then
        service "${service}" onestop >/dev/null 2>&1 || warn "could not stop ${service}"
    fi
    # rc.conf, the config and the user stay: they hold the CURVE keys and the database.
}

case "${action}" in
    setup) do_setup ;;
    stop) do_stop ;;
esac
exit 0
