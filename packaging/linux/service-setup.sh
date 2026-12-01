#!/bin/sh
# Set the installed TheWatcher component up as a service.
#
# Installed by each package as /usr/lib/thewatcher/service-setup-<component> (a
# copy per package: the two are installed side by side, and dpkg, pacman and apk
# refuse a file that two packages own) and called by the maintainer scripts of
# every Linux package (see scripts/release/release_tool.py):
#
#   service-setup-<component> server|agent install|upgrade|remove
#
#   install   First install: create the service user and directories, create the
#             config, enable the service, start it, and (server) open the agent
#             ports in an active firewall.
#   upgrade   A newer package over an older one: restart the service only if it
#             is running. Never enables a service the administrator disabled,
#             never re-adds a firewall rule they removed, never touches the
#             config. An upgrade is run as an install when there is no service
#             user (the package never set the service up) or when an install
#             began and did not finish (see "The install marker" below): the
#             package manager retries a failed install as an upgrade.
#   remove    Stop and disable the service. Config, data and the user are kept.
#
# The agent needs the address of the server, which only the administrator knows:
#   THEWATCHER_SERVER=<host>   host name or IP address of the TheWatcher server
#   ENROLLMENT_TOKEN=<token>   the server's ENROLLMENT_TOKEN, if it sets one
# are read from the environment, or an existing config is used. Without either,
# the agent service is enabled but not started, and the message printed says how
# to finish. Running `install` again with the variables set completes the setup.
#
# Every step is idempotent: package managers run these scripts on every upgrade.
# Failing to create the user, directories or config is fatal (the package is
# half installed otherwise). Failing to enable or start the service, or to open
# the firewall, only prints a warning, so a host without a working init system
# can still install the package.
#
# Plain POSIX sh: Alpine runs it with busybox. THEWATCHER_ROOT prefixes every
# absolute path so the tests can run it against a scratch directory.

set -eu

DATA_PORT=5555
ENROLLMENT_PORT=5556

usage() {
    echo "usage: $0 server|agent install|upgrade|remove" >&2
    exit 2
}

[ $# -eq 2 ] || usage
component=$1
action=$2

case "${component}" in
    server)
        service=thewatcher-server
        user=thewatcher
        binary_name=TheWatcherServer
        config_dir=/etc/thewatcher
        config_name=TheWatcherServer.conf
        data_dir=/var/lib/thewatcher
        ;;
    agent)
        service=thewatcher-agent
        user=thewatcher-agent
        binary_name=TheWatcherAgent
        config_dir=/etc/thewatcher-agent
        config_name=TheWatcherAgent.conf
        data_dir=
        ;;
    *) usage ;;
esac
case "${action}" in
    install | upgrade | remove) ;;
    *) usage ;;
esac

# The copy of this helper that this component's package installs.
helper_path="/usr/lib/thewatcher/service-setup-${component}"
root="${THEWATCHER_ROOT:-}"
binary="${root}/usr/bin/${binary_name}"
conf_dir="${root}${config_dir}"
conf="${conf_dir}/${config_name}"
# The install marker: a file that exists only while an install is in progress. It is
# written before the first thing an install does and removed after the last step that
# can stop it, so its presence means the last install did not finish. It is what tells
# an interrupted install (finish it) from a completed one that left no config (an agent
# installed without a server address) and from a setup made by hand (leave it alone):
# the user and the config alone cannot, because an install can stop with both in place,
# for example when handing the directories to the service user fails.
#
# It is kept in a directory only root can write, never in the config or data directory:
# those are handed to the service user, which could plant a symlink named like the marker,
# and the next upgrade (running as root) would then truncate whatever the link names.
state_dir="${root}/var/lib/thewatcher-setup"
marker="${state_dir}/${component}.incomplete"

say() { echo "${service}: $*"; }
warn() { echo "${service}: warning: $*" >&2; }
die() {
    echo "${service}: $*" >&2
    exit 1
}

# The package ships one service definition, chosen by its format: a systemd unit
# (deb, rpm, Arch) or an OpenRC script (Alpine). That, not which tools happen to
# be installed, decides how the service is managed.
if [ -f "${root}/usr/lib/systemd/system/${service}.service" ]; then
    flavour=systemd
elif [ -f "${root}/etc/init.d/${service}" ]; then
    flavour=openrc
else
    flavour=none
fi

# True when the init system is running, so a service can be started now. It is
# not in a container, a chroot or an image build, where units can still be
# enabled for the next boot.
init_running() {
    case "${flavour}" in
        systemd) [ -d "${root}/run/systemd/system" ] ;;
        openrc) [ -d "${root}/run/openrc" ] ;;
        *) return 1 ;;
    esac
}

service_active() {
    case "${flavour}" in
        systemd) systemctl is-active --quiet "${service}" ;;
        openrc) rc-service "${service}" status >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

service_enable() {
    case "${flavour}" in
        systemd) systemctl enable "${service}" >/dev/null 2>&1 ;;
        openrc) rc-update add "${service}" default >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

# dpkg sets DPKG_MAINTSCRIPT_NAME for a maintainer script. There, starting or restarting
# goes through deb-systemd-invoke, which honours policy-rc.d (a container or an image build
# denies services starting at install time). An administrator running the helper by hand,
# and every other distribution, calls systemctl directly.
systemctl_invoke() {
    if [ -n "${DPKG_MAINTSCRIPT_NAME:-}" ] && command -v deb-systemd-invoke >/dev/null 2>&1; then
        deb-systemd-invoke "$1" "${service}"
    else
        systemctl "$1" "${service}"
    fi
}

service_start() {
    case "${flavour}" in
        systemd) systemctl_invoke start ;;
        openrc) rc-service "${service}" start ;;
        *) return 1 ;;
    esac
}

service_restart() {
    case "${flavour}" in
        systemd) systemctl_invoke restart ;;
        openrc) rc-service "${service}" restart ;;
        *) return 1 ;;
    esac
}

# The command that starts the service by hand, for the messages below.
start_hint() {
    case "${flavour}" in
        openrc) echo "rc-service ${service} start" ;;
        *) echo "systemctl start ${service}" ;;
    esac
}

reload_units() {
    if [ "${flavour}" = systemd ] && init_running; then
        systemctl daemon-reload || warn "systemctl daemon-reload failed"
    fi
}

service_user_exists() {
    id "${user}" >/dev/null 2>&1
}

# True when the service's group exists. An earlier run that stopped between making the
# group and the user leaves the group behind, and neither addgroup nor useradd
# --user-group accepts one that exists, so a retry would fail at the same step for good.
group_exists() {
    getent group "${user}" >/dev/null 2>&1
}

# Creates the system user the service runs as: no login, no home directory.
ensure_user() {
    if service_user_exists; then
        return 0
    fi
    shell=$(command -v nologin 2>/dev/null || echo /bin/false)
    say "creating the system user ${user}"
    if [ "${flavour}" = openrc ]; then
        if ! group_exists; then
            addgroup -S "${user}" || die "could not create the group ${user}"
        fi
        adduser -S -D -H -h /nonexistent -s "${shell}" -G "${user}" "${user}" ||
            die "could not create the user ${user}"
    elif group_exists; then
        useradd --system --gid "${user}" --no-create-home --home-dir /nonexistent --shell "${shell}" "${user}" ||
            die "could not create the user ${user}"
    else
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "${shell}" "${user}" ||
            die "could not create the user ${user}"
    fi
}

# Creates the config with the binary's own --init-config, which writes the
# CURVE key pair and the secure defaults and never overwrites an existing file.
# The server always gets one. The agent needs the server's address, so without
# THEWATCHER_SERVER (and without a config already in place) it gets none.
create_config() {
    if [ "${component}" = server ]; then
        # The database goes in the data directory, not beside the config: the
        # config directory is for config and keys. The real path, not the
        # THEWATCHER_ROOT-prefixed one, because it is written into the config.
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

# Directories and config, owned by the service user. The server accepts a config
# directory owned by root or by the user it runs as, so while --init-config
# runs as root the directory is root's; it is handed over afterwards.
prepare_files() {
    mkdir -p "${conf_dir}"
    if [ -n "${data_dir}" ]; then
        mkdir -p "${root}${data_dir}"
        chmod 0750 "${root}${data_dir}"
    fi
    # The service user owns this directory from an earlier run, so it could swap the config
    # for a symbolic link between the check and the chmod below, and root would then change
    # the mode of whatever the link names. Take the directory back first, and only then set
    # its mode: the other way round, the owner could still make it writable (0777) in the
    # gap, and ownership would keep that mode.
    chown root:root "${conf_dir}"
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

ufw_active() {
    command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'
}

firewalld_running() {
    command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1
}

# What an install added to the firewall, one line per entry ("ufw 5555/tcp" or
# "firewalld public 5555/tcp"), in the root-only state directory. Removal deletes exactly
# these: a rule that was already there, or one the administrator added since, is not ours.
fw_record="${state_dir}/${component}.firewall"

record_rule() {
    echo "$*" >>"${fw_record}"
}

# Set when a rule could not be added at install. The install marker then stays, so the
# package manager's next run (an upgrade) is treated as the unfinished install it is and
# tries again, as the Windows installer does with its pending firewall rule.
fw_incomplete=

# True when ufw already has an allow rule for the port, from any source.
ufw_has_rule() {
    ufw status 2>/dev/null | grep -Eq "^$1 +ALLOW"
}

# Opens the agent ports in a firewall that is running. Only on a first install:
# an administrator who closed or narrowed the rule keeps their choice on upgrade.
# The HTTP API port is never opened: the server config binds it to loopback.
# What is said matches what happened: a refused rule is not reported as allowed, and a
# port the firewall already allowed is left as it is and not recorded.
open_firewall() {
    mkdir -p "${state_dir}"
    if ufw_active; then
        ufw_failed=
        ufw_opened=
        for port in "${DATA_PORT}" "${ENROLLMENT_PORT}"; do
            if ufw_has_rule "${port}/tcp"; then
                say "ufw already has a rule for ${port}/tcp; left as it is"
            elif ufw allow "${port}/tcp" comment "TheWatcher agents" >/dev/null; then
                record_rule "ufw ${port}/tcp"
                ufw_opened="${ufw_opened} ${port}/tcp"
            else
                warn "could not allow ${port}/tcp in ufw"
                ufw_failed=1
                fw_incomplete=1
            fi
        done
        # Only what this run opened is called open from anywhere: a rule that was already there
        # may be narrowed, and saying otherwise would be false.
        if [ -z "${ufw_failed}" ] && [ -n "${ufw_opened}" ]; then
            say "ufw allows${ufw_opened} from anywhere; narrow them to your monitored network"
        fi
    fi
    if firewalld_running; then
        open_firewalld
    fi
}

# firewalld: the default zone at this moment, written to the running rules and to the
# permanent configuration separately. A reload would also throw away every runtime-only
# change the administrator made for other services, so none is run.
open_firewalld() {
    zone=$(firewall-cmd --get-default-zone 2>/dev/null) || zone=
    if [ -z "${zone}" ]; then
        warn "could not read the default zone of firewalld; ${DATA_PORT}/tcp and ${ENROLLMENT_PORT}/tcp were not opened"
        fw_incomplete=1
        return 0
    fi
    fw_failed=
    fw_opened=
    for port in "${DATA_PORT}" "${ENROLLMENT_PORT}"; do
        has_permanent=
        has_running=
        firewall-cmd --permanent --zone="${zone}" --query-port="${port}/tcp" >/dev/null 2>&1 && has_permanent=1
        firewall-cmd --zone="${zone}" --query-port="${port}/tcp" >/dev/null 2>&1 && has_running=1
        if [ -n "${has_permanent}" ] && [ -n "${has_running}" ]; then
            say "firewalld zone ${zone} already allows ${port}/tcp; left as it is"
            continue
        fi
        if [ -n "${has_permanent}" ]; then
            # The administrator's permanent rule exists but is not loaded: make the running
            # firewall match it. The rule is theirs, so it is not recorded and not removed later.
            if firewall-cmd --zone="${zone}" --add-port="${port}/tcp" >/dev/null; then
                say "firewalld zone ${zone} already allows ${port}/tcp in its permanent configuration; opened it in the running firewall too"
            else
                warn "could not open ${port}/tcp in the running firewalld zone ${zone}"
                fw_failed=1
            fi
            continue
        fi
        added_permanent=
        added_running=
        if firewall-cmd --permanent --zone="${zone}" --add-port="${port}/tcp" >/dev/null; then
            added_permanent=1
        else
            warn "could not add ${port}/tcp to the permanent configuration of firewalld zone ${zone}"
            fw_failed=1
        fi
        # A running rule that was already there is the administrator's: it is not added again
        # and, below, not recorded.
        if [ -z "${has_running}" ]; then
            if firewall-cmd --zone="${zone}" --add-port="${port}/tcp" >/dev/null; then
                added_running=1
            else
                warn "could not open ${port}/tcp in the running firewalld zone ${zone}"
                fw_failed=1
            fi
        fi
        # Each configuration is recorded on its own, so removal takes back only what this
        # install added: a permanent rule that failed, or a running rule that was there already,
        # may be the administrator's by the time the package is removed.
        if [ -n "${added_permanent}" ] && [ -n "${added_running}" ]; then
            record_rule "firewalld ${zone} ${port}/tcp"
        elif [ -n "${added_permanent}" ]; then
            record_rule "firewalld-permanent ${zone} ${port}/tcp"
        elif [ -n "${added_running}" ]; then
            record_rule "firewalld-runtime ${zone} ${port}/tcp"
        fi
        if [ -n "${added_permanent}" ] || [ -n "${added_running}" ]; then
            fw_opened="${fw_opened} ${port}/tcp"
        fi
    done
    if [ -n "${fw_failed}" ]; then
        fw_incomplete=1
    elif [ -n "${fw_opened}" ]; then
        say "firewalld zone ${zone} allows${fw_opened} from anywhere; narrow them to your monitored network"
    fi
}

# Takes one port out of one firewalld configuration, "running" or "permanent". Returns 0 when
# the port is gone afterwards, 1 when it is still open and 2 when that cannot be told (firewalld
# stopped answering). A failed removal is harmless only if a query then says the port is absent;
# a failed query is not that answer.
fw_remove_port() {
    scope=$1
    zone_name=$2
    port_spec=$3
    permanent_flag=
    if [ "${scope}" = permanent ]; then
        permanent_flag=--permanent
    fi
    if firewall-cmd ${permanent_flag} --zone="${zone_name}" --remove-port="${port_spec}" >/dev/null 2>&1; then
        return 0
    fi
    query_status=0
    firewall-cmd ${permanent_flag} --zone="${zone_name}" --query-port="${port_spec}" >/dev/null 2>&1 || query_status=$?
    case "${query_status}" in
        0) return 1 ;;
        1) return 0 ;;
        *) return 2 ;;
    esac
}

# Takes back what open_firewall recorded, so removing the server leaves no inbound rule for
# software that is gone (the Windows uninstaller does the same with its own rule). A rule
# that was already there before the install, one the administrator narrowed or replaced,
# and one that is already gone are not touched or reported.
close_firewall() {
    if [ ! -f "${fw_record}" ]; then
        return 0
    fi
    # What could not be taken back is written to a new record, so a later removal still knows it
    # is ours, and what was taken back is not claimed any more: a rule an administrator adds
    # afterwards must not be deleted because an old record still names it.
    fw_remaining="${fw_record}.remaining"
    : >"${fw_remaining}"
    while read -r kind first second; do
        case "${kind}" in
            ufw)
                if ! ufw_active; then
                    warn "ufw is not running; remove the rule for ${first} by hand: ufw delete allow ${first}"
                    echo "ufw ${first}" >>"${fw_remaining}"
                # --force: without it ufw asks for a confirmation that no package script can answer.
                elif ! ufw --force delete allow "${first}" >/dev/null 2>&1; then
                    warn "could not remove the ufw rule for ${first}"
                    echo "ufw ${first}" >>"${fw_remaining}"
                else
                    say "removed the ufw rule for ${first}"
                fi
                ;;
            firewalld | firewalld-permanent | firewalld-runtime)
                if ! firewalld_running; then
                    warn "firewalld is not running; remove ${second} from zone ${first} by hand: firewall-cmd --permanent --zone=${first} --remove-port=${second}"
                    echo "${kind} ${first} ${second}" >>"${fw_remaining}"
                    continue
                fi
                # The zone recorded at install, not today's default zone. A removal that fails
                # because the port is already gone is not a failure; one that fails while the
                # port is still there, or whose result cannot be told, is said and kept.
                left_running=
                left_permanent=
                # The kind says which configuration this install added the port to: "firewalld-
                # permanent" was already open in the running firewall, "firewalld-runtime" had no
                # permanent rule added. Only what was added is taken back.
                if [ "${kind}" != firewalld-permanent ]; then
                    status=0
                    fw_remove_port running "${first}" "${second}" || status=$?
                    case "${status}" in
                        0) ;;
                        1)
                            warn "could not close ${second} in the running firewalld zone ${first}: firewall-cmd --zone=${first} --remove-port=${second}"
                            left_running=1
                            ;;
                        *)
                            warn "could not tell whether ${second} is still open in the running firewalld zone ${first}: firewall-cmd --zone=${first} --query-port=${second}"
                            left_running=1
                            ;;
                    esac
                fi
                if [ "${kind}" != firewalld-runtime ]; then
                    status=0
                    fw_remove_port permanent "${first}" "${second}" || status=$?
                    case "${status}" in
                        0) ;;
                        1)
                            warn "could not remove ${second} from the permanent configuration of firewalld zone ${first}: firewall-cmd --permanent --zone=${first} --remove-port=${second}"
                            left_permanent=1
                            ;;
                        *)
                            warn "could not tell whether ${second} is still in the permanent configuration of firewalld zone ${first}: firewall-cmd --permanent --zone=${first} --query-port=${second}"
                            left_permanent=1
                            ;;
                    esac
                fi
                if [ -n "${left_running}" ] && [ -n "${left_permanent}" ]; then
                    echo "firewalld ${first} ${second}" >>"${fw_remaining}"
                elif [ -n "${left_running}" ]; then
                    echo "firewalld-runtime ${first} ${second}" >>"${fw_remaining}"
                elif [ -n "${left_permanent}" ]; then
                    echo "firewalld-permanent ${first} ${second}" >>"${fw_remaining}"
                else
                    say "removed ${second} from firewalld zone ${first}"
                fi
                ;;
        esac
    done <"${fw_record}"
    if [ -s "${fw_remaining}" ]; then
        mv -f "${fw_remaining}" "${fw_record}"
    else
        rm -f "${fw_remaining}" "${fw_record}"
    fi
}

tell_agent_how_to_finish() {
    say "enabled, but not started: no server address is set."
    echo "  To finish, run this with your server's address (and its enrollment token, if it has one):"
    echo "    sudo THEWATCHER_SERVER=YOUR_SERVER ENROLLMENT_TOKEN=YOUR_TOKEN ${helper_path} agent install"
    echo "  or create ${config_dir}/${config_name} with a line THEWATCHER_SERVER=YOUR_SERVER (and a line"
    echo "  ENROLLMENT_TOKEN=YOUR_TOKEN if the server has an enrollment token) and run:"
    echo "    $(start_hint)"
}

begin_install() {
    # chmod because the caller's umask is not ours to trust: this directory must not be
    # writable by anyone but root.
    mkdir -p "${state_dir}"
    chmod 0755 "${state_dir}"
    : >"${marker}"
}

# Reached only when every step before it succeeded: a failure above exits the script
# (set -e, die) with the marker still in place. Enabling, starting and the firewall only
# warn, because a host without a working init system must still be able to install.
finish_install() {
    rm -f "${marker}"
}

install_steps() {
    ensure_user
    prepare_files
    reload_units

    if [ "${flavour}" = none ]; then
        warn "this package has no service definition; the config was created but nothing is enabled or started"
        return 0
    fi
    service_enable || warn "could not enable ${service}"
    if [ "${component}" = server ]; then
        open_firewall
    fi

    if [ ! -e "${conf}" ]; then
        tell_agent_how_to_finish
    elif init_running; then
        service_start || warn "could not start ${service}; see: $(start_hint)"
    else
        say "enabled; it starts at the next boot, or now with: $(start_hint)"
    fi
}

do_install() {
    begin_install
    install_steps
    if [ -n "${fw_incomplete}" ]; then
        # The marker stays: the next run of this package (an upgrade) finishes the install.
        warn "the firewall was not fully set up; the next upgrade of this package tries again"
    else
        finish_install
    fi
}

do_upgrade() {
    # Keep ownership and directory modes right for a service that predates this
    # package version, and create nothing that exists.
    prepare_files
    reload_units
    if service_active; then
        service_restart || warn "could not restart ${service} onto the new version; see: $(start_hint)"
    fi
}

do_remove() {
    case "${flavour}" in
        systemd) systemctl disable --now "${service}" >/dev/null 2>&1 || true ;;
        openrc)
            rc-service "${service}" stop >/dev/null 2>&1 || true
            rc-update del "${service}" default >/dev/null 2>&1 || true
            ;;
    esac
    # The agent ports were opened for the server only, so only its removal closes them.
    if [ "${component}" = server ]; then
        close_firewall
    fi
    # Config, data and the user stay: they hold the CURVE keys and the database. The
    # marker of an install that never finished does not: nothing else would remove it.
    rm -f "${marker}"
    rmdir "${state_dir}" 2>/dev/null || true
}

# An upgrade has nothing to keep when the package never set the service up (no
# service user) or an earlier install began and did not finish (the marker). Set it up
# as a new install. A user and a config with no marker were made by a finished install
# or by an administrator by hand, and that is left alone, including an agent that has
# no config because it was installed without a server address.
if [ "${action}" = upgrade ]; then
    if ! service_user_exists || [ -e "${marker}" ]; then
        say "the service has not been fully set up yet; setting it up"
        action=install
    fi
fi

case "${action}" in
    install) do_install ;;
    upgrade) do_upgrade ;;
    remove) do_remove ;;
esac
exit 0
