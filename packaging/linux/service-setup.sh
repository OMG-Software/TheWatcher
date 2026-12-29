#!/bin/sh
# Set the installed TheWatcher component up as a service.
#
# Installed by each package as /usr/lib/thewatcher/service-setup-<component> (a
# copy per package: the two are installed side by side, and dpkg, pacman and apk
# refuse a file that two packages own) and called by the maintainer scripts of
# every Linux package (see scripts/release/release_tool.py):
#
#   service-setup-<component> server|agent install|upgrade|remove
#   service-setup-agent agent configured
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
#   remove    Stop and disable the service. Config, data, logs and the user are kept.
#   configured  Succeeds unless the agent's config still has a placeholder. The service
#             definitions ask this before they start the agent; it changes nothing.
#
# The agent needs the address of the server, which only the administrator knows:
#   THEWATCHER_SERVER=<host>   host name or IP address of the TheWatcher server
#   ENROLLMENT_TOKEN=<token>   the enrollment token of the tenant the agent joins
#                              (its admins see it on the dashboard's Agents page)
# are read from the environment, or an existing config is used. Without either,
# the agent gets a config with a placeholder for each (ADR-0025), its service is
# enabled but not started, and the message printed says how to finish: fill in the
# file, or run `install` again with the variables set.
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
    echo "usage: $0 server|agent install|upgrade|remove, or agent configured" >&2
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
        log_dir=/var/log/thewatcher
        ;;
    agent)
        service=thewatcher-agent
        user=thewatcher-agent
        binary_name=TheWatcherAgent
        config_dir=/etc/thewatcher-agent
        config_name=TheWatcherAgent.conf
        data_dir=
        log_dir=/var/log/thewatcher-agent
        ;;
    *) usage ;;
esac
case "${action}" in
    install | upgrade | remove) ;;
    configured) [ "${component}" = agent ] || usage ;;
    *) usage ;;
esac

# The copy of this helper that this component's package installs.
helper_path="/usr/lib/thewatcher/service-setup-${component}"
root="${THEWATCHER_ROOT:-}"
binary="${root}/usr/bin/${binary_name}"
conf_dir="${root}${config_dir}"
conf="${conf_dir}/${config_name}"
logs="${root}${log_dir}"
# The agent config with placeholders that the package ships (packaging/linux).
template="${root}/usr/share/thewatcher-agent/TheWatcherAgent.conf"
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
# There from before the service is stopped to move its logs until it runs again. Without
# it, an upgrade after one that was cut short would take the service for one the
# administrator stopped.
restart_marker="${state_dir}/${component}.restart"
# Set when the config directory could not be given back to the service user after the move.
config_left_root=
# The built-in admin's first password (ADR-0016). --init-config writes a new one beside a
# new server config, unless the database exists. When this run wrote one, it is shown last
# (see show_initial_password).
initial_password_name=initial-admin-password.txt
initial_password_file="${conf_dir}/${initial_password_name}"
new_initial_password=""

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

service_stop() {
    case "${flavour}" in
        systemd) systemctl_invoke stop ;;
        openrc) rc-service "${service}" stop ;;
        *) return 1 ;;
    esac
}

# Starts a service this script stopped. Not through deb-systemd-invoke, which does not
# start a disabled unit: the administrator had it running, and the policy let it stop.
service_resume() {
    case "${flavour}" in
        systemd) systemctl start "${service}" ;;
        *) service_start ;;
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
# THEWATCHER_SERVER (and without a config already in place) it gets the template,
# whose placeholders keep the service from starting until they are filled in.
create_config() {
    if [ "${component}" = server ]; then
        # A password file left from an earlier install is replaced only when --init-config
        # writes a new one, so compare before and after rather than trust that it exists.
        previous_password=$(read_initial_password)
        # The database goes in the data directory, not beside the config: the
        # config directory is for config and keys. The real path, not the
        # THEWATCHER_ROOT-prefixed one, because it is written into the config.
        "${binary}" --init-config --config "${conf}" --db-path "${data_dir}/thewatcher.db" ||
            die "could not create ${config_dir}/${config_name}"
        current_password=$(read_initial_password)
        if [ -n "${current_password}" ] && [ "${current_password}" != "${previous_password}" ]; then
            new_initial_password=${current_password}
        fi
        return 0
    fi
    if [ -z "${THEWATCHER_SERVER:-}" ]; then
        cp "${template}" "${conf}" || die "could not create ${config_dir}/${config_name}"
        return 0
    fi
    if [ -n "${ENROLLMENT_TOKEN:-}" ]; then
        "${binary}" --init-config --config "${conf}" --server-host "${THEWATCHER_SERVER}" \
            --enrollment-token "${ENROLLMENT_TOKEN}" || die "could not create ${config_dir}/${config_name}"
    else
        "${binary}" --init-config --config "${conf}" --server-host "${THEWATCHER_SERVER}" ||
            die "could not create ${config_dir}/${config_name}"
        # The server refuses every new agent without its tenant's token
        # (ADR-0021), so say why this one will never appear as pending.
        warn "no ENROLLMENT_TOKEN was given, so this agent cannot enroll. Add ENROLLMENT_TOKEN=YOUR_TOKEN," \
            "the enrollment token of the agent's tenant (its admins see it on the dashboard's Agents page)," \
            "to ${config_dir}/${config_name} and restart the agent"
    fi
}

# True while the agent's config still has a placeholder of the template.
config_unfilled() {
    [ "${component}" = agent ] && [ -r "${conf}" ] &&
        tr -d ' \t\r' <"${conf}" | grep -Eqx 'THEWATCHER_SERVER=YOUR_SERVER|ENROLLMENT_TOKEN=YOUR_TOKEN'
}

# Makes the config from THEWATCHER_SERVER in place of a template nobody finished.
# One that was edited is kept beside it. --init-config leaves an existing file alone,
# so the template steps aside first, and comes back when the values are refused.
replace_unfilled_config() {
    # A new file, so neither one kept earlier nor a link the service user made is in the way.
    unfilled=$(mktemp "${conf}.unfinished.XXXXXX") || die "could not set the unfinished config aside"
    mv -f "${conf}" "${unfilled}"
    # A subshell, because create_config ends the script when it fails.
    if ! (create_config); then
        mv -f "${unfilled}" "${conf}"
        exit 1
    fi
    # cksum, because cmp is missing from minimal systems. Without a sum it is kept.
    saved_sum=$(cksum <"${unfilled}") || saved_sum=
    template_sum=$(cksum <"${template}") || template_sum=
    if [ -n "${saved_sum}" ] && [ "${saved_sum}" = "${template_sum}" ]; then
        rm -f "${unfilled}"
    else
        say "kept the unfinished config as ${config_dir}/${unfilled##*/}"
    fi
}

# Makes a directory root's again. The service user owns it from an earlier run and could
# swap a file in it for a symbolic link while root works there. Its mode is set after the
# owner: the other way round, the owner could still make it writable (0777) in the gap.
take_back() {
    chown root:root "$1" && chmod "$2" "$1"
}

# The log directory, owned by the service user.
prepare_logs() {
    mkdir -p "${logs}"
    take_back "${logs}" 0750
    hand_over_logs
}

hand_over_logs() {
    # A file moved here keeps the SELinux label it had in /etc.
    if command -v restorecon >/dev/null 2>&1; then
        restorecon -R "${logs}" || true
    fi
    chown -R "${user}:${user}" "${logs}"
}

# True for a dangling link too.
name_taken() {
    [ -e "$1" ] || [ -L "$1" ]
}

# Runs a command with the path of each log that packages before 0.13.0 kept beside the
# config, until one fails. Only those with no counterpart in the log directory, because a
# log that is there is not replaced. The paths are never printed and read back: the service
# user chooses the names, and one with a line break would become the name of another file.
each_old_log() {
    for old_log in "${conf_dir}/${binary_name}.log" "${conf_dir}/${binary_name}.log".*; do
        new_log="${logs}/${old_log##*/}"
        if [ -f "${old_log}" ] && [ ! -L "${old_log}" ] && ! name_taken "${new_log}"; then
            "$@" "${old_log}" || return 1
        fi
    done
}

move_old_log() {
    mv "$1" "${logs}/" && return 0
    # An mv that was killed after its work was done: the log has moved.
    [ -e "$1" ] || return 0
    # Between filesystems a failed move can leave part of the copy. There was no such file
    # before the move.
    rm -f "${logs}/${1##*/}"
    # The service soon starts a new log with this name, and the next upgrade does not
    # replace that one. So this log gets a name of its own, which the service never uses.
    kept="$1"
    case "$1" in
        *.earlier | *.earlier.[0-9]*) ;;
        *)
            free="$1.earlier"
            number=1
            while name_taken "${free}" || name_taken "${logs}/${free##*/}"; do
                number=$((number + 1))
                free="$1.earlier.${number}"
            done
            if mv "$1" "${free}"; then
                kept="${free}"
            fi
            ;;
    esac
    warn "could not move $1 to ${log_dir}, so it stays as ${kept}; the next upgrade tries again"
}

# Moves the old logs to the log directory. A running service would go on writing to the
# old file, and those lines would be lost when /var/log is another filesystem, so it is
# stopped for the move; the caller starts it again (see stopped_for_move). Called when
# everything that can fail the setup is done, and only warns itself.
move_old_logs() {
    # "false" fails for the first log there is.
    if each_old_log false; then
        return 0
    fi
    if service_active; then
        if ! { mkdir -p "${state_dir}" && chmod 0755 "${state_dir}" && touch "${restart_marker}"; }; then
            warn "could not write ${restart_marker}, so the earlier logs of ${service} stay in ${config_dir}"
            return 0
        fi
        service_stop || true
        # policy-rc.d can refuse without an error.
        if service_active; then
            rm -f "${restart_marker}"
            warn "could not stop ${service}, so its earlier logs stay in ${config_dir}"
            return 0
        fi
    fi
    if take_back "${conf_dir}" 0700 && take_back "${logs}" 0750; then
        each_old_log move_old_log
    else
        warn "could not move the earlier logs from ${config_dir} to ${log_dir}"
    fi
    hand_over_logs || warn "could not give ${log_dir} to ${user}"
    if ! chown "${user}:${user}" "${conf_dir}"; then
        config_left_root=1
        warn "could not give ${config_dir} to ${user}, so ${service} cannot read its config"
    fi
}

# True when the service is down because this or an earlier run stopped it to move its logs.
stopped_for_move() {
    [ -e "${restart_marker}" ] && ! service_active
}

resume_service() {
    service_resume || true
    if service_active; then
        # A service that cannot read its config can look active for a moment and then end.
        [ -n "${config_left_root}" ] || rm -f "${restart_marker}"
    else
        warn "could not start ${service} again, the next upgrade retries it; see: $(start_hint)"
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
    # Or the service user could swap the config for a symbolic link between the check and the
    # chmod below, and root would then change the mode of whatever the link names.
    take_back "${conf_dir}" 0700
    if [ -L "${conf}" ]; then
        warn "${config_dir}/${config_name} is a symbolic link; its mode was not changed. Replace it with a regular file"
    else
        if [ ! -e "${conf}" ]; then
            create_config
        elif [ -n "${THEWATCHER_SERVER:-}" ] && config_unfilled; then
            replace_unfilled_config
        fi
        if [ -e "${conf}" ]; then
            chmod 0600 "${conf}"
        fi
    fi
    prepare_logs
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

# What could not be opened is remembered in a file of its own, one "<port> <scope> [<zone>]"
# line per piece of work (scope: ufw, both, permanent or running): the next upgrade retries exactly that, without
# enabling or starting a service the administrator has since stopped or disabled and without
# adding back a rule they removed for a port or a configuration that did work. The Windows
# installer keeps a pending firewall rule too. The install marker is for failures that stop
# the service setup itself.
fw_pending="${state_dir}/${component}.firewall-pending"
fw_ports=
fw_failed_lines=
fw_retry_lines=
# Set while the upgrade retries: a run that finds no firewall running must keep the list.
fw_retry=
NL='
'

# True when ufw already has an allow rule for the port, from any source.
ufw_has_rule() {
    # An outbound or routed rule ("ALLOW OUT", "ALLOW FWD") does not let an agent connect.
    ufw status 2>/dev/null | grep -E "^$1 +ALLOW" | grep -Evq "^$1 +ALLOW +(OUT|FWD)"
}

# The pending file has one "<port> <scope> [<zone> [<flag>]]" line per piece of firewall work
# that could not be done. The scope is "ufw" or, for firewalld, "both", "permanent" or "running";
# the zone is the firewalld zone the work was started in, once it is known; the flag
# "runtime-gone" says a permanent retry found the running rule this install added absent. That
# is kept here and not in the ownership record, which must stop naming a rule that is gone:
# an administrator may add the same rule later, and removal must not take it away.
pending_has() {
    printf '%s\n' "${fw_retry_lines}" | grep -Eq "^$1 $2( |\$)"
}

pending_has_flag() {
    printf '%s\n' "${fw_retry_lines}" | grep -Eq "^$1 [^ ]+ [^ ]+ $2\$"
}

# The firewalld zone an earlier attempt for the port used, empty when none was known.
pending_zone() {
    printf '%s\n' "${fw_retry_lines}" | awk -v port="$1" '$1 == port && $2 != "ufw" && $3 != "" { print $3; exit }'
}

# Whether a retry works on ufw for a port. A first run always does; a retry only when ufw is what
# failed: a ufw rule that was added, and that the administrator has since deleted, is not added
# back because firewalld failed.
ufw_wanted() {
    [ -z "${fw_retry_lines}" ] || pending_has "$1" ufw
}

# Which configuration of a pending port a retry works on in firewalld: "both", "permanent",
# "running", or "none" when firewalld is not what failed. A first run works on both. A port
# that failed in one configuration only is retried there only: the other configuration was
# done, and the administrator may have changed it since.
scope_wanted() {
    if [ -z "${fw_retry_lines}" ]; then
        echo both
    elif pending_has "$1" both || { pending_has "$1" permanent && pending_has "$1" running; }; then
        echo both
    elif pending_has "$1" permanent; then
        echo permanent
    elif pending_has "$1" running; then
        echo running
    else
        echo none
    fi
}

# Opens the agent ports in a firewall that is running. Only on a first install and for a retry
# of what failed: an administrator who closed or narrowed the rule keeps their choice on
# upgrade. The HTTP API port is never opened: the server config binds it to loopback.
# What is said matches what happened: a refused rule is not reported as allowed, and a
# port the firewall already allowed is left as it is and not recorded.
open_firewall() {
    mkdir -p "${state_dir}"
    # A retry reads what failed from the pending file.
    fw_retry_lines=
    if [ -n "${fw_retry}" ] && [ -f "${fw_pending}" ]; then
        fw_retry_lines=$(cat "${fw_pending}")
    fi
    fw_ports=
    for port in "${DATA_PORT}" "${ENROLLMENT_PORT}"; do
        if [ -z "${fw_retry_lines}" ] || printf '%s\n' "${fw_retry_lines}" | grep -q "^${port} "; then
            fw_ports="${fw_ports} ${port}"
        fi
    done
    if [ -z "${fw_ports}" ]; then
        fw_ports="${DATA_PORT} ${ENROLLMENT_PORT}"
    fi
    fw_failed_lines=
    ufw_ran=
    fwd_ran=
    if ufw_active; then
        ufw_ran=1
        ufw_failed=
        ufw_opened=
        for port in ${fw_ports}; do
            if ! ufw_wanted "${port}"; then
                continue
            fi
            if ufw_has_rule "${port}/tcp"; then
                say "ufw already has a rule for ${port}/tcp; left as it is"
            elif ufw allow "${port}/tcp" comment "TheWatcher agents" >/dev/null; then
                record_rule "ufw ${port}/tcp"
                ufw_opened="${ufw_opened} ${port}/tcp"
            else
                warn "could not allow ${port}/tcp in ufw"
                ufw_failed=1
                fw_failed_lines="${fw_failed_lines}${port} ufw${NL}"
            fi
        done
        # Only what this run opened is called open from anywhere: a rule that was already there
        # may be narrowed, and saying otherwise would be false.
        if [ -z "${ufw_failed}" ] && [ -n "${ufw_opened}" ]; then
            say "ufw allows${ufw_opened} from anywhere; narrow them to your monitored network"
        fi
    fi
    if firewalld_running; then
        fwd_ran=1
        open_firewalld
    fi
    # What could not be tried because its firewall did not run is carried over as it was: each
    # entry is cleared only by its own firewall. Whether a firewall ran is what was recorded above,
    # not asked again here: one that starts or stops in between must not drop or restore work.
    fw_carried=
    if [ -n "${fw_retry_lines}" ]; then
        while read -r carried_port carried_scope carried_zone carried_flag; do
            if [ -z "${carried_port}" ]; then
                continue
            fi
            if [ "${carried_scope}" = ufw ]; then
                if [ -z "${ufw_ran}" ]; then
                    fw_carried="${fw_carried}${carried_port} ufw${NL}"
                fi
            elif [ -z "${fwd_ran}" ]; then
                fw_carried="${fw_carried}${carried_port} ${carried_scope}${carried_zone:+ ${carried_zone}}${carried_flag:+ ${carried_flag}}${NL}"
            fi
        done <<CARRY_EOF
${fw_retry_lines}
CARRY_EOF
    fi
    if [ -n "${fw_failed_lines}" ]; then
        printf '%s%s' "${fw_carried}" "${fw_failed_lines}" >"${fw_pending}"
        warn "the firewall was not fully set up; the next upgrade of this package tries again for what failed"
    elif [ -n "${fw_carried}" ]; then
        printf '%s' "${fw_carried}" >"${fw_pending}"
        warn "a firewall that still has ports to open is not running; they are kept for the next upgrade of this package"
    else
        rm -f "${fw_pending}"
    fi
}

# Whether a port is open in one firewalld configuration, "running" or "permanent":
# 0 when it is, 1 when it is not, 2 when that cannot be told (firewalld stopped answering).
# An answer that cannot be told is never taken as "not open", and nothing is added there:
# a rule added blindly might be the administrator's own, or never be recorded as ours.
fw_query() {
    scope=$1
    zone_name=$2
    port_spec=$3
    permanent_flag=
    if [ "${scope}" = permanent ]; then
        permanent_flag=--permanent
    fi
    query_rc=0
    firewall-cmd ${permanent_flag} --zone="${zone_name}" --query-port="${port_spec}" >/dev/null 2>&1 || query_rc=$?
    case "${query_rc}" in
        0) return 0 ;;
        1) return 1 ;;
        *) return 2 ;;
    esac
}

# True when the record already has a line of this kind for the zone and port.
record_has() {
    [ -f "${fw_record}" ] && grep -Eqx "$1 $2 $3" "${fw_record}"
}

# Drops every record line for a zone and port, so they can be written again as one.
forget_port() {
    if [ -f "${fw_record}" ]; then
        grep -Evx "firewalld(-permanent|-runtime)? $1 $2" "${fw_record}" >"${fw_record}.new" || true
        mv -f "${fw_record}.new" "${fw_record}"
    fi
}

# The running rule this install added is confirmed absent, so the install no longer owns it:
# the record keeps only what is still ours (the permanent rule, if it was recorded).
drop_running_ownership() {
    if record_has "firewalld-runtime" "$1" "$2"; then
        forget_port "$1" "$2"
    elif record_has "firewalld" "$1" "$2"; then
        forget_port "$1" "$2"
        record_rule "firewalld-permanent $1 $2"
    fi
}

# firewalld: the zone is the one an earlier attempt for the port used, or else the default zone at
# this moment, and is stored with what fails so a retry works in the same zone even if the
# default has changed. Rules are written to the running rules and to the permanent
# configuration separately. A reload would also throw away every runtime-only change the
# administrator made for other services, so none is run. Ownership is recorded for each
# configuration on its own, and only for a port that was confirmed absent there. A failure is
# remembered per port and configuration, so a retry does not redo, or add back after the
# administrator removed it, the configuration that worked.
open_firewalld() {
    default_zone=$(firewall-cmd --get-default-zone 2>/dev/null) || default_zone=
    fw_failed=
    fw_opened=
    for port in ${fw_ports}; do
        spec="${port}/tcp"
        want=$(scope_wanted "${port}")
        if [ "${want}" = none ]; then
            continue
        fi
        zone=$(pending_zone "${port}")
        if [ -z "${zone}" ]; then
            zone=${default_zone}
        fi
        if [ -z "${zone}" ]; then
            # Nothing was started for this port, so its scopes are kept as they were.
            warn "could not read the default zone of firewalld; ${spec} was not opened"
            fw_failed=1
            fw_failed_lines="${fw_failed_lines}${port} ${want}${NL}"
            continue
        fi
        perm_rc=0
        run_rc=0
        fw_query permanent "${zone}" "${spec}" || perm_rc=$?
        fw_query running "${zone}" "${spec}" || run_rc=$?
        if [ "${perm_rc}" -eq 0 ] && [ "${run_rc}" -eq 0 ]; then
            say "firewalld zone ${zone} already allows ${spec}; left as it is"
            continue
        fi
        # What an earlier run of this install already added for the port.
        own_permanent=
        own_running=
        if record_has "firewalld(-permanent)?" "${zone}" "${spec}"; then
            own_permanent=1
        fi
        if record_has "firewalld(-runtime)?" "${zone}" "${spec}"; then
            own_running=1
        fi
        # A retry for one configuration depends on the state of the other one this install added.
        if [ "${want}" = running ] && [ -n "${own_permanent}" ]; then
            if [ "${perm_rc}" -eq 1 ]; then
                # The permanent rule is in the configuration file: it does not vanish by itself, so
                # its absence is the administrator's removal and the port is left closed.
                say "firewalld zone ${zone}: the permanent rule for ${spec} was removed since the install; ${spec} is left closed"
                forget_port "${zone}" "${spec}"
                continue
            elif [ "${perm_rc}" -ge 2 ]; then
                warn "could not tell whether the permanent rule for ${spec} in firewalld zone ${zone} is still there; the running rule stays pending"
                fw_failed=1
                fw_failed_lines="${fw_failed_lines}${port} running ${zone}${NL}"
                continue
            fi
        fi
        if [ "${want}" = permanent ] && [ "${run_rc}" -ne 0 ] && { [ -n "${own_running}" ] || pending_has_flag "${port}" runtime-gone; }; then
            # A running rule is lost at a firewalld reload as well as by an administrator removing
            # it, and the two cannot be told apart. Opening the port could undo a removal and
            # cancelling would leave it closed after a reload, so nothing is done and the permanent
            # rule stays pending.
            fw_failed=1
            if [ "${run_rc}" -eq 1 ]; then
                # Its absence is confirmed, so the install stops owning it: if the administrator adds
                # the same rule later, removal must not delete it. That the rule was ours stays in the
                # pending entry, apart from the ownership record.
                drop_running_ownership "${zone}" "${spec}"
                warn "the running rule for ${spec} in firewalld zone ${zone} is gone (a reload or a removal); the permanent rule stays pending and ${spec} is not opened"
                fw_failed_lines="${fw_failed_lines}${port} permanent ${zone} runtime-gone${NL}"
            else
                warn "could not tell whether the running rule for ${spec} in firewalld zone ${zone} is still there; the permanent rule stays pending"
                if pending_has_flag "${port}" runtime-gone; then
                    fw_failed_lines="${fw_failed_lines}${port} permanent ${zone} runtime-gone${NL}"
                else
                    fw_failed_lines="${fw_failed_lines}${port} permanent ${zone}${NL}"
                fi
            fi
            continue
        fi
        do_permanent=
        do_running=
        if [ "${want}" != running ]; then
            do_permanent=1
        fi
        if [ "${want}" != permanent ]; then
            do_running=1
        fi
        perm_failed=
        run_failed=
        added=
        if [ -n "${do_permanent}" ]; then
            if [ "${perm_rc}" -ge 2 ]; then
                warn "could not tell whether ${spec} is already open in the permanent configuration of firewalld zone ${zone}; it is left alone for now and tried again at the next upgrade of this package"
                perm_failed=1
            elif [ "${perm_rc}" -eq 1 ]; then
                if firewall-cmd --permanent --zone="${zone}" --add-port="${spec}" >/dev/null; then
                    own_permanent=1
                    added=1
                else
                    warn "could not add ${spec} to the permanent configuration of firewalld zone ${zone}"
                    perm_failed=1
                fi
            fi
        fi
        if [ -n "${do_running}" ]; then
            if [ "${run_rc}" -ge 2 ]; then
                warn "could not tell whether ${spec} is already open in the running firewalld zone ${zone}; it is left alone for now and tried again at the next upgrade of this package"
                run_failed=1
            elif [ "${run_rc}" -eq 1 ]; then
                if firewall-cmd --zone="${zone}" --add-port="${spec}" >/dev/null; then
                    # A running rule confirmed absent is ours unless the permanent rule is the
                    # administrator's (loading their rule is not ours to take back). The permanent
                    # rule is ours when this install added it, now or in an earlier run; one whose
                    # state could not be told does not make the running rule any less ours.
                    if [ "${perm_rc}" -ne 0 ] || [ -n "${own_permanent}" ]; then
                        own_running=1
                        added=1
                    fi
                else
                    warn "could not open ${spec} in the running firewalld zone ${zone}"
                    run_failed=1
                fi
            fi
        fi
        if [ -n "${added}" ]; then
            forget_port "${zone}" "${spec}"
            if [ -n "${own_permanent}" ] && [ -n "${own_running}" ]; then
                record_rule "firewalld ${zone} ${spec}"
            elif [ -n "${own_permanent}" ]; then
                record_rule "firewalld-permanent ${zone} ${spec}"
            else
                record_rule "firewalld-runtime ${zone} ${spec}"
            fi
            fw_opened="${fw_opened} ${spec} (zone ${zone})"
        fi
        if [ -n "${perm_failed}" ] && [ -n "${run_failed}" ]; then
            fw_failed=1
            fw_failed_lines="${fw_failed_lines}${port} both ${zone}${NL}"
        elif [ -n "${perm_failed}" ]; then
            fw_failed=1
            fw_failed_lines="${fw_failed_lines}${port} permanent ${zone}${NL}"
        elif [ -n "${run_failed}" ]; then
            fw_failed=1
            fw_failed_lines="${fw_failed_lines}${port} running ${zone}${NL}"
        fi
    done
    if [ -z "${fw_failed}" ] && [ -n "${fw_opened}" ]; then
        say "firewalld allows${fw_opened} from anywhere; narrow them to your monitored network"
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
                    if [ "${kind}" = firewalld-runtime ]; then
                        # A running rule lives in firewalld's memory: with firewalld down it is gone,
                        # and the permanent configuration was never this install's to touch.
                        say "firewalld is not running, so the running rule for ${second} in zone ${first} is already gone"
                    else
                        warn "firewalld is not running; remove ${second} from the permanent configuration of zone ${first} by hand: firewall-cmd --permanent --zone=${first} --remove-port=${second}"
                        # Only the permanent rule is left to take back.
                        echo "firewalld-permanent ${first} ${second}" >>"${fw_remaining}"
                    fi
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

# The password in the first-password file, or nothing. Read as root while the config
# directory is root's (prepare_files takes it back before create_config runs), so the
# service user cannot have swapped the file for a link.
read_initial_password() {
    if [ -f "${initial_password_file}" ] && [ ! -L "${initial_password_file}" ]; then
        tr -d '\r' <"${initial_password_file}" | head -n 1
    fi
}

# The first sign-in's password, when this run had --init-config write one. Run on exit,
# so it is the last thing this script prints, after every other message of the setup
# (the package manager may print its own lines after it), and is printed even when a
# later step failed: the password exists either way. Bold on a terminal; plain in a log.
show_initial_password() {
    [ -n "${new_initial_password}" ] || return 0
    bold=''
    plain=''
    if [ -t 1 ]; then
        bold=$(printf '\033[1m')
        plain=$(printf '\033[0m')
    fi
    rule='=============================================================================='
    printf '\n%s\n' "${rule}"
    printf '  TheWatcher: sign in to the dashboard for the first time as\n\n'
    printf '      user:      thewatcher\n'
    printf '      password:  %s%s%s\n\n' "${bold}" "${new_initial_password}" "${plain}"
    printf '  Copy the password now: the first sign-in asks you to choose a new one.\n'
    printf '  Until then it is kept in %s/%s,\n' "${config_dir}" "${initial_password_name}"
    printf '  which only root and the service can read. It is deleted once changed.\n'
    printf '%s\n' "${rule}"
}

tell_agent_how_to_finish() {
    say "enabled, but not started: it needs your server's address and an enrollment token."
    echo "  To finish, replace YOUR_SERVER and YOUR_TOKEN in the config, then start the agent:"
    echo "    sudoedit ${config_dir}/${config_name}"
    echo "    sudo $(start_hint)"
    echo "  The token is that of the agent's tenant (its admins see it on the dashboard's Agents page)."
    echo "  Or do both in one command:"
    echo "    sudo THEWATCHER_SERVER=YOUR_SERVER ENROLLMENT_TOKEN=YOUR_TOKEN ${helper_path} agent install"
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
    move_old_logs
    if stopped_for_move; then
        resume_service
    fi

    if [ "${flavour}" = none ]; then
        warn "this package has no service definition; the config was created but nothing is enabled or started"
        return 0
    fi
    service_enable || warn "could not enable ${service}"
    if [ "${component}" = server ]; then
        open_firewall
    fi

    if [ ! -e "${conf}" ] || config_unfilled; then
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
    finish_install
}

do_upgrade() {
    # Keep ownership and directory modes right for a service that predates this
    # package version, and create nothing that exists.
    prepare_files
    reload_units
    # A firewall rule refused at install is retried here, only for the ports that failed;
    # nothing else about the service changes.
    if [ "${component}" = server ] && [ -e "${fw_pending}" ]; then
        fw_retry=1
        open_firewall
    fi
    move_old_logs
    if stopped_for_move; then
        resume_service
    elif service_active; then
        rm -f "${restart_marker}"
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
    # Config, data, logs and the user stay: they hold the CURVE keys and the database. The
    # marker of an install that never finished does not: nothing else would remove it.
    rm -f "${marker}" "${restart_marker}" "${fw_pending}"
    rmdir "${state_dir}" 2>/dev/null || true
}

# An upgrade has nothing to keep when the package never set the service up (no
# service user) or an earlier install began and did not finish (the marker). Set it up
# as a new install. A user and a config with no marker were made by a finished install
# or by an administrator by hand, and that is left alone, including an agent whose
# config is not filled in because it was installed without a server address.
if [ "${action}" = upgrade ]; then
    if ! service_user_exists || [ -e "${marker}" ]; then
        say "the service has not been fully set up yet; setting it up"
        action=install
    fi
fi

# Asked by the service definition, as the service user, before each start.
if [ "${action}" = configured ]; then
    if config_unfilled; then
        echo "${service}: replace YOUR_SERVER and YOUR_TOKEN in ${config_dir}/${config_name}, then start the agent" >&2
        exit 1
    fi
    exit 0
fi

if [ "${component}" = server ]; then
    trap show_initial_password EXIT
fi

case "${action}" in
    install) do_install ;;
    upgrade) do_upgrade ;;
    remove) do_remove ;;
esac
exit 0
