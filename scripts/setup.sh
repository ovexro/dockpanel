#!/usr/bin/env bash
#
# DockPanel Setup
# Installs DockPanel on a fresh server.
# Supports: Ubuntu 20+, Debian 11+, CentOS 9+, Rocky 9+, Fedora 39+, Amazon Linux 2023
# Architectures: x86_64, ARM64 (aarch64)
#
# Architecture:
#   - PostgreSQL 16 (Docker container on port 5450)
#   - Agent (Rust binary, systemd, Unix socket)
#   - API (Rust binary, systemd, port 3080)
#   - CLI (Rust binary, /usr/local/bin/dockpanel)
#   - Frontend (Vite build, served by nginx)
#   - Nginx (reverse proxy + static files)
#
# Usage:
#   bash scripts/setup.sh                         # Interactive (asks for domain)
#   PANEL_DOMAIN=panel.example.com bash scripts/setup.sh  # Non-interactive with domain
#   INSTALL_FROM_RELEASE=1 bash scripts/setup.sh  # Download pre-built binaries
#   PANEL_PORT=9090 bash scripts/setup.sh         # Custom port (no domain)
#
set -euo pipefail

# ── Configuration (override with env vars) ──────────────────────────────
PANEL_DOMAIN="${PANEL_DOMAIN:-}"
PANEL_PORT="${PANEL_PORT:-8443}"
CONFIG_DIR="/etc/dockpanel"
AGENT_BIN="/usr/local/bin/dockpanel-agent"
API_BIN="/usr/local/bin/dockpanel-api"
CLI_BIN="/usr/local/bin/dockpanel"
DB_PORT=5450
DB_CONTAINER="dockpanel-postgres"
INSTALL_FROM_RELEASE="${INSTALL_FROM_RELEASE:-0}"
GITHUB_REPO="ovexro/dockpanel"
# Set to 1 by configure_nginx when the panel is served over a self-signed
# certificate (no domain → no Let's Encrypt). print_summary reads it to print
# the right scheme and explain the browser warning before it happens.
PANEL_SELF_SIGNED=0
# Set to 1 by provision_panel_ssl only when certbot actually issued a
# certificate. print_summary reads it so a failed issuance can never be
# reported as an https:// panel URL.
PANEL_SSL_OK=0
# Which firewall this box is enforcing with: firewalld | ufw | none.
# Resolved by detect_firewall in main().
FW_MGR="none"

# ── Resolve repo root ───────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
FRONTEND_DIR="$REPO_DIR/panel/frontend"
AGENT_SRC="$REPO_DIR/panel/agent"
API_SRC="$REPO_DIR/panel/backend"
CLI_SRC="$REPO_DIR/panel/cli"
MCP_SRC="$REPO_DIR/panel/mcp"

# Directories the agent unit declares in ReadWritePaths, with any `-` prefix
# stripped. The unit (panel/agent/dockpanel-agent.service) is the single source
# of truth, so this can never fall behind it the way a hand-copied list does.
# Prints nothing if no unit is readable; callers must tolerate an empty result.
agent_rwp_dirs() {
    local unit="$AGENT_SRC/dockpanel-agent.service"
    [ -f "$unit" ] || unit="/etc/systemd/system/dockpanel-agent.service"
    [ -f "$unit" ] || return 0
    sed -n 's/^ReadWritePaths=//p' "$unit" | tr ' ' '\n' | sed 's/^-//' | grep '^/' || true
}

# ── Colors ───────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

DIM='\033[2m'
WHITE='\033[1;37m'

# ── Install log + terminal detection ─────────────────────────────────────
# Everything a wrapped command prints is captured here, so a failure at any
# step leaves full forensics behind instead of vanishing into >/dev/null.
INSTALL_LOG="/var/log/dockpanel-install.log"
IS_TTY=0
if [ -t 1 ]; then IS_TTY=1; fi

# Spinner frames: braille on UTF-8 terminals, plain ASCII everywhere else.
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
    *[Uu][Tt][Ff]*8*) SPIN_FRAMES='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏' ;;
    *)                SPIN_FRAMES='|/-\' ;;
esac
SPIN_NFRAMES=${#SPIN_FRAMES}

plog() {  # append a plain line to the install log; never fails, never echoes
    printf '%s\n' "$*" >> "$INSTALL_LOG" 2>/dev/null || true
}

log()    { echo -e "  ${GREEN}✓${NC} $1";   plog "  [ok]   $1"; }
warn()   { echo -e "  ${YELLOW}⚠${NC} $1";  plog "  [warn] $1"; }
error()  { echo -e "  ${RED}✗${NC} $1" >&2; plog "  [FAIL] $1"; }
info()   { echo -e "  ${CYAN}→${NC} $1";    plog "  [..]   $1"; }

# latest_release_tag <owner/repo> — print the newest release tag, or print nothing
# and return 1. Same shape in setup.sh and update.sh, deliberately (each runs
# alone, and tests/latest-release-lookup-pin-e2e.sh holds them to one text).
#
# The REST API answers 60 requests an hour per unauthenticated IP, and a shared
# or NATed address spends that quickly. Past it the call is HTTP 403, `curl -f`
# turns that into an exit status, and under `set -e -o pipefail` a failing
# pipeline inside `VAR=$(...)` ended the whole script before the "Could not
# determine latest release" check could run (#232): the operator saw only the
# step header. So the lookup never aborts the caller, and when the API refuses
# it asks github.com/<repo>/releases/latest, which redirects to the tag and is
# not counted against that limit.
#
# `|| true`, never `|| tag=""`: `grep -m1` leaves after the first match, curl is
# then still writing the rest of a ~10 KB body into a closed pipe (exit 23), and
# pipefail reports that as a failed pipeline even though the tag came out right.
# A failed lookup is told apart by the empty or malformed tag, not by an exit code.
latest_release_tag() {
    local repo="$1" tag="" url=""
    tag=$(curl --retry 3 --retry-delay 2 -fs "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null \
        | grep -m1 '"tag_name"' | cut -d'"' -f4) || true
    if [[ ! "$tag" =~ ^v?[0-9]+(\.[0-9]+)+([-+.][A-Za-z0-9.]+)?$ ]]; then
        tag=""
        warn "GitHub API lookup of the latest release failed (rate limit?); asking github.com instead" >&2
        url=$(curl --retry 3 --retry-delay 2 -fsSL -o /dev/null -w '%{url_effective}' \
            "https://github.com/${repo}/releases/latest" 2>/dev/null) || url=""
        tag="${url##*/releases/tag/}"
        [[ "$tag" =~ ^v?[0-9]+(\.[0-9]+)+([-+.][A-Za-z0-9.]+)?$ ]] || tag=""
    fi
    [ -n "$tag" ] || return 1
    printf '%s\n' "$tag"
}

# ── Spinner-wrapped command runner ───────────────────────────────────────
# run "Label" cmd [args...] — runs cmd with all output captured to the
# install log, animating a spinner + live elapsed seconds while it works
# (falls back to a static line when stdout isn't a terminal). Returns the
# command's exit code; the caller decides whether that's fatal.
SPIN_PID=""
run() {
    local label="$1"; shift
    plog "→ RUN: $label"
    plog "  \$ $*"
    # The lock can be taken at ANY point of the first minutes of a fresh box (measured: Debian 13
    # and Ubuntu 24.04 start unattended-upgrade 3-5 min after boot), not only before the install
    # starts, so every step waits for it here, visibly, instead of burning apt's own timeout.
    wait_for_apt_lock
    local rc=0
    if [ "$IS_TTY" = "1" ]; then
        "$@" >> "$INSTALL_LOG" 2>&1 &
        SPIN_PID=$!
        local i=0 start now frame
        start=$(date +%s)
        while kill -0 "$SPIN_PID" 2>/dev/null; do
            frame="${SPIN_FRAMES:$((i % SPIN_NFRAMES)):1}"
            now=$(( $(date +%s) - start ))
            # Colours live in the FORMAT string as literal escapes; the frame
            # char goes through %s so a backslash frame (ASCII set) can't merge
            # with a following escape and print literal garbage.
            printf '\r\033[2K  \033[0;36m%s\033[0m %s \033[2m%ss\033[0m' "$frame" "$label" "$now"
            i=$((i + 1))
            sleep 0.12 2>/dev/null || sleep 1
        done
        if wait "$SPIN_PID"; then rc=0; else rc=$?; fi
        SPIN_PID=""
        printf '\r\033[2K'
    else
        info "$label"
        if "$@" >> "$INSTALL_LOG" 2>&1; then rc=0; else rc=$?; fi
    fi
    plog "← DONE rc=$rc: $label"
    return $rc
}

# ── Failure box (EXIT trap) ──────────────────────────────────────────────
# If the installer dies anywhere before the summary, tell the user exactly
# where it stopped, show the tail of the log, and how to retry — instead of
# cutting off mid-paint.
CURRENT_STEP_NAME="starting up"
INSTALL_DONE=0
on_exit() {
    local rc=$?
    if [ -n "$SPIN_PID" ]; then kill "$SPIN_PID" 2>/dev/null || true; fi
    if [ "$INSTALL_DONE" = "1" ]; then return 0; fi
    echo ""
    echo -e "${RED}${BOLD}╔══════════════════════════════════════════════════════╗${NC}"
    echo -e "${RED}${BOLD}║           DockPanel install did not finish           ║${NC}"
    echo -e "${RED}${BOLD}╚══════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  Stopped during: ${BOLD}${CURRENT_STEP_NAME}${NC} (exit code ${rc})"
    if [ -s "$INSTALL_LOG" ]; then
        echo ""
        echo -e "  Last lines of the install log:"
        tail -n 8 "$INSTALL_LOG" 2>/dev/null | sed 's/^/    /' || true
        echo ""
        echo -e "  Full log:  ${BOLD}${INSTALL_LOG}${NC}"
    fi
    echo ""
    echo -e "  Re-running the installer is safe — it picks up where it left off:"
    echo -e "    ${BOLD}curl -sL https://dockpanel.dev/install.sh | sudo bash${NC}"
    echo ""
    echo -e "  Stuck? Open an issue: https://github.com/ovexro/dockpanel/issues"
    echo ""
}
trap on_exit EXIT

# ── Service outcome tracking ─────────────────────────────────────────────
# The final summary prints what ACTUALLY happened, not a wishlist.
SVC_OK=()
SVC_FAIL=()
svc_ok()   { SVC_OK+=("$1"); }
svc_fail() { SVC_FAIL+=("$1"); }

# Wait for a unit to come up, and do not confuse "not running" with "could not ask".
#
# `systemctl is-active` answers three different questions with two exit codes.
# During install, dbus can be momentarily unavailable — the call then prints
#   Failed to retrieve unit state: Message recipient disconnected from message
#   bus without replying
# to stderr, exits non-zero, and says nothing on stdout. A caller that reads only
# the exit code concludes the service failed. Observed on a genuinely fresh
# Ubuntu 24.04 box (s258): the installer aborted at step 11/15 with "Agent failed
# to start" while its own journal excerpt, printed directly underneath, showed the
# agent started and listening on its socket. The install stopped four steps from
# the end over a question that was never answered.
#
# So read the ANSWER, not the exit code: `active` succeeds, `failed` gives up
# immediately (waiting cannot help a unit that already failed), and anything else
# — `activating`, `inactive`, or the empty string we get when the bus is out — is
# treated as "not yet" and retried inside a bounded window.
wait_for_unit() {
    local unit="$1" tries="${2:-20}" state
    for _ in $(seq 1 "$tries"); do
        state=$(systemctl is-active "$unit" 2>/dev/null || true)
        case "$state" in
            active) return 0 ;;
            failed) return 1 ;;
            *)      sleep 1 ;;
        esac
    done
    [ "$(systemctl is-active "$unit" 2>/dev/null || true)" = "active" ]
}

join_comma() {
    local out="" item
    for item in "$@"; do
        if [ -z "$out" ]; then out="$item"; else out="$out, $item"; fi
    done
    printf '%s' "$out"
}

# ── Progress tracking ─────────────────────────────────────────────────
# TOTAL_STEPS is recomputed in main() once the install mode (release vs
# source) and domain are known, so the bar reaches 100% exactly at the end
# instead of jumping from 93%.
TOTAL_STEPS=14
CURRENT_STEP=0
SETUP_START=0

progress_bar() {
    local pct=$1
    local width=40
    local filled=$((pct * width / 100))
    local empty=$((width - filled))
    local bar=""
    for ((i=0; i<filled; i++)); do bar+="█"; done
    for ((i=0; i<empty; i++)); do bar+="░"; done
    echo -n "$bar"
}

step() {
    CURRENT_STEP=$((CURRENT_STEP + 1))
    CURRENT_STEP_NAME="$1"
    local pct=$((CURRENT_STEP * 100 / TOTAL_STEPS))
    if [ "$pct" -gt 100 ]; then pct=100; fi
    local elapsed=""
    if [ "$SETUP_START" -gt 0 ]; then
        local now
        now=$(date +%s)
        local secs=$((now - SETUP_START))
        elapsed=" ${DIM}${secs}s${NC}"
    fi
    echo ""
    echo -e "  ${DIM}[${CURRENT_STEP}/${TOTAL_STEPS}]${NC} ${CYAN}$(progress_bar $pct)${NC} ${WHITE}${pct}%${NC}${elapsed}"
    echo -e "  ${BOLD}$1${NC}"
    echo ""
    plog ""
    plog "== STEP ${CURRENT_STEP}/${TOTAL_STEPS}: $1 =="
}

header() { step "$1"; }

# ── Pre-flight Checks ───────────────────────────────────────────────────
preflight_checks() {
    info "Running pre-flight checks..."

    # Check disk space (need at least 3GB)
    FREE_KB=$(df /opt 2>/dev/null | awk 'NR==2 {print $4}')
    if [ -n "$FREE_KB" ] && [ "$FREE_KB" -lt 3145728 ]; then
        error "Less than 3GB free disk space. Need at least 3GB."
        exit 1
    fi

    # Check available memory (warn if very low)
    FREE_MEM=$(free -m | awk '/^Mem:/ {print $7}')
    if [ -n "$FREE_MEM" ] && [ "$FREE_MEM" -lt 256 ]; then
        warn "Less than 256MB available memory. Performance may be degraded."
    fi

    info "Pre-flight checks passed."
}

# ── Package manager ──────────────────────────────────────────────────────
# Panel-driven updates run apt from inside dockpanel-agent. apt's needrestart
# hook restarts every unit linked against an upgraded library — and since the
# agent links libc, an ordinary libc6 upgrade puts dockpanel-agent.service on
# that list. needrestart then kills the very process that is streaming the
# update's own progress. The apt transaction survives (safe_command_unsandboxed
# runs it in a systemd-run transient scope, so it is not a child of the agent),
# but the NDJSON stream dies before its final {"type":"done"} line, and the
# panel reports a fully clean update as "Update completed with errors".
#
# Excluding only the agent keeps every other service restarting normally, which
# is the part that actually matters for security. The agent picks up the new
# libraries on the next reboot or panel-initiated agent restart.
dockpanel_needrestart_override() {
    [ -d /etc/needrestart ] || return 0
    mkdir -p /etc/needrestart/conf.d
    # Subscript assignment ADDS to the hash the main needrestart.conf already
    # filled in; writing `$nrconf{override_rc} = {...}` here would replace it
    # and silently drop the distro's own exclusions (dbus, display managers…).
    # No `.service` suffix in the regex — needrestart's own defaults are bare
    # prefixes, and this matches whether or not the suffix is present.
    cat > /etc/needrestart/conf.d/99-dockpanel.conf << 'NR_EOF'
# Managed by DockPanel — do not edit; rewritten by setup.sh/update.sh.
$nrconf{override_rc}{qr(^dockpanel-agent)} = 0;
1;
NR_EOF
}

detect_pkg_manager() {
    if command -v apt-get &> /dev/null; then
        PKG_MGR="apt"
        # Tell apt to wait up to 5 min for the dpkg lock instead of failing
        # immediately. Without this, agent installers (PHP, services, updates)
        # fail with "Could not get lock /var/lib/dpkg/lock-frontend" whenever
        # unattended-upgrades is running in the background — common on fresh
        # Debian 13 boots, where the auto-update kicks off right after install.
        mkdir -p /etc/apt/apt.conf.d
        # 1800 while the installer runs (a fresh box can hold the lock for 13+ min, and it can
        # be taken between wait_for_apt_lock's probe and the apt call); print_summary puts the
        # runtime value (300) back once the install is done.
        cat > /etc/apt/apt.conf.d/99-dockpanel-lock-wait.conf << 'APT_EOF'
DPkg::Lock::Timeout "1800";
APT_EOF
        dockpanel_needrestart_override
    elif command -v dnf &> /dev/null; then
        PKG_MGR="dnf"
    elif command -v yum &> /dev/null; then
        PKG_MGR="yum"
    else
        error "No supported package manager found (apt/dnf/yum)"
        exit 1
    fi
}

# Wait, visibly, for another apt/dpkg process to release the lock.
#
# DPkg::Lock::Timeout (written above) is per apt-get call and capped at 5 min.
# A fresh Ubuntu 24.04 image starts unattended-upgrade at first boot and, measured
# on a 2 vCPU/4 GB cloud VPS, it was still holding the lock after 13+ minutes:
# the Node.js step waited its 5 minutes, then died with "Unable to acquire the
# dpkg frontend lock" (exit 100) a third of the way through the install.
#
# The probe is an apt-get that needs the lock and has none to wait for
# (Lock::Timeout=0): it fails instantly with "Could not get lock" while someone
# holds it. pgrep cannot do this job: unattended-upgrades' always-running
# shutdown helper has the same process name as the worker that holds the lock.
# Any other failure (no network, broken sources) ends the wait so the step that
# really hits it reports the real error instead of this loop hiding it.
wait_for_apt_lock() {
    [ "${PKG_MGR:-}" = "apt" ] || return 0
    local waited=0 limit=1800 out
    while :; do
        out=$(apt-get -o DPkg::Lock::Timeout=0 -qq install --no-install-recommends ca-certificates 2>&1) && return 0
        case "$out" in
            *"Could not get lock"*|*"Unable to acquire the dpkg"*) ;;
            *) return 0 ;;
        esac
        if [ "$waited" -ge "$limit" ]; then
            warn "Still waiting for another package process after $((limit / 60)) min; continuing (apt will report the lock if it is still held)"
            return 0
        fi
        if [ "$waited" -eq 0 ]; then
            info "The system is installing its own updates (unattended-upgrades); waiting for it to finish. A fresh server can take 10-15 minutes."
        elif [ $((waited % 120)) -eq 0 ]; then
            info "Still waiting for the system's automatic updates (${waited}s so far)..."
        fi
        sleep 10
        waited=$((waited + 10))
    done
}

# Plain installers — meant to be wrapped in `run`, which captures their full
# output into $INSTALL_LOG (the old versions swallowed output, so failures
# left nothing to debug with).
pkg_install() {
    case "$PKG_MGR" in
        apt) apt-get install -y "$@" ;;
        dnf) dnf install -y "$@" ;;
        yum) yum install -y "$@" ;;
    esac
}

pkg_update() {
    case "$PKG_MGR" in
        apt) apt-get update -y ;;
        dnf) dnf check-update || true ;;
        yum) yum check-update || true ;;
    esac
}

# ── Firewall ─────────────────────────────────────────────────────────────
# Sibling of detect_pkg_manager: find the firewall the box is ALREADY
# enforcing with, so we configure that one instead of installing a second.
# Debian/Ubuntu images normally ship neither -> we install UFW. RHEL-family
# images ship firewalld running -> we use it. Never both (see the s265 note
# in install_recommended_services).
detect_firewall() {
    if command -v firewall-cmd &> /dev/null && firewall-cmd --state &> /dev/null; then
        FW_MGR="firewalld"
    elif command -v ufw &> /dev/null; then
        FW_MGR="ufw"
    else
        FW_MGR="none"
    fi
}

# TCP ports sshd is listening on (one per line), falling back to 22. Enabling a
# firewall without these would cut off the very session running this installer
# on any box whose sshd is not on 22.
ssh_listen_ports() {
    local ports
    ports=$(ss -H -ltnp 2>/dev/null | awk '/"sshd"/ { n = split($4, a, ":"); print a[n] }' | sort -un)
    [ -n "$ports" ] || ports=$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }' | sort -un)
    [ -n "$ports" ] || ports=22
    printf '%s\n' "$ports"
}

# Turn ufw on with default-deny inbound, keeping every sshd port open first.
# Ubuntu ships ufw installed but INACTIVE, and "ufw is installed" used to be read
# as "a firewall is enforcing": the installer logged "ports allowed", listed UFW
# among the installed services, and the box had no firewall at all (found on a
# fresh Ubuntu 24.04 VPS: `ufw status` = inactive after a clean install).
ufw_enable_with_ssh() {
    local p st
    ufw default deny incoming > /dev/null 2>&1 || return 1
    ufw default allow outgoing > /dev/null 2>&1 || return 1
    for p in $(ssh_listen_ports); do
        ufw allow "${p}/tcp" > /dev/null 2>&1 || return 1
    done
    ufw --force enable > /dev/null 2>&1 || return 1
    st=$(ufw status 2>/dev/null | head -1)
    [ "$st" = "Status: active" ]
}

# Allow a port, e.g. `fw_allow 443/tcp`. Returns non-zero when there is no
# firewall to configure or the rule could not be added — callers must not
# assume success, which is exactly what the old code did.
fw_allow() {
    local port="$1"
    case "$FW_MGR" in
        firewalld) firewall-cmd --permanent --add-port="$port" > /dev/null 2>&1 ;;
        ufw)       ufw allow "$port" > /dev/null 2>&1 ;;
        *)         return 1 ;;
    esac
}

# firewalld stages --permanent rules; they do nothing until reloaded. UFW
# applies immediately, so this is a no-op there.
fw_reload() {
    case "$FW_MGR" in
        firewalld) firewall-cmd --reload > /dev/null 2>&1 || true ;;
    esac
}

# ── SELinux ──────────────────────────────────────────────────────────────
# On Enforcing systems (the RHEL family default) nginx may not open outbound
# TCP connections unless httpd_can_network_connect is set. The panel vhost
# proxies to the API on 127.0.0.1:3080 and every site vhost proxies to PHP-FPM
# or an app container, so without this EVERY request returns 502 — including
# from the box itself. s265 measured it: the boolean alone flipped 502 -> 200.
# The denial is dontaudit'ed, so nothing appears in ausearch or the journal;
# there is no breadcrumb to follow, which is why this must be set up front.
configure_selinux() {
    command -v getenforce &> /dev/null || return 0
    local selinux_mode
    selinux_mode="$(getenforce 2>/dev/null || true)"
    [ "$selinux_mode" = "Enforcing" ] || [ "$selinux_mode" = "Permissive" ] || return 0

    header "SELinux"
    if command -v setsebool &> /dev/null && \
       run "Allowing nginx to reach the panel API (httpd_can_network_connect)" \
           setsebool -P httpd_can_network_connect on; then
        log "SELinux: nginx may now proxy to the API and to site backends"
        svc_ok "SELinux policy"
    else
        warn "SELinux is $selinux_mode and httpd_can_network_connect could not be set —"
        warn "the panel will answer 502 until you run: setsebool -P httpd_can_network_connect on"
        svc_fail "SELinux policy"
    fi

    # Best-effort install of semanage and checkmodule on RPM hosts so persistent
    # fcontexts and the dockpanel-agent policy module can be applied even on
    # minimal cloud images. Non-fatal if offline or packages are unavailable.
    if ! command -v semanage &> /dev/null || ! command -v checkmodule &> /dev/null; then
        if [ "${PKG_MGR:-}" = "dnf" ] || [ "${PKG_MGR:-}" = "yum" ]; then
            run "Installing SELinux policy tools" pkg_install policycoreutils-python-utils checkpolicy || true
        fi
    fi

    mkdir -p /run/dockpanel /var/lib/dockpanel/apps

    if command -v semanage &> /dev/null; then
        semanage fcontext -a -t httpd_var_run_t '/run/dockpanel(/.*)?' 2>/dev/null \
            || semanage fcontext -m -t httpd_var_run_t '/run/dockpanel(/.*)?' 2>/dev/null || true
        semanage fcontext -a -t container_file_t '/var/lib/dockpanel/apps(/.*)?' 2>/dev/null \
            || semanage fcontext -m -t container_file_t '/var/lib/dockpanel/apps(/.*)?' 2>/dev/null || true
        semanage fcontext -a -t httpd_sys_rw_content_t '/var/www/[^/]+/(storage|bootstrap/cache|database|wp-content|public/wp-content|var|writable|public/sites/default/files|public/administrator/cache|public/administrator/logs|public/cache|public/images|public/media|public/tmp)(/.*)?' 2>/dev/null \
            || semanage fcontext -m -t httpd_sys_rw_content_t '/var/www/[^/]+/(storage|bootstrap/cache|database|wp-content|public/wp-content|var|writable|public/sites/default/files|public/administrator/cache|public/administrator/logs|public/cache|public/images|public/media|public/tmp)(/.*)?' 2>/dev/null || true
    fi

    if command -v restorecon &> /dev/null; then
        restorecon -RF /run/dockpanel 2>/dev/null || true
        restorecon -RF /var/lib/dockpanel/apps 2>/dev/null || true
    fi

    if command -v checkmodule &> /dev/null \
       && command -v semodule_package &> /dev/null \
       && command -v semodule &> /dev/null; then
        if (
            se_tmp=$(mktemp -d) || exit 1
            trap 'rm -rf "${se_tmp:?}"' EXIT
            cat > "$se_tmp/dockpanel-agent.te" << 'SELINUX_TE'
module dockpanel-agent 1.0;

require {
    type httpd_t;
    type unconfined_service_t;
    type httpd_var_run_t;
    class unix_stream_socket connectto;
    class sock_file write;
    class dir search;
}

allow httpd_t unconfined_service_t:unix_stream_socket connectto;
allow httpd_t httpd_var_run_t:sock_file write;
allow httpd_t httpd_var_run_t:dir search;
SELINUX_TE
            checkmodule -M -m -o "$se_tmp/dockpanel-agent.mod" "$se_tmp/dockpanel-agent.te" >/dev/null 2>&1 \
                && semodule_package -o "$se_tmp/dockpanel-agent.pp" -m "$se_tmp/dockpanel-agent.mod" >/dev/null 2>&1 \
                && semodule -i "$se_tmp/dockpanel-agent.pp" >/dev/null 2>&1
        ); then
            log "SELinux: installed dockpanel-agent socket policy module"
        else
            warn "SELinux: could not install dockpanel-agent policy module (non-fatal)"
        fi
    fi
}

# True when apt has a real installation candidate for a package. `apt-cache
# show` is NOT enough — on Ubuntu 26.04 `php-opcache` still has a stanza but
# `Candidate: (none)` (OPcache became built-in in PHP 8.5), and one dead
# package fails an entire apt transaction.
apt_has_candidate() {
    local c
    # LC_ALL=C: apt-cache localises the "Candidate:" label (fr "Candidat :",
    # de "Installationskandidat:"), which would make the sed match nothing on
    # a non-English box and silently block the whole PHP install.
    c=$(LC_ALL=C apt-cache policy "$1" 2>/dev/null | sed -n 's/^  Candidate: //p')
    [ -n "$c" ] && [ "$c" != "(none)" ]
}

# ── Banner ───────────────────────────────────────────────────────────────
print_banner() {
    echo ""
    echo -e "${CYAN}${BOLD}"
    cat << 'BANNER'
    ____             __   ____                  __
   / __ \____  _____/ /__/ __ \____ _____  ___  / /
  / / / / __ \/ ___/ //_/ /_/ / __ `/ __ \/ _ \/ /
 / /_/ / /_/ / /__/ ,< / ____/ /_/ / / / /  __/ /
/_____/\____/\___/_/|_/_/    \__,_/_/ /_/\___/_/
BANNER
    echo -e "${NC}"
    echo -e "  ${BOLD}Your server. Your rules. Your panel.${NC}"
    echo -e "  Free & open source — https://dockpanel.dev"
    echo ""
}

# ── Checks ───────────────────────────────────────────────────────────────
check_root() {
    if [ "$EUID" -ne 0 ]; then
        error "This script must be run as root (or with sudo)"
        exit 1
    fi
}

check_source() {
    # Source check only needed if building from source
    if [ "$INSTALL_FROM_RELEASE" = "1" ]; then
        return
    fi
    if [ ! -d "$AGENT_SRC/src" ]; then
        error "Cannot find agent source at $AGENT_SRC"
        error "Run this script from the DockPanel repository root,"
        error "or set INSTALL_FROM_RELEASE=1 to download pre-built binaries."
        exit 1
    fi
}

detect_os() {
    header "Detecting OS"

    if [ ! -f /etc/os-release ]; then
        error "Cannot detect OS — /etc/os-release not found"
        exit 1
    fi

    . /etc/os-release

    case "${ID:-}" in
        ubuntu|debian)
            log "Detected: $PRETTY_NAME"
            ;;
        centos|rocky|almalinux|fedora)
            log "Detected: $PRETTY_NAME"
            ;;
        amzn)
            log "Detected: $PRETTY_NAME (Amazon Linux)"
            ;;
        *)
            warn "Untested OS: ${ID:-unknown} — proceeding anyway"
            ;;
    esac

    # Architecture check
    ARCH=$(uname -m)
    case "$ARCH" in
        x86_64)  DL_ARCH="amd64"; log "Architecture: x86_64" ;;
        aarch64) DL_ARCH="arm64"; log "Architecture: ARM64 (homelab ready)" ;;
        *) error "Unsupported architecture: $ARCH"; exit 1 ;;
    esac

    # Memory for a source build. Measured 2026-11-24 on a 4 GB box with no swap:
    # rustc (API crate, LTO) peaked at 3.3 GB RSS, was OOM-killed and hung the
    # whole machine for minutes. So RAM + swap must reach 4 GB, not just "RAM
    # above 1.5 GB". The swap file covers the gap (at least 1 GB) and lasts
    # only until the next reboot (no fstab entry).
    if [ "$INSTALL_FROM_RELEASE" != "1" ]; then
        local total_mem
        total_mem=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo "0")
        local swap_total
        swap_total=$(awk '/SwapTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo "0")

        local swap_mb=$(( 4096 - total_mem - swap_total ))

        if [ "$total_mem" -gt 0 ] && [ "$swap_mb" -gt 0 ]; then
            [ "$swap_mb" -lt 1024 ] && swap_mb=1024
            warn "Low memory for a source build (${total_mem}MB RAM, ${swap_total}MB swap; rustc needs ~3.3GB)"
            warn "Creating a ${swap_mb}MB swap file until the next reboot..."
            if [ ! -f /swapfile ]; then
                dd if=/dev/zero of=/swapfile bs=1M count="$swap_mb" status=none
                chmod 600 /swapfile
                mkswap /swapfile > /dev/null 2>&1
                swapon /swapfile
                log "Temporary ${swap_mb}MB swap file created"
            else
                log "Swap file already exists"
            fi
        fi
    fi
}

# ── Install Dependencies ────────────────────────────────────────────────
install_dependencies() {
    header "Installing Dependencies"

    run "Refreshing package index" pkg_update || true

    # EPEL for RHEL-family (needed for certbot, fail2ban, etc.)
    #
    # CRB ("CodeReady Builder", called PowerTools on EL8) must be enabled
    # ALONGSIDE it. EPEL's own installation instructions require it, because
    # EPEL packages routinely link against libraries EL keeps there — and a
    # missing CRB does not fail loudly, it fails at the point some LATER package
    # is installed. Measured on Rocky 9.8 (s268): `opendkim` and
    # `opendkim-tools` need `libmilter.so.1.0` (sendmail-milter) and
    # `libmemcached.so.11` (libmemcached-awesome), both CRB-only, so the mail
    # installer died on "nothing provides …" — while a name-availability probe
    # said all four packages were available, which is how the product came to
    # claim the packages resolved here.
    if [ "$PKG_MGR" != "apt" ]; then
        run "Enabling EPEL repository" pkg_install epel-release || true
        # The repo id is `crb` on EL9+/Rocky/Alma and `powertools` on EL8.
        # Try both; neither existing is not fatal on its own.
        if command -v dnf >/dev/null 2>&1; then
            run "Enabling CRB repository (required by EPEL)" \
                sh -c 'dnf -y config-manager --set-enabled crb 2>/dev/null \
                    || dnf -y config-manager --set-enabled powertools 2>/dev/null \
                    || dnf -y install dnf-plugins-core >/dev/null 2>&1 && \
                       { dnf -y config-manager --set-enabled crb 2>/dev/null \
                      || dnf -y config-manager --set-enabled powertools 2>/dev/null; }' || true
        fi
    fi

    # openssh-client is the SFTP backup destination's runtime: the agent shells out
    # to scp/ssh for every SFTP upload. Present by default on the images we test, but
    # a dependency that happens to be satisfied is still an undeclared dependency.
    #
    # `cron` (Debian) / `cronie` (RHEL) is declared here for the same reason: the
    # daily database backup is installed with `crontab`, and the agent writes every
    # site cron through it. Debian 13 cloud images ship without it, so on a fresh box
    # the database backup job was never installed and the panel's Cron page answered
    # 502 "`crontab -l` failed to run: No such file or directory" (measured on a
    # throwaway Debian 13 VPS, 2026-11-28).
    # `rsync` moves the files of a control-panel import and of a staging copy. A
    # Debian 13 cloud image ships without it, so both failed on a fresh box with
    # "rsync failed: No such file or directory" and the site folder stayed empty.
    # `python3-venv` (Debian family) is what lets a Python site make the venv it
    # runs from: without it `python3 -m venv` stops at "ensurepip is not
    # available". The RHEL family's python3 carries it already.
    local BASE_PKGS="curl, openssl, ca-certificates, openssh-client, cron, sqlite3, rsync"
    if [ "$PKG_MGR" = "apt" ]; then
        # gnupg + lsb-release only exist/matter on Debian-based
        run "Installing base packages (${BASE_PKGS}, gnupg, lsb-release, python3-venv)" \
            pkg_install curl openssl ca-certificates openssh-client gnupg lsb-release cron sqlite3 rsync python3-venv
        systemctl enable --now cron >/dev/null 2>&1 || true
    else
        # RHEL-family names the ssh client package openssh-clients (plural), and cron cronie.
        run "Installing base packages (${BASE_PKGS})" \
            pkg_install curl openssl ca-certificates openssh-clients cronie sqlite rsync
        systemctl enable --now crond >/dev/null 2>&1 || true
    fi

    # sshpass — required for PASSWORD-authenticated SFTP backup destinations, which
    # is the mode the panel's destination form offers first. Nothing installed it, so
    # on a fresh box every such destination failed at Test Connection with an opaque
    # 502 ("No such file or directory (os error 2)"); s288 measured SFTP as working
    # only because the test rig had apt-installed sshpass itself (s289).
    #
    # Best-effort ON PURPOSE, and not in BASE_PKGS: on RHEL-family sshpass comes from
    # EPEL, whose enablement above is itself `|| true`, and this script runs under
    # `set -e`. Making it mandatory would turn "no EPEL" into a failed install for
    # everyone — trading a backup-destination bug for a total install failure. When
    # it is missing the agent now says so by name, and key auth is unaffected.
    if ! run "Installing sshpass (password-authenticated SFTP backups)" pkg_install sshpass; then
        warn "sshpass could not be installed — SFTP backup destinations that authenticate"
        warn "by PASSWORD will not work. Install it manually, or use an SSH key instead."
    fi

    # Build tools required for Rust compilation (cmake for aws-lc-sys, gcc for ring)
    if [ "$INSTALL_FROM_RELEASE" != "1" ]; then
        if [ "$PKG_MGR" = "apt" ]; then
            run "Installing build tools (build-essential, cmake, pkg-config, libssl-dev)" \
                pkg_install build-essential cmake pkg-config libssl-dev
        else
            run "Installing build tools (gcc, cmake, make, pkg-config, openssl-devel)" \
                pkg_install gcc gcc-c++ cmake make pkg-config openssl-devel
        fi
        log "Build tools installed"
    fi

    log "Base packages installed"
}

# Docker's convenience script points each distro at its own repo path under
# download.docker.com/linux/<distro>. For the RHEL rebuilds that path is a trap:
# `linux/rocky/9/` EXISTS and serves valid metadata, but upstream fills it with
# containerd.io and the plugins only — no docker-ce, no docker-ce-cli. So on
# Rocky the script cheerfully adds the repo and the very next command dies with
# `Error: Unable to find a match: docker-ce docker-ce-cli`, aborting the install
# at step 3 of 15. AlmaLinux fares worse still: it is not in the script's distro
# list at all, so it never reaches a repo.
#
# The packages under `linux/centos/$releasever` are plain el$releasever builds
# that install cleanly on every RHEL rebuild (that path carried 198 docker-ce
# RPMs when this was written, against rocky's 0), so point the clones there
# ourselves rather than at a directory upstream does not fill.
docker_repo_rhel_clone() {
    cat > /etc/yum.repos.d/docker-ce.repo << 'REPOEOF'
[docker-ce-stable]
name=Docker CE Stable - $basearch
baseurl=https://download.docker.com/linux/centos/$releasever/$basearch/stable
enabled=1
gpgcheck=1
gpgkey=https://download.docker.com/linux/centos/gpg
REPOEOF
}

# EL10 ships neither the iptables command nor, in the base kernel packages, the
# `addrtype` match Docker's NAT rules use: dockerd exits at start without them.
docker_el_netfilter() {
    if ! command -v iptables > /dev/null 2>&1; then
        run "Installing iptables (needed by Docker)" dnf install -y iptables-nft
    fi
    modinfo xt_addrtype > /dev/null 2>&1 && return 0
    run "Installing kernel-modules-extra (needed by Docker)" \
        dnf install -y "kernel-modules-extra-$(uname -r)" || true
    if ! modinfo xt_addrtype > /dev/null 2>&1; then
        error "Docker needs the xt_addrtype kernel module, and there is none for the running kernel $(uname -r)."
        error "Run: dnf upgrade -y kernel && dnf install -y kernel-modules-extra && reboot — then run the installer again."
        exit 1
    fi
}

install_docker() {
    header "Docker"

    if command -v docker &> /dev/null; then
        log "Docker already installed: $(docker --version | head -1)"
    else
        local DOCKER_OS_ID=""
        [ -f /etc/os-release ] && DOCKER_OS_ID=$(. /etc/os-release && echo "${ID:-}")

        case "$DOCKER_OS_ID" in
            rocky|almalinux|centos|rhel|ol)
                docker_repo_rhel_clone
                # --allowerasing is precautionary, not load-bearing: a stock
                # rockylinux:9 has no conflicting runtime and installs fine
                # without it (checked). It is here because RHEL-family CLOUD
                # images commonly preinstall podman/runc, which containerd.io
                # obsoletes — and dnf aborts the whole transaction on a conflict
                # rather than substituting.
                run "Installing Docker (docker-ce, el-clone repo)" \
                    bash -c 'dnf install -y --allowerasing docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin'
                ;;
            *)
                run "Installing Docker (get.docker.com — takes a minute)" \
                    bash -c 'curl -fsSL https://get.docker.com | sh'
                ;;
        esac
        if ! command -v docker &> /dev/null; then
            error "Docker installation failed — see $INSTALL_LOG"
            exit 1
        fi
        log "Docker installed: $(docker --version | head -1)"
    fi
    # Outside the branch above: a re-run after a daemon that would not start
    # finds the docker command already there.
    case "$(. /etc/os-release 2>/dev/null && echo "${ID:-}")" in
        rocky|almalinux|centos|rhel|ol)
            docker_el_netfilter
            systemctl reset-failed docker.service docker.socket > /dev/null 2>&1 || true
            ;;
    esac
    # After the repair above: starting first would end the install under set -e.
    systemctl enable --now docker > /dev/null 2>&1
    local dv
    dv=$(docker --version 2>/dev/null | sed -n 's/^Docker version \([0-9.]*\).*/\1/p')
    svc_ok "Docker${dv:+ $dv}"
}

install_nginx() {
    header "Nginx"

    if command -v nginx &> /dev/null; then
        log "Nginx already installed"
    else
        run "Installing Nginx" pkg_install nginx
        systemctl enable --now nginx > /dev/null 2>&1
        if ! command -v nginx &> /dev/null; then
            error "Nginx installation failed — see $INSTALL_LOG"
            exit 1
        fi
        log "Nginx installed"
    fi
    local nv
    nv=$(nginx -v 2>&1 | sed -n 's|^nginx version: nginx/\([0-9.]*\).*|\1|p')
    svc_ok "Nginx${nv:+ $nv}"
}

install_node() {
    header "Node.js (for frontend build)"

    # Skip if using pre-built release (frontend comes as tarball)
    if [ "$INSTALL_FROM_RELEASE" = "1" ]; then
        log "Skipping Node.js (using pre-built frontend)"
        return
    fi

    if command -v node &> /dev/null; then
        log "Node.js already installed: $(node --version)"
        # The frontend build (Vite 8) needs Node ^20.19 or >=22.12; an older one
        # dies mid-build with a syntax error. Refuse now, with the reason.
        if ! node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit((a===20&&b>=19)||(a===22&&b>=12)||a>22?0:1)' 2>/dev/null; then
            error "Node.js $(node --version) is too old to build the frontend: need 20.19+ (or 22.12+)."
            error "Upgrade Node.js and re-run, or install from a release (no Node needed)."
            exit 1
        fi
    else
        # `set -o pipefail` inside the wrapper is load-bearing: without it a
        # failed nodesource curl pipes nothing into `bash -` (which exits 0),
        # the `&&` then installs the distro's much-older Node, and the build
        # later dies cryptically. With pipefail the curl failure aborts here.
        if [ "$PKG_MGR" = "apt" ]; then
            run "Installing Node.js 20 LTS (nodesource)" \
                bash -c 'set -o pipefail; curl -fsSL https://deb.nodesource.com/setup_20.x | bash - && apt-get install -y nodejs'
        else
            run "Installing Node.js 20 LTS (nodesource)" \
                bash -c "set -o pipefail; curl -fsSL https://rpm.nodesource.com/setup_20.x | bash - && $PKG_MGR install -y nodejs"
        fi
        if ! command -v node &> /dev/null; then
            error "Node.js installation failed — see $INSTALL_LOG"
            exit 1
        fi
        log "Node.js installed: $(node --version)"
    fi
}

# ── Directories ──────────────────────────────────────────────────────────
# SELinux: a minimal EL image has no /var/www, so `mkdir` here creates it (and
# acme) as var_t, which nginx may not read: every Let's Encrypt HTTP-01 check
# failed. The distro policy already names the right types; apply them. No-op
# where restorecon is absent.
label_web_root() {
    command -v restorecon > /dev/null 2>&1 || return 0
    restorecon /var/www 2>/dev/null || true
    restorecon -R /var/www/acme 2>/dev/null || true
}

create_directories() {
    header "Creating Directories"

    mkdir -p -m 0700 "$CONFIG_DIR"
    mkdir -p /var/run/dockpanel
    mkdir -p /etc/dockpanel/ssl
    mkdir -p /var/backups/dockpanel
    mkdir -p /var/www/acme
    label_web_root

    # Ensure socket directory persists across tmpfiles cleanup/reboot
    echo "d /run/dockpanel 0755 root root -" > /etc/tmpfiles.d/dockpanel.conf

    # Create all directories required by the agent unit's ReadWritePaths, DERIVED
    # FROM THE UNIT rather than hand-mirrored here.
    #
    # Two different failure modes make this load-bearing, and the `-` prefix is
    # what separates them:
    #   * an UNPREFIXED entry that does not exist fails the namespace mount, and
    #     the agent does not start at all — loud, and therefore self-correcting.
    #   * a `-`-prefixed entry means "bind IF IT EXISTS". When it is absent
    #     systemd skips it silently, the unit starts and reports success, and
    #     every write under that path fails with `Read-only file system` for the
    #     lifetime of the namespace. Creating the directory afterwards does not
    #     help: the mount namespace is fixed at start, so only a restart recovers.
    #
    # This list was hand-copied into setup.sh AND update.sh and drifted (s269:
    # /var/spool/cron reached the unit and setup.sh but never update.sh, so an
    # upgraded box without a cron spool got a silently unwritable one — the exact
    # defect s268 had just fixed, re-entering through the upgrade door).
    # Deriving it from the single-source unit removes the drift, not one instance.
    _rwp="$(agent_rwp_dirs)"
    [ -n "$_rwp" ] && mkdir -p $_rwp
    # Paths the agent reaches through an escape hatch or that are not RWP entries.
    mkdir -p /run/opendkim /var/lib/nginx /var/lib/dpkg /var/cache/apt /var/lib/apt
    mkdir -p /var/lib/dockpanel/git /var/lib/dockpanel/recordings /var/cache/nginx/fastcgi
    touch /etc/opendkim.conf /run/nginx.pid 2>/dev/null || true

    log "Directories created"
}

# ── Secrets ──────────────────────────────────────────────────────────────
generate_secrets() {
    header "Generating Secrets"

    # Agent token (persistent — reuse if exists)
    if [ -f "$CONFIG_DIR/agent.token" ]; then
        AGENT_TOKEN=$(cat "$CONFIG_DIR/agent.token")
        log "Agent token: reusing existing"
    else
        AGENT_TOKEN=$(openssl rand -hex 16)
        echo "$AGENT_TOKEN" > "$CONFIG_DIR/agent.token"
        chmod 600 "$CONFIG_DIR/agent.token"
        log "Agent token: generated"
    fi

    # Reuse from existing api.env if present (idempotent reinstall)
    if [ -f "$CONFIG_DIR/api.env" ]; then
        EXISTING_DB_PW=$(grep '^DATABASE_URL=' "$CONFIG_DIR/api.env" 2>/dev/null | sed 's|.*://dockpanel:\(.*\)@.*|\1|' || true)
        EXISTING_JWT=$(grep '^JWT_SECRET=' "$CONFIG_DIR/api.env" 2>/dev/null | cut -d= -f2- || true)
    fi

    if [ -n "${EXISTING_DB_PW:-}" ] && [ -n "${EXISTING_JWT:-}" ]; then
        DB_PASSWORD="$EXISTING_DB_PW"
        JWT_SECRET="$EXISTING_JWT"
        log "DB password: reusing existing"
        log "JWT secret: reusing existing"
    else
        DB_PASSWORD=$(openssl rand -hex 24)
        JWT_SECRET=$(openssl rand -hex 32)
        log "DB password: generated"
        log "JWT secret: generated"
    fi
}

# ── PostgreSQL ───────────────────────────────────────────────────────────
setup_database() {
    header "PostgreSQL Database"

    if docker ps --format '{{.Names}}' | grep -c "^${DB_CONTAINER}$" >/dev/null; then
        log "PostgreSQL container already running"
    elif docker ps -a --format '{{.Names}}' | grep -c "^${DB_CONTAINER}$" >/dev/null; then
        log "Starting existing PostgreSQL container..."
        docker start "$DB_CONTAINER" > /dev/null 2>&1
    else
        # Remove stale volume from previous failed install (PostgreSQL ignores
        # POSTGRES_PASSWORD when an existing data directory is found, causing
        # password mismatch if the password was regenerated)
        if docker volume inspect dockpanel-pgdata > /dev/null 2>&1; then
            warn "Removing stale database volume from previous install..."
            docker volume rm dockpanel-pgdata > /dev/null 2>&1 || true
        fi

        # POSTGRES_PASSWORD is passed via the environment (bare `-e` inherits),
        # so the secret never appears in the logged command line.
        POSTGRES_PASSWORD="$DB_PASSWORD" \
        run "Creating PostgreSQL 16 container (pulls the image on first install)" \
            docker run -d \
            --name "$DB_CONTAINER" \
            --restart unless-stopped \
            -e POSTGRES_DB=dockpanel \
            -e POSTGRES_USER=dockpanel \
            -e POSTGRES_PASSWORD \
            -p "127.0.0.1:${DB_PORT}:5432" \
            -v dockpanel-pgdata:/var/lib/postgresql/data \
            postgres:16-alpine
        log "PostgreSQL container created (port $DB_PORT)"
    fi

    # Wait for PostgreSQL to be ready — ON THE TRANSPORT THE PROBE BELOW USES.
    #
    # ⚠ A readiness poll that omits the host answers over the container's own
    # unix socket, and the official image runs a SOCKET-ONLY temporary server
    # for the duration of initdb (started with an empty listen_addresses) before
    # it execs the real one. So a socket poll reports the database ready while
    # nothing is listening on TCP yet — measured at ~1.0-1.1s on an idle box and
    # over 20s on a loaded one, against a 2s poll grid — and the password probe
    # directly below, which MUST use the bridge address to land on the
    # scram-sha-256 rule, is then refused at the transport layer.
    #
    # The installer cannot tell a refused connection from a rejected password, so
    # it reads that as a mismatch and takes one of two wrong branches on a
    # database that is perfectly healthy: it prints "Database rejects this
    # install's password" and reconciles for no reason, or the ALTER lands in the
    # same window, fails, and the whole install aborts telling a brand-new
    # operator to destroy their volume. Polling the same transport the consumer
    # uses closes the window by construction — the temporary server cannot answer
    # over TCP at all.
    #
    # The trailing socket check is the no-bridge-address escape hatch: a
    # container on host networking has no address for the loop to poll, and the
    # password probe below cannot run against it either (it degrades to the
    # reconcile). Reaching it costs a full minute of waiting, which is why it is
    # placed AFTER the loop rather than inside it — an in-loop fallback would
    # fire on any box where the address is momentarily absent and silently
    # restore the very race this closes.
    if run "Waiting for PostgreSQL to accept connections" bash -c \
        "for i in \$(seq 1 30); do
             h=\$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $DB_CONTAINER 2>/dev/null | awk '{print \$1}')
             [ -n \"\$h\" ] && docker exec $DB_CONTAINER pg_isready -h \"\$h\" -U dockpanel && exit 0
             sleep 2
         done
         echo 'no TCP listener after 60s — falling back to a socket check (container has no bridge address?)'
         docker exec $DB_CONTAINER pg_isready -U dockpanel && exit 0
         exit 1"; then
        log "PostgreSQL ready"
    else
        error "PostgreSQL did not become ready within 60s"
        exit 1
    fi

    # Make the database agree with the password this install is about to write.
    #
    # The container is created ONCE, here, with whatever password this run holds;
    # api.env is not written until several steps later. So an install that dies
    # in between — a transient download failure is enough, and the failure
    # message tells the operator "re-running the installer is safe" — leaves a
    # container holding password A and no api.env at all. The next run finds no
    # api.env, generates password B, finds the container already present, starts
    # it unchanged, and writes B. The panel then crash-loops for ever on
    # `password authentication failed for user "dockpanel"`, and re-running never
    # helps because each run only mints another password the container has never
    # heard of. The reuse branch above cannot catch it: it keys on api.env
    # existing, which in this window it does not.
    #
    # Probe first with the target password, so a healthy install does no work and
    # an operator who has already fixed this by hand is not second-guessed. Only
    # when the database genuinely refuses it do we recover the password the
    # container was created with — the one value guaranteed to still work — and
    # ALTER the role. Both values are hex, from `openssl rand -hex`, so neither
    # can carry a quote into the SQL.
    # ⚠ THE PROBE MUST ACTUALLY AUTHENTICATE, and the obvious way of writing it
    # does not. The official Postgres image ships a pg_hba that trusts BOTH
    # `local` and `host 127.0.0.1/32`, so `docker exec … psql -U dockpanel`
    # connects over the container's own socket and succeeds with ANY password —
    # including the wrong one this check exists to detect. Written that way, the
    # branch below never ran, and a box left with mismatched credentials by an
    # interrupted install stayed broken exactly as it did before this check was
    # added: the API crash-looping on "password authentication failed".
    #
    # Only the trailing `host all all all scram-sha-256` rule demands a password,
    # and the way to land on it from here is the container's own BRIDGE address —
    # the same rule the API's TCP connection to the published port lands on.
    # Verified as a two-cell experiment on a real box: over the local socket a
    # deliberately wrong password is ACCEPTED; over the bridge address it is
    # REJECTED while the right one succeeds.
    local db_probe_host
    db_probe_host=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
        "$DB_CONTAINER" 2>/dev/null | awk '{print $1}')
    # No bridge address ⇒ we cannot verify, so fall through to the reconcile
    # rather than assume health. Re-setting the role to the password we are about
    # to write is idempotent when it already matches.
    if [ -z "$db_probe_host" ] || ! docker exec -e PGPASSWORD="$DB_PASSWORD" "$DB_CONTAINER" \
            psql -h "$db_probe_host" -U dockpanel -d dockpanel -c 'SELECT 1' >/dev/null 2>&1; then
        warn "Database rejects this install's password — reconciling"
        local container_pw
        container_pw=$(docker inspect "$DB_CONTAINER" \
            --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
            | sed -n 's/^POSTGRES_PASSWORD=//p' | head -1)
        if [ -n "$container_pw" ] && docker exec -e PGPASSWORD="$container_pw" "$DB_CONTAINER" \
                psql -U dockpanel -d dockpanel \
                -c "ALTER USER dockpanel WITH PASSWORD '${DB_PASSWORD}';" >/dev/null 2>&1; then
            log "Database password reconciled with $CONFIG_DIR/api.env"
        else
            error "The database will not accept this install's password, and the password"
            error "it was created with could not be recovered. The panel cannot start."
            error ""
            error "TRY THIS FIRST — re-run the installer. It is safe, it keeps your data,"
            error "and it resolves this on its own in the common case:"
            error "  bash $0"
            error ""
            # ⚠ The by-hand recovery is only actionable once api.env EXISTS, and it
            # is written by create_services — several steps AFTER this function. On a
            # first install that aborts here the file is absent, so printing it
            # unconditionally left "destroy your volume" as the only instruction a
            # brand-new operator could actually follow.
            if [ -f "$CONFIG_DIR/api.env" ]; then
                error "Or set the role's password by hand to the one the panel expects:"
                error "  docker exec -it $DB_CONTAINER psql -U dockpanel -d dockpanel"
                error "  ALTER USER dockpanel WITH PASSWORD '<the DATABASE_URL password in $CONFIG_DIR/api.env>';"
                error ""
                error "Only if neither works, and it LOSES ALL DATABASE DATA:"
            else
                error "This install had not yet written $CONFIG_DIR/api.env, so there is no"
                error "stored password to match by hand. If re-running does not help — and"
                error "this LOSES ALL DATABASE DATA, which on a first install is none:"
            fi
            error "  docker rm -f $DB_CONTAINER && docker volume rm dockpanel-pgdata"
            exit 1
        fi
    fi
}

# ── Download Pre-built Binaries ──────────────────────────────────────────
INSTALLED_VERSION=""

# fetch_asset <asset-name> <dest> — download to a QUARANTINE temp file next to
# dest, verify its sha256 against the release checksums.txt, and only move it
# onto the live path AFTER it verifies — so the live executable path never
# holds unverified bytes (a mismatch aborts without touching the old binary).
# A checksum MISMATCH is fatal; a missing manifest only warns (availability
# must not brick an install, integrity must). Sets FETCH_VERIFIED=1/0 so the
# caller can report honestly whether a checksum was actually compared.
FETCH_VERIFIED=0

# dp_fetch <url> <out> — download, retrying the failures curl's own --retry will
# not.
#
# `--retry` covers connection refusals, timeouts and some HTTP codes. It does NOT
# cover a connection dropped MID-TRANSFER, which exits 56 — and 56 is precisely
# what the release CDN has now returned on three separate installs across two
# sessions, each time aborting the install at the binary download. `curl` grew
# `--retry-all-errors` for exactly this, but it landed in 7.71 and Ubuntu 20.04,
# which this installer supports, ships 7.68 — so the loop lives in shell, where
# every supported box can run it.
#
# ⚠ `rc=$?` on the line after a bare `if` reads 0, because a false `if` with no
# `else` is itself a success — the bug that shipped inside the last fix written
# for this same failure. Capture with `|| rc=$?` on the command itself.
dp_fetch() {
    local url="$1" out="$2" attempt=1 rc=0
    while [ "$attempt" -le 3 ]; do
        rc=0
        curl --retry 3 --retry-delay 2 -sfL "$url" -o "$out" || rc=$?
        [ "$rc" -eq 0 ] && return 0
        plog "  fetch attempt ${attempt}/3 exited ${rc} — $url"
        rm -f "$out"
        attempt=$((attempt + 1))
        [ "$attempt" -le 3 ] && sleep 3
    done
    return "$rc"
}

fetch_asset() {
    local asset="$1" dest="$2"
    local tmp="${dest}.dpdl.$$"
    FETCH_VERIFIED=0
    if ! run "Downloading ${asset}" dp_fetch "${BASE_URL}/${asset}" "$tmp"; then
        rm -f "$tmp"
        error "Download failed after 3 attempts: ${asset} — see $INSTALL_LOG"
        exit 1
    fi
    if [ -s "$CHECKSUMS_FILE" ]; then
        local want got
        want=$(awk -v n="$asset" '$2 == n {print $1; exit}' "$CHECKSUMS_FILE")
        if [ -n "$want" ]; then
            got=$(sha256sum "$tmp" | awk '{print $1}')
            if [ "$want" != "$got" ]; then
                rm -f "$tmp"
                error "Checksum MISMATCH for ${asset} — refusing to install a corrupt binary"
                plog "expected $want got $got"
                exit 1
            fi
            FETCH_VERIFIED=1
        fi
    fi
    # Atomic swap into the live path (never `cp` onto a running binary).
    mv -f "$tmp" "$dest"
}

# Truthful post-download line — "verified" ONLY when a checksum was compared.
fetched_msg() {
    local what="$1" path="$2"
    if [ "$FETCH_VERIFIED" = "1" ]; then
        log "${what} downloaded + verified ($(du -h "$path" | cut -f1))"
    else
        log "${what} downloaded ($(du -h "$path" | cut -f1)) — checksum not verified"
    fi
}

download_binaries() {
    header "Downloading Pre-built Binaries"

    # Which release to install.
    #
    # install.sh already reads DOCKPANEL_VERSION and clones that ref — but this,
    # its only consumer, used to always fetch releases/latest. So
    # `DOCKPANEL_VERSION=v2.31.2 install.sh` produced a v2.31.2 tree running
    # v2.34.2 binaries and printed "Version: v2.34.2" at the end (s261). Unit
    # files, nginx templates and install-agent.sh are deployed from the tree,
    # so that skew is the same class that stranded the v2.8.13 -> v2.8.14
    # upgrade path. Honour the pin here; `main` (the default) means "latest".
    local RELEASE_TAG
    if [ -n "${DOCKPANEL_VERSION:-}" ] && [ "${DOCKPANEL_VERSION}" != "main" ]; then
        RELEASE_TAG="$DOCKPANEL_VERSION"
        case "$RELEASE_TAG" in
            [0-9]*) RELEASE_TAG="v$RELEASE_TAG" ;;
        esac
        log "Pinned release: $RELEASE_TAG (DOCKPANEL_VERSION)"
    else
        RELEASE_TAG=$(latest_release_tag "$GITHUB_REPO") || RELEASE_TAG=""
        [ -z "$RELEASE_TAG" ] || log "Latest release: $RELEASE_TAG"
    fi

    if [ -z "$RELEASE_TAG" ]; then
        error "Could not determine latest release. Check https://github.com/${GITHUB_REPO}/releases, or pin one: DOCKPANEL_VERSION=vX.Y.Z"
        exit 1
    fi
    INSTALLED_VERSION="$RELEASE_TAG"
    BASE_URL="https://github.com/${GITHUB_REPO}/releases/download/${RELEASE_TAG}"

    # Checksum manifest first — every later download is verified against it.
    # mktemp (root-owned, O_EXCL, unpredictable) so a local user can't pre-seed
    # a manifest that would make a tampered binary "verify".
    CHECKSUMS_FILE=$(umask 077; mktemp /tmp/dockpanel-checksums.XXXXXX 2>/dev/null || echo "")
    # Through dp_fetch like every other release download, including this file's
    # own. This line kept a bare `curl --retry` after dp_fetch was written eleven
    # lines above it, so the one fetch that decides whether ANY binary gets
    # verified was the one still exposed to a mid-transfer drop — and its failure
    # is a warning, so a transient blip silently downgraded the whole install to
    # unverified. The fail-open policy is deliberate and is unchanged: three
    # attempts, then warn and continue.
    if [ -z "$CHECKSUMS_FILE" ] || ! dp_fetch "${BASE_URL}/checksums.txt" "$CHECKSUMS_FILE" 2>/dev/null; then
        warn "checksums.txt not available — skipping integrity verification"
        : > "$CHECKSUMS_FILE" 2>/dev/null || CHECKSUMS_FILE=""
    fi

    # Stop running services before overwriting their binaries. Re-running the
    # installer with services active causes `curl -o` to fail with "Text file
    # busy" (exit 23) because Linux refuses to overwrite a running executable.
    # systemctl stop is a no-op if the unit is inactive or missing.
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop dockpanel-api dockpanel-agent 2>/dev/null || true
    fi

    fetch_asset "dockpanel-agent-linux-${DL_ARCH}" "$AGENT_BIN"
    chmod +x "$AGENT_BIN"
    fetched_msg "Agent" "$AGENT_BIN"

    fetch_asset "dockpanel-api-linux-${DL_ARCH}" "$API_BIN"
    chmod +x "$API_BIN"
    fetched_msg "API" "$API_BIN"

    fetch_asset "dockpanel-cli-linux-${DL_ARCH}" "$CLI_BIN"
    chmod +x "$CLI_BIN"
    fetched_msg "CLI" "$CLI_BIN"

    local FE_TARBALL
    FE_TARBALL=$(umask 077; mktemp /tmp/dockpanel-frontend.XXXXXX.tar.gz 2>/dev/null || echo /tmp/dockpanel-frontend.tar.gz)
    fetch_asset "dockpanel-frontend.tar.gz" "$FE_TARBALL"

    # Extract frontend — need a target directory
    local FE_DIR="/opt/dockpanel/frontend"
    mkdir -p "$FE_DIR"
    tar xzf "$FE_TARBALL" -C "$FE_DIR"
    rm -f "$FE_TARBALL"
    [ -n "$CHECKSUMS_FILE" ] && rm -f "$CHECKSUMS_FILE"

    # If dist/ is nested inside, flatten it
    if [ -d "$FE_DIR/dist" ]; then
        FRONTEND_DIST="$FE_DIR/dist"
    else
        FRONTEND_DIST="$FE_DIR"
    fi

    log "Frontend extracted to $FRONTEND_DIST"
}

# ── Cargo Build with Progress ────────────────────────────────────────────
cargo_build_with_progress() {
    local src_dir="$1"
    local label="$2"
    local count=0
    local start_time
    start_time=$(date +%s)

    (cd "$src_dir" && $CARGO_CMD build --release 2>&1) | while IFS= read -r line; do
        if echo "$line" | grep -cE '^\s*Compiling ' >/dev/null; then
            count=$((count + 1))
            local crate_name
            crate_name=$(echo "$line" | sed 's/.*Compiling \([^ ]*\).*/\1/')
            local elapsed=$(( $(date +%s) - start_time ))
            printf "\r    ${DIM}%s: %d crates (%ds) → %s${NC}                    " "$label" "$count" "$elapsed" "$crate_name" >&2
        elif echo "$line" | grep -cE '^\s*Finished ' >/dev/null; then
            local elapsed=$(( $(date +%s) - start_time ))
            printf "\r    ${DIM}%s: %d crates compiled in %ds${NC}                              \n" "$label" "$count" "$elapsed" >&2
        fi
    done
}

# ── Build Binaries ───────────────────────────────────────────────────────
build_binaries() {
    header "Building Binaries"

    # Check for Rust toolchain
    if command -v cargo &> /dev/null; then
        CARGO_CMD="cargo"
    elif [ -f "$HOME/.cargo/bin/cargo" ]; then
        CARGO_CMD="$HOME/.cargo/bin/cargo"
    else
        log "Installing Rust toolchain..."
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y > /dev/null 2>&1
        CARGO_CMD="$HOME/.cargo/bin/cargo"
    fi
    # The agent's dependencies (sysinfo 0.40) need rustc 1.95+; an older distro
    # toolchain dies mid-build. Refuse now, with the reason.
    rustc_ver=$("$(dirname "$(command -v "$CARGO_CMD" 2>/dev/null || echo "$CARGO_CMD")")/rustc" --version 2>/dev/null | cut -d' ' -f2)
    if [ -z "$rustc_ver" ] || [ "$(printf '1.95.0\n%s\n' "${rustc_ver%%-*}" | sort -V | head -n1)" != "1.95.0" ]; then
        error "Rust ${rustc_ver:-none} is too old to build DockPanel: need 1.95+ (rustc)."
        error "Run 'rustup update stable' and re-run, or install from a release (no Rust needed)."
        exit 1
    fi

    # Stop running services so cp can overwrite their binaries (see note in
    # download_binaries — same "Text file busy" trap).
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop dockpanel-api dockpanel-agent 2>/dev/null || true
    fi

    # Build agent
    log "Building agent..."
    cargo_build_with_progress "$AGENT_SRC" "Agent"
    cp "$AGENT_SRC/target/release/dockpanel-agent" "$AGENT_BIN"
    chmod +x "$AGENT_BIN"
    log "Agent built ($(du -h "$AGENT_BIN" | cut -f1))"

    # Build API
    log "Building API..."
    cargo_build_with_progress "$API_SRC" "API"
    cp "$API_SRC/target/release/dockpanel-api" "$API_BIN"
    chmod +x "$API_BIN"
    log "API built ($(du -h "$API_BIN" | cut -f1))"

    # Build CLI
    log "Building CLI..."
    cargo_build_with_progress "$CLI_SRC" "CLI"
    cp "$CLI_SRC/target/release/dockpanel" "$CLI_BIN"
    chmod +x "$CLI_BIN"
    log "CLI built ($(du -h "$CLI_BIN" | cut -f1))"

    INSTALLED_VERSION=$(git -C "$REPO_DIR" describe --tags --always 2>/dev/null || echo "")
    INSTALLED_VERSION="${INSTALLED_VERSION:+${INSTALLED_VERSION} (built from source)}"
}

# ── Build Frontend ───────────────────────────────────────────────────────
build_frontend() {
    header "Building Frontend"

    if [ ! -d "$FRONTEND_DIR" ]; then
        warn "Frontend source not found at $FRONTEND_DIR — skipping"
        return
    fi

    log "Installing npm dependencies..."
    # `npm ci` installs EXACTLY the committed package-lock.json — the tree the
    # audit gates actually scanned. `npm install` re-resolves and can pull
    # versions no scanner here has ever seen, which silently un-ships a
    # dependency patch. Keep the fallback (a box whose lock has drifted should
    # still install) but never let it happen quietly, and never discard the
    # reason: sending both streams to /dev/null is how the RHEL agent install
    # failed for a year printing nothing at all.
    if ! (cd "$FRONTEND_DIR" && npm ci --silent); then
        warn "npm ci failed (reason above) — falling back to 'npm install'"
        warn "Dependencies will be RE-RESOLVED; the tree may differ from the audited lockfile"
        if ! (cd "$FRONTEND_DIR" && npm install --silent); then
            error "npm install also failed — the frontend build below will likely fail too"
        fi
    fi

    log "Building frontend..."
    (cd "$FRONTEND_DIR" && npx vite build 2>&1 | tail -3)
    log "Frontend built at $FRONTEND_DIR/dist/"
}

# ── Systemd Services ─────────────────────────────────────────────────────
create_services() {
    header "Systemd Services"

    # Agent service — deploy from repo (single source of truth: panel/agent/dockpanel-agent.service)
    cp "$AGENT_SRC/dockpanel-agent.service" /etc/systemd/system/dockpanel-agent.service
    chmod 644 /etc/systemd/system/dockpanel-agent.service

    # MCP server — deploy from repo (single source of truth: panel/mcp/dockpanel-mcp.service).
    # Installed but deliberately NOT enabled/started: v1 has no settings toggle
    # or mint-key UI yet (session 2), so a fresh install would just log
    # "no panel API key configured" forever. `systemctl enable --now
    # dockpanel-mcp` is a documented manual step once an operator has minted a
    # key at Settings → API Keys and saved it to /etc/dockpanel/mcp.token.
    if [ -f "$MCP_SRC/dockpanel-mcp.service" ]; then
        cp "$MCP_SRC/dockpanel-mcp.service" /etc/systemd/system/dockpanel-mcp.service
        chmod 644 /etc/systemd/system/dockpanel-mcp.service
    fi

    # API service
    cat > /etc/systemd/system/dockpanel-api.service << 'EOF'
[Unit]
Description=DockPanel API
After=network.target docker.service dockpanel-agent.service
Wants=dockpanel-agent.service
StartLimitBurst=5
StartLimitIntervalSec=60

[Service]
Type=simple
ExecStart=/usr/local/bin/dockpanel-api
Restart=always
RestartSec=5
Environment=RUST_LOG=info
EnvironmentFile=/etc/dockpanel/api.env
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectSystem=no
ReadWritePaths=/var/run/dockpanel /tmp
MemoryMax=1G
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

    # API environment — determine BASE_URL from domain or leave empty for IP access
    local API_BASE_URL=""
    if [ -n "$PANEL_DOMAIN" ]; then
        API_BASE_URL="https://${PANEL_DOMAIN}"
    fi

    cat > "$CONFIG_DIR/api.env" << EOF
DATABASE_URL=postgresql://dockpanel:${DB_PASSWORD}@127.0.0.1:${DB_PORT}/dockpanel
JWT_SECRET=${JWT_SECRET}
AGENT_SOCKET=/var/run/dockpanel/agent.sock
AGENT_TOKEN=${AGENT_TOKEN}
LISTEN_ADDR=127.0.0.1:3080
BASE_URL=${API_BASE_URL}
EOF
    chmod 600 "$CONFIG_DIR/api.env"

    systemctl daemon-reload

    # Start agent
    systemctl enable dockpanel-agent > /dev/null 2>&1
    systemctl restart dockpanel-agent

    if wait_for_unit dockpanel-agent; then
        log "Agent service running"
    else
        error "Agent failed to start"
        journalctl -u dockpanel-agent --no-pager -n 10
        exit 1
    fi

    # Start API
    systemctl enable dockpanel-api > /dev/null 2>&1
    systemctl restart dockpanel-api

    if wait_for_unit dockpanel-api; then
        log "API service running"
    else
        error "API failed to start"
        journalctl -u dockpanel-api --no-pager -n 10
        exit 1
    fi
}

# ── Panel TLS ────────────────────────────────────────────────────────────
# The panel's very first screen asks the operator to CREATE an admin password.
# Without a domain there is no Let's Encrypt certificate, and the panel used to
# serve that screen over plain HTTP — putting the credential on the wire in
# cleartext on the exact path the README advertises. A self-signed certificate
# is not a trusted certificate, but a browser warning the operator can reason
# about beats a password nobody can see leaving the machine.
detect_server_ip() {
    curl -sf --max-time 5 https://api.ipify.org 2>/dev/null || \
    hostname -I 2>/dev/null | awk '{print $1}' || \
    echo ""
}

generate_self_signed_panel_cert() {
    local ip="$1"
    local dir="${CONFIG_DIR}/ssl"

    mkdir -p "$dir"
    chmod 700 "$dir"

    # Idempotent — never clobber a certificate the operator may have replaced
    # with their own, and never regenerate on a re-run (that would invalidate
    # the fingerprint anyone has already accepted in their browser).
    if [ -s "$dir/panel.crt" ] && [ -s "$dir/panel.key" ]; then
        return 0
    fi

    # Name every address the panel can actually be reached on, not just the
    # public one: on a NAT'd or LAN box the operator types the local address,
    # and a certificate that doesn't name it adds a second, avoidable warning
    # on top of the untrusted-issuer one.
    local san="DNS:localhost,IP:127.0.0.1"
    [ -n "$ip" ] && san="${san},IP:${ip}"
    local local_ip
    for local_ip in $(hostname -I 2>/dev/null || true); do
        # IPv4/IPv6 literals only, and never repeat one already listed.
        case ",${san}," in
            *",IP:${local_ip},"*) continue ;;
        esac
        san="${san},IP:${local_ip}"
    done

    # -addext needs OpenSSL 1.1.1+. Every distro we support ships 3.x, but fall
    # back to a SAN-less certificate rather than dropping to plain HTTP.
    if openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
            -subj "/CN=${ip:-dockpanel}" -addext "subjectAltName=${san}" \
            -keyout "$dir/panel.key" -out "$dir/panel.crt" > /dev/null 2>&1 ||
       openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
            -subj "/CN=${ip:-dockpanel}" \
            -keyout "$dir/panel.key" -out "$dir/panel.crt" > /dev/null 2>&1; then
        chmod 600 "$dir/panel.key"
        chmod 644 "$dir/panel.crt"
        return 0
    fi

    rm -f "$dir/panel.key" "$dir/panel.crt"
    return 1
}

# ── Nginx for Panel ──────────────────────────────────────────────────────
# ── Default-server catch-all (#136) ─────────────────────────────────────
# Removing the distro `default` vhost leaves the panel as the ONLY server block
# on its :80/:443 sockets, and nginx sends every request no server_name matches
# to the only/first block there. So `https://anything.example/` — a site that
# has no `listen 443` yet, a subdomain that only points at the box, HSTS with
# includeSubDomains forcing https before a certificate exists — landed on the
# admin login. A dedicated default_server on the same sockets answers those
# instead: port 80 drops the connection, port 443 refuses the TLS handshake
# (ssl_reject_handshake, nginx >= 1.19.4: no certificate needed, nothing leaks).
# Domain mode only: with no PANEL_DOMAIN the panel IS the intended answer for a
# bare IP. `$1` is the interface IP the panel and every site vhost bind to
# (empty = wildcard). Rolled back by `nginx -t`: a second default_server on the
# same socket (an operator's own vhost) must never take nginx down.
write_default_catchall() {
    local bind_ip="${1:-}" conf="/etc/nginx/conf.d/00-dockpanel-default.conf" l80 l443
    mkdir -p /etc/nginx/conf.d
    if [ -n "$bind_ip" ]; then
        l80="listen ${bind_ip}:80 default_server;"
        l443="listen ${bind_ip}:443 ssl default_server;"
    else
        l80="listen 80 default_server;"
        l443="listen 443 ssl default_server;"
    fi
    cat > "$conf" << CATCHEOF
# Managed by DockPanel (setup.sh/update.sh). Answers every request that names no
# real site, so unmatched hosts never fall through to the admin panel.
server {
    ${l80}
    listen [::]:80 default_server;
    server_name _;
    return 444;
}
server {
    ${l443}
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_reject_handshake on;
}
CATCHEOF
    if ! nginx -t > /dev/null 2>&1; then
        rm -f "$conf"
        warn "Could not add the default-server catch-all (another default_server exists?) — skipped"
    fi
}

# nginx's default bucket cannot hold a long domain name (GH #264). Same file and
# contents as the agent's NGINX_NAMES_HASH_CONF (keep in step), written here
# because a long panel domain fails before the agent ever starts.
write_names_hash_dropin() {
    local conf="/etc/nginx/conf.d/00-dockpanel-names-hash.conf"
    [ -e "$conf" ] && return 0
    mkdir -p /etc/nginx/conf.d
    printf '%s\n' '# Managed by DockPanel — room for long domain names' \
        'server_names_hash_bucket_size 512;' > "$conf"
    # Refused when the operator's nginx.conf already sets it: theirs stands.
    if ! nginx -t > /dev/null 2>&1; then
        rm -f "$conf"
    fi
}

configure_nginx() {
    header "Configuring Nginx"
    write_names_hash_dropin

    # Determine nginx group (www-data on Debian, nginx on RHEL)
    if id -g www-data &> /dev/null; then
        NGINX_GROUP="www-data"
    elif id -g nginx &> /dev/null; then
        NGINX_GROUP="nginx"
    else
        NGINX_GROUP="root"
    fi

    # Determine config directory
    if [ -d /etc/nginx/sites-enabled ]; then
        NGINX_CONF="/etc/nginx/sites-enabled/dockpanel-panel.conf"
    elif [ -d /etc/nginx/conf.d ]; then
        NGINX_CONF="/etc/nginx/conf.d/dockpanel-panel.conf"
    else
        NGINX_CONF="/etc/nginx/conf.d/dockpanel-panel.conf"
        mkdir -p /etc/nginx/conf.d
    fi

    # Determine frontend dist path
    local FE_ROOT
    if [ "$INSTALL_FROM_RELEASE" = "1" ] && [ -n "${FRONTEND_DIST:-}" ]; then
        FE_ROOT="$FRONTEND_DIST"
    else
        FE_ROOT="${FRONTEND_DIR}/dist"
    fi

    # Drop install-agent.sh into FE_ROOT so the panel's SPA-fallback nginx config
    # serves it via `try_files $uri` (instead of returning the SPA index.html).
    # Backend at panel/backend/src/routes/servers.rs prints `curl … {panel_url}/install-agent.sh`
    # in the multi-server install command — this is what makes that URL resolve. (#56, v2.8.14)
    if [ -f "$REPO_DIR/scripts/install-agent.sh" ] && [ -d "$FE_ROOT" ]; then
        cp "$REPO_DIR/scripts/install-agent.sh" "$FE_ROOT/install-agent.sh"
        chmod 644 "$FE_ROOT/install-agent.sh"
    fi

    local SERVER_NAME="_"
    local LISTEN_DIRECTIVE="listen ${PANEL_PORT};"
    local PANEL_TLS_BLOCK=""
    if [ -n "$PANEL_DOMAIN" ]; then
        SERVER_NAME="$PANEL_DOMAIN"
        # Use interface IP to match agent-generated site configs (prevents nginx routing conflicts).
        # Always pair the IPv4 listen with a plain `[::]:80` IPv6 listen so the panel is
        # reachable via IPv6 too. Without it, agent-managed site vhosts (which bind
        # `[::]:443 ssl`) become the de-facto default for IPv6 traffic and serve their own
        # WP/canonical-redirect responses for the panel domain.
        local BIND_IP
        BIND_IP=$(ip route get 8.8.8.8 2>/dev/null | grep -oP 'src \K\S+' || true)
        if [ -n "$BIND_IP" ]; then
            LISTEN_DIRECTIVE="listen ${BIND_IP}:80;
    listen [::]:80;"
        else
            LISTEN_DIRECTIVE="listen 80;
    listen [::]:80;"
        fi
    else
        # No domain → certbot can't issue. Terminate TLS anyway with a
        # self-signed certificate so first-boot credentials are encrypted.
        local IP_FOR_CERT
        IP_FOR_CERT=$(detect_server_ip)
        if generate_self_signed_panel_cert "$IP_FOR_CERT"; then
            PANEL_SELF_SIGNED=1
            # Same binding as before, now with TLS. Deliberately NOT adding an
            # [::] listen here: this is the default install path, and a box with
            # IPv6 disabled would fail to bind and come up with no panel at all.
            LISTEN_DIRECTIVE="listen ${PANEL_PORT} ssl;"
            PANEL_TLS_BLOCK="
    ssl_certificate ${CONFIG_DIR}/ssl/panel.crt;
    ssl_certificate_key ${CONFIG_DIR}/ssl/panel.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:PanelSSL:1m;
    ssl_session_timeout 10m;
"
        else
            warn "Could not generate a self-signed certificate — the panel will serve plain HTTP on ${PANEL_PORT}"
            info "The admin password you create will NOT be encrypted in transit; prefer PANEL_DOMAIN=..."
        fi
    fi

    # Drop-in dir for path-mounted tool reverse-proxies (webmail in v2.8.22+, etc.)
    # Agent writes fragment files here on tool install/remove; setup.sh + update.sh
    # only ensure the include directive is present in the panel vhost.
    mkdir -p /etc/nginx/conf.d/dockpanel-panel.locations

    cat > "$NGINX_CONF" << NGINXEOF
server {
    ${LISTEN_DIRECTIVE}
    server_name ${SERVER_NAME};
${PANEL_TLS_BLOCK}
    client_max_body_size 100M;

    # API
    location /api/ {
        proxy_pass http://127.0.0.1:3080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 300s;
    }

    # Agent proxy (for frontend /agent/* calls)
    location /agent/ {
        proxy_pass http://unix:/var/run/dockpanel/agent.sock:/;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
    }

    # Agent WebSocket terminal
    location /agent/terminal/ws {
        proxy_pass http://unix:/var/run/dockpanel/agent.sock:/terminal/ws;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }

    # Agent WebSocket log stream
    location /agent/logs/stream {
        proxy_pass http://unix:/var/run/dockpanel/agent.sock:/logs/stream;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }

    # MCP server (read-only v1; opt-in, see panel/mcp) — exact match, not a
    # prefix: Streamable HTTP is one fixed endpoint, not a family of routes
    # like /api/. Not started by default (create_services() installs the unit
    # but never enables it), so this 502s until an operator opts in — expected
    # for a surface nobody has turned on yet.
    location = /mcp {
        proxy_pass http://127.0.0.1:3081;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        access_log off;
    }

    # Frontend static files
    root ${FE_ROOT};
    index index.html;

    location / {
        try_files \$uri \$uri/ /index.html;
    }

    # The document must revalidate, or an update does not reach the operator.
    # Without a cache directive here the browser falls back to HEURISTIC
    # freshness — roughly a tenth of the age of the file — so on a panel that
    # has been running for a month, index.html is treated as fresh for about
    # three days. Its script tag names a hashed bundle under /assets/, which is
    # served immutable, and the previous bundle is still on disk because the
    # update untars over the directory rather than replacing it. So nothing
    # breaks and nothing 404s: the operator simply keeps running the OLD
    # frontend against the NEW backend, after an update that reported success.
    # A stale panel that looks healthy is harder to notice than a broken one.
    #
    # Every add_header below is a REPEAT, not an addition. A location block's
    # add_headers replace the server block's set outright rather than merging
    # with it, and this is the response that carries the CSP.
    location = /index.html {
        add_header Cache-Control "no-cache" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;
        add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' wss:; frame-ancestors 'none';" always;
        add_header X-XSS-Protection "1; mode=block" always;
    }

    # Hashed bundle filenames, so a year is safe. ONE Cache-Control: the expires
    # directive emits its own (max-age=31536000) on top of any add_header, and
    # the pair went out as two separate header lines saying different things.
    # Deliberately NOT "always" on the cache header — an error response must not
    # be cached, or a 404 during an update would be remembered for a year.
    #
    # The security headers below are a REPEAT, not an addition: a location
    # block's add_headers replace the server block's set outright rather than
    # merging with it, so without them every script and stylesheet this panel
    # serves goes out with NO nosniff — the one header that matters most for a
    # script response, on the only responses that are scripts.
    location /assets/ {
        add_header Cache-Control "public, max-age=31536000, immutable";
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;
        add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' wss:; frame-ancestors 'none';" always;
        add_header X-XSS-Protection "1; mode=block" always;
    }

    # Drop-in location blocks for path-mounted tools (webmail, etc.)
    include /etc/nginx/conf.d/dockpanel-panel.locations/*.conf;

    # Hide nginx version
    server_tokens off;

    # Security headers
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' wss:; frame-ancestors 'none';" always;
    add_header X-XSS-Protection "1; mode=block" always;
}
NGINXEOF

    # Domain mode: nothing but the panel's own name may reach the panel (#136).
    if [ -n "$PANEL_DOMAIN" ]; then
        write_default_catchall "${BIND_IP:-}"
    fi

    # Test and restart (full restart needed to release port bindings from removed default site)
    if nginx -t > /dev/null 2>&1; then
        systemctl restart nginx
        log "Nginx configured — panel on port $PANEL_PORT"
    else
        error "Nginx config test failed"
        nginx -t 2>&1
        exit 1
    fi
}

# ── Health Check ─────────────────────────────────────────────────────────
wait_for_health() {
    header "Health Check"

    if run "Waiting for the API to answer on port 3080" bash -c \
        'for i in $(seq 1 15); do curl -sf http://127.0.0.1:3080/api/health && exit 0; sleep 2; done; exit 1'; then
        log "API healthy"
    else
        warn "API not responding on port 3080 yet — check: journalctl -u dockpanel-api -n 20"
    fi
}

# ── Recommended Services ─────────────────────────────────────────────────

# install_php_set <prefix> — install <prefix>-fpm + <prefix>-cli, then every
# extension metapackage this apt source actually has a candidate for.
# A fixed list would fail the whole transaction over one obsolete name:
# PHP 8.5 (Ubuntu 26.04) absorbed OPcache, so `php-opcache` no longer has an
# installation candidate there — that single dead package is what broke the
# old all-or-nothing install. Skipped names are reported, not fatal.
install_php_set() {
    local prefix="$1"
    local exts="" skipped="" e
    if ! run "Installing ${prefix}-fpm + ${prefix}-cli" apt-get install -y "${prefix}-fpm" "${prefix}-cli"; then
        return 1
    fi
    for e in mysql pgsql curl gd mbstring xml zip bcmath intl readline opcache; do
        if apt_has_candidate "${prefix}-${e}"; then
            exts="$exts ${prefix}-${e}"
        else
            skipped="$skipped $e"
        fi
    done
    if [ -n "$exts" ]; then
        # shellcheck disable=SC2086
        if ! run "Installing PHP extensions ($(echo $exts | wc -w) packages)" apt-get install -y $exts; then
            warn "Some PHP extensions failed to install — see $INSTALL_LOG"
        fi
    fi
    if [ -n "$skipped" ]; then
        info "Skipped:${skipped} (built into this PHP version or not packaged)"
    fi
    return 0
}

# cleanup_php_repo — remove a 3rd-party PHP source that turned out not to
# serve this release. Leaving it behind breaks EVERY later `apt-get update`
# on the user's box with a 404 (this exact wreckage was found on a fresh
# Ubuntu 26.04 install after the old installer's failed PPA attempt).
cleanup_php_repo() {
    rm -f /etc/apt/sources.list.d/sury-php.list \
          /etc/apt/sources.list.d/ondrej-ubuntu-php-*.sources \
          /etc/apt/sources.list.d/ondrej-ubuntu-php-*.list 2>/dev/null || true
    run "Refreshing package index" apt-get update -y || true
}

install_php() {
    if command -v php &> /dev/null; then
        log "PHP already installed: $(php -v | head -1 | awk '{print $2}')"
        svc_ok "PHP $(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null) (FPM)"
        return
    fi

    if [ "$PKG_MGR" = "apt" ]; then
        # Re-source /etc/os-release — detect_os' copy is local to that function.
        local OS_ID="" OS_CODENAME=""
        if [ -f /etc/os-release ]; then
            OS_ID=$(. /etc/os-release && echo "${ID:-}")
            OS_CODENAME=$(. /etc/os-release && echo "${VERSION_CODENAME:-}")
        fi

        # Step 1: the distro's own PHP. Covers Ubuntu 24.04 (8.3), Ubuntu
        # 26.04 (8.5), Debian 12 (8.2), Debian 13 (8.4) — modern distros ship
        # a usable PHP and need no 3rd-party repo at all.
        local PHP_VER=""
        if apt_has_candidate php-fpm && install_php_set php; then
            PHP_VER=$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null || true)
        fi

        # Step 2: releases without a usable distro PHP fall back to a
        # 3rd-party repo (Debian → deb.sury.org, Ubuntu → ppa:ondrej/php) —
        # but ONLY after confirming that repo actually publishes for this
        # release (brand-new releases lag), and with cleanup on failure so a
        # dead source can never poison the box's apt state.
        if [ -z "$PHP_VER" ]; then
            local FALLBACK_VER="8.3" repo_added=0
            if [ "$OS_ID" = "debian" ] && [ -n "$OS_CODENAME" ]; then
                if curl -sfI --max-time 15 "https://packages.sury.org/php/dists/${OS_CODENAME}/Release" > /dev/null 2>&1; then
                    if run "Adding deb.sury.org PHP repo (${OS_CODENAME})" bash -c "
                        apt-get install -y apt-transport-https lsb-release ca-certificates curl gnupg &&
                        curl -sSLo /usr/share/keyrings/deb.sury.org-php.gpg https://packages.sury.org/php/apt.gpg &&
                        echo 'deb [signed-by=/usr/share/keyrings/deb.sury.org-php.gpg] https://packages.sury.org/php/ ${OS_CODENAME} main' > /etc/apt/sources.list.d/sury-php.list &&
                        apt-get update -y"; then
                        repo_added=1
                    fi
                else
                    warn "deb.sury.org publishes no PHP packages for Debian ${OS_CODENAME} yet"
                fi
            elif [ "$OS_ID" = "ubuntu" ] && [ -n "$OS_CODENAME" ]; then
                if curl -sfI --max-time 15 "https://ppa.launchpadcontent.net/ondrej/php/ubuntu/dists/${OS_CODENAME}/Release" > /dev/null 2>&1; then
                    if run "Adding ppa:ondrej/php (${OS_CODENAME})" bash -c "
                        apt-get install -y software-properties-common &&
                        add-apt-repository -y ppa:ondrej/php &&
                        apt-get update -y"; then
                        repo_added=1
                    fi
                else
                    warn "ppa:ondrej/php publishes no packages for Ubuntu ${OS_CODENAME} yet"
                fi
            fi

            if [ "$repo_added" = "1" ] && apt_has_candidate "php${FALLBACK_VER}-fpm"; then
                if install_php_set "php${FALLBACK_VER}"; then
                    PHP_VER="$FALLBACK_VER"
                fi
            fi
            if [ -z "$PHP_VER" ] && [ "$repo_added" = "1" ]; then
                cleanup_php_repo
            fi
        fi

        if [ -n "$PHP_VER" ]; then
            systemctl enable --now "php${PHP_VER}-fpm" > /dev/null 2>&1
            log "PHP ${PHP_VER} installed with FPM"
            svc_ok "PHP ${PHP_VER} (FPM)"
        else
            warn "PHP could not be installed — WordPress/PHP sites need it; retry later from Settings → Services"
            svc_fail "PHP-FPM"
        fi
    else
        # RHEL/Rocky/Fedora.
        #
        # SELECT THE MODULE STREAM FIRST. `dnf install php-fpm` with no stream
        # enabled resolves to the NON-MODULAR base package — PHP 8.0.30 on
        # Rocky 9, older than every stream the box offers (8.1/8.2/8.3) and
        # end-of-life since November 2023 — and the install summary then
        # cheerfully prints "PHP 8.0 (FPM)". Measured on a real box at s266,
        # where this installer did exactly that.
        #
        # It also made the panel's own PHP installer unreachable: it checks
        # whether PHP is already present, finds 8.0, and reports "already
        # installed", so nothing ever offers the operator a supported version.
        local php_stream
        php_stream=$(dnf -q module list php 2>/dev/null \
                     | awk '$1=="php" && $2 ~ /^[0-9]/ {print $2}' | sort -Vr | head -1)
        if [ -n "$php_stream" ]; then
            # A removed PHP leaves its stream enabled and dnf refuses to switch.
            # Reset only with no PHP from the module left on the box.
            if ! rpm -q php-common > /dev/null 2>&1; then
                dnf -y module reset php > /dev/null 2>&1 || true
            fi
            if dnf -y module enable "php:${php_stream}" > /dev/null 2>&1; then
                info "Selected PHP ${php_stream} (module stream)"
            else
                warn "Could not enable the php:${php_stream} module stream — falling back to the distro default, which may be end-of-life"
            fi
        fi

        # The extension names are passed as-is: several of them (php-curl,
        # php-zip, php-sqlite3) are VIRTUAL provides satisfied by php-common
        # rather than packages of their own, and dnf resolves those, so this
        # list is not the all-or-nothing hazard the apt side has to guard
        # against. Verified against a real dnf at s266.
        if run "Installing PHP (distro packages)" pkg_install php-fpm php-cli php-common php-mysqlnd php-pgsql php-xml php-mbstring php-curl php-zip php-gd php-intl; then
            if id nginx >/dev/null 2>&1 && [ -f /etc/php-fpm.d/www.conf ]; then
                sed -i -E 's/^(listen\.acl_users[[:space:]]*=[[:space:]]*apache)[[:space:]]*$/\1,nginx/' /etc/php-fpm.d/www.conf
            fi
            systemctl enable --now php-fpm > /dev/null 2>&1
            systemctl restart php-fpm > /dev/null 2>&1 || true
            log "PHP installed with FPM"
            svc_ok "PHP $(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null) (FPM)"
        else
            warn "PHP could not be installed — retry later from Settings → Services"
            svc_fail "PHP-FPM"
        fi
    fi
}

install_recommended_services() {
    header "Recommended Services"

    # PHP-FPM (needed for WordPress, PHP sites)
    install_php

    # The agent writes the PHP version-disclosure drop-in at startup, and on a
    # fresh install it started BEFORE PHP existed, so that pass found no PHP
    # configuration directory and wrote nothing. Restart it now that PHP is in
    # place: the agent stays the only writer, the script carries no copy.
    systemctl restart dockpanel-agent > /dev/null 2>&1 || true

    # Certbot (needed for SSL certificates)
    # Debian/Ubuntu ships `certbot.timer`; RHEL/AlmaLinux/Rocky/Fedora (EPEL)
    # ships `certbot-renew.timer`; snap installs ship `snap.certbot.renew.timer`.
    # Enabling only `certbot.timer` silently failed on every EL9/EL10/Fedora
    # install and left automatic renewals dead until the certificate expired.
    enable_certbot_timer() {
        local candidate
        for candidate in certbot.timer certbot-renew.timer snap.certbot.renew.timer; do
            if systemctl cat "$candidate" > /dev/null 2>&1; then
                if systemctl enable --now "$candidate" > /dev/null 2>&1; then
                    CERTBOT_TIMER_ACTIVE="$candidate"
                    return 0
                fi
            fi
        done
        return 1
    }

    local CERTBOT_TIMER_ACTIVE=""
    if ! command -v certbot &> /dev/null; then
        if run "Installing Certbot" pkg_install certbot python3-certbot-nginx; then
            if enable_certbot_timer; then
                log "Certbot installed with auto-renewal ($CERTBOT_TIMER_ACTIVE)"
            else
                warn "Certbot installed, but no renewal timer (certbot.timer / certbot-renew.timer / snap.certbot.renew.timer) could be enabled"
            fi
            svc_ok "Certbot"
        else
            warn "Certbot failed to install — SSL provisioning will not work until it is"
            svc_fail "Certbot"
        fi
    else
        if enable_certbot_timer; then
            log "Certbot already installed (auto-renewal active via $CERTBOT_TIMER_ACTIVE)"
        else
            log "Certbot already installed"
        fi
        svc_ok "Certbot"
    fi

    # Firewall. Install one only if the box has none — never a second one.
    #
    # s265: this used to install UFW unconditionally. On the RHEL family that
    # put UFW's iptables rules alongside the firewalld nftables rules the
    # distro already had running, and then opened 80/443 in UFW *only*. The
    # packets kept dying at firewalld, so Let's Encrypt could not reach
    # /.well-known/acme-challenge, the panel got no certificate, and it was
    # unreachable from any browser — while the installer printed
    # "installed successfully" and an https:// URL. Two firewalls is not a
    # hardening measure, it is an outage nobody can see.
    case "$FW_MGR" in
        firewalld)
            log "Firewall: firewalld is already active — using it (not installing UFW)"
            svc_ok "firewalld"
            ;;
        ufw)
            ufw_state=$(ufw status 2>/dev/null | head -1)
            if [ "$ufw_state" = "Status: inactive" ]; then
                info "UFW is installed but not enabled (the Ubuntu default) — enabling it, keeping SSH open"
                if ufw_enable_with_ssh; then
                    log "UFW enabled (default deny incoming; SSH port(s) $(ssh_listen_ports | tr '\n' ' ')kept open)"
                    svc_ok "UFW"
                else
                    warn "UFW is installed but could not be enabled — NO firewall is active. Run: ufw allow <your-ssh-port>/tcp && ufw enable"
                    svc_fail "UFW"
                fi
            else
                log "UFW already installed and active"
                svc_ok "UFW"
            fi
            ;;
        none)
            if run "Installing UFW firewall" pkg_install ufw; then
                FW_MGR="ufw"
                if ufw_enable_with_ssh; then
                    log "UFW installed and enabled"
                    svc_ok "UFW"
                else
                    warn "UFW installed but could not be enabled — no firewall is active"
                    svc_fail "UFW"
                fi
            else
                warn "UFW failed to install — no firewall is active"
                svc_fail "UFW"
            fi
            ;;
    esac

    # Ensure panel ports are open in whichever firewall is actually enforcing.
    if fw_allow 80/tcp && fw_allow 443/tcp; then
        local opened="80, 443"
        if [ -n "$PANEL_PORT" ] && [ "$PANEL_PORT" != "80" ] && [ "$PANEL_PORT" != "443" ]; then
            fw_allow "${PANEL_PORT}/tcp" && opened="$opened, $PANEL_PORT"
        fi
        fw_reload
        log "Firewall ($FW_MGR): ports $opened allowed"
    elif [ "$FW_MGR" = "none" ]; then
        log "Firewall: none active — nothing to open"
    else
        warn "Firewall ($FW_MGR): could not open 80/443 — the panel may be unreachable"
    fi

    # Fail2Ban (intrusion prevention)
    if ! command -v fail2ban-client &> /dev/null; then
        if run "Installing Fail2Ban" pkg_install fail2ban; then
            cat > /etc/fail2ban/jail.local << 'F2BEOF'
[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 5

[sshd]
enabled = true

[nginx-http-auth]
enabled = true

[nginx-limit-req]
enabled = true
F2BEOF
            systemctl enable --now fail2ban > /dev/null 2>&1
            log "Fail2Ban installed with SSH + Nginx jails"
            svc_ok "Fail2Ban"
        else
            warn "Fail2Ban failed to install — retry later from Settings → Services"
            svc_fail "Fail2Ban"
        fi
    else
        log "Fail2Ban already installed"
        svc_ok "Fail2Ban"
    fi

    # Honest section verdict — never claim "all ready" over a failure.
    if [ ${#SVC_FAIL[@]} -eq 0 ]; then
        log "All recommended services ready"
    else
        warn "$(join_comma "${SVC_FAIL[@]}") did not install — the panel still works; retry from Settings → Services"
    fi
}

# Bind the panel's TLS listener the same way its neighbours are bound.
#
# certbot --nginx writes a WILDCARD `listen 443 ssl;` onto the vhost it
# manages, but agent-generated site vhosts bind `<ip>:443 ssl`
# (agent/src/templates/nginx/https.conf). nginx treats those as two different
# listen sockets and the explicit-IP one wins every connection to that
# address, so the panel's server_name is never consulted: the FIRST site to
# get a certificate becomes the de-facto server for the panel's own domain and
# the panel goes dark from outside. configure_nginx already avoids exactly
# this on :80 by pinning it to the interface IP — certbot then reintroduces it
# on :443, which is why the guard there was not enough.
normalize_panel_listen() {
    local conf="$NGINX_CONF"
    [ -f "$conf" ] || return 0

    local bind_ip
    bind_ip=$(ip route get 8.8.8.8 2>/dev/null | grep -oP 'src \K\S+' || true)
    # No default route: every vhost falls back to wildcard, so they already agree.
    [ -n "$bind_ip" ] || return 0

    sed -i -E "s|^([[:space:]]*)listen 443 ssl;|\1listen ${bind_ip}:443 ssl;|" "$conf"
    # Site vhosts declare a plain `[::]:443 ssl`; nginx rejects mixing
    # ipv6only=on with it on the same socket.
    sed -i -E 's|^([[:space:]]*)listen \[::\]:443 ssl ipv6only=on;|\1listen [::]:443 ssl;|' "$conf"

    if ! nginx -t > /dev/null 2>&1; then
        warn "nginx config test failed after adjusting the panel listen directives"
        return 0
    fi

    # A RELOAD cannot move an already-bound listener from 0.0.0.0:443 to
    # <ip>:443 — nginx inherits the old socket and the change silently
    # no-ops, leaving a config on disk that disagrees with what is running.
    # Only a restart rebinds.
    systemctl restart nginx > /dev/null 2>&1 || true

    # Trust the socket, not the restart's exit code.
    if command -v ss > /dev/null 2>&1 && ! ss -ltn "( sport = :443 )" 2>/dev/null | grep -c "${bind_ip}:443" >/dev/null; then
        warn "panel is not listening on ${bind_ip}:443 — a site vhost may shadow it"
    fi
}

provision_panel_ssl() {
    if [ -z "$PANEL_DOMAIN" ]; then
        if [ "$PANEL_SELF_SIGNED" = "1" ]; then
            log "No domain set — serving HTTPS on IP:${PANEL_PORT} with a self-signed certificate"
            info "Let's Encrypt needs a domain; re-run with PANEL_DOMAIN=... for a trusted certificate"
        else
            log "No domain set — panel on IP:${PANEL_PORT} (plain HTTP)"
        fi
        return
    fi

    header "Panel SSL Certificate"

    if ! command -v certbot &> /dev/null; then
        log "Certbot not found — skipping SSL"
        return
    fi

    if run "Provisioning Let's Encrypt certificate for ${PANEL_DOMAIN}" \
        certbot --nginx -d "$PANEL_DOMAIN" --non-interactive --agree-tos --register-unsafely-without-email --redirect; then
        log "SSL certificate provisioned for $PANEL_DOMAIN"
        PANEL_SSL_OK=1
        normalize_panel_listen
    else
        # Order these by what actually causes it. s265: a firewall the
        # installer did not configure blocked :80, so the ACME challenge could
        # never be fetched — and the old hint blamed Cloudflare, which was not
        # even in the path. Reachability first, proxies last.
        warn "SSL provisioning failed — the panel is served over plain HTTP for now"
        info "Let's Encrypt must reach http://${PANEL_DOMAIN}/.well-known/acme-challenge/ from the internet. Check, in order:"
        info "  1. ${PANEL_DOMAIN} resolves to this server's public IP"
        info "  2. ports 80 and 443 are open — in the OS firewall (${FW_MGR}) AND in any provider firewall"
        info "  3. if the domain is proxied by Cloudflare, set SSL mode to 'Full'"
        info "Then retry: certbot --nginx -d $PANEL_DOMAIN"
    fi
}

print_summary() {
    # The long install-time apt lock wait must not stay: the panel's own apt operations
    # (PHP, services, updates) should fail after five minutes, not hang a request for thirty.
    if [ "${PKG_MGR:-}" = "apt" ] && [ -f /etc/apt/apt.conf.d/99-dockpanel-lock-wait.conf ]; then
        printf 'DPkg::Lock::Timeout "300";\n' > /etc/apt/apt.conf.d/99-dockpanel-lock-wait.conf
    fi
    INSTALL_DONE=1

    local SERVER_IP
    SERVER_IP=$(detect_server_ip)
    SERVER_IP="${SERVER_IP:-YOUR_SERVER_IP}"

    local elapsed_total=$(( $(date +%s) - SETUP_START ))
    local mins=$((elapsed_total / 60))
    local secs=$((elapsed_total % 60))

    echo ""
    echo -e "  ${CYAN}$(progress_bar 100)${NC} ${WHITE}100%${NC} ${DIM}${mins}m ${secs}s${NC}"
    echo ""
    echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}${BOLD}║         DockPanel installed successfully!            ║${NC}"
    echo -e "${GREEN}${BOLD}╚══════════════════════════════════════════════════════╝${NC}"
    echo ""
    if [ -n "$INSTALLED_VERSION" ]; then
        echo -e "  ${BOLD}Version:${NC}        ${INSTALLED_VERSION}"
    fi
    if [ -n "$PANEL_DOMAIN" ] && [ "$PANEL_SSL_OK" = "1" ]; then
        echo -e "  ${BOLD}Panel URL:${NC}      https://${PANEL_DOMAIN}"
    elif [ -n "$PANEL_DOMAIN" ]; then
        # No certificate was issued. Printing https:// here sends the operator
        # to a URL that cannot answer, and it reads as if the install worked.
        echo -e "  ${BOLD}Panel URL:${NC}      http://${PANEL_DOMAIN}  ${YELLOW}(no certificate — see below)${NC}"
    elif [ "$PANEL_SELF_SIGNED" = "1" ]; then
        echo -e "  ${BOLD}Panel URL:${NC}      https://${SERVER_IP}:${PANEL_PORT}"
    else
        echo -e "  ${BOLD}Panel URL:${NC}      http://${SERVER_IP}:${PANEL_PORT}"
    fi
    echo ""
    echo -e "  ${BOLD}First step:${NC}     Open the URL and create your admin account"
    if [ "$PANEL_SELF_SIGNED" = "1" ]; then
        echo ""
        echo -e "  ${DIM}Your browser will warn once about the certificate — that is expected${NC}"
        echo -e "  ${DIM}for an IP address. It is self-signed, and it is there so the admin${NC}"
        echo -e "  ${DIM}password you are about to create is encrypted on the way to the server.${NC}"
        echo -e "  ${DIM}For a trusted certificate: point a domain here, then re-run with${NC}"
        echo -e "  ${DIM}PANEL_DOMAIN=your.domain bash /opt/dockpanel/scripts/setup.sh${NC}"
    fi
    echo ""
    echo -e "  ${BOLD}CLI:${NC}            dockpanel status"
    echo -e "                  dockpanel diagnose"
    echo -e "                  dockpanel --help"
    echo ""
    echo -e "  ${BOLD}Service commands:${NC}"
    echo -e "    Agent status:   systemctl status dockpanel-agent"
    echo -e "    API status:     systemctl status dockpanel-api"
    echo -e "    Agent logs:     journalctl -u dockpanel-agent -f"
    echo -e "    API logs:       journalctl -u dockpanel-api -f"
    echo -e "    Restart all:    systemctl restart dockpanel-agent dockpanel-api"
    echo ""
    echo -e "  ${BOLD}Paths:${NC}"
    echo -e "    Config:         ${CONFIG_DIR}/"
    echo -e "    Agent token:    ${CONFIG_DIR}/agent.token"
    echo -e "    API env:        ${CONFIG_DIR}/api.env"
    echo -e "    Backups:        /var/backups/dockpanel/"
    echo -e "    Install log:    ${INSTALL_LOG}"
    echo ""
    echo -e "  ${BOLD}Database:${NC}"
    echo -e "    Container:      ${DB_CONTAINER} (port ${DB_PORT})"
    echo -e "    Connect:        docker exec -it ${DB_CONTAINER} psql -U dockpanel -d dockpanel"
    echo ""
    # What ACTUALLY installed — never a hardcoded wishlist.
    if [ ${#SVC_OK[@]} -gt 0 ]; then
        echo -e "  ${BOLD}Installed services:${NC}"
        echo -e "    $(join_comma "${SVC_OK[@]}")"
    fi
    if [ ${#SVC_FAIL[@]} -gt 0 ]; then
        echo ""
        echo -e "  ${YELLOW}${BOLD}⚠ Not installed:${NC}"
        echo -e "    $(join_comma "${SVC_FAIL[@]}")"
        echo -e "    ${DIM}Retry from the panel: Settings → Services · details: ${INSTALL_LOG}${NC}"
    fi
    echo ""
    echo -e "  ${BOLD}Optional (install from panel):${NC}"
    echo -e "    Mail server:    Settings → Services or Mail page → Install"
    echo -e "    Webmail:        Apps → Deploy → Roundcube"
    echo -e "    Spam filter:    Apps → Deploy → Rspamd"
    echo ""
    echo -e "  ${YELLOW}Next steps:${NC}"
    echo -e "    1. Open the panel URL and create your admin account"
    echo -e "    2. Add your first site (Sites → Create Site)"
    echo -e "    3. Provision SSL (click the lock icon on any site)"
    echo -e "    4. Run diagnostics (Diagnostics → Run Scan)"
    echo ""
    echo -e "  ${BOLD}Docs:${NC}     https://docs.dockpanel.dev"
    echo -e "  ${YELLOW}Update:${NC}   Run: bash /opt/dockpanel/scripts/update.sh"
    echo ""
}

# ── PostgreSQL Backup ────────────────────────────────────────────────────
setup_db_backup() {
    header "PostgreSQL Backup"

    local BACKUP_SCRIPT="/opt/dockpanel/scripts/db-backup.sh"
    mkdir -p /opt/dockpanel/scripts

    cat > "$BACKUP_SCRIPT" << 'BKEOF'
#!/bin/bash
# pipefail is load-bearing: the exit status of `pg_dump | gzip` is *gzip's*, and
# gzip compresses a truncated stream and exits 0. Without it a pg_dump that died
# halfway was written out as the day's backup, the retention sweep below then
# deleted a good older one to make room, and nothing anywhere said a word.
set -o pipefail
# umask is load-bearing for the same reason pipefail is: `>` creates the file
# 0666 & ~umask, so without this the day's dump — the whole panel database,
# including `servers.agent_token` in cleartext — lands 0644 on a box that also
# runs other people's PHP as www-data.
umask 077
BACKUP_DIR="/var/backups/dockpanel/db"
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR" /var/backups/dockpanel 2>/dev/null || true
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUT="$BACKUP_DIR/dockpanel_$TIMESTAMP.sql.gz"
if ! docker exec dockpanel-postgres pg_dump -U dockpanel -d dockpanel | gzip > "$OUT"; then
    echo "dockpanel db-backup: pg_dump failed, discarding $OUT" >&2
    rm -f "$OUT"
    exit 1
fi
# A zero exit is not the success condition — a whole dump is. pg_dump emits this
# marker near the end; its absence means the file is short whatever exited 0.
if ! gunzip -c "$OUT" | tail -20 | grep -c 'PostgreSQL database dump complete' >/dev/null; then
    echo "dockpanel db-backup: $OUT is incomplete, discarding" >&2
    rm -f "$OUT"
    exit 1
fi
# Keep last 7 days — only ever reached once today's backup is known good, so a
# bad run can never evict a good one.
find "${BACKUP_DIR:?}" -name "*.sql.gz" -mtime +7 -delete
BKEOF
    chmod +x "$BACKUP_SCRIPT"

    # Install cron job (daily at 3 AM).
    #
    # Both greps are load-bearing. The first drops a previous install of THIS
    # script. The second drops the pre-v2.88.0 INLINE dump line, which never
    # contains "$BACKUP_SCRIPT" — so without it, re-running setup on an older
    # box kept the unhardened 0644 line AND added this one, giving two daily
    # dumps of the same database, one of them world-readable in mode.
    (crontab -l 2>/dev/null \
        | grep -v "$BACKUP_SCRIPT" \
        | grep -v 'pg_dump -U dockpanel.*/var/backups/dockpanel/db'; \
     echo "0 3 * * * $BACKUP_SCRIPT") | crontab -

    log "Database backup script installed ($BACKUP_SCRIPT)"
    log "Cron job: daily at 3:00 AM, 7-day retention"
}

# ── Main ─────────────────────────────────────────────────────────────────
main() {
    SETUP_START=$(date +%s)
    print_banner
    check_root

    # Start the install log. Prefer /var/log; if it's read-only (hardened /
    # containerized host) fall back to a root-owned, unpredictable, O_EXCL temp
    # file via mktemp — never a fixed /tmp path a local user could pre-create
    # or symlink (the installer runs as root and logs config paths).
    if : > "$INSTALL_LOG" 2>/dev/null; then
        chmod 600 "$INSTALL_LOG" 2>/dev/null || true
    else
        INSTALL_LOG=$(umask 077; mktemp /tmp/dockpanel-install.XXXXXX 2>/dev/null || echo /dev/null)
    fi
    plog "DockPanel installer started: $(date 2>/dev/null || true)"

    # No apt/debconf prompt may ever block a piped installer
    export DEBIAN_FRONTEND=noninteractive

    detect_pkg_manager
    wait_for_apt_lock
    detect_firewall

    # Auto-detect: if no source available, use release binaries
    if [ "$INSTALL_FROM_RELEASE" != "1" ] && [ ! -d "$AGENT_SRC/src" ]; then
        INSTALL_FROM_RELEASE=1
    fi

    # Ask for the domain UP FRONT — all input happens before the first step,
    # so the install never stops to wait for a human once it starts moving.
    if [ -z "$PANEL_DOMAIN" ]; then
        echo ""
        echo -e "${BOLD}Enter your panel domain (e.g. panel.example.com)${NC}"
        echo -e "Leave blank to use IP:${PANEL_PORT} with a self-signed certificate instead"
        echo -e "${BOLD}Tip:${NC} set PANEL_DOMAIN=... in the environment to skip this prompt"
        echo -n "> "
        if [ -t 0 ]; then
            read -r PANEL_DOMAIN
        # `[ -r /dev/tty ]` returns true on Linux even when the process has no
        # controlling tty. Probe with an actual open so we don't print a confusing
        # "No such device or address" error to stderr.
        elif { : </dev/tty; } 2>/dev/null; then
            # Piped via curl but an interactive terminal is reachable
            read -r PANEL_DOMAIN < /dev/tty || PANEL_DOMAIN=""
        else
            # Fully non-interactive (e.g. piped through SSH without tty).
            # Skip the prompt — caller should have set PANEL_DOMAIN already.
            echo "(no tty — continuing without a panel domain; set PANEL_DOMAIN to configure)"
            PANEL_DOMAIN=""
        fi
        PANEL_DOMAIN=$(echo "$PANEL_DOMAIN" | tr -d ' ')
    fi

    if [ -n "$PANEL_DOMAIN" ]; then
        log "Panel domain: $PANEL_DOMAIN"
        PANEL_PORT="80"  # Will be upgraded to 443 by certbot
    fi

    # Every conditional step is now known — size the progress bar so it hits
    # 100% exactly at the end (no phantom steps, no 93% → 100% jump).
    TOTAL_STEPS=14
    if [ "$INSTALL_FROM_RELEASE" != "1" ]; then
        TOTAL_STEPS=$((TOTAL_STEPS + 1))   # build binaries + frontend = 2 steps vs 1 download step
    fi
    if [ -n "$PANEL_DOMAIN" ]; then
        TOTAL_STEPS=$((TOTAL_STEPS + 1))   # panel SSL certificate step
    fi

    detect_os
    preflight_checks
    check_source
    install_dependencies
    install_docker
    install_nginx
    install_node
    create_directories
    generate_secrets
    setup_database

    if [ "$INSTALL_FROM_RELEASE" = "1" ]; then
        download_binaries
    else
        build_binaries
        build_frontend
    fi

    # Remove default server block that conflicts
    if [ -f /etc/nginx/sites-enabled/default ]; then
        rm -f /etc/nginx/sites-enabled/default
    fi
    # RHEL: comment out the default server block in nginx.conf, which binds :80
    # and would fight the panel vhost.
    #
    # This used to be a sed range — `/server {/,/^[[:space:]]*}/` — and that range
    # ends at the FIRST line that is just a closing brace, which inside a server
    # block is the end of its first nested `location`, not the end of the server.
    # So it commented the opening third of the block and left the remainder at
    # http level, and nginx -t died with `"location" directive is not allowed
    # here in /etc/nginx/nginx.conf:52`. Every RHEL-family install failed there.
    # Counting braces is the only way to find the block's real end.
    if [ "$PKG_MGR" != "apt" ] && [ -f /etc/nginx/nginx.conf ]; then
        awk '
          # Only an UNcommented top-level server block; an already-commented one
          # starts with # and must not match, so re-running stays a no-op.
          !c && /^[[:space:]]*server[[:space:]]*\{/ { c = 1; d = 0 }
          c {
            d += gsub(/\{/, "{") - gsub(/\}/, "}")
            print "#" $0
            if (d <= 0) c = 0
            next
          }
          { print }
        ' /etc/nginx/nginx.conf > /etc/nginx/nginx.conf.dockpanel-new 2>/dev/null &&
          mv /etc/nginx/nginx.conf.dockpanel-new /etc/nginx/nginx.conf
        rm -f /etc/nginx/nginx.conf.dockpanel-new
    fi

    # These steps should continue even if one fails
    set +e
    # Before nginx is asked to proxy anything: on Enforcing SELinux it may not
    # open the socket to the API at all, and the denial is silent.
    configure_selinux
    configure_nginx
    create_services

    # Wait for services to start
    sleep 3

    # Start services (may already be started by create_services)
    systemctl start dockpanel-agent 2>/dev/null
    systemctl start dockpanel-api 2>/dev/null
    sleep 2

    install_recommended_services
    provision_panel_ssl
    wait_for_health
    setup_db_backup
    set -e

    print_summary
}

main "$@"
