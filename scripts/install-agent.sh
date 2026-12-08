#!/usr/bin/env bash
# DockPanel Remote Agent Installer
# Usage: curl -sSL https://panel.example.com/install-agent.sh | sudo bash -s -- \
#   --panel-url https://panel.example.com \
#   --token <agent_token> \
#   --server-id <server_uuid>
#
# This installs ONLY the DockPanel agent binary (no database, no API, no frontend).
# The agent connects back to the panel via HTTPS on port 9443.

set -euo pipefail

PANEL_URL=""
TOKEN=""
SERVER_ID=""
AGENT_PORT="9443"

# Parse arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --panel-url) PANEL_URL="$2"; shift 2 ;;
        --token) TOKEN="$2"; shift 2 ;;
        --server-id) SERVER_ID="$2"; shift 2 ;;
        --port) AGENT_PORT="$2"; shift 2 ;;
        *) echo "Unknown argument: $1"; exit 1 ;;
    esac
done

if [[ -z "$TOKEN" ]]; then
    echo "Error: --token is required"
    echo "Usage: $0 --panel-url <url> --token <token> --server-id <uuid>"
    exit 1
fi

# An agent with no central URL never phones home, so the panel never records a
# `last_seen_at` for it — and the fleet rolling update only considers servers
# seen in the last 5 minutes. The box would install fine and then be invisible
# to every fleet operation, with nothing anywhere saying why. Fail loudly here
# instead. (The panel used to hand out a copy-paste command with an empty
# --panel-url whenever it was installed without a domain; that is fixed too.)
if [[ -z "$PANEL_URL" || -z "$SERVER_ID" ]]; then
    echo "Error: --panel-url and --server-id are required"
    echo "  Without them the agent cannot check in, and a server that never"
    echo "  checks in can never be selected by a fleet update."
    echo "Usage: $0 --panel-url <url> --token <token> --server-id <uuid>"
    exit 1
fi
if [[ "$PANEL_URL" == --* || "$TOKEN" == --* || "$SERVER_ID" == --* ]]; then
    echo "Error: an option value looks like another flag (--panel-url '$PANEL_URL',"
    echo "  --server-id '$SERVER_ID'). One of the values is probably missing."
    exit 1
fi

echo "======================================"
echo "  DockPanel Agent Installer (Remote)"
echo "======================================"
echo ""

# Detect architecture
ARCH=$(uname -m)
case "$ARCH" in
    x86_64)  ARCH_LABEL="amd64" ;;
    aarch64) ARCH_LABEL="arm64" ;;
    arm64)   ARCH_LABEL="arm64" ;;
    *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac
echo "[1/7] Architecture: $ARCH_LABEL"

# Detect package manager
detect_pkg_manager() {
    if command -v apt-get &> /dev/null; then
        PKG_MGR="apt"
        # Both of these exist on the panel box via setup.sh, and a fleet member
        # runs exactly the same agent-driven apt operations, so it needs them
        # too — this function had neither.
        #
        # Lock timeout: without it, any agent install/update racing
        # unattended-upgrades dies on "Could not get lock /var/lib/dpkg/lock-frontend".
        mkdir -p /etc/apt/apt.conf.d
        cat > /etc/apt/apt.conf.d/99-dockpanel-lock-wait.conf << 'APT_EOF'
DPkg::Lock::Timeout "300";
APT_EOF
        # needrestart: the agent links libc, so a plain libc6 upgrade puts
        # dockpanel-agent.service on needrestart's restart list — killing the
        # process that is streaming that very update's progress back to the
        # panel, which then reports a clean update as failed. Exclude only the
        # agent; every other service still restarts.
        if [ -d /etc/needrestart ]; then
            mkdir -p /etc/needrestart/conf.d
            cat > /etc/needrestart/conf.d/99-dockpanel.conf << 'NR_EOF'
# Managed by DockPanel — do not edit; rewritten by setup.sh/update.sh.
$nrconf{override_rc}{qr(^dockpanel-agent)} = 0;
1;
NR_EOF
        fi
    elif command -v dnf &> /dev/null; then
        PKG_MGR="dnf"
    elif command -v yum &> /dev/null; then
        PKG_MGR="yum"
    else
        echo "Error: No supported package manager found (apt/dnf/yum)"
        exit 1
    fi
}

pkg_install() {
    case "$PKG_MGR" in
        apt)
            apt-get update -qq > /dev/null 2>&1
            apt-get install -y -qq "$@" > /dev/null 2>&1
            ;;
        dnf) dnf install -y -q "$@" > /dev/null 2>&1 ;;
        yum) yum install -y -q "$@" > /dev/null 2>&1 ;;
    esac
}

# Install dependencies
echo "[2/7] Installing dependencies..."
detect_pkg_manager

# Install Docker.
#
# `get.docker.com` points the RHEL clones at
# download.docker.com/linux/<id>/… — and `linux/rocky` carries no `docker-ce`
# at all, while there is no `almalinux` branch to point at. So on those
# families the script adds a repo, refreshes the cache, and ends with
# `Error: Unable to find a match: docker-ce docker-ce-cli`. s264 found this and
# fixed it in setup.sh (v2.37.0) with an el-clone repo aimed at `linux/centos`;
# the fix never reached THIS installer, so adding a remote RHEL server has been
# impossible the whole time — measured on a stock Rocky 9, s271.
#
# The panel's own installer is the source of the shape below; keep them the same.
if ! command -v docker &> /dev/null; then
    DOCKER_OS_ID=""
    [ -f /etc/os-release ] && DOCKER_OS_ID=$(. /etc/os-release && echo "${ID:-}")
    case "$DOCKER_OS_ID" in
        rocky|almalinux|centos|rhel|ol)
            cat > /etc/yum.repos.d/docker-ce.repo << 'REPOEOF'
[docker-ce-stable]
name=Docker CE Stable - $basearch
baseurl=https://download.docker.com/linux/centos/$releasever/$basearch/stable
enabled=1
gpgcheck=1
gpgkey=https://download.docker.com/linux/centos/gpg
REPOEOF
            # --allowerasing because RHEL-family cloud images commonly preinstall
            # podman/runc, which containerd.io obsoletes, and dnf aborts the whole
            # transaction on a conflict rather than substituting.
            dnf install -y -q --allowerasing docker-ce docker-ce-cli containerd.io \
                docker-buildx-plugin docker-compose-plugin
            ;;
        *)
            curl -fsSL https://get.docker.com | sh > /dev/null 2>&1
            ;;
    esac
fi
systemctl enable --now docker > /dev/null 2>&1 || true

# Say so, rather than dying at "[2/7] Installing dependencies..." with every
# stream sent to /dev/null. That is exactly how the RHEL failure above stayed
# invisible: `set -e` aborted the script mid-step and printed nothing at all.
if ! command -v docker &> /dev/null; then
    echo "Error: Docker could not be installed on this server (${DOCKER_OS_ID:-unknown})."
    echo "  The agent manages containers, so the install cannot continue without it."
    echo "  Install Docker by hand and re-run this script."
    exit 1
fi

# Install curl and openssl if missing.
#
# `sshpass` rides along because a managed server is a backup SOURCE as often as
# the panel host is, and password-authenticated SFTP destinations shell out to
# it. `setup.sh` has installed it on the panel host since v2.48.6; a server added
# through this script never got it, so the same destination worked from one box
# and failed from another with no difference the operator could see. Issue #93.
if [ "$PKG_MGR" = "apt" ]; then
    pkg_install curl openssl sshpass sqlite3
else
    pkg_install curl openssl sshpass sqlite
fi

# Create directories
echo "[3/7] Creating directories..."
mkdir -p /etc/dockpanel/ssl
mkdir -p /var/run/dockpanel
mkdir -p /var/www
# SELinux: a /var/www created here inherits var_t, which nginx may not read.
if command -v restorecon > /dev/null 2>&1; then
    restorecon /var/www 2>/dev/null || true
fi
mkdir -p /var/backups/dockpanel
mkdir -p /var/lib/dockpanel/git

# Ensure socket directory persists across reboots
echo "d /run/dockpanel 0755 root root -" > /etc/tmpfiles.d/dockpanel.conf

# Save agent token and server ID
echo "[4/7] Saving configuration..."
echo "$TOKEN" > /etc/dockpanel/agent.token
chmod 600 /etc/dockpanel/agent.token

# Persist agent configuration
# AGENT_TOKEN + AGENT_LISTEN_TCP = direct multi-server TCP access
# DOCKPANEL_* vars = phone-home mode (agent checks in with central panel)
cat > /etc/dockpanel/agent.env << ENVEOF
AGENT_TOKEN=$TOKEN
AGENT_LISTEN_TCP=0.0.0.0:$AGENT_PORT
DOCKPANEL_SERVER_TOKEN=$TOKEN
DOCKPANEL_SERVER_ID=$SERVER_ID
DOCKPANEL_CENTRAL_URL=$PANEL_URL
ENVEOF
chmod 600 /etc/dockpanel/agent.env

# Download agent binary (naming matches GitHub release assets)
#
# Until s336 this was the ONE path that put a DockPanel binary on a machine
# without checking it: no checksum, no signature, and the bytes went straight
# onto /usr/local/bin/dockpanel-agent. Its three siblings all verify sha256
# against the release's checksums.txt and all quarantine first — setup.sh's own
# comment states the contract, "so the live executable path never holds
# unverified bytes". This is the installer the Add-Server dialog tells an
# operator to pipe into `sudo bash`, so it was the least verified path and the
# most exposed one.
#
# Writing to the live path also meant that on a box where the agent is already
# running the kernel refuses the open with ETXTBSY, curl reports a write failure,
# and the branch below blamed the network. Quarantine + rename fixes that too:
# rename over a running executable is allowed, writing to it is not.
ASSET="dockpanel-agent-linux-${ARCH_LABEL}"
BASE_URL="https://github.com/ovexro/dockpanel/releases/latest/download"
DOWNLOAD_URL="$BASE_URL/$ASSET"
AGENT_TMP="/usr/local/bin/.dockpanel-agent.dl.$$"
echo "[5/7] Downloading agent binary..."
if ! curl -fsSL "$DOWNLOAD_URL" -o "$AGENT_TMP"; then
    rm -f "$AGENT_TMP"
    echo "Error: Could not download the agent binary from $DOWNLOAD_URL"
    echo "  Check connectivity to github.com and that a release asset exists for arch '${ARCH_LABEL}'."
    exit 1
fi

# Integrity: a MISMATCH is fatal, a missing manifest only warns. That is
# setup.sh's policy for a fresh install rather than update.sh's fail-closed one,
# and deliberately so — availability must not brick a first install, but a
# corrupt or substituted binary must never be installed.
if curl -fsSL "$BASE_URL/checksums.txt" -o "$AGENT_TMP.sums" 2>/dev/null; then
    WANT=$(awk -v n="$ASSET" '$2 == n {print $1; exit}' "$AGENT_TMP.sums")
    if [ -n "$WANT" ]; then
        GOT=$(sha256sum "$AGENT_TMP" | awk '{print $1}')
        if [ "$WANT" != "$GOT" ]; then
            rm -f "$AGENT_TMP" "$AGENT_TMP.sums"
            echo "Error: sha256 mismatch for $ASSET — refusing to install."
            echo "  expected $WANT"
            echo "  got      $GOT"
            exit 1
        fi
        echo "  sha256 verified against the release checksums.txt"
    else
        echo "  WARNING: checksums.txt has no entry for $ASSET — installing unverified"
    fi
else
    echo "  WARNING: could not fetch checksums.txt — installing unverified"
fi
rm -f "$AGENT_TMP.sums"

chmod +x "$AGENT_TMP"
mv -f "$AGENT_TMP" /usr/local/bin/dockpanel-agent

# Generate self-signed TLS cert for agent HTTPS
echo "[6/7] Generating TLS certificate..."
if [[ ! -f /etc/dockpanel/ssl/agent.crt ]]; then
    openssl req -x509 -newkey rsa:2048 -keyout /etc/dockpanel/ssl/agent.key \
        -out /etc/dockpanel/ssl/agent.crt -days 3650 -nodes \
        -subj "/CN=dockpanel-agent" > /dev/null 2>&1
    chmod 600 /etc/dockpanel/ssl/agent.key
fi

# Install the systemd unit — TAKEN FROM THE BINARY, not written here.
#
# This step used to hand-write a third copy of the unit into a heredoc, and that
# copy switched every one of systemd's protection directives off, listed no
# writable paths at all, and omitted eight more hardening directives the real
# unit sets — under a comment claiming it matched the local agent's hardening.
# It matched nothing: every server the panel manages remotely ran the agent with
# no sandbox, from s253 to s271. The directives are deliberately not spelled out
# in this comment: tests/sandbox-paths-pin-e2e.sh greps this file for them, and
# a pin that matches its own explanation cannot fail.
#
# The panel's own installers (setup.sh, update.sh) deploy
# panel/agent/dockpanel-agent.service by copying that file. This script has no
# repo tree — it is fetched from the panel and downloads a release binary — so
# it asks the binary it just downloaded, which carries the unit via include_str!
# for exactly the reason agent-self-update.sh does: it cannot then drift from
# the binary that runs it. One unit, three installers, no mirrors.
#
# The `timeout` is load-bearing, not caution. A binary that predates the flag
# does not reject it — it ignores every argument and starts the DAEMON, which
# binds the agent socket and never returns. Without the bound, this installer
# hangs for ever at "[7/7]" against an older release instead of refusing, which
# is what it did when first driven on a real box (s271).
echo "[7/7] Installing systemd service..."
if ! timeout 15 /usr/local/bin/dockpanel-agent --print-unit > /tmp/dockpanel-agent.service.$$ 2>/dev/null \
   || ! grep -q '^ExecStart=/usr/local/bin/dockpanel-agent' /tmp/dockpanel-agent.service.$$; then
    rm -f /tmp/dockpanel-agent.service.$$
    echo "Error: the downloaded agent could not emit its systemd unit."
    echo "  '/usr/local/bin/dockpanel-agent --print-unit' produced nothing usable, which"
    echo "  means the release binary predates this installer. Writing a unit here instead"
    echo "  is what shipped an unsandboxed agent to every remote server for eighteen"
    echo "  releases, so this installer refuses to guess one."
    exit 1
fi
install -m 644 /tmp/dockpanel-agent.service.$$ /etc/systemd/system/dockpanel-agent.service
rm -f /tmp/dockpanel-agent.service.$$

# Every directory the unit's ReadWritePaths names, DERIVED FROM THE UNIT.
#
# An UNPREFIXED entry that does not exist fails the namespace mount and the
# agent does not start at all — /etc/apt did this to every RPM-family box
# (s264), and /etc/nginx would do it here, because an agent-only server has no
# nginx and nothing above creates that path. A `-`-prefixed entry is worse when
# missing, not better: systemd skips it silently, the unit starts, reports
# success, and every write beneath it fails read-only until the next restart
# (s269). So both halves are created, and the `-` is stripped rather than
# filtered on.
AGENT_RWP="$(sed -n 's/^ReadWritePaths=//p' /etc/systemd/system/dockpanel-agent.service \
             | tr ' ' '\n' | sed 's/^-//' | { grep '^/' || true; })"
for d in $AGENT_RWP; do
    [ -d "$d" ] || mkdir -p "$d" 2>/dev/null || true
done

# Allow agent port through firewall. Check what is ACTUALLY ENFORCING first
# (firewall-cmd --state, not just "is the binary installed") — the same
# split setup.sh's detect_firewall() already guards against (s265): a box can
# have ufw installed but not running while firewalld is the one actually
# enforcing, and checking `command -v ufw` first would silently configure the
# firewall nobody is using.
if command -v firewall-cmd &> /dev/null && firewall-cmd --state &> /dev/null; then
    firewall-cmd --permanent --add-port=${AGENT_PORT}/tcp > /dev/null 2>&1 || true
    firewall-cmd --reload > /dev/null 2>&1 || true
elif command -v ufw &> /dev/null; then
    ufw allow ${AGENT_PORT}/tcp > /dev/null 2>&1 || true
fi

# Configure SELinux booleans, persistent file contexts, and the minimal
# dockpanel-agent socket policy module when SELinux is active (Enforcing or
# Permissive). No-op on non-SELinux hosts (Debian/Ubuntu or selinux=0).
configure_selinux() {
    command -v getenforce &> /dev/null || return 0
    local selinux_mode
    selinux_mode="$(getenforce 2>/dev/null || true)"
    [ "$selinux_mode" = "Enforcing" ] || [ "$selinux_mode" = "Permissive" ] || return 0

    if command -v setsebool &> /dev/null; then
        setsebool -P httpd_can_network_connect on >/dev/null 2>&1 || true
    fi

    if ! command -v semanage &> /dev/null || ! command -v checkmodule &> /dev/null; then
        if [ "${PKG_MGR:-}" = "dnf" ] || [ "${PKG_MGR:-}" = "yum" ]; then
            pkg_install policycoreutils-python-utils checkpolicy || true
        fi
    fi

    mkdir -p /run/dockpanel /var/www/acme /var/lib/dockpanel/apps
    chmod 0755 /var/www/acme

    if command -v semanage &> /dev/null; then
        semanage fcontext -a -t httpd_var_run_t '/run/dockpanel(/.*)?' 2>/dev/null \
            || semanage fcontext -m -t httpd_var_run_t '/run/dockpanel(/.*)?' 2>/dev/null || true
        semanage fcontext -a -t httpd_sys_content_t '/var/www/acme(/.*)?' 2>/dev/null \
            || semanage fcontext -m -t httpd_sys_content_t '/var/www/acme(/.*)?' 2>/dev/null || true
        semanage fcontext -a -t container_file_t '/var/lib/dockpanel/apps(/.*)?' 2>/dev/null \
            || semanage fcontext -m -t container_file_t '/var/lib/dockpanel/apps(/.*)?' 2>/dev/null || true
    fi

    if command -v restorecon &> /dev/null; then
        restorecon -RF /run/dockpanel 2>/dev/null || true
        restorecon -RF /var/www/acme 2>/dev/null || true
        restorecon -RF /var/lib/dockpanel/apps 2>/dev/null || true
    fi

    if command -v checkmodule &> /dev/null \
       && command -v semodule_package &> /dev/null \
       && command -v semodule &> /dev/null; then
        (
            se_tmp=$(mktemp -d) || exit 1
            trap 'rm -rf "$se_tmp"' EXIT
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
        ) || echo "  WARNING: could not install dockpanel-agent SELinux policy module (non-fatal)"
    fi
}
configure_selinux

# Start agent. "The command ran" is not the success condition — "the unit is
# active" is. install_powerdns ended in `let _ = systemctl restart` and hid three
# separate bugs behind that silence for two releases (lesson #45), so this
# installer polls and shows the failing journal line rather than printing a
# success banner over a crash loop. `activating` is tolerated because a unit
# with Restart=always can be caught mid-cycle by a single probe.
systemctl daemon-reload
systemctl enable dockpanel-agent >/dev/null 2>&1 || true
systemctl start dockpanel-agent || true

AGENT_OK=0
for _ in $(seq 1 15); do
    STATE=$(systemctl is-active dockpanel-agent 2>/dev/null || true)
    if [[ "$STATE" == "active" ]]; then AGENT_OK=1; break; fi
    [[ "$STATE" == "failed" ]] && break
    sleep 1
done

if [[ "$AGENT_OK" != "1" ]]; then
    echo ""
    echo "Error: dockpanel-agent did not start (systemctl is-active: $(systemctl is-active dockpanel-agent 2>/dev/null || echo unknown))"
    echo "Last journal lines:"
    journalctl -u dockpanel-agent -n 15 --no-pager 2>/dev/null || true
    exit 1
fi

echo ""
echo "======================================"
echo "  DockPanel Agent installed!"
echo "======================================"
echo ""
echo "  Agent listening on: 0.0.0.0:${AGENT_PORT}"
echo "  Token: ${TOKEN:0:12}..."
echo "  Server ID: ${SERVER_ID}"
echo "  Config: /etc/dockpanel/agent.env"
echo ""
echo "  Return to your DockPanel and click"
echo "  'Test Connection' to verify."
echo ""
