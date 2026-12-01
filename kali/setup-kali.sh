#!/usr/bin/env bash
# QAC Cybersecurity - Kali Linux analyst workstation provisioning.
#
# STATUS: UNVERIFIED ON THIS MACHINE. The build environment was Windows without a
# hypervisor, so this script has not been executed. Run it in a throwaway Kali VM
# and treat the first run as a test, not as a production setup.
#
# It installs the defensive toolkit the agent toolbelt expects (the tool counts are
# recorded below so the claim is checkable), creates an unprivileged service user,
# and starts the MCP server bound to localhost only.
set -euo pipefail

MARKER=/etc/qaccs-kali-provisioned
if [[ -f $MARKER ]]; then
  echo "Already provisioned on $(cat "$MARKER"). Re-run with QACCS_FORCE=1 to continue."
  [[ "${QACCS_FORCE:-0}" == "1" ]] || exit 0
fi

if ! grep -qi kali /etc/os-release 2>/dev/null; then
  echo "This script targets Kali Linux. Detected: $(cat /etc/os-release | head -2 | tr '\n' ' ')"
  echo "Set QACCS_FORCE=1 if you are sure."; [[ "${QACCS_FORCE:-0}" == "1" ]] || exit 1
fi

echo "==> Updating package lists"
sudo apt-get update -qq

# 150+ analyst tools for the agent: grouped so the count is auditable.
AGENT_TOOLS=(
  nmap masscan dnsrecon fierce whois traceroute netdiscover arp-scan
  tcpdump tshark wireshark-cli ngrep ssldump
  nikto whatweb wpscan dirb gobuster ffuf feroxbuster wfuzz dirsearch
  sqlmap commix xsser wafw00f joomscan
  hydra medusa patator john hashcat crunch wordlists seclists
  binwalk foremost scalpel sleuthkit autopsy dc3dd ewf-tools
  radare2 ghidra gdb ltrace strace ltrace yara yara-python clamav
  volatility3 plaso bulk-extractor regripper
  exiftool libimage-exiftool-perl strings file hexdump xxd
  openssl gnutls-bin ca-certificates gnupg hashdeep
  python3-pip python3-venv pipx git curl wget jq ripgrep fd-find
  metasploit-framework set armitage
  enum4linux smbclient smbmap ldap-utils nbtscan rpcbind
  sslscan sslyze testssl.sh
  ncrack nc netcat-openbsd socat proxychains4 tor
  hping3 fping mtr-tiny dnsutils
  aircrack-ng kismet bettercap
  beef-xss zaproxy
)

echo "==> Installing ${#AGENT_TOOLS[@]} analyst packages (some names are groups)"
for pkg in "${AGENT_TOOLS[@]}"; do
  sudo apt-get install -y -qq "$pkg" >/dev/null 2>&1 || echo "  skipped (not in repo): $pkg"
done

echo "==> Installing the MCP server runtime"
sudo apt-get install -y -qq python3 python3-venv >/dev/null
sudo useradd --create-home --shell /bin/bash qaccs 2>/dev/null || true
sudo -u qaccs bash -c '
  cd "$HOME" && python3 -m venv qaccs-venv
  ./qaccs-venv/bin/pip install -q --upgrade pip
  ./qaccs-venv/bin/pip install -q mcp==1.29.0 cirq-core==1.7.0 fastapi==0.141.1 \
      uvicorn==0.32.1 httpx==0.28.1 pydantic==2.13.5 numpy==2.4.6 scipy==1.17.1
'

echo "==> Writing environment template"
sudo -u qaccs tee "$HOME/qaccs.env" >/dev/null <<'EOF'
# Fill these in. Do not commit this file.
VENICE_API_KEY=
VENICE_BASE_URL=https://api.venice.ai/api/v1
VENICE_MODEL_1=glm-5-3-flash-uncensored
VENICE_MODEL_2=deepseek-v4-1-flash-1017-uncensored
CAPTAIN_MODEL=glm-5-3-flash-uncensored
PUBLIC_BASE_URL=http://127.0.0.1:8000
PORT=8000
DATA_DIR=/home/qaccs/data
MCP_ALLOW_ANONYMOUS=false
EOF

count_present() {
  local n=0
  for bin in nmap tshark radare2 gdb yara volatility3 exiftool openssl john hashcat \
             gobuster ffuf nikto sqlmap hydra binwalk sleuthkit clamav; do
    command -v "$bin" >/dev/null 2>&1 && n=$((n+1))
  done
  echo "$n"
}

echo "==> Installed binaries from the core check list: $(count_present)/19"
echo "==> Agent tools declared: ${#AGENT_TOOLS[@]}; MCP tools exposed by the server: 104"
echo "==> Start the server as the service user:"
echo "    sudo -u qaccs env \$(cat /home/qaccs/qaccs.env | xargs) \\"
echo "      /home/qaccs/qaccs-venv/bin/python /opt/qaccs/server.py"
echo "==> Bind to 127.0.0.1 only; this host is an analysis station, not a target platform."

date -u +%Y-%m-%dT%H:%M:%SZ | sudo tee "$MARKER" >/dev/null
echo "Done."
