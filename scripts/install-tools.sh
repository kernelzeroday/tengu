#!/usr/bin/env bash
# Installs all host security & runtime tools discovered by Tengu (packages/tengu-ops/src/hosttools.ts).
# Prefers `pdtm` (ProjectDiscovery), `mise`, and `brew` where possible; uses `dnf` only for OS-level network/packet tools.
set -euo pipefail

# Ensure pdtm, go, brew, and mise bin directories are on PATH
export PATH="$HOME/.pdtm/go/bin:$HOME/go/bin:/home/linuxbrew/.linuxbrew/bin:$HOME/.local/share/mise/shims:$PATH"

have() { command -v "$1" >/dev/null 2>&1; }

echo "==> Checking package managers..."
HAS_PDTM=0; have pdtm && HAS_PDTM=1
HAS_MISE=0; have mise && HAS_MISE=1
HAS_BREW=0; have brew && HAS_BREW=1
HAS_DNF=0;  have dnf  && HAS_DNF=1

# 1. OS-level network & packet tools via dnf (only install what's missing)
DNF_PKGS=()
have nmap    || DNF_PKGS+=(nmap)
have masscan || DNF_PKGS+=(masscan)
have dig     || DNF_PKGS+=(bind-utils)
have ss      || DNF_PKGS+=(iproute)
have nc      || DNF_PKGS+=(nmap-ncat)
have tshark  || DNF_PKGS+=(wireshark-cli)
have jq      || DNF_PKGS+=(jq)

if [ "${#DNF_PKGS[@]}" -gt 0 ]; then
  if [ "$HAS_DNF" -eq 1 ]; then
    echo "==> Installing system network tools via dnf: ${DNF_PKGS[*]}"
    sudo dnf install -y "${DNF_PKGS[@]}"
  else
    echo "WARN: dnf not found; please install via your OS package manager: ${DNF_PKGS[*]}" >&2
  fi
else
  echo "==> All dnf system network tools already installed."
fi

# 2. ProjectDiscovery suite via pdtm (prefers pdtm over brew for PD tools)
PDTM_TOOLS=(
  subfinder
  httpx
  nuclei
  naabu
  dnsx
  katana
  tlsx
  interactsh-client
  asnmap
  cdncheck
  mapcidr
  shuffledns
  alterx
  uncover
  urlfinder
  cloudlist
  proxify
)

PDTM_MISSING=()
for t in "${PDTM_TOOLS[@]}"; do
  have "$t" || PDTM_MISSING+=("$t")
done

if [ "${#PDTM_MISSING[@]}" -gt 0 ]; then
  if [ "$HAS_PDTM" -eq 1 ]; then
    echo "==> Installing ProjectDiscovery tools via pdtm: ${PDTM_MISSING[*]}"
    pdtm -i "$(IFS=,; echo "${PDTM_MISSING[*]}")"
  elif have go; then
    echo "==> Installing pdtm via go, then ProjectDiscovery tools..."
    go install -v github.com/projectdiscovery/pdtm/cmd/pdtm@latest
    pdtm -i "$(IFS=,; echo "${PDTM_MISSING[*]}")"
  else
    echo "WARN: pdtm/go not found for ProjectDiscovery tools: ${PDTM_MISSING[*]}" >&2
  fi
else
  echo "==> All ProjectDiscovery (pdtm) tools already installed."
fi

# 3. Modern CLI & supply-chain tools via mise
MISE_TOOLS=(
  doggo
  xh
  websocat
  grpcurl
  step
  jwtui
  trivy
  grype
  syft
  osv-scanner
  gitleaks
  zizmor
)

MISE_MISSING=()
for t in "${MISE_TOOLS[@]}"; do
  have "$t" || MISE_MISSING+=("$t@latest")
done

if [ "${#MISE_MISSING[@]}" -gt 0 ]; then
  if [ "$HAS_MISE" -eq 1 ]; then
    echo "==> Installing tools via mise: ${MISE_MISSING[*]}"
    mise use -g "${MISE_MISSING[@]}"
  elif [ "$HAS_BREW" -eq 1 ]; then
    echo "==> mise not found; falling back to brew for: ${MISE_MISSING[*]%@latest}"
    brew install "${MISE_MISSING[@]%@latest}"
  else
    echo "WARN: neither mise nor brew found for: ${MISE_MISSING[*]}" >&2
  fi
else
  echo "==> All mise-managed tools already installed."
fi

# 4. Web fuzzers, scanners & runtimes via Homebrew
BREW_TOOLS=(
  amass
  ffuf
  gobuster
  feroxbuster
  curl
  sqlmap
  nikto
  hydra
  openssl
  python3
  node
)

BREW_MISSING=()
for t in "${BREW_TOOLS[@]}"; do
  have "$t" || BREW_MISSING+=("$t")
done

if [ "${#BREW_MISSING[@]}" -gt 0 ]; then
  if [ "$HAS_BREW" -eq 1 ]; then
    echo "==> Installing tools via brew: ${BREW_MISSING[*]}"
    brew install "${BREW_MISSING[@]}"
  else
    echo "WARN: brew not found; please install: ${BREW_MISSING[*]}" >&2
  fi
else
  echo "==> All brew-managed tools already installed."
fi

# 5. Final verification against Tengu's KNOWN_HOST_TOOLS (47 binaries)
echo ""
echo "==> Verifying all 47 Tengu host tools..."
MISSING=0
for t in \
  nmap masscan naabu subfinder amass asnmap cdncheck mapcidr shuffledns alterx uncover cloudlist \
  dig dnsx doggo ss nc tshark \
  httpx katana urlfinder proxify ffuf gobuster feroxbuster curl xh websocat grpcurl \
  nuclei interactsh-client sqlmap nikto hydra \
  openssl tlsx step jwtui \
  trivy grype syft osv-scanner gitleaks zizmor \
  python3 node jq; do
  if p=$(command -v "$t" 2>/dev/null); then
    printf "  [OK]      %-18s %s\n" "$t" "$p"
  else
    printf "  [MISSING] %-18s\n" "$t"
    MISSING=$((MISSING + 1))
  fi
done

if [ "$MISSING" -gt 0 ]; then
  echo "==> Done with $MISSING missing tool(s)." >&2
  exit 1
fi
echo "==> All 47 Tengu host tools are installed and ready!"
