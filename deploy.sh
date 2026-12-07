#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

VENV_DIR="$ROOT_DIR/.venv"
STAMP_FILE="$VENV_DIR/.deps_installed"

ensure_deps() {
  if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 not found. Please install Python 3.10+." >&2
    exit 1
  fi

  if [ ! -d "$VENV_DIR" ]; then
    echo "==> Creating virtual environment .venv..."
    if ! python3 -m venv "$VENV_DIR"; then
      echo "Error: failed to create venv. On Debian/Ubuntu run: sudo apt-get install -y python3-venv" >&2
      exit 1
    fi
  fi

  if [ ! -f "$STAMP_FILE" ] || [ ! -x "$VENV_DIR/bin/ansible-playbook" ]; then
    echo "==> Installing ansible-core and pyyaml into .venv..."
    "$VENV_DIR/bin/python" -m pip install --quiet --upgrade pip
    "$VENV_DIR/bin/pip" install --quiet ansible-core pyyaml
    touch "$STAMP_FILE"
  fi
}

usage() {
  cat <<'USAGE'
Usage: ./deploy.sh [options] [-- <ansible-playbook args>]

Options:
  --install-only   Install local .venv + Ansible dependencies and exit
  --wizard         Run interactive configuration wizard
  --verify-only    Run verification suite only (ansible/verify.yml)
  --reinstall      Remove stale PocketOps artifacts (keeping TLS certs) and redeploy cleanly
  --cleanup        Remove all PocketOps services/configs from servers (keeps SSH access)
  --purge-certs    (with --cleanup / --reinstall) also remove Let's Encrypt certificates
  --clean-local    (with --cleanup) also remove local inventory.yml, secrets.yml, and .secrets/
  --yes            Skip confirmation prompt for --cleanup / --reinstall
  -h, --help       Show this help
USAGE
}

MODE="deploy"
PURGE_CERTS="false"
CLEAN_LOCAL="false"
ASSUME_YES="false"
EXTRA_ARGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --install-only) MODE="install"; shift ;;
    --wizard) MODE="wizard"; shift ;;
    --verify-only) MODE="verify"; shift ;;
    --reinstall) MODE="reinstall"; shift ;;
    --cleanup) MODE="cleanup"; shift ;;
    --purge-certs) PURGE_CERTS="true"; shift ;;
    --clean-local) CLEAN_LOCAL="true"; shift ;;
    --yes) ASSUME_YES="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; EXTRA_ARGS+=("$@"); break ;;
    *) EXTRA_ARGS+=("$1"); shift ;;
  esac
done

ensure_deps

if [ "$MODE" = "install" ]; then
  echo "==> Dependencies ready ($("$VENV_DIR/bin/ansible-playbook" --version | head -n 1))."
  exit 0
fi

if [ "$MODE" = "wizard" ]; then
  "$VENV_DIR/bin/python" "$ROOT_DIR/wizard.py"
  read -r -p "Run deployment now? [Y/n]: " GO_NOW
  GO_NOW="${GO_NOW:-Y}"
  if [[ ! "$GO_NOW" =~ ^[Yy]$ ]]; then
    echo "Saved. Run ./deploy.sh whenever ready."
    exit 0
  fi
  MODE="deploy"
fi

if [ "$MODE" != "cleanup" ] && { [ ! -f "$ROOT_DIR/inventory.yml" ] || [ ! -f "$ROOT_DIR/ansible/group_vars/all/secrets.yml" ]; }; then
  echo "==> inventory.yml not found — launching setup wizard..."
  "$VENV_DIR/bin/python" "$ROOT_DIR/wizard.py"
fi

export ANSIBLE_CONFIG="$ROOT_DIR/ansible.cfg"

case "$MODE" in
  verify)
    echo "==> Verifying PocketOps deployment..."
    "$VENV_DIR/bin/ansible-playbook" ansible/verify.yml "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}"
    ;;
  reinstall)
    if [ "$ASSUME_YES" != "true" ]; then
      echo "WARNING: All PocketOps services and configs on servers in inventory.yml will be cleaned and reinstalled."
      read -r -p "Type YES to continue: " CONFIRM
      if [ "$CONFIRM" != "YES" ]; then
        echo "Aborted."
        exit 1
      fi
    fi
    echo "==> Step 1/3: Cleaning stale PocketOps state..."
    "$VENV_DIR/bin/ansible-playbook" ansible/cleanup.yml -e "purge_certs=$PURGE_CERTS" "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}"
    echo "==> Step 2/3: Deploying PocketOps cleanly..."
    "$VENV_DIR/bin/ansible-playbook" ansible/site.yml -e "reset_db=true" "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}"
    echo "==> Step 3/3: Running post-deploy checks..."
    "$VENV_DIR/bin/ansible-playbook" ansible/verify.yml "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}"
    ;;
  cleanup)
    if [ ! -f "$ROOT_DIR/inventory.yml" ]; then
      echo "Error: inventory.yml not found." >&2
      exit 1
    fi
    if [ "$ASSUME_YES" != "true" ]; then
      echo "WARNING: PocketOps will be removed from all servers in inventory.yml (your SSH key and port remain intact)."
      read -r -p "Type YES to confirm cleanup: " CONFIRM
      if [ "$CONFIRM" != "YES" ]; then
        echo "Aborted."
        exit 1
      fi
    fi
    echo "==> Removing PocketOps from servers..."
    "$VENV_DIR/bin/ansible-playbook" ansible/cleanup.yml -e "purge_certs=$PURGE_CERTS" "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}"
    if [ "$CLEAN_LOCAL" = "true" ]; then
      rm -rf "$ROOT_DIR/inventory.yml" "$ROOT_DIR/ansible/group_vars/all/secrets.yml" "$ROOT_DIR/.secrets"
      echo "==> Local generated files removed."
    fi
    echo "==> Cleanup complete."
    ;;
  deploy)
    echo "==> Deploying PocketOps (ansible/site.yml)..."
    "$VENV_DIR/bin/ansible-playbook" ansible/site.yml "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}"
    echo "==> Verifying PocketOps (ansible/verify.yml)..."
    "$VENV_DIR/bin/ansible-playbook" ansible/verify.yml "${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}"
    ;;
esac
