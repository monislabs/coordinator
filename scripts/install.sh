#!/usr/bin/env bash
# Monis Server — Idempotent Self-Host Installer (Linux & macOS)
# Usage:
#   curl -fsSL https://monislabs.com/selfhost.sh | sudo bash
#   curl -fsSL https://monislabs.com/selfhost.sh | sudo bash -s -- --host coord.example.com

set -euo pipefail

REPO_URL="https://github.com/monislabs/coordinator.git"
DOCKER_IMAGE="monis-coordinator:local"

HOST=""
PORT="8443"
STUN_PORT="3478"
DISPLAY_NAME="Monis Self-Hosted"
METHOD="auto"
STATE_DIR="/var/lib/monis-coordinator"
CONFIG_DIR="/etc/monis-coordinator"
BIN_DIR="/usr/local/bin"
LOCAL_SOURCE=""
TLS_CERT=""
TLS_KEY=""

usage() {
  cat <<'EOF'
Monis Self-Hosted Coordinator Installer

Usage:
  install.sh [options]

Options:
  --host <ip-or-domain>      Public IPv4, IPv6, or DNS domain (auto-detected if omitted)
  --port <port>              TCP port for TLS 1.2/1.3 WebSocket signaling (default: 8443)
  --stun-port <port>         UDP port for RFC 5389 STUN Binding responder (default: 3478)
  --display-name <name>      Server label displayed in Monis apps (default: "Monis Self-Hosted")
  --method <mode>            Deployment mode: auto | systemd | docker | binary (default: auto)
  --state-dir <dir>          Persistent state directory (default: /var/lib/monis-coordinator)
  --config-dir <dir>         Environment config directory (default: /etc/monis-coordinator)
  --bin-dir <dir>            Binary installation directory (default: /usr/local/bin)
  --tls-cert <path>          Optional custom TLS fullchain PEM (e.g. Let's Encrypt)
  --tls-key <path>           Optional custom TLS private key PEM
  --local-source <dir>       Build from local repository checkout instead of GitHub
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      HOST="${2:-}"; shift 2 ;;
    --port)
      PORT="${2:-}"; shift 2 ;;
    --stun-port)
      STUN_PORT="${2:-}"; shift 2 ;;
    --display-name)
      DISPLAY_NAME="${2:-}"; shift 2 ;;
    --method)
      METHOD="${2:-}"; shift 2 ;;
    --state-dir)
      STATE_DIR="${2:-}"; shift 2 ;;
    --config-dir)
      CONFIG_DIR="${2:-}"; shift 2 ;;
    --bin-dir)
      BIN_DIR="${2:-}"; shift 2 ;;
    --tls-cert)
      TLS_CERT="${2:-}"; shift 2 ;;
    --tls-key)
      TLS_KEY="${2:-}"; shift 2 ;;
    --local-source)
      LOCAL_SOURCE="${2:-}"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 2 ;;
  esac
done

log() {
  printf "==> %s\n" "$*"
}

die() {
  printf "error: %s\n" "$*" >&2
  exit 1
}

has_go_125() {
  if ! command -v go >/dev/null 2>&1; then
    return 1
  fi
  local ver major minor
  ver="$(go env GOVERSION 2>/dev/null || go version | awk '{print $3}')"
  ver="${ver#go}"
  major="${ver%%.*}"
  minor="${ver#*.}"
  minor="${minor%%.*}"
  [[ "${major}" -gt 1 ]] || { [[ "${major}" -eq 1 ]] && [[ "${minor}" -ge 25 ]]; }
}

has_docker_compose() {
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1
}

OS_NAME="$(uname -s)"
if [[ "${METHOD}" == "auto" ]]; then
  if [[ "${OS_NAME}" == "Linux" ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if has_go_125 || command -v docker >/dev/null 2>&1; then
      METHOD="systemd"
    elif has_docker_compose; then
      METHOD="docker"
    else
      METHOD="systemd"
    fi
  elif has_docker_compose; then
    METHOD="docker"
  else
    METHOD="binary"
  fi
fi

if [[ "${METHOD}" == "systemd" ]] && [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  die "systemd installation requires root privileges (re-run with sudo)"
fi

TMP_WORK=""
cleanup() {
  if [[ -n "${TMP_WORK}" && -d "${TMP_WORK}" ]]; then
    rm -rf "${TMP_WORK}"
  fi
}
trap cleanup EXIT

prepare_source_dir() {
  if [[ -n "${LOCAL_SOURCE}" ]]; then
    [[ -f "${LOCAL_SOURCE}/go.mod" ]] || die "--local-source '${LOCAL_SOURCE}' does not contain go.mod"
    printf "%s" "${LOCAL_SOURCE}"
    return
  fi
  command -v git >/dev/null 2>&1 || die "git is required to fetch source from ${REPO_URL}"
  TMP_WORK="$(mktemp -d)"
  log "Cloning ${REPO_URL}..." >&2
  git clone --depth 1 "${REPO_URL}" "${TMP_WORK}/src" >/dev/null
  printf "%s" "${TMP_WORK}/src"
}

build_binary() {
  local src_dir="$1"
  local out_bin="$2"
  local out_dir
  out_dir="$(dirname "${out_bin}")"
  mkdir -p "${out_dir}"
  if has_go_125; then
    log "Building monis-server from source with $(go version)..."
    (cd "${src_dir}" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${out_bin}" ./cmd/monis-server)
  elif command -v docker >/dev/null 2>&1; then
    log "Building static monis-server binary via golang:1.25-bookworm container..."
    local goos goarch
    goos="$(uname -s | tr '[:upper:]' '[:lower:]')"
    goarch="$(uname -m)"
    case "${goarch}" in
      x86_64|amd64) goarch="amd64" ;;
      aarch64|arm64) goarch="arm64" ;;
      *) die "unsupported CPU architecture: ${goarch}" ;;
    esac
    TMP_WORK="${TMP_WORK:-$(mktemp -d)}"
    docker run --rm \
      -v "${src_dir}:/src:ro" \
      -v "${TMP_WORK}:/out" \
      -w /src \
      golang:1.25-bookworm \
      env CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
      go build -trimpath -ldflags="-s -w" -o /out/monis-server ./cmd/monis-server
    install -m 0755 "${TMP_WORK}/monis-server" "${out_bin}"
  else
    die "Go >= 1.25 or Docker is required to build monis-server"
  fi
  chmod 0755 "${out_bin}"
  ln -sf "$(basename "${out_bin}")" "${out_dir}/monis-coordinator"
}

wait_for_healthz() {
  local port="$1"
  local bin_path="${2:-}"
  local url="https://127.0.0.1:${port}/healthz"
  log "Waiting for ${url}..."
  for _ in $(seq 1 20); do
    if [[ -n "${bin_path}" && -x "${bin_path}" ]]; then
      if "${bin_path}" healthcheck --url "${url}" --insecure-tls >/dev/null 2>&1; then
        log "Health check passed (200 OK)."
        return 0
      fi
    elif command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "monis-coordinator"; then
      if docker exec monis-coordinator /usr/local/bin/monis-coordinator healthcheck --url "${url}" --insecure-tls >/dev/null 2>&1; then
        log "Health check passed (200 OK)."
        return 0
      fi
    elif command -v curl >/dev/null 2>&1; then
      if curl --noproxy '*' -fsSk "${url}" >/dev/null 2>&1; then
        log "Health check passed (200 OK)."
        return 0
      fi
    fi
    sleep 0.5
  done
  die "coordinator did not pass health check at ${url}"
}

QUICKSTART_ARGS=(
  quickstart
  --state-dir "${STATE_DIR}"
  --port "${PORT}"
  --stun-port "${STUN_PORT}"
  --display-name "${DISPLAY_NAME}"
)
if [[ -n "${HOST}" ]]; then
  QUICKSTART_ARGS+=(--host "${HOST}")
fi
if [[ -n "${TLS_CERT}" ]]; then
  QUICKSTART_ARGS+=(--tls-cert "${TLS_CERT}" --tls-key "${TLS_KEY}")
fi

case "${METHOD}" in
  systemd)
    SRC_DIR="$(prepare_source_dir)"
    BIN_PATH="${BIN_DIR}/monis-server"
    build_binary "${SRC_DIR}" "${BIN_PATH}"

    if ! id -u monis-coordinator >/dev/null 2>&1; then
      log "Creating system user 'monis-coordinator'..."
      useradd --system --no-create-home --home-dir "${STATE_DIR}" --shell /usr/sbin/nologin monis-coordinator
    fi

    install -d -m 0700 -o monis-coordinator -g monis-coordinator "${STATE_DIR}"
    install -d -m 0750 -o root -g monis-coordinator "${CONFIG_DIR}"

    log "Running quickstart initialization..."
    QUICKSTART_BANNER="$("${BIN_PATH}" "${QUICKSTART_ARGS[@]}")"
    chown -R monis-coordinator:monis-coordinator "${STATE_DIR}"

    cat > "${CONFIG_DIR}/monis-coordinator.env" <<EOF
MONIS_STATE_DIR=${STATE_DIR}
MONIS_PORT=${PORT}
MONIS_STUN_PORT=${STUN_PORT}
MONIS_LISTEN=0.0.0.0:${PORT}
MONIS_STUN_LISTEN=0.0.0.0:${STUN_PORT}
EOF
    chmod 0640 "${CONFIG_DIR}/monis-coordinator.env"
    chown root:monis-coordinator "${CONFIG_DIR}/monis-coordinator.env"

    cp "${SRC_DIR}/deploy/systemd/monis-coordinator.service" /etc/systemd/system/monis-coordinator.service
    sed -i.bak "s|/usr/local/bin/monis-coordinator|${BIN_PATH}|g; s|/var/lib/monis-coordinator|${STATE_DIR}|g; s|/etc/monis-coordinator|${CONFIG_DIR}|g" /etc/systemd/system/monis-coordinator.service
    rm -f /etc/systemd/system/monis-coordinator.service.bak

    log "Starting and enabling monis-coordinator.service..."
    systemctl daemon-reload
    systemctl enable monis-coordinator.service >/dev/null
    systemctl restart monis-coordinator.service

    wait_for_healthz "${PORT}" "${BIN_PATH}"
    printf "\n%s\n\n" "${QUICKSTART_BANNER}"
    printf "Cloud Firewall Reminder:\n"
    printf "  Ensure inbound %s/tcp (WSS) and %s/udp (STUN) are open in your security group / ufw.\n" "${PORT}" "${STUN_PORT}"
    printf "Mint Additional Connection Codes Anytime:\n"
    printf "  sudo %s invite --state-dir %s --role host\n" "${BIN_PATH}" "${STATE_DIR}"
    printf "  sudo %s invite --state-dir %s --role client\n" "${BIN_PATH}" "${STATE_DIR}"
    ;;

  docker)
    has_docker_compose || die "docker compose is required for --method docker"
    SRC_DIR="$(prepare_source_dir)"
    INSTALL_COMPOSE_DIR="${CONFIG_DIR}"
    mkdir -p "${INSTALL_COMPOSE_DIR}"

    log "Building ${DOCKER_IMAGE} container image..."
    docker build -t "${DOCKER_IMAGE}" "${SRC_DIR}"

    cat > "${INSTALL_COMPOSE_DIR}/docker-compose.yml" <<EOF
services:
  coordinator:
    image: ${DOCKER_IMAGE}
    pull_policy: never
    container_name: monis-coordinator
    restart: unless-stopped
    user: "65532:65532"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "\${MONIS_PORT:-8443}:8443/tcp"
      - "\${MONIS_STUN_PORT:-3478}:3478/udp"
    environment:
      MONIS_STATE_DIR: /var/lib/monis-coordinator
      MONIS_LISTEN: "0.0.0.0:8443"
      MONIS_STUN_LISTEN: "0.0.0.0:3478"
    volumes:
      - monis-coordinator-data:/var/lib/monis-coordinator

volumes:
  monis-coordinator-data:
EOF

    DOCKER_QS_ARGS=(
      quickstart
      --state-dir /var/lib/monis-coordinator
      --port "${PORT}"
      --stun-port "${STUN_PORT}"
      --display-name "${DISPLAY_NAME}"
    )
    if [[ -n "${HOST}" ]]; then
      DOCKER_QS_ARGS+=(--host "${HOST}")
    fi

    log "Initializing persistent coordinator volume..."
    QUICKSTART_BANNER="$(MONIS_PORT="${PORT}" MONIS_STUN_PORT="${STUN_PORT}" \
      docker compose -f "${INSTALL_COMPOSE_DIR}/docker-compose.yml" run --rm --no-deps coordinator "${DOCKER_QS_ARGS[@]}")"

    log "Starting monis-coordinator container..."
    MONIS_PORT="${PORT}" MONIS_STUN_PORT="${STUN_PORT}" \
      docker compose -f "${INSTALL_COMPOSE_DIR}/docker-compose.yml" up -d

    wait_for_healthz "${PORT}" ""
    printf "\n%s\n\n" "${QUICKSTART_BANNER}"
    printf "Cloud Firewall Reminder:\n"
    printf "  Ensure inbound %s/tcp (WSS) and %s/udp (STUN) are open in your security group / firewall.\n" "${PORT}" "${STUN_PORT}"
    printf "Mint Additional Connection Codes Anytime:\n"
    printf "  sudo docker exec monis-coordinator monis-server invite --role host\n"
    printf "  sudo docker exec monis-coordinator monis-server invite --role client\n"
    ;;

  binary)
    SRC_DIR="$(prepare_source_dir)"
    BIN_PATH="${BIN_DIR}/monis-server"
    build_binary "${SRC_DIR}" "${BIN_PATH}"
    mkdir -p -m 0700 "${STATE_DIR}"

    log "Running quickstart initialization..."
    QUICKSTART_BANNER="$("${BIN_PATH}" "${QUICKSTART_ARGS[@]}")"
    printf "\n%s\n\n" "${QUICKSTART_BANNER}"
    printf "Start the Coordinator:\n"
    printf "  %s serve --state-dir %s --listen 0.0.0.0:%s --stun-listen 0.0.0.0:%s\n" "${BIN_PATH}" "${STATE_DIR}" "${PORT}" "${STUN_PORT}"
    ;;

  *)
    die "unsupported --method '${METHOD}' (expected auto, systemd, docker, or binary)"
    ;;
esac
