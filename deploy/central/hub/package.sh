#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: bash deploy/central/hub/package.sh <output-dir> <version>" >&2
  exit 1
fi

OUTPUT_DIR="$1"
VERSION="$2"

if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ || "${VERSION}" == *".."* ]]; then
  echo "ERROR: invalid version '${VERSION}' (expected semver like 0.3.0)." >&2
  exit 1
fi

REPO_ROOT="$(pwd)"
SRC_COMPOSE="${REPO_ROOT}/deploy/central/compose.external-mysql.yml"
SRC_ENV="${REPO_ROOT}/deploy/central/.env.example"
SRC_MTLS="${REPO_ROOT}/deploy/central/compose.mtls.override.yml"
SRC_EDGE="${REPO_ROOT}/deploy/central/compose.edge.yml"
SRC_NGINX="${REPO_ROOT}/deploy/central/edge/nginx.conf"
SRC_LICENSE="${REPO_ROOT}/LICENSE"
SRC_README="${REPO_ROOT}/deploy/central/hub/README.zh-CN.md"

for required_file in \
  "${SRC_COMPOSE}" \
  "${SRC_ENV}" \
  "${SRC_MTLS}" \
  "${SRC_EDGE}" \
  "${SRC_NGINX}" \
  "${SRC_LICENSE}" \
  "${SRC_README}"; do
  if [[ ! -f "${required_file}" ]]; then
    echo "ERROR: missing required file '${required_file}'. Run from repository root." >&2
    exit 1
  fi
done

mkdir -p "${OUTPUT_DIR}"
OUTPUT_DIR_ABS="$(cd "${OUTPUT_DIR}" && pwd)"
ARCHIVE_PATH="${OUTPUT_DIR_ABS}/DiagSpan-Central-${VERSION}-compose.tar.gz"
IMAGE_REF="yufeiyohi/diagspan-central:${VERSION}"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

mkdir -p "${STAGE_DIR}/edge"

# ---------------------------------------------------------------------------
# 1. Generate pull-only compose.yaml from deploy/central/compose.external-mysql.yml
#    Fail closed on any layout drift in the header or build block.
# ---------------------------------------------------------------------------
cat > "${STAGE_DIR}/expected_compose_prefix" <<'EOF'
# External MySQL deployment option (no bundled MySQL container).
# Usage: docker compose -f compose.external-mysql.yml --env-file .env up -d --build
services:
  central:
    build:
      context: ../..
      dockerfile: deploy/central/Dockerfile
    restart: unless-stopped
EOF

head -n 8 "${SRC_COMPOSE}" > "${STAGE_DIR}/actual_compose_prefix"
if ! cmp -s "${STAGE_DIR}/expected_compose_prefix" "${STAGE_DIR}/actual_compose_prefix"; then
  echo "ERROR: layout drift detected in deploy/central/compose.external-mysql.yml (lines 1-8)." >&2
  exit 1
fi

tail -n +8 "${SRC_COMPOSE}" > "${STAGE_DIR}/compose_body"
if grep -Eq '(^|[[:space:]])build:|--build|Dockerfile|context:' "${STAGE_DIR}/compose_body"; then
  echo "ERROR: unexpected build reference found in compose.external-mysql.yml body." >&2
  exit 1
fi

for token in \
  "environment:" \
  "CENTRAL_MYSQL_CONNECTION_STRING" \
  "volumes:" \
  "central_dp_keys:/var/lib/diagspan-central/keys" \
  "central_egress" \
  "healthcheck:"; do
  if ! grep -Fq "${token}" "${STAGE_DIR}/compose_body"; then
    echo "ERROR: expected runtime configuration missing in compose.external-mysql.yml: ${token}" >&2
    exit 1
  fi
done

{
  printf '%s\n' '# External MySQL deployment option (pull-only image; no bundled MySQL container).'
  printf '%s\n' '# Usage: docker compose pull && docker compose up -d --no-build'
  printf '%s\n' 'services:'
  printf '%s\n' '  central:'
  printf '    image: %s\n' "${IMAGE_REF}"
  cat "${STAGE_DIR}/compose_body"
} > "${STAGE_DIR}/compose.yaml"

# ---------------------------------------------------------------------------
# 2. Bundle compose.mtls.override.yml without misleading --build / bundled refs
# ---------------------------------------------------------------------------
cat > "${STAGE_DIR}/expected_mtls_prefix" <<'EOF'
# Optional override to expose the DiagSpan v4 mTLS device port and mount a persistent server certificate.
# Host exposure defaults strictly to loopback (127.0.0.1).
# For deliberate LAN exposure, explicitly set CENTRAL_MTLS_BIND_IP=<exact-lan-interface-ip> in .env.
#
# Usage (bundled MySQL):
#   docker compose -f compose.yml -f compose.mtls.override.yml --env-file .env up -d --build
# Usage (external MySQL):
#   docker compose -f compose.external-mysql.yml -f compose.mtls.override.yml --env-file .env up -d --build
services:
EOF

head -n 9 "${SRC_MTLS}" > "${STAGE_DIR}/actual_mtls_prefix"
if ! cmp -s "${STAGE_DIR}/expected_mtls_prefix" "${STAGE_DIR}/actual_mtls_prefix"; then
  echo "ERROR: layout drift detected in deploy/central/compose.mtls.override.yml (lines 1-9)." >&2
  exit 1
fi

{
  cat <<'EOF'
# Optional override to expose the DiagSpan v4 mTLS device port and mount a persistent server certificate.
# Host exposure defaults strictly to loopback (127.0.0.1).
# For deliberate LAN exposure, explicitly set CENTRAL_MTLS_BIND_IP=<exact-lan-interface-ip> in .env.
#
# Usage (direct 8443 v4 mTLS without edge):
#   docker compose -f compose.yaml -f compose.mtls.override.yml --env-file .env pull
#   docker compose -f compose.yaml -f compose.mtls.override.yml --env-file .env up -d --no-build
EOF
  tail -n +9 "${SRC_MTLS}"
} > "${STAGE_DIR}/compose.mtls.override.yml"

# ---------------------------------------------------------------------------
# 3. Bundle compose.edge.yml without misleading --build / bundled refs
# ---------------------------------------------------------------------------
cat > "${STAGE_DIR}/expected_edge_prefix" <<'EOF'
# Optional single-port HTTPS + Windows v4 mTLS edge overlay (requires Docker Compose >= 2.24.4 for !reset).
# Removes ALL published ports from `central` (8080 and 8443) and publishes ONLY 127.0.0.1:443 by default.
#
# Usage (bundled MySQL + v4 mTLS + single-port edge):
#   docker compose -f compose.yml -f compose.mtls.override.yml -f compose.edge.yml --env-file .env up -d --build
# Usage (external MySQL + v4 mTLS + single-port edge):
#   docker compose -f compose.external-mysql.yml -f compose.mtls.override.yml -f compose.edge.yml --env-file .env up -d --build
#
# Before starting:
#   1. Replace `central.example.test` in edge/nginx.conf with your real DNS name.
#   2. Place TLS certificate files `fullchain.pem` and `privkey.pem` in CENTRAL_EDGE_CERTS_HOST_DIR.
#   3. Leave CENTRAL_EDGE_BIND_IP=127.0.0.1 unless intentionally exposing on a specific interface IP.
services:
EOF

head -n 13 "${SRC_EDGE}" > "${STAGE_DIR}/actual_edge_prefix"
if ! cmp -s "${STAGE_DIR}/expected_edge_prefix" "${STAGE_DIR}/actual_edge_prefix"; then
  echo "ERROR: layout drift detected in deploy/central/compose.edge.yml (lines 1-13)." >&2
  exit 1
fi

{
  cat <<'EOF'
# Single-port HTTPS + Windows v4 mTLS edge overlay (requires Docker Compose >= 2.24.4 for !reset).
# Removes ALL published ports from `central` (8080 and 8443) and publishes ONLY 127.0.0.1:443 by default.
#
# Usage (default via COMPOSE_FILE in .env, or explicit -f order):
#   docker compose -f compose.yaml -f compose.mtls.override.yml -f compose.edge.yml --env-file .env pull
#   docker compose -f compose.yaml -f compose.mtls.override.yml -f compose.edge.yml --env-file .env up -d --no-build
#
# Before starting:
#   1. Replace `central.example.test` in edge/nginx.conf with your real DNS name.
#   2. Place TLS certificate files `fullchain.pem` and `privkey.pem` in CENTRAL_EDGE_CERTS_HOST_DIR.
#   3. Leave CENTRAL_EDGE_BIND_IP=127.0.0.1 unless intentionally exposing on a specific interface IP.
EOF
  tail -n +13 "${SRC_EDGE}"
} > "${STAGE_DIR}/compose.edge.yml"

# ---------------------------------------------------------------------------
# 4. Generate hub .env.example from deploy/central/.env.example (fail closed on drift)
# ---------------------------------------------------------------------------
awk -v image_ref="${IMAGE_REF}" '
BEGIN {
  seen_header = 0
  seen_bundled_mysql = 0
  skip_bundled = 0
  seen_ext_comment = 0
  seen_mysql_cs = 0
  seen_hash_comment = 0
  seen_hash_cmd = 0
  seen_dev_dir = 0
  seen_dev_cert = 0
  seen_dev_key = 0
  seen_edge_dir = 0
}
{
  if (skip_bundled > 0) {
    skip_bundled--
    next
  }

  if ($0 == "# Never commit .env files or real secrets.") {
    seen_header++
    print
    print ""
    print "# Default Linux Compose file stack (pull-only external MySQL + v4 mTLS + single-port 443 edge)"
    print "COMPOSE_FILE=compose.yaml:compose.mtls.override.yml:compose.edge.yml"
    next
  }

  if ($0 == "# Bundled internal-only MySQL 8.4 (used by compose.yml)") {
    seen_bundled_mysql++
    skip_bundled = 5
    next
  }

  if ($0 == "# External MySQL connection string (used by compose.external-mysql.yml)") {
    seen_ext_comment++
    print "# External MySQL 8.4 connection string (used by compose.yaml; wrap in single quotes in .env if password contains $)"
    next
  }

  if ($0 == "CENTRAL_MYSQL_CONNECTION_STRING=") {
    seen_mysql_cs++
    print
    print "CENTRAL_INIT_SCHEMA=true"
    next
  }

  if ($0 == "# Generate hash offline via stdin without logging:") {
    seen_hash_comment++
    print "# Generate hash via hidden read + stdin (no password in argv/history), then wrap in single quotes in .env:"
    next
  }

  if ($0 == "#   printf '\''%s\\n'\'' '\''<password>'\'' | docker run --rm -i diagspan-central hash-password") {
    seen_hash_cmd++
    print "#   read -r -s -p \"Admin password: \" ADMIN_PW && echo && printf '\''%s\\n'\'' \"$ADMIN_PW\" | docker run --rm -i " image_ref " hash-password; unset ADMIN_PW"
    next
  }

  if ($0 == "# Both compose files set LDAPTLS_REQCERT=demand and LDAPTLS_CACERT=${CENTRAL_LDAP_TRUSTED_CA_PATH:-/etc/ssl/certs/ca-certificates.crt}.") {
    print "# compose.yaml sets LDAPTLS_REQCERT=demand and LDAPTLS_CACERT=${CENTRAL_LDAP_TRUSTED_CA_PATH:-/etc/ssl/certs/ca-certificates.crt}."
    next
  }

  if ($0 == "CENTRAL_DEVICE_CERTS_HOST_DIR=") {
    seen_dev_dir++
    print "CENTRAL_DEVICE_CERTS_HOST_DIR=./certs/device"
    next
  }

  if ($0 == "CENTRAL_DEVICE_CERT_PATH=/var/lib/diagspan-central/certs/server.pfx") {
    seen_dev_cert++
    print "CENTRAL_DEVICE_CERT_PATH=/var/lib/diagspan-central/certs/server.pem"
    next
  }

  if ($0 == "CENTRAL_DEVICE_KEY_PATH=") {
    seen_dev_key++
    print "CENTRAL_DEVICE_KEY_PATH=/var/lib/diagspan-central/certs/server.key"
    next
  }

  if ($0 == "CENTRAL_EDGE_CERTS_HOST_DIR=") {
    seen_edge_dir++
    print "CENTRAL_EDGE_CERTS_HOST_DIR=./certs/web"
    next
  }

  print
}
END {
  if (seen_header != 1 || seen_bundled_mysql != 1 || seen_ext_comment != 1 || seen_mysql_cs != 1 ||
      seen_hash_comment != 1 || seen_hash_cmd != 1 || seen_dev_dir != 1 || seen_dev_cert != 1 ||
      seen_dev_key != 1 || seen_edge_dir != 1) {
    printf "ERROR: layout drift detected in deploy/central/.env.example (markers: header=%d bundled=%d ext=%d cs=%d hash_c=%d hash_cmd=%d dev_dir=%d dev_cert=%d dev_key=%d edge_dir=%d)\n", \
      seen_header, seen_bundled_mysql, seen_ext_comment, seen_mysql_cs, seen_hash_comment, seen_hash_cmd, seen_dev_dir, seen_dev_cert, seen_dev_key, seen_edge_dir > "/dev/stderr"
    exit 1
  }
}
' "${SRC_ENV}" > "${STAGE_DIR}/.env.example"

# ---------------------------------------------------------------------------
# 5. Copy remaining static bundle files & normalize permissions
# ---------------------------------------------------------------------------
cp "${SRC_NGINX}" "${STAGE_DIR}/edge/nginx.conf"
cp "${SRC_LICENSE}" "${STAGE_DIR}/LICENSE"
cp "${SRC_README}" "${STAGE_DIR}/README.zh-CN.md"

chmod 0755 "${STAGE_DIR}/edge"
chmod 0644 \
  "${STAGE_DIR}/compose.yaml" \
  "${STAGE_DIR}/.env.example" \
  "${STAGE_DIR}/compose.mtls.override.yml" \
  "${STAGE_DIR}/compose.edge.yml" \
  "${STAGE_DIR}/edge/nginx.conf" \
  "${STAGE_DIR}/LICENSE" \
  "${STAGE_DIR}/README.zh-CN.md"

# ---------------------------------------------------------------------------
# 6. Final fail-closed sanity checks before creating archive
# ---------------------------------------------------------------------------
for compose_file in compose.yaml compose.mtls.override.yml compose.edge.yml; do
  if grep -Eq '(^|[[:space:]])build:|--build' "${STAGE_DIR}/${compose_file}"; then
    echo "ERROR: build reference leaked into staged ${compose_file}." >&2
    exit 1
  fi
done

if grep -Fq "docker run --rm -i diagspan-central hash-password" "${STAGE_DIR}/.env.example"; then
  echo "ERROR: stale hash-password image leaked into staged .env.example." >&2
  exit 1
fi

if grep -Fq -- "--build" "${STAGE_DIR}/.env.example"; then
  echo "ERROR: --build reference leaked into staged .env.example." >&2
  exit 1
fi

# Create archive with NO outer wrapper folder and ONLY the 7 exact files
tar -czf "${STAGE_DIR}/bundle.tar.gz" -C "${STAGE_DIR}" \
  compose.yaml \
  .env.example \
  compose.mtls.override.yml \
  compose.edge.yml \
  edge/nginx.conf \
  LICENSE \
  README.zh-CN.md

mv "${STAGE_DIR}/bundle.tar.gz" "${ARCHIVE_PATH}"
echo "Created ${ARCHIVE_PATH}"
