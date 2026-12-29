#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(pwd)"
if [[ ! -f "${REPO_ROOT}/deploy/central/compose.external-mysql.yml" || ! -f "${REPO_ROOT}/LICENSE" ]]; then
  echo "FAIL: run this test from the repository root: bash deploy/central/hub/test_package.sh" >&2
  exit 1
fi

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

OUT_DIR="${TMP_ROOT}/out"
EXTRACT_DIR="${TMP_ROOT}/extract"
mkdir -p "${OUT_DIR}" "${EXTRACT_DIR}"

VERSION="0.3.1"
TARBALL="${OUT_DIR}/DiagSpan-Central-${VERSION}-compose.tar.gz"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# 1. Run package.sh from repo root
if [[ ! -f "${REPO_ROOT}/deploy/central/hub/package.sh" ]]; then
  fail "deploy/central/hub/package.sh does not exist"
fi

bash deploy/central/hub/package.sh "${OUT_DIR}" "${VERSION}"

[[ -s "${TARBALL}" ]] || fail "expected non-empty archive at ${TARBALL}"

# 2. Assert exact archive entry list with no outer wrapper folder
ACTUAL_LIST="$(tar -tzf "${TARBALL}" | LC_ALL=C sort)"
EXPECTED_LIST="$(printf '%s\n' \
  '.env.example' \
  'LICENSE' \
  'README.zh-CN.md' \
  'compose.edge.yml' \
  'compose.mtls.override.yml' \
  'compose.yaml' \
  'edge/nginx.conf' | LC_ALL=C sort)"

if [[ "${ACTUAL_LIST}" != "${EXPECTED_LIST}" ]]; then
  echo "Expected archive entries:" >&2
  printf '%s\n' "${EXPECTED_LIST}" >&2
  echo "Actual archive entries:" >&2
  printf '%s\n' "${ACTUAL_LIST}" >&2
  fail "archive entry list mismatch (must contain only the 7 expected files with no outer wrapper folder)"
fi

# 3. Extract and inspect bundled files
tar -xzf "${TARBALL}" -C "${EXTRACT_DIR}"

# 3a. compose.yaml: pull-only image, no build instructions, preserves runtime config
grep -Fq "    image: yufeiyohi/diagspan-central:${VERSION}" "${EXTRACT_DIR}/compose.yaml" \
  || fail "compose.yaml missing pull-only image yufeiyohi/diagspan-central:${VERSION}"

if grep -Eq '(^|[[:space:]])build:|--build|Dockerfile|context:[[:space:]]*\.\./\.\.' "${EXTRACT_DIR}/compose.yaml"; then
  fail "compose.yaml still contains build instructions or build references"
fi

for required_token in \
  "restart: unless-stopped" \
  "environment:" \
  "CENTRAL_MYSQL_CONNECTION_STRING" \
  "volumes:" \
  "central_dp_keys:/var/lib/diagspan-central/keys" \
  "central_egress" \
  "healthcheck:"; do
  grep -Fq "${required_token}" "${EXTRACT_DIR}/compose.yaml" \
    || fail "compose.yaml missing required section/token: ${required_token}"
done

# Verify body from 'restart: unless-stopped' onward matches source byte-for-byte
awk '/^    restart: unless-stopped$/{flag=1} flag' "${REPO_ROOT}/deploy/central/compose.external-mysql.yml" > "${TMP_ROOT}/src_compose_body"
awk '/^    restart: unless-stopped$/{flag=1} flag' "${EXTRACT_DIR}/compose.yaml" > "${TMP_ROOT}/pkg_compose_body"
cmp -s "${TMP_ROOT}/src_compose_body" "${TMP_ROOT}/pkg_compose_body" \
  || fail "compose.yaml body after 'restart: unless-stopped' drifted from compose.external-mysql.yml"

# 3b. compose.mtls.override.yml & compose.edge.yml: no --build refs, YAML body preserved
for overlay in compose.mtls.override.yml compose.edge.yml; do
  if grep -Eq '(^|[[:space:]])build:|--build' "${EXTRACT_DIR}/${overlay}"; then
    fail "${overlay} still contains --build or build: reference"
  fi
  awk '/^services:$/{flag=1} flag' "${REPO_ROOT}/deploy/central/${overlay}" > "${TMP_ROOT}/src_${overlay}_body"
  awk '/^services:$/{flag=1} flag' "${EXTRACT_DIR}/${overlay}" > "${TMP_ROOT}/pkg_${overlay}_body"
  cmp -s "${TMP_ROOT}/src_${overlay}_body" "${TMP_ROOT}/pkg_${overlay}_body" \
    || fail "${overlay} YAML body drifted from deploy/central/${overlay}"
done

# 3c. .env.example: Linux COMPOSE_FILE, cert dirs, MySQL/admin vars, updated hash-password image, no credentials
for required_env in \
  "COMPOSE_FILE=compose.yaml:compose.mtls.override.yml:compose.edge.yml" \
  "CENTRAL_MYSQL_CONNECTION_STRING=" \
  "CENTRAL_LOCAL_ADMIN_USERNAME=" \
  "CENTRAL_LOCAL_ADMIN_PASSWORD_HASH=" \
  "CENTRAL_DEVICE_CERTS_HOST_DIR=./certs/device" \
  "CENTRAL_EDGE_CERTS_HOST_DIR=./certs/web" \
  "yufeiyohi/diagspan-central:${VERSION} hash-password"; do
  grep -Fq "${required_env}" "${EXTRACT_DIR}/.env.example" \
    || fail ".env.example missing expected setting: ${required_env}"
done

if grep -Fq "docker run --rm -i diagspan-central hash-password" "${EXTRACT_DIR}/.env.example"; then
  fail ".env.example still contains stale diagspan-central hash-password image"
fi

if grep -Fq -- "--build" "${EXTRACT_DIR}/.env.example"; then
  fail ".env.example contains --build reference"
fi

# Ensure secret fields remain empty (no embedded credentials)
for empty_key in \
  "CENTRAL_MYSQL_CONNECTION_STRING" \
  "CENTRAL_LOCAL_ADMIN_USERNAME" \
  "CENTRAL_LOCAL_ADMIN_PASSWORD_HASH" \
  "CENTRAL_LDAP_BIND_DN" \
  "CENTRAL_LDAP_BIND_PASSWORD" \
  "CENTRAL_DEVICE_CERT_PASSWORD"; do
  grep -Eq "^${empty_key}=$" "${EXTRACT_DIR}/.env.example" \
    || fail ".env.example must keep ${empty_key} empty"
done

# 3d. Exact copies of edge/nginx.conf, LICENSE, and README.zh-CN.md
cmp -s "${REPO_ROOT}/deploy/central/edge/nginx.conf" "${EXTRACT_DIR}/edge/nginx.conf" \
  || fail "edge/nginx.conf differs from source"
cmp -s "${REPO_ROOT}/LICENSE" "${EXTRACT_DIR}/LICENSE" \
  || fail "LICENSE differs from source"
cmp -s "${REPO_ROOT}/deploy/central/hub/README.zh-CN.md" "${EXTRACT_DIR}/README.zh-CN.md" \
  || fail "README.zh-CN.md differs from deploy/central/hub/README.zh-CN.md"

for doc_token in \
  "yufeiyohi/diagspan-central:${VERSION}" \
  "SslMode=VerifyFull" \
  "hash-password" \
  "serverAuth" \
  "1654" \
  "docker compose config --quiet" \
  "up -d --no-build"; do
  grep -Fq "${doc_token}" "${EXTRACT_DIR}/README.zh-CN.md" \
    || fail "README.zh-CN.md missing required guidance token: ${doc_token}"
done

# 4. Fail-closed test: layout drift in compose.external-mysql.yml must fail without producing archive
DRIFT_REPO="${TMP_ROOT}/drift-repo"
DRIFT_OUT="${TMP_ROOT}/drift-out"
mkdir -p "${DRIFT_REPO}/deploy/central/edge" "${DRIFT_REPO}/deploy/central/hub" "${DRIFT_OUT}"
cp "${REPO_ROOT}/LICENSE" "${DRIFT_REPO}/LICENSE"
cp "${REPO_ROOT}/deploy/central/.env.example" "${DRIFT_REPO}/deploy/central/.env.example"
cp "${REPO_ROOT}/deploy/central/compose.mtls.override.yml" "${DRIFT_REPO}/deploy/central/compose.mtls.override.yml"
cp "${REPO_ROOT}/deploy/central/compose.edge.yml" "${DRIFT_REPO}/deploy/central/compose.edge.yml"
cp "${REPO_ROOT}/deploy/central/edge/nginx.conf" "${DRIFT_REPO}/deploy/central/edge/nginx.conf"
cp "${REPO_ROOT}/deploy/central/hub/package.sh" "${DRIFT_REPO}/deploy/central/hub/package.sh"
cp "${REPO_ROOT}/deploy/central/hub/README.zh-CN.md" "${DRIFT_REPO}/deploy/central/hub/README.zh-CN.md"
sed 's|dockerfile: deploy/central/Dockerfile|dockerfile: deploy/central/Dockerfile.drifted|' \
  "${REPO_ROOT}/deploy/central/compose.external-mysql.yml" \
  > "${DRIFT_REPO}/deploy/central/compose.external-mysql.yml"

if (cd "${DRIFT_REPO}" && bash deploy/central/hub/package.sh "${DRIFT_OUT}" "${VERSION}") >/dev/null 2>&1; then
  fail "package.sh did not fail closed on compose.external-mysql.yml layout drift"
fi
[[ ! -e "${DRIFT_OUT}/DiagSpan-Central-${VERSION}-compose.tar.gz" ]] \
  || fail "package.sh left behind archive after layout drift failure"

# 5. Fail-closed test: invalid version string must be rejected
BAD_OUT="${TMP_ROOT}/bad-out"
mkdir -p "${BAD_OUT}"
if bash deploy/central/hub/package.sh "${BAD_OUT}" "../bad" >/dev/null 2>&1; then
  fail "package.sh did not reject invalid version string"
fi

echo "PASS: all hub package regression checks succeeded."
