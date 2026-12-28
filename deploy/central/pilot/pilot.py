#!/usr/bin/env python3
"""DiagSpan Central offline Linux amd64 pilot lifecycle tool (Python 3.10+ stdlib only)."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Callable, Iterator, Protocol, TextIO

APP_UID = 1654
APP_GID = 1654
MIN_COMPOSE_VERSION = (2, 24, 4)

DEFAULT_EDGE_SUBNET = "172.30.240.0/29"
DEFAULT_EDGE_IPV4 = "172.30.240.2"
DEFAULT_CENTRAL_IPV4 = "172.30.240.3"
DEFAULT_MYSQL_DATABASE = "diagspan_central"
DEFAULT_MYSQL_USER = "diagspan_app"

PLACEHOLDER_FQDN = "central.example.test"

EXPECTED_HASHED_FILES = frozenset(
    {
        "pilot.py",
        "README.zh-CN.md",
        ".env.example",
        "compose.yml",
        "compose.mtls.override.yml",
        "compose.edge.yml",
        "edge/nginx.conf",
        "LICENSE",
        "images.tar.gz",
        "release.json",
    }
)
EXPECTED_ALL_FILES = EXPECTED_HASHED_FILES | {"SHA256SUMS"}
EXPECTED_DIRS = frozenset({"edge"})

PROJECT_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
ADMIN_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
IMAGE_ALIAS_RE = re.compile(r"^diagspan-pilot/(central|mysql|edge):([0-9a-f]{16})$")
SHA256SUMS_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\s].*)$")
COMPOSE_VER_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")

SAFE_HOST_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TZ")


class PilotError(Exception):
    """Fail-closed operational or validation error."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True)
class ReleaseInfo:
    release_dir: Path
    version: str
    images: dict[str, str]


class CommandRunner(Protocol):
    def run(
        self,
        argv: list[str],
        *,
        input_bytes: bytes | None = None,
        env: dict[str, str],
        check: bool = True,
    ) -> CommandResult: ...


class SubprocessRunner:
    def run(
        self,
        argv: list[str],
        *,
        input_bytes: bytes | None = None,
        env: dict[str, str],
        check: bool = True,
    ) -> CommandResult:
        try:
            proc = subprocess.run(
                argv,
                input=input_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                shell=False,
                check=False,
            )
        except FileNotFoundError as exc:
            raise PilotError(f"Required executable not found: {argv[0]}") from exc
        except OSError as exc:
            raise PilotError(f"Failed executing {argv[0]}: {exc.strerror or 'os error'}") from exc

        result = CommandResult(proc.returncode, proc.stdout, proc.stderr)
        if check and proc.returncode != 0:
            raise PilotError(f"Command failed ({argv[0]} exited with code {proc.returncode}).")
        return result


@dataclass
class PilotRuntime:
    release_dir: Path
    runner: CommandRunner
    health_checker: Callable[[str, int, str, Path], None]
    stdin: TextIO
    stdout: TextIO
    stderr: TextIO
    geteuid: Callable[[], int]
    platform: str
    chown: Callable[[Path, int, int], None]
    host_env: dict[str, str]
    getpass_fn: Callable[[str], str] = getpass.getpass


def default_health_checker(bind: str, port: int, host: str, ca_file: Path) -> None:
    """Verify HTTPS /health offline against bind:port with SNI=host and ALPN http/1.1."""
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(cafile=str(ca_file))
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_alpn_protocols(["http/1.1"])

    last_err = "unknown error"
    for attempt in range(5):
        try:
            with socket.create_connection((bind, port), timeout=5) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    req = (
                        f"GET /health HTTP/1.1\r\n"
                        f"Host: {host}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    tls_sock.sendall(req)
                    chunks: list[bytes] = []
                    while True:
                        buf = tls_sock.recv(4096)
                        if not buf:
                            break
                        chunks.append(buf)
                        if sum(len(c) for c in chunks) > 65536:
                            break
            raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
            head, _, body = raw_resp.partition("\r\n\r\n")
            status_line = head.splitlines()[0] if head else ""
            if " 200 " in status_line and '"healthy"' in body:
                return
            last_err = f"unexpected /health response: {status_line[:80]}"
        except OSError as exc:
            last_err = str(exc)
        if attempt < 4:
            time.sleep(1.0)
    raise PilotError(f"HTTPS /health verification failed for https://{host}:{port} via {bind}: {last_err}")


def make_default_runtime() -> PilotRuntime:
    return PilotRuntime(
        release_dir=Path(__file__).resolve().parent,
        runner=SubprocessRunner(),
        health_checker=default_health_checker,
        stdin=sys.stdin,
        stdout=sys.stdout,
        stderr=sys.stderr,
        geteuid=os.geteuid,
        platform=sys.platform,
        chown=lambda p, uid, gid: os.chown(p, uid, gid),
        host_env=dict(os.environ),
    )


def build_clean_env(host_env: dict[str, str]) -> dict[str, str]:
    clean: dict[str, str] = {}
    for key in SAFE_HOST_ENV_KEYS:
        val = host_env.get(key)
        if val is not None:
            clean[key] = val
    if "PATH" not in clean:
        clean["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    return clean


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def ensure_prerequisites(runtime: PilotRuntime) -> None:
    if not runtime.platform.startswith("linux"):
        raise PilotError("This pilot lifecycle tool supports Linux only.")
    if runtime.geteuid() != 0:
        raise PilotError("Must run as root (use sudo python3 -B pilot.py ...).")

    host_docker_host = runtime.host_env.get("DOCKER_HOST", "").strip()
    if host_docker_host and host_docker_host != "unix:///var/run/docker.sock":
        raise PilotError("Remote or custom DOCKER_HOST is forbidden; use the local Docker socket only.")
    host_docker_ctx = runtime.host_env.get("DOCKER_CONTEXT", "").strip()
    if host_docker_ctx and host_docker_ctx != "default":
        raise PilotError("Custom DOCKER_CONTEXT is forbidden; use the default local Docker socket only.")

    env = build_clean_env(runtime.host_env)
    ctx_res = runtime.runner.run(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        env=env,
    )
    ctx_host = ctx_res.stdout.decode("utf-8", errors="replace").strip()
    if not ctx_host.startswith("unix://"):
        raise PilotError("Active Docker context must target a local unix:// socket.")

    ver_res = runtime.runner.run(["docker", "compose", "version", "--short"], env=env)
    ver_text = ver_res.stdout.decode("utf-8", errors="replace").strip()
    m = COMPOSE_VER_RE.search(ver_text)
    if not m:
        raise PilotError(f"Unable to parse docker compose version: {ver_text!r}")
    ver_tuple = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if ver_tuple < MIN_COMPOSE_VERSION:
        raise PilotError(
            f"Docker Compose >= {'.'.join(map(str, MIN_COMPOSE_VERSION))} is required (found {ver_text})."
        )

    runtime.runner.run(["openssl", "version"], env=env)


def _validate_compose_offline_contract(release_dir: Path, images: dict[str, str]) -> None:
    compose_text = (release_dir / "compose.yml").read_text(encoding="utf-8")
    if re.search(r"(?m)^\s+build\s*:", compose_text):
        raise PilotError("compose.yml must not contain a build: block in an offline release.")
    for svc in ("central", "mysql"):
        if f"image: {images[svc]}" not in compose_text:
            raise PilotError(f"compose.yml must hardcode exact image alias for {svc}: {images[svc]}")
    if len(re.findall(r"(?m)^\s+pull_policy:\s*never\s*$", compose_text)) < 2:
        raise PilotError("compose.yml must set pull_policy: never on both mysql and central.")

    mtls_text = (release_dir / "compose.mtls.override.yml").read_text(encoding="utf-8")
    if re.search(r"(?m)^\s+build\s*:", mtls_text):
        raise PilotError("compose.mtls.override.yml must not contain a build: block.")

    edge_text = (release_dir / "compose.edge.yml").read_text(encoding="utf-8")
    if re.search(r"(?m)^\s+build\s*:", edge_text):
        raise PilotError("compose.edge.yml must not contain a build: block.")
    if f"image: {images['edge']}" not in edge_text:
        raise PilotError(f"compose.edge.yml must hardcode exact image alias for edge: {images['edge']}")
    if not re.search(r"(?m)^\s+pull_policy:\s*never\s*$", edge_text):
        raise PilotError("compose.edge.yml must set pull_policy: never on edge.")
    if "ports: !reset []" not in edge_text:
        raise PilotError("compose.edge.yml must use ports: !reset [] on central.")

    nginx_text = (release_dir / "edge/nginx.conf").read_text(encoding="utf-8")
    if PLACEHOLDER_FQDN not in nginx_text:
        raise PilotError(f"edge/nginx.conf must contain placeholder {PLACEHOLDER_FQDN}.")


def verify_release_dir(release_dir: Path) -> ReleaseInfo:
    """Strictly verify release allowlist, no symlinks, SHA256SUMS, release.json, and offline compose files."""
    if not release_dir.is_dir() or release_dir.is_symlink():
        raise PilotError(f"Invalid release directory: {release_dir}")

    found_files: set[str] = set()
    for root, dirs, files in os.walk(release_dir, followlinks=False):
        root_path = Path(root)
        rel_root = root_path.relative_to(release_dir)
        for d in list(dirs):
            full_d = root_path / d
            if full_d.is_symlink():
                raise PilotError(f"Symlink directory not allowed in release: {full_d}")
            rel_d = (rel_root / d).as_posix()
            if rel_d not in EXPECTED_DIRS:
                raise PilotError(f"Unexpected directory in release: {rel_d}")
        for f in files:
            full_f = root_path / f
            if full_f.is_symlink() or not full_f.is_file():
                raise PilotError(f"Symlink or non-regular file not allowed in release: {full_f}")
            rel_f = (rel_root / f).as_posix()
            found_files.add(rel_f)

    if found_files != EXPECTED_ALL_FILES:
        missing = sorted(EXPECTED_ALL_FILES - found_files)
        extra = sorted(found_files - EXPECTED_ALL_FILES)
        raise PilotError(f"Release allowlist mismatch (missing={missing}, extra={extra}).")

    sums_path = release_dir / "SHA256SUMS"
    declared: dict[str, str] = {}
    for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
        if not raw_line:
            continue
        m = SHA256SUMS_LINE_RE.match(raw_line)
        if not m:
            raise PilotError("Malformed line in SHA256SUMS (expected '<hex64>  <filename>').")
        digest, rel_name = m.group(1), m.group(2)
        if rel_name in declared or rel_name.startswith("/") or ".." in Path(rel_name).parts:
            raise PilotError(f"Invalid or duplicate path in SHA256SUMS: {rel_name}")
        declared[rel_name] = digest

    if set(declared.keys()) != EXPECTED_HASHED_FILES:
        raise PilotError("SHA256SUMS entries do not exactly match the required release file allowlist.")

    for rel_name, expected_hex in sorted(declared.items()):
        actual_hex = sha256_file(release_dir / rel_name)
        if actual_hex != expected_hex:
            raise PilotError(f"SHA256 mismatch for {rel_name}.")

    try:
        meta = json.loads((release_dir / "release.json").read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PilotError("release.json is not valid JSON.") from exc

    if not isinstance(meta, dict) or set(meta.keys()) != {"version", "images"}:
        raise PilotError("release.json must contain exact keys 'version' and 'images'.")

    version = meta["version"]
    images = meta["images"]
    if not isinstance(version, str) or not VERSION_RE.match(version):
        raise PilotError("release.json has an invalid 'version'.")
    if not isinstance(images, dict) or set(images.keys()) != {"central", "mysql", "edge"}:
        raise PilotError("release.json 'images' must contain exact keys 'central', 'mysql', 'edge'.")

    validated_images: dict[str, str] = {}
    for svc in ("central", "mysql", "edge"):
        alias = images[svc]
        if not isinstance(alias, str):
            raise PilotError(f"release.json image alias for {svc} must be a string.")
        m = IMAGE_ALIAS_RE.match(alias)
        if not m or m.group(1) != svc:
            raise PilotError(f"Invalid image alias for {svc}: {alias}")
        validated_images[svc] = alias

    _validate_compose_offline_contract(release_dir, validated_images)
    return ReleaseInfo(release_dir=release_dir.resolve(), version=version, images=validated_images)


def validate_project_name(project: str) -> str:
    if not PROJECT_RE.match(project):
        raise PilotError("Invalid --project (use 2..48 chars: lowercase letters, digits, '_', '-').")
    return project


def _check_safe_path_no_symlinks(raw_path_str: str, label: str, *, reject_dotenv_chars: bool) -> Path:
    if not raw_path_str or not os.path.isabs(raw_path_str):
        raise PilotError(f"{label} must be an absolute path.")
    if reject_dotenv_chars and any(
        ch.isspace() or ch in "$#:'\"`\\;" or ord(ch) < 32 or ord(ch) == 127
        for ch in raw_path_str
    ):
        raise PilotError(f"{label} contains forbidden characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path_str):
        raise PilotError(f"{label} contains forbidden control characters.")

    raw_path = Path(raw_path_str)
    if ".." in raw_path.parts or raw_path == Path("/"):
        raise PilotError(f"Invalid {label} path.")

    cur = Path("/")
    for part in raw_path.parts[1:]:
        cur = cur / part
        if cur.is_symlink():
            raise PilotError(f"{label} must not contain symlink components: {cur}")

    resolved = raw_path.resolve()
    if reject_dotenv_chars and any(
        ch.isspace() or ch in "$#:'\"`\\;" or ord(ch) < 32 or ord(ch) == 127
        for ch in str(resolved)
    ):
        raise PilotError(f"Resolved {label} path contains forbidden characters.")
    return resolved


def validate_state_dir(raw_state: str, release_dir: Path) -> Path:
    resolved_state = _check_safe_path_no_symlinks(raw_state, "--state", reject_dotenv_chars=True)
    resolved_release = release_dir.resolve()
    if (
        resolved_state == resolved_release
        or resolved_release in resolved_state.parents
        or resolved_state in resolved_release.parents
    ):
        raise PilotError("--state must be completely outside the extracted release directory.")
    return resolved_state


def validate_host(raw_host: str) -> str:
    host = raw_host.strip().lower()
    if not host or len(host) > 253 or not HOST_RE.match(host):
        raise PilotError(f"Invalid --host DNS name: {raw_host!r}")
    return host


def validate_bind_ip(raw_bind: str) -> ipaddress.IPv4Address:
    try:
        ip = ipaddress.IPv4Address(raw_bind.strip())
    except ValueError as exc:
        raise PilotError(f"Invalid --bind IPv4 address: {raw_bind!r}") from exc
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved or str(ip) == "255.255.255.255":
        raise PilotError(f"--bind must be an explicit loopback or unicast IPv4 address (got {ip}).")
    return ip


def validate_port(port: int) -> int:
    if port < 1 or port > 65535:
        raise PilotError("--port must be between 1 and 65535.")
    return port


def validate_admin_user(raw_admin: str) -> str:
    admin = raw_admin.strip()
    if not ADMIN_RE.match(admin):
        raise PilotError("Invalid --admin username.")
    return admin


def _inspect_image_prefix(alias: str, env: dict[str, str], runtime: PilotRuntime) -> str | None:
    res = runtime.runner.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", alias],
        env=env,
        check=False,
    )
    if res.returncode != 0:
        return None
    img_id = res.stdout.decode("utf-8", errors="replace").strip()
    if not img_id.startswith("sha256:") or len(img_id) != 71:
        raise PilotError(f"Unexpected Docker image ID format for image alias '{alias}'.")
    return img_id[len("sha256:") : len("sha256:") + 16].lower()


def load_and_verify_images(release: ReleaseInfo, runtime: PilotRuntime) -> None:
    env = build_clean_env(runtime.host_env)

    # Pre-check existing local image aliases BEFORE docker load so a different image cannot be overwritten.
    missing_services: list[str] = []
    for svc, alias in release.images.items():
        expected_prefix = alias.split(":", 1)[1]
        existing_prefix = _inspect_image_prefix(alias, env, runtime)
        if existing_prefix is not None:
            if existing_prefix != expected_prefix:
                raise PilotError(
                    f"Refusing to overwrite conflicting local image alias '{alias}' "
                    f"(existing digest prefix {existing_prefix} != expected {expected_prefix})."
                )
        else:
            missing_services.append(svc)

    if missing_services:
        runtime.runner.run(["docker", "load", "-i", str(release.release_dir / "images.tar.gz")], env=env)

    for svc, alias in release.images.items():
        expected_prefix = alias.split(":", 1)[1]
        actual_prefix = _inspect_image_prefix(alias, env, runtime)
        if actual_prefix is None:
            raise PilotError(f"Expected image alias '{alias}' was not present after docker load.")
        if actual_prefix != expected_prefix:
            raise PilotError(
                f"Loaded image digest mismatch for {svc}: expected prefix {expected_prefix}, got {actual_prefix}."
            )


def compose_up_and_refresh_edge(
    project: str,
    state_dir: Path,
    release_dir: Path,
    env: dict[str, str],
    runtime: PilotRuntime,
    *,
    force_recreate_edge: bool,
) -> None:
    base = compose_base_argv(project, state_dir, release_dir)
    runtime.runner.run(
        base + ["up", "-d", "--wait", "--no-build", "--pull", "never"],
        env=env,
    )
    if force_recreate_edge:
        # Single-file bind mount for nginx.conf retains old inode after atomic os.replace;
        # force-recreate ONLY edge after central is healthy (never recreate mysql).
        runtime.runner.run(
            base + ["up", "-d", "--wait", "--no-deps", "--force-recreate", "--no-build", "--pull", "never", "edge"],
            env=env,
        )


def compose_base_argv(project: str, state_dir: Path, release_dir: Path) -> list[str]:
    return [
        "docker",
        "compose",
        "-p",
        project,
        "--env-file",
        str(state_dir / ".env"),
        "-f",
        str(release_dir / "compose.yml"),
        "-f",
        str(release_dir / "compose.mtls.override.yml"),
        "-f",
        str(release_dir / "compose.edge.yml"),
    ]


def ensure_project_unoccupied(project: str, runtime: PilotRuntime) -> None:
    env = build_clean_env(runtime.host_env)
    label_filter = f"label=com.docker.compose.project={project}"
    ps_out = runtime.runner.run(["docker", "ps", "-a", "--filter", label_filter, "-q"], env=env).stdout.strip()
    vol_out = runtime.runner.run(["docker", "volume", "ls", "--filter", label_filter, "-q"], env=env).stdout.strip()
    net_out = runtime.runner.run(["docker", "network", "ls", "--filter", label_filter, "-q"], env=env).stdout.strip()
    if ps_out or vol_out or net_out:
        raise PilotError(
            f"Docker Compose project '{project}' is already occupied (existing containers, volumes, or networks)."
        )


def write_private_file(path: Path, content: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, mode)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def parse_env_file(env_path: Path) -> dict[str, str]:
    """Safely parse .env in pure Python without shell execution or sourcing."""
    if not env_path.is_file() or env_path.is_symlink():
        raise PilotError(f"Missing or invalid .env file: {env_path}")
    values: dict[str, str] = {}
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.replace("$$", "$")
    return values


def escape_compose_env_value(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise PilotError("Environment value must not contain newlines.")
    return value.replace("$", "$$")


def read_admin_password(password_stdin: bool, runtime: PilotRuntime) -> str:
    if password_stdin:
        line = runtime.stdin.readline()
        password = line.rstrip("\r\n")
    else:
        first = runtime.getpass_fn("Local admin password: ")
        second = runtime.getpass_fn("Confirm local admin password: ")
        if first != second:
            raise PilotError("Password confirmation did not match.")
        password = first

    if not password or not password.strip() or len(password) > 1024 or any(ord(c) < 32 for c in password):
        raise PilotError("Admin password must be non-empty, <=1024 chars, with no control characters.")
    return password


def generate_admin_password_hash(central_image: str, password: str, runtime: PilotRuntime) -> str:
    env = build_clean_env(runtime.host_env)
    res = runtime.runner.run(
        ["docker", "run", "--pull", "never", "--rm", "-i", central_image, "hash-password"],
        input_bytes=(password + "\n").encode("utf-8"),
        env=env,
    )
    hashed = res.stdout.decode("utf-8", errors="replace").strip()
    if not hashed or "\n" in hashed or " " in hashed:
        raise PilotError("Central hash-password returned an invalid hash.")
    return hashed


def render_nginx_conf(release_dir: Path, host: str, dest: Path) -> None:
    template = (release_dir / "edge/nginx.conf").read_text(encoding="utf-8")
    if PLACEHOLDER_FQDN not in template:
        raise PilotError(f"Template edge/nginx.conf missing {PLACEHOLDER_FQDN}.")
    rendered = template.replace(PLACEHOLDER_FQDN, host)
    dest.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(dest.parent, 0o755)
    write_private_file(dest, rendered.encode("utf-8"), 0o644)


def setup_web_certs(
    web_certs_dir: Path,
    provided_dir: str | None,
    host: str,
    bind_ip: ipaddress.IPv4Address,
    runtime: PilotRuntime,
) -> None:
    web_certs_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(web_certs_dir, 0o700)
    runtime.chown(web_certs_dir, 0, 0)
    env = build_clean_env(runtime.host_env)

    dest_chain = web_certs_dir / "fullchain.pem"
    dest_key = web_certs_dir / "privkey.pem"

    if provided_dir is not None:
        src = _check_safe_path_no_symlinks(provided_dir, "--web-certs", reject_dotenv_chars=False)
        if not src.is_dir():
            raise PilotError(f"--web-certs directory not found or invalid: {src}")
        src_chain = src / "fullchain.pem"
        src_key = src / "privkey.pem"
        if (
            not src_chain.is_file()
            or src_chain.is_symlink()
            or not src_key.is_file()
            or src_key.is_symlink()
        ):
            raise PilotError("--web-certs directory must contain regular fullchain.pem and privkey.pem files.")
        runtime.runner.run(["openssl", "x509", "-in", str(src_chain), "-noout"], env=env)
        runtime.runner.run(["openssl", "pkey", "-in", str(src_key), "-noout"], env=env)
        cert_pub = runtime.runner.run(["openssl", "x509", "-in", str(src_chain), "-pubkey", "-noout"], env=env).stdout.strip()
        key_pub = runtime.runner.run(["openssl", "pkey", "-in", str(src_key), "-pubout"], env=env).stdout.strip()
        if not cert_pub or cert_pub != key_pub:
            raise PilotError("--web-certs fullchain.pem and privkey.pem public keys do not match.")

        exp_res = runtime.runner.run(
            ["openssl", "x509", "-in", str(src_chain), "-checkend", "0", "-noout"],
            env=env,
            check=False,
        )
        if exp_res.returncode != 0:
            raise PilotError("--web-certs fullchain.pem is expired or not valid.")

        host_res = runtime.runner.run(
            ["openssl", "x509", "-in", str(src_chain), "-noout", "-checkhost", host],
            env=env,
            check=False,
        )
        host_out = host_res.stdout.decode("utf-8", errors="replace")
        if (
            host_res.returncode != 0
            or "does NOT match" in host_out
            or f"Hostname {host} does match certificate" not in host_out
        ):
            raise PilotError(f"--web-certs fullchain.pem does not match hostname '{host}'.")

        write_private_file(dest_chain, src_chain.read_bytes(), 0o644)
        write_private_file(dest_key, src_key.read_bytes(), 0o600)
        runtime.chown(dest_chain, 0, 0)
        runtime.chown(dest_key, 0, 0)
        return

    if not bind_ip.is_loopback:
        raise PilotError("Non-loopback --bind requires --web-certs with fullchain.pem and privkey.pem.")

    old_umask = os.umask(0o077)
    try:
        runtime.runner.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "825",
                "-subj",
                f"/CN={host}",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-addext",
                f"subjectAltName=DNS:{host},IP:{bind_ip}",
                "-keyout",
                str(dest_key),
                "-out",
                str(dest_chain),
            ],
            env=env,
        )
    finally:
        os.umask(old_umask)
    os.chmod(dest_chain, 0o644)
    os.chmod(dest_key, 0o600)
    runtime.chown(dest_chain, 0, 0)
    runtime.chown(dest_key, 0, 0)


def compute_cert_spki_sha256(cert_path: Path, runtime: PilotRuntime) -> str:
    env = build_clean_env(runtime.host_env)
    pub_res = runtime.runner.run(["openssl", "x509", "-in", str(cert_path), "-pubkey", "-noout"], env=env)
    der_res = runtime.runner.run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"],
        input_bytes=pub_res.stdout,
        env=env,
    )
    if not der_res.stdout:
        raise PilotError("Failed computing device server certificate SPKI digest.")
    return hashlib.sha256(der_res.stdout).hexdigest()


def format_spki_colon(hex_digest: str) -> str:
    upper = hex_digest.upper()
    return ":".join(upper[i : i + 2] for i in range(0, len(upper), 2))


def setup_device_server_cert(
    device_certs_dir: Path,
    host: str,
    bind_ip: ipaddress.IPv4Address,
    runtime: PilotRuntime,
) -> str:
    device_certs_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(device_certs_dir, 0o700)
    runtime.chown(device_certs_dir, APP_UID, APP_GID)
    env = build_clean_env(runtime.host_env)

    cert_path = device_certs_dir / "device-server.pem"
    key_path = device_certs_dir / "device-server.key"

    old_umask = os.umask(0o077)
    try:
        runtime.runner.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "1825",
                "-subj",
                f"/CN={host}",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-addext",
                f"subjectAltName=DNS:{host},IP:{bind_ip}",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
            ],
            env=env,
        )
    finally:
        os.umask(old_umask)
    os.chmod(cert_path, 0o600)
    os.chmod(key_path, 0o400)
    runtime.chown(cert_path, APP_UID, APP_GID)
    runtime.chown(key_path, APP_UID, APP_GID)
    return compute_cert_spki_sha256(cert_path, runtime)


@contextmanager
def state_lock(state_dir: Path, *, exclusive: bool) -> Iterator[None]:
    lock_path = state_dir / "pilot.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError as exc:
        raise PilotError("Refusing to open state lock file (symlinks and non-regular files are forbidden).") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PilotError("State lock path must be a regular file.")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def load_pilot_state(state_dir: Path, expected_project: str) -> dict[str, object]:
    state_file = state_dir / "pilot-state.json"
    if not state_file.is_file() or state_file.is_symlink():
        raise PilotError(f"State directory is not initialized (missing {state_file}).")
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PilotError("pilot-state.json is corrupted.") from exc
    if not isinstance(data, dict):
        raise PilotError("pilot-state.json has invalid structure.")
    if data.get("project") != expected_project:
        raise PilotError(
            f"Project mismatch: state belongs to '{data.get('project')}', not '{expected_project}'."
        )
    return data


def save_pilot_state(state_dir: Path, data: dict[str, object]) -> None:
    payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    write_private_file(state_dir / "pilot-state.json", payload, 0o600)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_backup_locked(
    state_dir: Path,
    project: str,
    state: dict[str, object],
    reason: str,
    runtime: PilotRuntime,
) -> Path:
    current_release_dir = Path(str(state["current_release_dir"]))
    env_values = parse_env_file(state_dir / ".env")
    mysql_user = env_values.get("MYSQL_USER", DEFAULT_MYSQL_USER)
    mysql_password = env_values.get("MYSQL_PASSWORD", "")
    if not mysql_password:
        raise PilotError("MYSQL_PASSWORD missing in state .env.")

    backups_root = state_dir / "backups"
    backups_root.mkdir(parents=True, exist_ok=True)
    os.chmod(backups_root, 0o700)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    suffix = secrets.token_hex(4)
    final_dir = backups_root / f"{stamp}-{reason}-{suffix}"
    staging_dir = backups_root / f".staging-{stamp}-{suffix}"
    staging_dir.mkdir(mode=0o700)
    os.chmod(staging_dir, 0o700)

    env = build_clean_env(runtime.host_env)
    base_cmd = compose_base_argv(project, state_dir, current_release_dir)

    try:
        # 1. Consistent mysqldump via exec -T passing 0600 [client] options on stdin (ZERO creds in argv!).
        mysql_cnf_bytes = f"[client]\nuser={mysql_user}\npassword={mysql_password}\n".encode("utf-8")
        dump_script = (
            'umask 077; '
            'cnf=$(mktemp /tmp/ds-bk-XXXXXX.cnf); '
            'trap \'rm -f "$cnf"\' EXIT; '
            'cat > "$cnf"; '
            'mysqldump --defaults-extra-file="$cnf" '
            '--no-tablespaces --single-transaction --set-gtid-purged=OFF --hex-blob --triggers '
            '-h 127.0.0.1 "$MYSQL_DATABASE"'
        )
        dump_res = runtime.runner.run(
            base_cmd + ["exec", "-T", "mysql", "sh", "-ec", dump_script],
            input_bytes=mysql_cnf_bytes,
            env=env,
        )
        if not dump_res.stdout or b"Dump completed" not in dump_res.stdout[-512:]:
            raise PilotError("mysqldump output failed validation (missing completion marker).")
        write_private_file(staging_dir / "database.sql", dump_res.stdout, 0o600)

        # 2. ASP.NET Core DataProtection keys via central tar.
        dp_res = runtime.runner.run(
            base_cmd + ["exec", "-T", "central", "tar", "-C", "/var/lib/diagspan-central/keys", "-czf", "-", "."],
            env=env,
        )
        if not dp_res.stdout:
            raise PilotError("DataProtection keys archive is empty.")
        write_private_file(staging_dir / "dp-keys.tar.gz", dp_res.stdout, 0o600)

        # 3. Config & certificates tarball (created 0600 from birth — no permission window).
        cfg_tar_path = staging_dir / "config-certs.tar.gz"
        cfg_fd = os.open(str(cfg_tar_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.fchmod(cfg_fd, 0o600)
        with os.fdopen(cfg_fd, "wb") as raw_fh:
            with tarfile.open(fileobj=raw_fh, mode="w:gz") as tf:
                for rel in (".env", "pilot-state.json", "edge/nginx.conf", "certs"):
                    src = state_dir / rel
                    if src.exists():
                        tf.add(src, arcname=rel)
            raw_fh.flush()
            os.fsync(raw_fh.fileno())
        os.chmod(cfg_tar_path, 0o600)

        # 4. Manifest + SHA256SUMS.
        manifest = {
            "version": state["current_version"],
            "project": project,
            "mysql_image": state["mysql_image"],
            "reason": reason,
            "created_at_utc": utc_now_iso(),
        }
        write_private_file(
            staging_dir / "manifest.json",
            json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8") + b"\n",
            0o600,
        )

        checksum_lines = []
        for fname in ("config-certs.tar.gz", "database.sql", "dp-keys.tar.gz", "manifest.json"):
            checksum_lines.append(f"{sha256_file(staging_dir / fname)}  {fname}")
        write_private_file(staging_dir / "SHA256SUMS", ("\n".join(checksum_lines) + "\n").encode("utf-8"), 0o600)

        os.rename(staging_dir, final_dir)
        os.chmod(final_dir, 0o700)
        return final_dir
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise


def cmd_install(args: argparse.Namespace, state_dir: Path, project: str, runtime: PilotRuntime) -> int:
    release = verify_release_dir(runtime.release_dir)
    host = validate_host(args.host)
    bind_ip = validate_bind_ip(args.bind)
    port = validate_port(args.port)
    admin_user = validate_admin_user(args.admin)

    if not bind_ip.is_loopback and not args.web_certs:
        raise PilotError("Non-loopback --bind requires --web-certs /abs/dir containing fullchain.pem and privkey.pem.")

    if state_dir.exists():
        if not state_dir.is_dir() or any(state_dir.iterdir()):
            raise PilotError(f"Refusing install into non-empty state directory: {state_dir}")

    ensure_project_unoccupied(project, runtime)
    admin_password = read_admin_password(args.password_stdin, runtime)

    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    runtime.chown(state_dir, 0, 0)

    with state_lock(state_dir, exclusive=True):
        # Recheck non-empty state (except pilot.lock) and project occupancy under exclusive lock.
        if any(p.name != "pilot.lock" for p in state_dir.iterdir()):
            raise PilotError(f"Refusing install into non-empty state directory: {state_dir}")
        ensure_project_unoccupied(project, runtime)

        load_and_verify_images(release, runtime)

        password_hash = generate_admin_password_hash(release.images["central"], admin_password, runtime)
        mysql_password = secrets.token_hex(32)
        mysql_root_password = secrets.token_hex(32)

        web_certs_dir = state_dir / "certs" / "web"
        device_certs_dir = state_dir / "certs" / "device"
        nginx_conf_path = state_dir / "edge" / "nginx.conf"

        setup_web_certs(web_certs_dir, args.web_certs, host, bind_ip, runtime)
        spki_hex = setup_device_server_cert(device_certs_dir, host, bind_ip, runtime)
        render_nginx_conf(release.release_dir, host, nginx_conf_path)

        env_lines = [
            f"MYSQL_DATABASE={DEFAULT_MYSQL_DATABASE}",
            f"MYSQL_USER={DEFAULT_MYSQL_USER}",
            f"MYSQL_PASSWORD={escape_compose_env_value(mysql_password)}",
            f"MYSQL_ROOT_PASSWORD={escape_compose_env_value(mysql_root_password)}",
            f"CENTRAL_LOCAL_ADMIN_USERNAME={escape_compose_env_value(admin_user)}",
            f"CENTRAL_LOCAL_ADMIN_PASSWORD_HASH={escape_compose_env_value(password_hash)}",
            "CENTRAL_LDAP_ENABLED=false",
            "CENTRAL_DEVICE_SERVER_ENABLED=true",
            f"CENTRAL_DEVICE_CERTS_HOST_DIR={device_certs_dir}",
            "CENTRAL_DEVICE_CERT_PATH=/var/lib/diagspan-central/certs/device-server.pem",
            "CENTRAL_DEVICE_KEY_PATH=/var/lib/diagspan-central/certs/device-server.key",
            "CENTRAL_DEVICE_CERT_PASSWORD=",
            f"CENTRAL_EDGE_BIND_IP={bind_ip}",
            f"CENTRAL_EDGE_PORT={port}",
            f"CENTRAL_EDGE_CERTS_HOST_DIR={web_certs_dir}",
            f"CENTRAL_EDGE_NGINX_CONF={nginx_conf_path}",
            f"CENTRAL_EDGE_SUBNET={DEFAULT_EDGE_SUBNET}",
            f"CENTRAL_EDGE_IPV4={DEFAULT_EDGE_IPV4}",
            f"CENTRAL_EDGE_CENTRAL_IPV4={DEFAULT_CENTRAL_IPV4}",
        ]
        write_private_file(state_dir / ".env", ("\n".join(env_lines) + "\n").encode("utf-8"), 0o600)
        runtime.chown(state_dir / ".env", 0, 0)

        env = build_clean_env(runtime.host_env)
        compose_up_and_refresh_edge(project, state_dir, release.release_dir, env, runtime, force_recreate_edge=False)
        runtime.health_checker(str(bind_ip), port, host, web_certs_dir / "fullchain.pem")

        now_iso = utc_now_iso()
        state_data: dict[str, object] = {
            "project": project,
            "current_release_dir": str(release.release_dir),
            "current_version": release.version,
            "previous_release_dir": None,
            "previous_version": None,
            "mysql_image": release.images["mysql"],
            "host": host,
            "bind": str(bind_ip),
            "port": port,
            "device_spki_sha256": spki_hex,
            "installed_at_utc": now_iso,
            "updated_at_utc": now_iso,
        }
        save_pilot_state(state_dir, state_data)
        runtime.chown(state_dir / "pilot-state.json", 0, 0)

        runtime.stdout.write(
            f"Installed DiagSpan Central {release.version} (project={project})\n"
            f"URL: https://{host}:{port} (bind {bind_ip})\n"
            f"Device Server SPKI SHA-256: {spki_hex}\n"
            f"Device Server SPKI Pin:     {format_spki_colon(spki_hex)}\n"
            f"State directory:            {state_dir}\n"
        )
    return 0


def cmd_status(state_dir: Path, project: str, runtime: PilotRuntime) -> int:
    if not state_dir.is_dir():
        raise PilotError(f"State directory does not exist: {state_dir}")
    with state_lock(state_dir, exclusive=False):
        state = load_pilot_state(state_dir, project)
        current_release_dir = Path(str(state["current_release_dir"]))
        verify_release_dir(current_release_dir)

        env = build_clean_env(runtime.host_env)
        ps_res = runtime.runner.run(
            compose_base_argv(project, state_dir, current_release_dir) + ["ps"],
            env=env,
        )
        runtime.health_checker(
            str(state["bind"]),
            int(state["port"]),  # type: ignore[arg-type]
            str(state["host"]),
            state_dir / "certs" / "web" / "fullchain.pem",
        )
        spki = str(state.get("device_spki_sha256", ""))
        runtime.stdout.write(
            f"Project:          {project}\n"
            f"Current version:  {state['current_version']}\n"
            f"Current release:  {current_release_dir}\n"
            f"Previous version: {state.get('previous_version') or 'none'}\n"
            f"Previous release: {state.get('previous_release_dir') or 'none'}\n"
            f"Endpoint:         https://{state['host']}:{state['port']} (bind {state['bind']})\n"
            f"Device SPKI:      {spki}\n"
            f"HTTPS /health:    healthy\n"
            f"{ps_res.stdout.decode('utf-8', errors='replace')}"
        )
    return 0


def cmd_backup(state_dir: Path, project: str, runtime: PilotRuntime) -> int:
    if not state_dir.is_dir():
        raise PilotError(f"State directory does not exist: {state_dir}")
    with state_lock(state_dir, exclusive=True):
        state = load_pilot_state(state_dir, project)
        verify_release_dir(Path(str(state["current_release_dir"])))
        backup_dir = run_backup_locked(state_dir, project, state, "manual", runtime)
        runtime.stdout.write(f"Backup created: {backup_dir}\n")
    return 0


def cmd_upgrade(state_dir: Path, project: str, runtime: PilotRuntime) -> int:
    new_release = verify_release_dir(runtime.release_dir)
    if not state_dir.is_dir():
        raise PilotError(f"State directory does not exist: {state_dir}")

    with state_lock(state_dir, exclusive=True):
        state = load_pilot_state(state_dir, project)
        old_release_dir = Path(str(state["current_release_dir"])).resolve()
        old_version = str(state["current_version"])
        if old_release_dir == new_release.release_dir:
            raise PilotError("Run upgrade from the NEW extracted release folder, not the currently active one.")
        if not old_release_dir.is_dir():
            raise PilotError(f"Current release directory is missing: {old_release_dir}")
        verify_release_dir(old_release_dir)

        if new_release.images["mysql"] != state.get("mysql_image"):
            raise PilotError(
                "Upgrade refused: MySQL image changed. Offline pilot upgrades require the same DB image and schema."
            )

        # Pre-upgrade backup before loading or mutating containers.
        backup_dir = run_backup_locked(state_dir, project, state, "pre-upgrade", runtime)
        load_and_verify_images(new_release, runtime)

        nginx_dest = state_dir / "edge" / "nginx.conf"
        prior_nginx_bytes = nginx_dest.read_bytes()
        host = str(state["host"])
        bind = str(state["bind"])
        port = int(state["port"])  # type: ignore[arg-type]
        web_ca = state_dir / "certs" / "web" / "fullchain.pem"
        env = build_clean_env(runtime.host_env)

        try:
            render_nginx_conf(new_release.release_dir, host, nginx_dest)
            compose_up_and_refresh_edge(
                project, state_dir, new_release.release_dir, env, runtime, force_recreate_edge=True
            )
            runtime.health_checker(bind, port, host, web_ca)
        except Exception as exc:
            # Automatic recovery to previous release on failure (including edge inode refresh).
            write_private_file(nginx_dest, prior_nginx_bytes, 0o644)
            try:
                compose_up_and_refresh_edge(
                    project, state_dir, old_release_dir, env, runtime, force_recreate_edge=True
                )
                runtime.health_checker(bind, port, host, web_ca)
            except Exception as rec_exc:
                raise PilotError(
                    f"Upgrade failed ({exc}) and automatic recovery to {old_version} also failed ({rec_exc}). "
                    f"Pre-upgrade backup: {backup_dir}"
                ) from rec_exc
            raise PilotError(
                f"Upgrade to {new_release.version} failed ({exc}); recovered prior release {old_version}. "
                f"Pre-upgrade backup: {backup_dir}"
            ) from exc

        updated_state = dict(state)
        updated_state["previous_release_dir"] = str(old_release_dir)
        updated_state["previous_version"] = old_version
        updated_state["current_release_dir"] = str(new_release.release_dir)
        updated_state["current_version"] = new_release.version
        updated_state["updated_at_utc"] = utc_now_iso()
        save_pilot_state(state_dir, updated_state)

        runtime.stdout.write(
            f"Upgraded {project} from {old_version} to {new_release.version}\n"
            f"Pre-upgrade backup: {backup_dir}\n"
        )
    return 0


def cmd_rollback(state_dir: Path, project: str, runtime: PilotRuntime) -> int:
    if not state_dir.is_dir():
        raise PilotError(f"State directory does not exist: {state_dir}")

    with state_lock(state_dir, exclusive=True):
        state = load_pilot_state(state_dir, project)
        prev_raw = state.get("previous_release_dir")
        if not isinstance(prev_raw, str) or not prev_raw:
            raise PilotError("No previous release recorded; rollback is unavailable.")
        prev_dir = Path(prev_raw).resolve()
        if not prev_dir.is_dir():
            raise PilotError(f"Previous release directory no longer exists: {prev_dir}")
        validate_state_dir(str(state_dir), prev_dir)

        old_current_dir = Path(str(state["current_release_dir"])).resolve()
        old_current_ver = str(state["current_version"])
        if not old_current_dir.is_dir():
            raise PilotError(f"Current release directory no longer exists: {old_current_dir}")
        validate_state_dir(str(state_dir), old_current_dir)
        verify_release_dir(old_current_dir)

        prev_release = verify_release_dir(prev_dir)
        if prev_release.images["mysql"] != state.get("mysql_image"):
            raise PilotError("Rollback refused: previous release MySQL image does not match state.")

        load_and_verify_images(prev_release, runtime)

        nginx_dest = state_dir / "edge" / "nginx.conf"
        prior_nginx_bytes = nginx_dest.read_bytes()
        host = str(state["host"])
        bind = str(state["bind"])
        port = int(state["port"])  # type: ignore[arg-type]
        web_ca = state_dir / "certs" / "web" / "fullchain.pem"
        env = build_clean_env(runtime.host_env)

        # Rollback switches application/release ONLY: never drops DB, deletes volumes, or runs SQL restore.
        try:
            render_nginx_conf(prev_release.release_dir, host, nginx_dest)
            compose_up_and_refresh_edge(
                project, state_dir, prev_release.release_dir, env, runtime, force_recreate_edge=True
            )
            runtime.health_checker(bind, port, host, web_ca)
        except Exception as exc:
            write_private_file(nginx_dest, prior_nginx_bytes, 0o644)
            try:
                compose_up_and_refresh_edge(
                    project, state_dir, old_current_dir, env, runtime, force_recreate_edge=True
                )
                runtime.health_checker(bind, port, host, web_ca)
            except Exception as rec_exc:
                raise PilotError(
                    f"Rollback to {prev_release.version} failed ({exc}) and automatic recovery to "
                    f"{old_current_ver} also failed ({rec_exc})."
                ) from rec_exc
            raise PilotError(
                f"Rollback to {prev_release.version} failed ({exc}); recovered prior release {old_current_ver}."
            ) from exc

        updated_state = dict(state)
        updated_state["current_release_dir"] = str(prev_release.release_dir)
        updated_state["current_version"] = prev_release.version
        updated_state["previous_release_dir"] = str(old_current_dir)
        updated_state["previous_version"] = old_current_ver
        updated_state["updated_at_utc"] = utc_now_iso()
        save_pilot_state(state_dir, updated_state)

        runtime.stdout.write(
            f"Rolled back {project} from {old_current_ver} to {prev_release.version} (application/release only; DB volumes untouched)\n"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pilot.py",
        description="DiagSpan Central offline Linux amd64 pilot lifecycle CLI.",
    )
    parser.add_argument("--state", required=True, help="Absolute private state directory outside release folder.")
    parser.add_argument("--project", required=True, help="Docker Compose project name (lowercase [a-z0-9_-]).")

    sub = parser.add_subparsers(dest="command", required=True)

    p_install = sub.add_parser("install", help="Install a new offline DiagSpan Central pilot instance.")
    p_install.add_argument("--host", default="localhost", help="DNS hostname / SNI (default: localhost).")
    p_install.add_argument("--port", type=int, default=443, help="HTTPS/mTLS edge port (default: 443).")
    p_install.add_argument("--bind", default="127.0.0.1", help="Explicit IPv4 bind address (default: 127.0.0.1).")
    p_install.add_argument("--admin", default="admin", help="Local emergency admin username (default: admin).")
    p_install.add_argument("--password-stdin", action="store_true", help="Read admin password from stdin (1 line).")
    p_install.add_argument("--web-certs", default=None, help="Absolute dir with fullchain.pem & privkey.pem (required for non-loopback --bind).")

    sub.add_parser("status", help="Verify state/project and report container & HTTPS /health status.")
    sub.add_parser("backup", help="Create an atomic verified backup (SQL dump, DP keys, config/certs, SHA256SUMS).")
    sub.add_parser("upgrade", help="Upgrade an existing pilot instance from a NEW release directory.")
    sub.add_parser("rollback", help="Roll back application/release to the previously installed release directory.")
    return parser


def execute(argv: list[str], runtime: PilotRuntime) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    ensure_prerequisites(runtime)
    project = validate_project_name(args.project)
    state_dir = validate_state_dir(args.state, runtime.release_dir)

    if args.command == "install":
        return cmd_install(args, state_dir, project, runtime)
    if args.command == "status":
        return cmd_status(state_dir, project, runtime)
    if args.command == "backup":
        return cmd_backup(state_dir, project, runtime)
    if args.command == "upgrade":
        return cmd_upgrade(state_dir, project, runtime)
    if args.command == "rollback":
        return cmd_rollback(state_dir, project, runtime)
    raise PilotError(f"Unsupported command: {args.command}")


def main(argv: list[str] | None = None) -> int:
    runtime = make_default_runtime()
    try:
        return execute(sys.argv[1:] if argv is None else argv, runtime)
    except PilotError as exc:
        runtime.stderr.write(f"ERROR: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
