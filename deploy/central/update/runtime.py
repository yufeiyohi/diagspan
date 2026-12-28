# -*- coding: utf-8 -*-
from __future__ import print_function

import binascii
import errno
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time

try:
    import http.client as http_client
except ImportError:  # pragma: no cover - Python 2.7
    import httplib as http_client


PY3 = sys.version_info[0] >= 3
if PY3:
    STR_TYPES = (str,)
    INT_TYPES = (int,)
else:  # pragma: no cover - Python 2.7
    STR_TYPES = (basestring,)  # noqa: F821
    INT_TYPES = (int, long)  # noqa: F821

_monotonic = getattr(time, "monotonic", time.time)

IMAGE_REPO = "yufeiyohi/diagspan-central"
SOURCE_URL = "https://github.com/yufeiyohi/diagspan"
SERVICE_NAME = "central"
DP_KEYS_VOLUME = "central_dp_keys"
DP_KEYS_MOUNT_PATH = "/var/lib/diagspan-central/keys"
COMPOSE_FILENAME = "compose.yaml"
ENV_FILENAME = ".env"
BACKUP_DIRNAME = ".diagspan-updates"
STATE_FILENAME = "state.json"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_RECOVERY_FAILED = 3

HEALTH_TIMEOUT_SECONDS = 90
HEALTH_POLL_INTERVAL_SECONDS = 2
HTTP_TIMEOUT_SECONDS = 5
STREAM_CHUNK_SIZE = 65536
MAX_HEALTH_BODY_BYTES = 65536

META_KEYS = frozenset(["from", "to", "compatible", "sha256", "size", "revision", "layers"])
VERSION_RE = re.compile(r"^0\.3\.(0|[1-9][0-9]*)$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
REVISION_HEX_RE = re.compile(r"^[0-9a-f]{40}$")
LAYER_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
CONFIG_HASH_RE = re.compile(r"^[0-9a-fA-F]{16,128}$")
TOP_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+):(?:\s|$)")
SERVICE_KEY_RE = re.compile(r"^  ([A-Za-z0-9_.-]+):(?:\s|$)")
ANY_IMAGE_KEY_RE = re.compile(r"^\s*image\s*:")
ANY_BUILD_KEY_RE = re.compile(r"^\s*build\s*:")
STRICT_IMAGE_LINE_RE = re.compile(
    r"^    image: (" + re.escape(IMAGE_REPO) + r":0\.3\.(?:0|[1-9][0-9]*))$"
)
CLEAN_STATE_STATUSES = frozenset(["completed", "rolled_back"])
ROLLBACKABLE_STATUSES = frozenset(["completed", "switching", "rolling_back", "rollback_failed"])

_COMPOSE_CMD = None
_HEALTH_CONTEXT = {}


class UpdateError(RuntimeError):
    pass


class CommandError(RuntimeError):
    def __init__(self, message, returncode=1, unknown_subcmd=False, not_found=False):
        RuntimeError.__init__(self, message)
        self.returncode = returncode
        self.unknown_subcmd = unknown_subcmd
        self.not_found = not_found


class _InterruptedSwitch(BaseException):
    pass


def _is_int(val):
    return isinstance(val, INT_TYPES) and not isinstance(val, bool)


def _to_text(val):
    if isinstance(val, bytes):
        return val.decode("utf-8", "replace")
    return val


def _to_arg(val):
    if not PY3 and isinstance(val, unicode):  # noqa: F821
        return val.encode("utf-8")
    return str(val)


def _encode_utf8(val):
    if isinstance(val, bytes):
        return val
    return val.encode("utf-8")


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _rand_hex(nbytes=8):
    raw = binascii.hexlify(os.urandom(nbytes))
    return raw.decode("ascii") if isinstance(raw, bytes) else raw


def _info(msg):
    print(msg)
    try:
        sys.stdout.flush()
    except Exception:
        pass


def _err(msg):
    print("ERROR: " + msg, file=sys.stderr)
    try:
        sys.stderr.flush()
    except Exception:
        pass


def _safe_error_text(exc):
    if isinstance(exc, (UpdateError, CommandError)):
        return str(exc)
    if isinstance(exc, (KeyboardInterrupt, _InterruptedSwitch)):
        return "operation interrupted"
    return "unexpected internal error"


def _lstat_regular(path, label):
    try:
        st = os.lstat(path)
    except EnvironmentError:
        raise UpdateError("Required file '{}' does not exist.".format(label))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise UpdateError("Required file '{}' must be a regular non-symlink file.".format(label))
    return st


def _read_regular_file(path, label, require_private=False):
    st = _lstat_regular(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except EnvironmentError:
        raise UpdateError("Unable to open '{}' safely.".format(label))
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise UpdateError("Required file '{}' must be a regular file.".format(label))
        if require_private:
            if fst.st_uid != os.geteuid():
                raise UpdateError("Private file '{}' is not owned by the current user.".format(label))
            if stat.S_IMODE(fst.st_mode) & 0o077:
                raise UpdateError(
                    "Private file '{}' must not have group or other permissions.".format(label)
                )
        with os.fdopen(fd, "rb") as fh:
            fd = None
            data = fh.read()
    finally:
        if fd is not None:
            os.close(fd)
    return data, stat.S_IMODE(st.st_mode)


def _fsync_dir(dir_path):
    try:
        dfd = os.open(dir_path, os.O_RDONLY)
    except EnvironmentError:
        return
    try:
        os.fsync(dfd)
    except EnvironmentError:
        pass
    finally:
        os.close(dfd)


def _atomic_write_bytes(path, data, mode=0o600):
    parent = os.path.dirname(path) or "."
    if os.path.lexists(path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise UpdateError("Refusing to overwrite non-regular file '{}'.".format(os.path.basename(path)))
    tmp_name = ".{}.tmp.{}".format(os.path.basename(path), _rand_hex(8))
    tmp_path = os.path.join(parent, tmp_name)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.rename(tmp_path, path)
        tmp_path = None
        _fsync_dir(parent)
    finally:
        if fd is not None:
            os.close(fd)
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except EnvironmentError:
                pass


def _validate_existing_backup_dir(backup_dir):
    try:
        st = os.lstat(backup_dir)
    except EnvironmentError as exc:
        if exc.errno == errno.ENOENT:
            return None
        raise UpdateError("Unable to inspect journal directory '{}'.".format(BACKUP_DIRNAME))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise UpdateError("'{}' exists and is not a regular directory.".format(BACKUP_DIRNAME))
    if st.st_uid != os.geteuid():
        raise UpdateError(
            "Journal directory '{}' is not owned by the current user.".format(BACKUP_DIRNAME)
        )
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise UpdateError(
            "Journal directory '{}' must be private (no group or other permissions).".format(
                BACKUP_DIRNAME
            )
        )
    return st


def _ensure_private_backup_dir(backup_dir):
    if _validate_existing_backup_dir(backup_dir) is not None:
        return
    try:
        os.mkdir(backup_dir, 0o700)
    except OSError as exc:
        if exc.errno != errno.EEXIST:
            raise UpdateError("Failed to create private backup directory '{}'.".format(BACKUP_DIRNAME))
        if _validate_existing_backup_dir(backup_dir) is None:
            raise UpdateError("Failed to verify private backup directory '{}'.".format(BACKUP_DIRNAME))
        return
    os.chmod(backup_dir, 0o700)
    _validate_existing_backup_dir(backup_dir)
    _fsync_dir(os.path.dirname(backup_dir) or ".")


def _acquire_dir_lock(cwd, exclusive):
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(cwd, flags)
    except EnvironmentError:
        raise UpdateError("Unable to open deployment directory for locking.")
    lock_op = (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
    try:
        fcntl.flock(fd, lock_op)
    except EnvironmentError as exc:
        os.close(fd)
        if exc.errno in (errno.EACCES, errno.EAGAIN):
            raise UpdateError("Another DiagSpan update or rollback is already in progress in this directory.")
        raise UpdateError("Unable to acquire deployment directory lock.")
    return fd


def _first_non_flag(args, flags_with_value=()):
    idx = 0
    while idx < len(args):
        tok = str(args[idx])
        if tok in flags_with_value:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok
    return ""


def _is_unknown_docker_subcmd(err_text):
    low = err_text.lower()
    return (
        "is not a docker command" in low
        or "unknown command" in low
        or "unknown shorthand flag" in low
    )


def _run_cmd(cmd, stdin_obj=None, env=None):
    devnull_fd = None
    stdin_arg = None
    stdin_bytes = None

    if stdin_obj is None:
        devnull_fd = os.open(os.devnull, os.O_RDONLY)
        stdin_arg = devnull_fd
    elif hasattr(stdin_obj, "fileno"):
        try:
            stdin_obj.fileno()
            stdin_arg = stdin_obj
        except (AttributeError, ValueError, OSError):
            stdin_arg = subprocess.PIPE
            stdin_bytes = stdin_obj.read()
    elif hasattr(stdin_obj, "read"):
        stdin_arg = subprocess.PIPE
        stdin_bytes = stdin_obj.read()
    else:
        stdin_arg = subprocess.PIPE
        stdin_bytes = bytes(stdin_obj)

    try:
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=stdin_arg,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                env=env,
            )
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                raise CommandError(
                    "Required command '{}' was not found.".format(cmd[0]),
                    returncode=127,
                    not_found=True,
                )
            raise CommandError("Failed to execute '{}'.".format(cmd[0]), returncode=1)
        out_raw, err_raw = proc.communicate(stdin_bytes)
    finally:
        if devnull_fd is not None:
            os.close(devnull_fd)

    return proc.returncode, _to_text(out_raw), _to_text(err_raw)


def _resolve_compose_cmd():
    global _COMPOSE_CMD
    if _COMPOSE_CMD is not None:
        return list(_COMPOSE_CMD)
    for candidate in (["docker-compose"], ["docker", "compose"]):
        try:
            rc, _, _ = _run_cmd(candidate + ["version"])
        except CommandError:
            continue
        if rc == 0:
            _COMPOSE_CMD = list(candidate)
            return list(_COMPOSE_CMD)
    raise UpdateError(
        "Docker Compose is unavailable (tried standalone 'docker-compose' and 'docker compose' plugin)."
    )


def docker(*args, **kwargs):
    stdin_obj = kwargs.pop("stdin", None)
    if kwargs:
        raise TypeError("Unexpected keyword argument(s) for docker()")
    arg_list = [_to_arg(a) for a in args]
    subcmd = _first_non_flag(arg_list, ("-H", "--host", "-c", "--context", "--config")) or "command"
    rc, out, err = _run_cmd(["docker"] + arg_list, stdin_obj=stdin_obj)
    if rc != 0:
        raise CommandError(
            "docker {} failed (exit code {})".format(subcmd, rc),
            returncode=rc,
            unknown_subcmd=_is_unknown_docker_subcmd(err),
        )
    return out.strip()


def compose(*args):
    arg_list = [_to_arg(a) for a in args]
    if "-f" not in arg_list and "--file" not in arg_list:
        arg_list = ["-f", COMPOSE_FILENAME] + arg_list
    base = _resolve_compose_cmd()
    env = dict(os.environ)
    env.pop("COMPOSE_FILE", None)
    env.pop("COMPOSE_PATH_SEPARATOR", None)
    subcmd = _first_non_flag(
        arg_list, ("-f", "--file", "-p", "--project-name", "--env-file", "--project-directory")
    ) or "command"
    rc, out, _ = _run_cmd(base + arg_list, env=env)
    if rc != 0:
        raise CommandError(
            "docker compose {} failed (exit code {})".format(subcmd, rc),
            returncode=rc,
        )
    return out.strip()


def dock_inspect(kind, ref):
    if kind not in ("image", "container"):
        raise ValueError("Invalid inspect kind: {}".format(kind))
    if not isinstance(ref, STR_TYPES) or not ref or _to_arg(ref).startswith("-"):
        raise ValueError("Invalid inspect reference")
    rc, out, err = _run_cmd(["docker", "inspect", "--type", kind, _to_arg(ref)])
    if rc != 0:
        err_low = err.lower()
        out_stripped = out.strip()
        if ("no such" in err_low or "not found" in err_low) and out_stripped in ("", "[]"):
            return None
        raise CommandError(
            "docker inspect {} failed (exit code {})".format(kind, rc),
            returncode=rc,
        )
    try:
        parsed = json.loads(out)
    except ValueError:
        raise UpdateError("docker inspect {} returned invalid JSON.".format(kind))
    if not isinstance(parsed, list):
        raise UpdateError("docker inspect {} returned unexpected structure.".format(kind))
    if not parsed:
        return None
    if len(parsed) != 1 or not isinstance(parsed[0], dict):
        raise UpdateError("docker inspect {} returned unexpected entry count.".format(kind))
    return parsed[0]


def _parse_port_int(raw):
    if isinstance(raw, bool):
        return None
    try:
        port = int(str(raw).strip())
    except ValueError:
        return None
    if 1 <= port <= 65535:
        return port
    return None


def _extract_container_http_port(container_info):
    ports = (container_info.get("NetworkSettings") or {}).get("Ports") or {}
    if not isinstance(ports, dict):
        raise UpdateError("Container has no published port information.")
    bindings = ports.get("8080/tcp")
    if not isinstance(bindings, list) or len(bindings) != 1 or not isinstance(bindings[0], dict):
        raise UpdateError("Container must publish exactly one 8080/tcp loopback host binding.")
    host_ip = bindings[0].get("HostIp")
    host_port = _parse_port_int(bindings[0].get("HostPort"))
    if host_ip != "127.0.0.1" or host_port is None:
        raise UpdateError("Container HTTP port 8080/tcp must be bound to 127.0.0.1.")
    return host_port


def _check_http_health(port):
    conn = http_client.HTTPConnection("127.0.0.1", port, timeout=HTTP_TIMEOUT_SECONDS)
    try:
        conn.request("GET", "/health", headers={"Host": "localhost", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(MAX_HEALTH_BODY_BYTES + 1)
        if resp.status != 200:
            raise UpdateError("HTTP /health returned status {}.".format(resp.status))
        if len(body) > MAX_HEALTH_BODY_BYTES:
            raise UpdateError("HTTP /health response exceeded size limit.")
        try:
            payload = json.loads(_to_text(body))
        except ValueError:
            raise UpdateError("HTTP /health did not return valid JSON.")
        if not isinstance(payload, dict) or payload.get("status") != "healthy":
            raise UpdateError("HTTP /health JSON did not report status 'healthy'.")
    finally:
        try:
            conn.close()
        except Exception:
            pass


def check_health(image_id):
    if not isinstance(image_id, STR_TYPES) or not image_id:
        raise UpdateError("Expected image ID is required for health verification.")
    ctx = dict(_HEALTH_CONTEXT)
    deadline = _monotonic() + HEALTH_TIMEOUT_SECONDS
    last_reason = "timed out waiting for healthy central container"

    while True:
        try:
            ps_out = compose("-f", COMPOSE_FILENAME, "ps", "-a", "-q", SERVICE_NAME)
            cids = [ln.strip() for ln in ps_out.splitlines() if ln.strip()]
            if len(cids) != 1:
                raise UpdateError("expected 1 central container, found {}".format(len(cids)))
            info = dock_inspect("container", cids[0])
            if not isinstance(info, dict):
                raise UpdateError("unable to inspect central container")
            if info.get("Image") != image_id:
                raise UpdateError("container image ID does not match expected image")

            labels = (info.get("Config") or {}).get("Labels") or {}
            project_name = ctx.get("project_name") or labels.get("com.docker.compose.project")
            if ctx.get("cwd"):
                _verify_container_labels(
                    labels, ctx["cwd"], ctx["compose_path"], ctx["project_name"]
                )
            if not isinstance(project_name, STR_TYPES) or not project_name:
                raise UpdateError("Container is missing Docker Compose project label.")
            _verify_container_mounts(info, project_name)

            state = info.get("State") or {}
            if state.get("Running") is not True or state.get("Status") != "running":
                raise UpdateError("container is not running")
            health = state.get("Health") or {}
            if health.get("Status") != "healthy":
                raise UpdateError(
                    "container health status is '{}'".format(health.get("Status") or "unknown")
                )

            port = _extract_container_http_port(info)
            expected_port = ctx.get("host_port")
            if expected_port is not None and port != expected_port:
                raise UpdateError(
                    "published loopback port {} does not match expected port {}".format(
                        port, expected_port
                    )
                )
            _check_http_health(port)
            return
        except (UpdateError, CommandError, EnvironmentError, http_client.HTTPException, ValueError) as exc:
            last_reason = str(exc) if isinstance(exc, (UpdateError, CommandError)) else "HTTP health probe failed"

        remaining = deadline - _monotonic()
        if remaining <= 0:
            raise UpdateError("Health check timed out: {}".format(last_reason))
        time.sleep(min(HEALTH_POLL_INTERVAL_SECONDS, remaining))


def _validate_meta(meta):
    if not isinstance(meta, dict):
        raise UpdateError("Update bundle metadata must be a JSON object.")
    if frozenset(meta.keys()) != META_KEYS:
        raise UpdateError("Update bundle metadata has missing or unexpected keys.")
    if meta["compatible"] is not True:
        raise UpdateError("Update bundle is not marked rollback-compatible; refusing to proceed.")

    from_ver = meta["from"]
    to_ver = meta["to"]
    if not isinstance(from_ver, STR_TYPES) or not isinstance(to_ver, STR_TYPES):
        raise UpdateError("Update bundle version fields must be strings.")
    m_from = VERSION_RE.match(from_ver)
    m_to = VERSION_RE.match(to_ver)
    if not m_from or not m_to:
        raise UpdateError("Update bundle versions must follow numeric 0.3.x format.")
    if int(m_to.group(1)) <= int(m_from.group(1)):
        raise UpdateError(
            "Update bundle must specify a strictly forward upgrade (got {} -> {}).".format(
                from_ver, to_ver
            )
        )

    if not isinstance(meta["sha256"], STR_TYPES) or not SHA256_HEX_RE.match(meta["sha256"]):
        raise UpdateError("Update bundle metadata sha256 is invalid.")
    if not _is_int(meta["size"]) or meta["size"] <= 0:
        raise UpdateError("Update bundle metadata size must be a positive integer.")
    if not isinstance(meta["revision"], STR_TYPES) or not REVISION_HEX_RE.match(meta["revision"]):
        raise UpdateError("Update bundle metadata revision is invalid.")

    layers = meta["layers"]
    if not isinstance(layers, list) or not layers:
        raise UpdateError("Update bundle metadata layers must be a non-empty list.")
    for layer in layers:
        if not isinstance(layer, STR_TYPES) or not LAYER_DIGEST_RE.match(layer):
            raise UpdateError("Update bundle metadata contains an invalid layer digest.")


def _open_and_verify_bundle(bundle_path, offset, meta):
    if not isinstance(bundle_path, STR_TYPES) or not bundle_path or not os.path.isabs(bundle_path):
        raise UpdateError("Bundle path must be an absolute filename.")
    if not _is_int(offset) or offset < 0:
        raise UpdateError("Bundle payload offset must be a non-negative integer.")

    try:
        fh = open(bundle_path, "rb")
    except EnvironmentError:
        raise UpdateError("Unable to open update bundle file.")

    try:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise UpdateError("Update bundle path must be a regular file.")
        expected_size = meta["size"]
        if st.st_size < offset or (st.st_size - offset) != expected_size:
            raise UpdateError("Update bundle payload size does not match metadata.")

        fh.seek(offset)
        hasher = hashlib.sha256()
        total = 0
        magic = b""
        while True:
            chunk = fh.read(STREAM_CHUNK_SIZE)
            if not chunk:
                break
            if len(magic) < 2:
                magic += chunk[: 2 - len(magic)]
            total += len(chunk)
            if total > expected_size:
                raise UpdateError("Update bundle payload length exceeded metadata size.")
            hasher.update(chunk)

        if total != expected_size:
            raise UpdateError("Update bundle payload length does not match metadata size.")
        if magic != b"\x1f\x8b":
            raise UpdateError("Update bundle payload is not a valid gzip stream.")
        if hasher.hexdigest() != meta["sha256"]:
            raise UpdateError("Update bundle payload SHA-256 verification failed.")
        return fh
    except Exception:
        fh.close()
        raise


def _parse_and_rewrite_compose(compose_bytes, new_ref=None):
    if b"\x00" in compose_bytes:
        raise UpdateError("compose.yaml contains invalid NUL bytes.")
    try:
        text = compose_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise UpdateError("compose.yaml is not valid UTF-8.")

    lines = text.splitlines(True)
    section = None
    service = None
    services_header_count = 0
    seen_services = []
    image_matches = []

    for idx, raw_line in enumerate(lines):
        if raw_line.endswith("\r\n"):
            line, eol = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n"):
            line, eol = raw_line[:-1], "\n"
        else:
            line, eol = raw_line, ""

        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if line.startswith("\t"):
            raise UpdateError("compose.yaml contains unsupported tab indentation.")

        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            m_top = TOP_KEY_RE.match(line)
            section = m_top.group(1) if m_top else None
            service = None
            if section == "services":
                services_header_count += 1
        elif section == "services" and indent == 2:
            m_svc = SERVICE_KEY_RE.match(line)
            if m_svc:
                service = m_svc.group(1)
                seen_services.append(service)
        elif section == "services" and service == SERVICE_NAME and indent == 4:
            if ANY_BUILD_KEY_RE.match(line):
                raise UpdateError("compose.yaml must not define 'build' for service 'central'.")

        if ANY_IMAGE_KEY_RE.match(line):
            image_matches.append((idx, line, eol, section, service))

    if services_header_count != 1 or seen_services != [SERVICE_NAME]:
        raise UpdateError("compose.yaml must define only the single 'central' service.")
    if len(image_matches) != 1:
        raise UpdateError("compose.yaml must contain exactly one image line.")

    idx, line, eol, img_section, img_service = image_matches[0]
    if img_section != "services" or img_service != SERVICE_NAME:
        raise UpdateError("compose.yaml image line must belong to services.central.")

    m_img = STRICT_IMAGE_LINE_RE.match(line)
    if not m_img:
        raise UpdateError(
            "compose.yaml must have a strict 4-space literal '    image: {}:0.3.x' line in central.".format(
                IMAGE_REPO
            )
        )
    current_ref = m_img.group(1)

    if new_ref is None:
        return current_ref, None

    new_lines = list(lines)
    new_lines[idx] = "    image: " + new_ref + eol
    return current_ref, _encode_utf8("".join(new_lines))


def _check_local_docker():
    ctx_env = os.environ.get("DOCKER_CONTEXT", "")
    if ctx_env and ctx_env != "default":
        raise UpdateError("Non-default DOCKER_CONTEXT is not supported; local Linux Docker only.")
    if os.environ.get("DOCKER_TLS_VERIFY") or os.environ.get("DOCKER_CERT_PATH"):
        raise UpdateError("Remote Docker TLS environment variables are not supported.")

    docker_host = os.environ.get("DOCKER_HOST", "")
    if docker_host:
        if not docker_host.startswith("unix://"):
            raise UpdateError("Only a local Unix-socket Docker daemon is supported.")
        sock_path = docker_host[len("unix://"):]
        try:
            st = os.stat(sock_path)
        except EnvironmentError:
            raise UpdateError("Configured local Docker Unix socket is not accessible.")
        if not stat.S_ISSOCK(st.st_mode):
            raise UpdateError("Configured DOCKER_HOST does not point to a local Unix socket.")

    try:
        ctx_out = docker("context", "show")
    except CommandError as exc:
        if not exc.unknown_subcmd:
            raise UpdateError("Unable to verify Docker CLI context ({}).".format(exc))
        ctx_out = ""
    if ctx_out and ctx_out.strip() != "default":
        raise UpdateError("Active Docker context must be 'default' (local daemon only).")

    info_raw = docker("info", "--format", "{{json .}}")
    try:
        info = json.loads(info_raw)
    except ValueError:
        raise UpdateError("Unable to parse local Docker daemon info.")
    if not isinstance(info, dict):
        raise UpdateError("Unexpected Docker daemon info output.")

    client_info = info.get("ClientInfo")
    if isinstance(client_info, dict):
        ci_ctx = client_info.get("Context")
        if ci_ctx and ci_ctx != "default":
            raise UpdateError("Active Docker client context must be 'default' (local daemon only).")

    os_type = str(info.get("OSType") or "").lower()
    arch = str(info.get("Architecture") or "").lower()
    if os_type != "linux" or arch not in ("x86_64", "amd64"):
        raise UpdateError("Local Docker daemon must run Linux amd64/x86_64.")


def _effective_config_fingerprint(cfg):
    normalized = dict(cfg)
    services = dict(cfg.get("services") or {})
    central = dict(services.get(SERVICE_NAME) or {})
    central["image"] = "__DIAGSPAN_IMAGE__"
    services[SERVICE_NAME] = central
    normalized["services"] = services
    payload = _encode_utf8(
        json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    )
    return _sha256_bytes(payload)


def _validate_compose_config(expected_image_ref):
    raw = compose("-f", COMPOSE_FILENAME, "config", "--format", "json")
    try:
        cfg = json.loads(raw)
    except ValueError:
        raise UpdateError("Failed to parse rendered compose configuration.")
    if not isinstance(cfg, dict):
        raise UpdateError("Rendered compose configuration must be a JSON object.")

    project_name = cfg.get("name")
    if not isinstance(project_name, STR_TYPES) or not project_name.strip():
        raise UpdateError("Rendered compose configuration is missing project name.")

    services = cfg.get("services")
    if not isinstance(services, dict) or list(services.keys()) != [SERVICE_NAME]:
        raise UpdateError("Compose configuration must contain only the single 'central' service.")

    central = services[SERVICE_NAME]
    if not isinstance(central, dict):
        raise UpdateError("Invalid 'central' service definition in compose configuration.")
    if central.get("build") is not None:
        raise UpdateError("Compose service 'central' must not define 'build'.")
    if central.get("image") != expected_image_ref:
        raise UpdateError("Rendered compose image does not match compose.yaml.")
    if central.get("privileged") is True:
        raise UpdateError("Compose service 'central' must not run privileged.")
    if central.get("network_mode"):
        raise UpdateError("Compose service 'central' must not override network_mode.")
    if central.get("scale") not in (None, 1):
        raise UpdateError("Compose service 'central' must run with scale 1.")
    deploy_cfg = central.get("deploy")
    if isinstance(deploy_cfg, dict) and deploy_cfg.get("replicas") not in (None, 1):
        raise UpdateError("Compose service 'central' must run with a single replica.")
    if central.get("profiles"):
        raise UpdateError("Compose service 'central' must not require compose profiles.")

    env_cfg = central.get("environment")
    conn_str = None
    if isinstance(env_cfg, dict):
        conn_str = env_cfg.get("Central__Storage__ConnectionString")
    elif isinstance(env_cfg, list):
        for item in env_cfg:
            if isinstance(item, STR_TYPES) and item.startswith("Central__Storage__ConnectionString="):
                conn_str = item.split("=", 1)[1]
                break
    else:
        raise UpdateError("Compose service 'central' is missing rendered environment configuration.")
    if not isinstance(conn_str, STR_TYPES) or not conn_str.strip():
        raise UpdateError(
            "Compose service 'central' must define a non-empty Central__Storage__ConnectionString."
        )

    expected_vol_name = "{}_{}".format(project_name, DP_KEYS_VOLUME)
    top_volumes = cfg.get("volumes")
    if not isinstance(top_volumes, dict) or DP_KEYS_VOLUME not in top_volumes:
        raise UpdateError("Compose configuration must declare top-level volume 'central_dp_keys'.")
    dp_vol_cfg = top_volumes.get(DP_KEYS_VOLUME)
    if dp_vol_cfg is not None:
        if not isinstance(dp_vol_cfg, dict):
            raise UpdateError("Invalid top-level 'central_dp_keys' volume definition.")
        vol_name = dp_vol_cfg.get("name")
        if dp_vol_cfg.get("external"):
            if vol_name != expected_vol_name:
                raise UpdateError(
                    "External volume 'central_dp_keys' must be named '{}'.".format(expected_vol_name)
                )
        elif vol_name is not None and vol_name != expected_vol_name:
            raise UpdateError(
                "Compose volume 'central_dp_keys' must resolve to '{}'.".format(expected_vol_name)
            )

    svc_volumes = central.get("volumes")
    if not isinstance(svc_volumes, list) or not svc_volumes:
        raise UpdateError(
            "Compose service 'central' must mount volume 'central_dp_keys' at '{}'.".format(
                DP_KEYS_MOUNT_PATH
            )
        )
    dp_entries = []
    for v_entry in svc_volumes:
        if not isinstance(v_entry, dict):
            raise UpdateError("Compose service 'central' contains an unsupported volume entry.")
        target = v_entry.get("target")
        source = v_entry.get("source")
        target_norm = os.path.normpath(target) if isinstance(target, STR_TYPES) and target else None
        if target_norm == DP_KEYS_MOUNT_PATH or source == DP_KEYS_VOLUME:
            dp_entries.append(v_entry)
    if len(dp_entries) != 1:
        raise UpdateError(
            "Compose service 'central' must define exactly one 'central_dp_keys' mount at '{}'.".format(
                DP_KEYS_MOUNT_PATH
            )
        )
    dp_entry = dp_entries[0]
    if dp_entry.get("type") != "volume":
        raise UpdateError("Compose service 'central' keys mount must have type 'volume'.")
    if dp_entry.get("source") != DP_KEYS_VOLUME:
        raise UpdateError("Compose service 'central' keys mount must use volume 'central_dp_keys'.")
    if dp_entry.get("target") != DP_KEYS_MOUNT_PATH:
        raise UpdateError(
            "Compose service 'central' keys volume must mount at exact path '{}'.".format(
                DP_KEYS_MOUNT_PATH
            )
        )
    if dp_entry.get("read_only") not in (None, False):
        raise UpdateError("Compose service 'central' keys volume must be mounted read-write.")

    ports = central.get("ports")
    if not isinstance(ports, list):
        raise UpdateError("Compose service 'central' must publish loopback HTTP port 8080.")
    http_entries = []
    for entry in ports:
        if not isinstance(entry, dict):
            raise UpdateError("Compose service 'central' contains an invalid port entry.")
        proto = str(entry.get("protocol") or "tcp").lower()
        if str(entry.get("target")) == "8080" and proto == "tcp":
            http_entries.append(entry)
    if len(http_entries) != 1:
        raise UpdateError("Compose service 'central' must define exactly one 8080/tcp port mapping.")
    entry = http_entries[0]
    host_port = _parse_port_int(entry.get("published"))
    if entry.get("host_ip") != "127.0.0.1" or host_port is None:
        raise UpdateError("Compose service 'central' port 8080/tcp must bind strictly to 127.0.0.1.")

    return project_name, host_port, _effective_config_fingerprint(cfg)


def _compute_config_hash():
    out = compose("-f", COMPOSE_FILENAME, "config", "--hash", SERVICE_NAME)
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise UpdateError("Unexpected output from 'compose config --hash central'.")
    parts = lines[0].split()
    if len(parts) != 2 or parts[0] != SERVICE_NAME or not CONFIG_HASH_RE.match(parts[1]):
        raise UpdateError("Invalid format from 'compose config --hash central'.")
    return parts[1]


def _verify_container_labels(labels, cwd, compose_path, project_name):
    if not isinstance(labels, dict):
        raise UpdateError("Container is missing Docker Compose labels.")
    if labels.get("com.docker.compose.service") != SERVICE_NAME:
        raise UpdateError("Container service label does not match 'central'.")
    if labels.get("com.docker.compose.project") != project_name:
        raise UpdateError("Container project label does not match this deployment.")

    wdir = labels.get("com.docker.compose.project.working_dir")
    if (
        not isinstance(wdir, STR_TYPES)
        or _to_text(os.path.normpath(wdir)) != _to_text(cwd)
        or _to_text(os.path.realpath(wdir)) != _to_text(cwd)
    ):
        raise UpdateError("Container working_dir label does not match current deployment directory.")

    cfiles = labels.get("com.docker.compose.project.config_files")
    if (
        not isinstance(cfiles, STR_TYPES)
        or "," in cfiles
        or _to_text(os.path.normpath(cfiles)) != _to_text(compose_path)
        or _to_text(os.path.realpath(cfiles)) != _to_text(compose_path)
    ):
        raise UpdateError("Container config_files label must match single local compose.yaml.")


def _verify_container_mounts(container_info, project_name):
    mounts = container_info.get("Mounts")
    if not isinstance(mounts, list) or not mounts:
        raise UpdateError("Container is missing required Mounts metadata.")
    expected_vol_name = "{}_{}".format(project_name, DP_KEYS_VOLUME)
    matched = []
    for m in mounts:
        if not isinstance(m, dict):
            continue
        dest = m.get("Destination")
        name = m.get("Name")
        dest_norm = os.path.normpath(dest) if isinstance(dest, STR_TYPES) and dest else None
        if dest_norm == DP_KEYS_MOUNT_PATH or name == expected_vol_name:
            matched.append(m)
    if len(matched) != 1:
        raise UpdateError(
            "Container must mount volume '{}' at '{}'.".format(expected_vol_name, DP_KEYS_MOUNT_PATH)
        )
    mount = matched[0]
    if mount.get("Type") != "volume":
        raise UpdateError("Container data protection keys mount must be a Docker volume.")
    if mount.get("Name") != expected_vol_name:
        raise UpdateError(
            "Container data protection keys volume must be named '{}'.".format(expected_vol_name)
        )
    if mount.get("Destination") != DP_KEYS_MOUNT_PATH:
        raise UpdateError(
            "Container data protection keys volume must be mounted at exact path '{}'.".format(
                DP_KEYS_MOUNT_PATH
            )
        )
    if mount.get("RW") is not True:
        raise UpdateError("Container data protection keys volume must be mounted read-write.")


def _inspect_central_container(cwd, compose_path, project_name, require_exists=True):
    ps_out = compose("-f", COMPOSE_FILENAME, "ps", "-a", "-q", SERVICE_NAME)
    cids = [ln.strip() for ln in ps_out.splitlines() if ln.strip()]
    if not cids:
        if require_exists:
            raise UpdateError("No existing 'central' container found for this deployment.")
        return None
    if len(cids) != 1:
        raise UpdateError("Expected exactly one 'central' container, found {}.".format(len(cids)))

    info = dock_inspect("container", cids[0])
    if not isinstance(info, dict):
        raise UpdateError("Unable to inspect existing 'central' container.")

    labels = (info.get("Config") or {}).get("Labels") or {}
    _verify_container_labels(labels, cwd, compose_path, project_name)
    _verify_container_mounts(info, project_name)
    return info


def _verify_no_config_drift(container_info):
    labels = (container_info.get("Config") or {}).get("Labels") or {}
    container_hash = labels.get("com.docker.compose.config-hash")
    if not isinstance(container_hash, STR_TYPES) or not CONFIG_HASH_RE.match(container_hash):
        raise UpdateError("Running container is missing a valid com.docker.compose.config-hash label.")
    expected_hash = _compute_config_hash()
    if container_hash != expected_hash:
        raise UpdateError(
            "Configuration drift detected between compose.yaml/.env and the running 'central' container."
        )
    return expected_hash


def _image_matches_meta(img_obj, target_ref, meta):
    if not isinstance(img_obj, dict):
        return False
    img_id = img_obj.get("Id")
    if not isinstance(img_id, STR_TYPES) or not img_id.startswith("sha256:"):
        return False
    if str(img_obj.get("Os") or "").lower() != "linux":
        return False
    if str(img_obj.get("Architecture") or "").lower() != "amd64":
        return False
    repo_tags = img_obj.get("RepoTags") or []
    if target_ref not in repo_tags:
        return False
    labels = (img_obj.get("Config") or {}).get("Labels") or {}
    if labels.get("org.opencontainers.image.version") != meta["to"]:
        return False
    if labels.get("org.opencontainers.image.revision") != meta["revision"]:
        return False
    if labels.get("org.opencontainers.image.source") != SOURCE_URL:
        return False
    rootfs = img_obj.get("RootFS") or {}
    if rootfs.get("Type") != "layers":
        return False
    if rootfs.get("Layers") != meta["layers"]:
        return False
    return True


def _verify_old_image(old_ref, expected_ver, expected_id=None):
    img = dock_inspect("image", old_ref)
    if not isinstance(img, dict):
        raise UpdateError("Expected local image '{}' is missing.".format(old_ref))
    img_id = img.get("Id")
    if not isinstance(img_id, STR_TYPES) or not img_id.startswith("sha256:"):
        raise UpdateError("Local image '{}' has an invalid image ID.".format(old_ref))
    if expected_id is not None and img_id != expected_id:
        raise UpdateError(
            "Local tag '{}' does not match expected image ID; refusing unsafe operation.".format(
                old_ref
            )
        )
    if str(img.get("Os") or "").lower() != "linux" or str(img.get("Architecture") or "").lower() != "amd64":
        raise UpdateError("Local image '{}' is not a Linux amd64 image.".format(old_ref))
    labels = (img.get("Config") or {}).get("Labels")
    if not isinstance(labels, dict):
        raise UpdateError("Local image '{}' is missing official OCI labels.".format(old_ref))
    if labels.get("org.opencontainers.image.source") != SOURCE_URL:
        raise UpdateError(
            "Local image '{}' does not match official DiagSpan OCI source.".format(old_ref)
        )
    if labels.get("org.opencontainers.image.version") != expected_ver:
        raise UpdateError(
            "Local image '{}' OCI version label does not match {}.".format(old_ref, expected_ver)
        )
    rev = labels.get("org.opencontainers.image.revision")
    if not isinstance(rev, STR_TYPES) or not REVISION_HEX_RE.match(rev):
        raise UpdateError(
            "Local image '{}' is missing a valid OCI revision label.".format(old_ref)
        )
    return img_id


def _read_state(backup_dir):
    if _validate_existing_backup_dir(backup_dir) is None:
        return None
    state_path = os.path.join(backup_dir, STATE_FILENAME)
    if not os.path.lexists(state_path):
        return None
    raw, _ = _read_regular_file(
        state_path, os.path.join(BACKUP_DIRNAME, STATE_FILENAME), require_private=True
    )
    try:
        state = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise UpdateError("Update journal is corrupt or unreadable.")
    if not isinstance(state, dict) or state.get("schema") != 1:
        raise UpdateError("Update journal has an unsupported or corrupt schema.")
    return state


def _assert_live_files_unchanged(
    compose_path,
    env_path,
    expected_compose_hashes,
    expected_env_sha,
    action_desc,
):
    live_compose_bytes, live_compose_mode = _read_regular_file(compose_path, COMPOSE_FILENAME)
    live_env_bytes, _ = _read_regular_file(env_path, ENV_FILENAME)
    live_compose_sha = _sha256_bytes(live_compose_bytes)
    live_env_sha = _sha256_bytes(live_env_bytes)

    if live_env_sha != expected_env_sha:
        raise UpdateError(
            ".env was modified externally before {}; refusing to clobber.".format(action_desc)
        )
    if live_compose_sha not in expected_compose_hashes:
        raise UpdateError(
            "compose.yaml was modified externally before {}; refusing to clobber.".format(
                action_desc
            )
        )
    return live_compose_bytes, live_compose_mode, live_compose_sha, live_env_sha


def _write_state(backup_dir, state):
    state["updated_at"] = _utc_now()
    payload = _encode_utf8(json.dumps(state, sort_keys=True, indent=2) + "\n")
    _atomic_write_bytes(os.path.join(backup_dir, STATE_FILENAME), payload, mode=0o600)


def _compose_up_central():
    compose(
        "-f",
        COMPOSE_FILENAME,
        "up",
        "-d",
        "--no-build",
        "--pull",
        "never",
        "--no-deps",
        SERVICE_NAME,
    )


def _set_health_context(cwd, compose_path, project_name, host_port):
    _HEALTH_CONTEXT.clear()
    _HEALTH_CONTEXT.update(
        {
            "cwd": cwd,
            "compose_path": compose_path,
            "project_name": project_name,
            "host_port": host_port,
        }
    )


def _load_verified_target_image(bundle_fh, offset, meta, new_ref, old_ref, old_image_id):
    expected_size = meta["size"]
    st = os.fstat(bundle_fh.fileno())
    if st.st_size != offset + expected_size:
        raise UpdateError("Update bundle changed on disk before image load.")
    bundle_fh.seek(offset)
    os.lseek(bundle_fh.fileno(), offset, os.SEEK_SET)
    docker("load", stdin=bundle_fh)

    loaded_img = dock_inspect("image", new_ref)
    if not _image_matches_meta(loaded_img, new_ref, meta):
        raise UpdateError(
            "Loaded image '{}' does not match bundle metadata (layers/labels/revision).".format(
                new_ref
            )
        )
    new_image_id = loaded_img["Id"]
    if new_image_id == old_image_id:
        raise UpdateError("Loaded target image ID unexpectedly matches current image ID.")

    # Verify loading the bundle did not disturb the original image tag.
    _verify_old_image(old_ref, meta["from"], expected_id=old_image_id)
    return new_image_id


def _run_rollback(meta, cwd, compose_path, env_path, backup_dir):
    state = _read_state(backup_dir)
    if state is None:
        raise UpdateError("No recorded update state found; nothing to roll back.")

    status = state.get("status")
    if status == "rolled_back":
        raise UpdateError("Last update was already rolled back.")
    if status not in ROLLBACKABLE_STATUSES:
        raise UpdateError("Recorded update state '{}' cannot be rolled back.".format(status))

    if (
        state.get("from") != meta["from"]
        or state.get("to") != meta["to"]
        or state.get("target_revision") != meta["revision"]
    ):
        raise UpdateError(
            "Bundle ({} -> {}) does not match recorded update ({} -> {}); refusing rollback.".format(
                meta["from"], meta["to"], state.get("from"), state.get("to")
            )
        )

    old_compose_sha = state.get("old_compose_sha256")
    target_compose_sha = state.get("target_compose_sha256")
    expected_env_sha = state.get("env_sha256")
    old_config_hash = state.get("old_config_hash")
    expected_cfg_sha = state.get("effective_config_sha256")
    if (
        not isinstance(old_compose_sha, STR_TYPES)
        or not SHA256_HEX_RE.match(old_compose_sha)
        or not isinstance(target_compose_sha, STR_TYPES)
        or not SHA256_HEX_RE.match(target_compose_sha)
        or not isinstance(expected_env_sha, STR_TYPES)
        or not SHA256_HEX_RE.match(expected_env_sha)
        or not isinstance(old_config_hash, STR_TYPES)
        or not CONFIG_HASH_RE.match(old_config_hash)
        or not isinstance(expected_cfg_sha, STR_TYPES)
        or not SHA256_HEX_RE.match(expected_cfg_sha)
    ):
        raise UpdateError("Update journal is missing required integrity metadata.")

    backup_name = state.get("backup_compose_file")
    if (
        not isinstance(backup_name, STR_TYPES)
        or not backup_name
        or "/" in backup_name
        or "\\" in backup_name
        or backup_name.startswith(".")
    ):
        raise UpdateError("Recorded backup compose filename is invalid.")
    backup_compose_path = os.path.join(backup_dir, backup_name)
    backup_bytes, _ = _read_regular_file(
        backup_compose_path, os.path.join(BACKUP_DIRNAME, backup_name), require_private=True
    )
    if _sha256_bytes(backup_bytes) != old_compose_sha:
        raise UpdateError("Backed-up compose.yaml failed integrity verification.")

    old_ref = "{}:{}".format(IMAGE_REPO, meta["from"])
    backup_ref, _ = _parse_and_rewrite_compose(backup_bytes)
    if backup_ref != old_ref:
        raise UpdateError("Backed-up compose.yaml image does not match source version.")

    allowed_compose_hashes = (
        (target_compose_sha,) if status == "completed" else (target_compose_sha, old_compose_sha)
    )
    compose_bytes, _, _, _ = _assert_live_files_unchanged(
        compose_path, env_path, allowed_compose_hashes, expected_env_sha, "rollback"
    )

    _check_local_docker()

    old_image_id = state.get("old_image_id")
    new_image_id = state.get("new_image_id")
    project_name = state.get("project_name")
    host_port = _parse_port_int(state.get("host_port"))
    if not old_image_id or not project_name or host_port is None:
        raise UpdateError("Update journal is missing required recovery metadata.")

    _verify_old_image(old_ref, meta["from"], expected_id=old_image_id)

    current_ref, _ = _parse_and_rewrite_compose(compose_bytes)
    cfg_project, cfg_port, cfg_sha = _validate_compose_config(current_ref)
    if cfg_project != project_name or cfg_port != host_port or cfg_sha != expected_cfg_sha:
        raise UpdateError(
            "Effective compose configuration no longer matches recorded deployment (check environment overrides)."
        )
    if current_ref == old_ref and _compute_config_hash() != old_config_hash:
        raise UpdateError(
            "Effective compose config hash does not match recorded pre-upgrade configuration."
        )

    container_info = _inspect_central_container(
        cwd, compose_path, project_name, require_exists=False
    )
    if container_info is not None:
        c_img = container_info.get("Image")
        if status == "completed":
            if c_img != new_image_id:
                raise UpdateError(
                    "Current container image does not match recorded upgraded image; refusing rollback."
                )
            _verify_no_config_drift(container_info)
        else:
            if c_img not in (new_image_id, old_image_id):
                raise UpdateError(
                    "Current container image does not match recorded update pair; refusing rollback."
                )

    _ensure_private_backup_dir(backup_dir)
    state["status"] = "rolling_back"
    _write_state(backup_dir, state)

    _set_health_context(cwd, compose_path, project_name, host_port)
    try:
        _, live_compose_mode, live_compose_sha, _ = _assert_live_files_unchanged(
            compose_path, env_path, allowed_compose_hashes, expected_env_sha, "rollback restore"
        )
        _info("Restoring central service to {}...".format(meta["from"]))
        if live_compose_sha != old_compose_sha:
            _atomic_write_bytes(compose_path, backup_bytes, mode=live_compose_mode)
        rb_project, rb_port, rb_cfg_sha = _validate_compose_config(old_ref)
        if rb_project != project_name or rb_port != host_port or rb_cfg_sha != expected_cfg_sha:
            raise UpdateError(
                "Effective compose configuration drifted before rollback start."
            )
        if _compute_config_hash() != old_config_hash:
            raise UpdateError(
                "Restored compose config hash does not match recorded pre-upgrade configuration."
            )
        _compose_up_central()
        _info("Waiting for central {} health check...".format(meta["from"]))
        check_health(old_image_id)
    except (Exception, KeyboardInterrupt, _InterruptedSwitch) as exc:
        state["status"] = "rollback_failed"
        try:
            _write_state(backup_dir, state)
        except Exception:
            pass
        _err(
            "Rollback failed ({}). Deployment requires operator attention.".format(
                _safe_error_text(exc)
            )
        )
        return EXIT_RECOVERY_FAILED

    state["status"] = "rolled_back"
    _write_state(backup_dir, state)
    _info("Rollback succeeded: restored central to {}.".format(meta["from"]))
    return EXIT_OK


def _run_check_or_upgrade(meta, bundle_fh, offset, check_only, cwd, compose_path, env_path, backup_dir):
    compose_bytes, compose_mode = _read_regular_file(compose_path, COMPOSE_FILENAME)
    env_bytes, _ = _read_regular_file(env_path, ENV_FILENAME)
    old_compose_sha = _sha256_bytes(compose_bytes)
    env_sha = _sha256_bytes(env_bytes)

    existing_state = _read_state(backup_dir)
    if existing_state is not None:
        st_status = existing_state.get("status")
        if st_status not in CLEAN_STATE_STATUSES:
            raise UpdateError(
                "Incomplete or interrupted update state ('{}') detected; run --rollback to recover.".format(
                    st_status
                )
            )

    old_ref = "{}:{}".format(IMAGE_REPO, meta["from"])
    new_ref = "{}:{}".format(IMAGE_REPO, meta["to"])
    current_ref, new_compose_bytes = _parse_and_rewrite_compose(compose_bytes, new_ref=new_ref)
    if current_ref not in (old_ref, new_ref):
        raise UpdateError(
            "Current compose.yaml image '{}' does not match bundle source '{}' (or target '{}').".format(
                current_ref, old_ref, new_ref
            )
        )
    target_compose_sha = _sha256_bytes(new_compose_bytes)

    _check_local_docker()

    project_name, cfg_port, effective_config_sha = _validate_compose_config(current_ref)
    container_info = _inspect_central_container(cwd, compose_path, project_name, require_exists=True)

    c_state = container_info.get("State") or {}
    if c_state.get("Running") is not True or c_state.get("Status") != "running":
        raise UpdateError("Existing 'central' container must be running before update.")
    c_health = c_state.get("Health") or {}
    if c_health.get("Status") != "healthy":
        raise UpdateError("Existing 'central' container must be healthy before update.")

    old_config_hash = _verify_no_config_drift(container_info)

    running_port = _extract_container_http_port(container_info)
    if running_port != cfg_port:
        raise UpdateError(
            "Running container loopback port {} does not match compose.yaml port {}.".format(
                running_port, cfg_port
            )
        )

    running_container_id = container_info.get("Id")
    if not isinstance(running_container_id, STR_TYPES) or not running_container_id:
        raise UpdateError("Existing 'central' container has an invalid container ID.")

    container_img_ref = (container_info.get("Config") or {}).get("Image")
    running_image_id = container_info.get("Image")
    if container_img_ref != current_ref:
        raise UpdateError(
            "Running container image reference '{}' does not match compose.yaml '{}'.".format(
                container_img_ref, current_ref
            )
        )

    _set_health_context(cwd, compose_path, project_name, running_port)

    # Safe idempotent rerun when already running the exact verified target version.
    if current_ref == new_ref:
        target_img = dock_inspect("image", new_ref)
        if not _image_matches_meta(target_img, new_ref, meta) or target_img["Id"] != running_image_id:
            raise UpdateError(
                "Deployment already references '{}' but local image does not match this bundle.".format(
                    new_ref
                )
            )
        if not check_only:
            _info("Waiting for central {} health check...".format(meta["to"]))
            check_health(running_image_id)
        _info("Already running verified DiagSpan Central {} (no changes made).".format(meta["to"]))
        return EXIT_OK

    old_image_id = _verify_old_image(old_ref, meta["from"], expected_id=running_image_id)

    existing_target = dock_inspect("image", new_ref)
    need_load = True
    preloaded_target_id = None
    if existing_target is not None:
        if not _image_matches_meta(existing_target, new_ref, meta):
            raise UpdateError(
                "Local tag '{}' already exists with a different image; refusing to overwrite.".format(
                    new_ref
                )
            )
        if existing_target["Id"] == old_image_id:
            raise UpdateError("Local target image ID unexpectedly matches current image ID.")
        need_load = False
        preloaded_target_id = existing_target["Id"]

    if check_only:
        _info(
            "Preflight check passed: ready to upgrade DiagSpan Central from {} to {}.".format(
                meta["from"], meta["to"]
            )
        )
        return EXIT_OK

    if need_load:
        _info("Loading verified image {}...".format(new_ref))
        new_image_id = _load_verified_target_image(
            bundle_fh, offset, meta, new_ref, old_ref, old_image_id
        )
    else:
        new_image_id = preloaded_target_id

    # Re-verify live files, running container identity, and config hash right before switch.
    _, compose_mode, _, _ = _assert_live_files_unchanged(
        compose_path, env_path, (old_compose_sha,), env_sha, "switching"
    )
    pre_switch_info = _inspect_central_container(
        cwd, compose_path, project_name, require_exists=True
    )
    pre_state = pre_switch_info.get("State") or {}
    if pre_state.get("Running") is not True or pre_state.get("Status") != "running":
        raise UpdateError("Existing 'central' container stopped before switch.")
    if pre_switch_info.get("Id") != running_container_id:
        raise UpdateError(
            "Running 'central' container ID changed before switch; refusing unsafe upgrade."
        )
    if pre_switch_info.get("Image") != old_image_id:
        raise UpdateError(
            "Running 'central' container image changed before switch; refusing unsafe upgrade."
        )
    if _verify_no_config_drift(pre_switch_info) != old_config_hash:
        raise UpdateError(
            "Configuration hash changed before switch; refusing unsafe upgrade."
        )

    _ensure_private_backup_dir(backup_dir)
    backup_name = "compose-{}-to-{}-{}.yaml".format(
        meta["from"], meta["to"], time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    )
    backup_path = os.path.join(backup_dir, backup_name)
    if os.path.lexists(backup_path):
        backup_name = "compose-{}-to-{}-{}-{}.yaml".format(
            meta["from"], meta["to"], time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), _rand_hex(4)
        )
        backup_path = os.path.join(backup_dir, backup_name)

    _atomic_write_bytes(backup_path, compose_bytes, mode=0o600)

    state = {
        "schema": 1,
        "status": "switching",
        "from": meta["from"],
        "to": meta["to"],
        "old_image_ref": old_ref,
        "new_image_ref": new_ref,
        "old_image_id": old_image_id,
        "new_image_id": new_image_id,
        "target_revision": meta["revision"],
        "project_name": project_name,
        "host_port": running_port,
        "backup_compose_file": backup_name,
        "old_compose_sha256": old_compose_sha,
        "target_compose_sha256": target_compose_sha,
        "env_sha256": env_sha,
        "old_config_hash": old_config_hash,
        "effective_config_sha256": effective_config_sha,
        "started_at": _utc_now(),
        "updated_at": _utc_now(),
    }
    _write_state(backup_dir, state)

    prev_sigterm = None
    sigterm_installed = False

    def _on_sigterm(signum, frame):
        raise _InterruptedSwitch("Interrupted by signal {}".format(signum))

    try:
        prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
        sigterm_installed = True
    except (ValueError, AttributeError):
        pass

    try:
        _info("Switching central service to {}...".format(meta["to"]))
        _atomic_write_bytes(compose_path, new_compose_bytes, mode=compose_mode)
        _compose_up_central()
        _info("Waiting for central {} health check...".format(meta["to"]))
        check_health(new_image_id)
    except (Exception, KeyboardInterrupt, _InterruptedSwitch) as switch_exc:
        _err(
            "Upgrade failed ({}); attempting automatic rollback to {}.".format(
                _safe_error_text(switch_exc), meta["from"]
            )
        )
        state["status"] = "rolling_back"
        try:
            _write_state(backup_dir, state)
        except Exception:
            pass
        try:
            _, live_compose_mode, live_compose_sha, _ = _assert_live_files_unchanged(
                compose_path,
                env_path,
                (target_compose_sha, old_compose_sha),
                env_sha,
                "automatic rollback",
            )
            _verify_old_image(old_ref, meta["from"], expected_id=old_image_id)
            _info("Restoring central service to {}...".format(meta["from"]))
            if live_compose_sha != old_compose_sha:
                _atomic_write_bytes(compose_path, compose_bytes, mode=live_compose_mode)
            rb_project, rb_port, rb_cfg_sha = _validate_compose_config(old_ref)
            if (
                rb_project != project_name
                or rb_port != running_port
                or rb_cfg_sha != effective_config_sha
            ):
                raise UpdateError(
                    "Effective compose configuration drifted before automatic rollback."
                )
            if _compute_config_hash() != old_config_hash:
                raise UpdateError(
                    "Restored compose config hash does not match recorded pre-upgrade configuration."
                )
            _compose_up_central()
            _info("Waiting for central {} health check...".format(meta["from"]))
            check_health(old_image_id)
        except (Exception, KeyboardInterrupt, _InterruptedSwitch) as rb_exc:
            state["status"] = "rollback_failed"
            try:
                _write_state(backup_dir, state)
            except Exception:
                pass
            _err(
                "RECOVERY FAILED: automatic rollback to {} failed ({}). Resolve the issue and run --rollback.".format(
                    meta["from"], _safe_error_text(rb_exc)
                )
            )
            return EXIT_RECOVERY_FAILED

        state["status"] = "rolled_back"
        try:
            _write_state(backup_dir, state)
        except Exception:
            pass
        _info("Automatic rollback succeeded: original DiagSpan Central {} is healthy.".format(meta["from"]))
        return EXIT_ERROR
    finally:
        if sigterm_installed:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (ValueError, AttributeError):
                pass

    state["status"] = "completed"
    _write_state(backup_dir, state)
    _info("Upgrade succeeded: DiagSpan Central {} is running and healthy.".format(meta["to"]))
    return EXIT_OK


def _print_help():
    _info(
        "Usage: bash diagspan-update-<version>.run [--check | --rollback | --help]\n"
        "\n"
        "Run inside an existing DiagSpan Central deployment directory containing compose.yaml and .env.\n"
        "  (no flags)   Verify bundle, back up compose.yaml, load image, and upgrade central.\n"
        "  --check      Read-only preflight verification without modifying files or Docker.\n"
        "  --rollback   Restore the previous verified version from .diagspan-updates/.\n"
        "  --help       Show this help message and exit."
    )


def main(meta, bundle_path, offset, args):
    arg_list = [] if args is None else [str(a) for a in args]
    if arg_list in (["--help"], ["-h"]):
        _print_help()
        return EXIT_OK

    if not arg_list:
        mode = "upgrade"
    elif arg_list == ["--check"]:
        mode = "check"
    elif arg_list == ["--rollback"]:
        mode = "rollback"
    else:
        _err("Unsupported arguments. Use --check, --rollback, or --help.")
        return EXIT_USAGE

    bundle_fh = None
    lock_fd = None
    _HEALTH_CONTEXT.clear()
    try:
        _validate_meta(meta)
        bundle_fh = _open_and_verify_bundle(bundle_path, offset, meta)

        cwd = os.path.realpath(os.getcwd())
        compose_path = os.path.join(cwd, COMPOSE_FILENAME)
        env_path = os.path.join(cwd, ENV_FILENAME)
        backup_dir = os.path.join(cwd, BACKUP_DIRNAME)

        lock_fd = _acquire_dir_lock(cwd, exclusive=(mode != "check"))

        if mode == "rollback":
            return _run_rollback(meta, cwd, compose_path, env_path, backup_dir)
        return _run_check_or_upgrade(
            meta, bundle_fh, offset, mode == "check", cwd, compose_path, env_path, backup_dir
        )
    except (UpdateError, CommandError) as exc:
        _err(str(exc))
        return EXIT_ERROR
    except Exception:
        _err("Unexpected internal error during update operation.")
        return EXIT_ERROR
    finally:
        _HEALTH_CONTEXT.clear()
        if bundle_fh is not None:
            try:
                bundle_fh.close()
            except Exception:
                pass
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                os.close(lock_fd)
            except Exception:
                pass
