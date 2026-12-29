import contextlib
import copy
import gzip
import hashlib
import importlib
import io
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from unittest import mock

UPDATE_DIR = os.path.dirname(os.path.abspath(__file__))
if UPDATE_DIR not in sys.path:
    sys.path.insert(0, UPDATE_DIR)

OLD_VERSION = "0.3.0"
NEW_VERSION = "0.3.1"
OLD_IMAGE_REF = "yufeiyohi/diagspan-central:0.3.0"
NEW_IMAGE_REF = "yufeiyohi/diagspan-central:0.3.1"
OLD_IMAGE_ID = "sha256:" + ("1" * 64)
NEW_IMAGE_ID = "sha256:" + ("2" * 64)
CONFLICT_IMAGE_ID = "sha256:" + ("9" * 64)
OLD_REVISION = "a" * 40
NEW_REVISION = "b" * 40
CONFLICT_REVISION = "c" * 40
OLD_LAYERS = ["sha256:" + ("3" * 64), "sha256:" + ("5" * 64)]
NEW_LAYERS = ["sha256:" + ("3" * 64), "sha256:" + ("4" * 64)]
SOURCE_URL = "https://github.com/yufeiyohi/diagspan"

COMPOSE_030 = (
    r"""# External MySQL deployment option (pull-only image; no bundled MySQL container).
# Usage: docker compose pull && docker compose up -d --no-build
services:
  central:
    image: yufeiyohi/diagspan-central:0.3.0
    restart: unless-stopped
    ports:
      # Bind HTTP to loopback ONLY; terminate HTTPS at your reverse proxy.
      - "127.0.0.1:${CENTRAL_HTTP_PORT:-8080}:8080"
    environment:
      LDAPTLS_REQCERT: "demand"
      LDAPTLS_CACERT: ${CENTRAL_LDAP_TRUSTED_CA_PATH:-/etc/ssl/certs/ca-certificates.crt}
      Central__Storage__ConnectionString: ${CENTRAL_MYSQL_CONNECTION_STRING:?Set CENTRAL_MYSQL_CONNECTION_STRING in .env}
      Central__Storage__InitializeSchemaOnStartup: ${CENTRAL_INIT_SCHEMA:-true}
      Central__LocalAdmin__Username: ${CENTRAL_LOCAL_ADMIN_USERNAME:-}
      Central__LocalAdmin__PasswordHash: ${CENTRAL_LOCAL_ADMIN_PASSWORD_HASH:-}
      Central__DeviceServer__Enabled: ${CENTRAL_DEVICE_SERVER_ENABLED:-false}
      Central__DeviceServer__Port: "8443"
      Central__DeviceServer__CertificatePath: ${CENTRAL_DEVICE_CERT_PATH:-}
      Central__DeviceServer__CertificateKeyPath: ${CENTRAL_DEVICE_KEY_PATH:-}
    volumes:
      - central_dp_keys:/var/lib/diagspan-central/keys
    networks:
      - central_egress
    healthcheck:
      test: ["CMD", "bash", "-ec", 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3 && head -n 1 <&3 | grep -q "^HTTP/1\.[01] 200 "']
      interval: 15s
      timeout: 5s
      retries: 5
      start_period: 15s

networks:
  central_egress:
    driver: bridge

volumes:
  central_dp_keys:
"""
).encode("utf-8")

COMPOSE_031 = COMPOSE_030.replace(
    b"    image: yufeiyohi/diagspan-central:0.3.0\n",
    b"    image: yufeiyohi/diagspan-central:0.3.1\n",
    1,
)

MYSQL_SECRET = "SUPER_SECRET_MYSQL_PASS_991"
ADMIN_HASH_SECRET = "$2a$12$SECRET_ADMIN_HASH_XYZ_882"
LDAP_SECRET = "SECRET_LDAP_BIND_PW_773"
CERT_SECRET = "SECRET_CERT_PW_664"
ALL_SECRETS = (MYSQL_SECRET, ADMIN_HASH_SECRET, LDAP_SECRET, CERT_SECRET)

ENV_CANARY_NAME = ".env_executed_canary"
ENV_BYTES = (
    "# Stale operator .env that must never be overwritten or executed\n"
    "COMPOSE_FILE=compose.yaml:compose.mtls.override.yml:compose.edge.yml\n"
    "CENTRAL_HTTP_PORT=18080\n"
    "LEGACY_STALE_FLAG=keep-me-unchanged\n"
    "CENTRAL_MYSQL_CONNECTION_STRING='Server=db.example.test;Port=3306;Database=diagspan_central;"
    "User ID=diagspan_app;Password=" + MYSQL_SECRET + ";SslMode=VerifyFull;'\n"
    "CENTRAL_LOCAL_ADMIN_USERNAME=admin\n"
    "CENTRAL_LOCAL_ADMIN_PASSWORD_HASH='" + ADMIN_HASH_SECRET + "$(touch " + ENV_CANARY_NAME + ")'\n"
    "CENTRAL_LDAP_BIND_PASSWORD='" + LDAP_SECRET + "`touch " + ENV_CANARY_NAME + "`'\n"
    "CENTRAL_DEVICE_CERT_PASSWORD='" + CERT_SECRET + "'\n"
).encode("utf-8")

DEVICE_CERT_BYTES = b"-----BEGIN CERTIFICATE-----\nFAKE-DEVICE-CERT\n-----END CERTIFICATE-----\n"
DEVICE_KEY_BYTES = b"diagspan-sentinel-device-file-content\n"
WEB_CERT_BYTES = b"-----BEGIN CERTIFICATE-----\nFAKE-WEB-CERT\n-----END CERTIFICATE-----\n"
WEB_KEY_BYTES = b"diagspan-sentinel-web-file-content\n"
NGINX_CONF_BYTES = b"events {}\nhttp { server { listen 127.0.0.1:443; } }\n"


def _make_image_inspect(
    image_ref,
    image_id,
    version,
    revision,
    layers,
    os_name="linux",
    arch="amd64",
    user="app",
    source=SOURCE_URL,
):
    return {
        "Id": image_id,
        "RepoTags": [image_ref],
        "Os": os_name,
        "Architecture": arch,
        "Config": {
            "User": user,
            "Image": image_ref,
            "Labels": {
                "org.opencontainers.image.version": version,
                "org.opencontainers.image.revision": revision,
                "org.opencontainers.image.source": source,
            },
        },
        "RootFS": {
            "Type": "layers",
            "Layers": list(layers),
        },
    }


def _config_hash_for_image(image_ref):
    return hashlib.sha256(image_ref.encode("utf-8")).hexdigest()


def _make_container_inspect(
    container_id,
    image_ref,
    image_id,
    working_dir,
    config_files,
    project_name,
    service="central",
    status="running",
    health_status="healthy",
    host_port="18080",
    config_hash=None,
):
    if config_hash is None:
        config_hash = _config_hash_for_image(image_ref)
    return {
        "Id": container_id,
        "Name": "/{}-{}-1".format(project_name, service),
        "Image": image_id,
        "Config": {
            "Image": image_ref,
            "Labels": {
                "com.docker.compose.project": project_name,
                "com.docker.compose.project.working_dir": working_dir,
                "com.docker.compose.project.config_files": config_files,
                "com.docker.compose.service": service,
                "com.docker.compose.config-hash": config_hash,
            },
        },
        "State": {
            "Status": status,
            "Running": status == "running",
            "Health": {
                "Status": health_status,
            },
        },
        "NetworkSettings": {
            "Ports": {
                "8080/tcp": [
                    {
                        "HostIp": "127.0.0.1",
                        "HostPort": str(host_port),
                    }
                ]
            }
        },
        "Mounts": [
            {
                "Type": "volume",
                "Name": "{}_central_dp_keys".format(project_name),
                "Source": "/var/lib/docker/volumes/{}_central_dp_keys/_data".format(project_name),
                "Destination": "/var/lib/diagspan-central/keys",
                "RW": True,
            }
        ],
    }


def _extract_subcommand(args):
    flags_with_value = {"-f", "--file", "-p", "--project-name", "--env-file", "--project-directory"}
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in flags_with_value:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok
    return ""


class FakeDockerEnv:
    def __init__(self, deploy_dir):
        self.deploy_dir = deploy_dir
        self.project_name = os.path.basename(deploy_dir)
        self.compose_path = os.path.join(deploy_dir, "compose.yaml")
        self.host_port = "18080"
        self.container_seq = 1

        self.images = {}
        self.register_image(
            _make_image_inspect(
                OLD_IMAGE_REF, OLD_IMAGE_ID, OLD_VERSION, OLD_REVISION, OLD_LAYERS
            )
        )
        self.target_image_on_load = _make_image_inspect(
            NEW_IMAGE_REF, NEW_IMAGE_ID, NEW_VERSION, NEW_REVISION, NEW_LAYERS
        )
        self.container = _make_container_inspect(
            container_id="c" * 64,
            image_ref=OLD_IMAGE_REF,
            image_id=OLD_IMAGE_ID,
            working_dir=deploy_dir,
            config_files=self.compose_path,
            project_name=self.project_name,
            host_port=self.host_port,
        )

        self.fail_up_for_images = set()
        self.fail_health_for_images = set()
        self.extra_config_services = {}

        self.inspect_calls = []
        self.compose_calls = []
        self.docker_calls = []
        self.loaded_payloads = []
        self.health_checks = []

    def register_image(self, image_obj):
        self.images[image_obj["Id"]] = copy.deepcopy(image_obj)
        for tag in image_obj.get("RepoTags") or []:
            self.images[tag] = copy.deepcopy(image_obj)

    def _current_compose_image(self):
        with open(self.compose_path, "r", encoding="utf-8") as fh:
            text = fh.read()
        match = re.search(r"^\s+image:\s*(\S+)\s*$", text, re.M)
        if not match:
            raise RuntimeError("compose.yaml missing image line")
        return match.group(1)

    def _compose_config_dict(self):
        image_ref = self._current_compose_image()
        services = {
            "central": {
                "image": image_ref,
                "restart": "unless-stopped",
                "environment": {
                    "LDAPTLS_REQCERT": "demand",
                    "LDAPTLS_CACERT": "/etc/ssl/certs/ca-certificates.crt",
                    "Central__Storage__ConnectionString": (
                        "Server=db.example.test;Port=3306;Database=diagspan_central;"
                        "User ID=diagspan_app;Password=" + MYSQL_SECRET + ";SslMode=VerifyFull;"
                    ),
                    "Central__Storage__InitializeSchemaOnStartup": "true",
                    "Central__LocalAdmin__Username": "admin",
                    "Central__LocalAdmin__PasswordHash": ADMIN_HASH_SECRET,
                    "Central__DeviceServer__Enabled": "false",
                    "Central__DeviceServer__Port": "8443",
                },
                "ports": [
                    {
                        "mode": "ingress",
                        "host_ip": "127.0.0.1",
                        "target": 8080,
                        "published": self.host_port,
                        "protocol": "tcp",
                    }
                ],
                "volumes": [
                    {
                        "type": "volume",
                        "source": "central_dp_keys",
                        "target": "/var/lib/diagspan-central/keys",
                    }
                ],
                "networks": {"central_egress": None},
            }
        }
        services.update(copy.deepcopy(self.extra_config_services))
        return {
            "name": self.project_name,
            "services": services,
            "networks": {
                "central_egress": {
                    "name": "{}_central_egress".format(self.project_name),
                    "driver": "bridge",
                }
            },
            "volumes": {
                "central_dp_keys": {
                    "name": "{}_central_dp_keys".format(self.project_name),
                }
            },
        }

    def dock_inspect(self, kind, ref):
        self.inspect_calls.append((kind, ref))
        if kind == "image":
            obj = self.images.get(ref)
            return copy.deepcopy(obj) if obj is not None else None
        if kind == "container":
            if self.container is None:
                return None
            cid = self.container["Id"]
            cname = self.container["Name"]
            if ref in (cid, cid[:12], cname, cname.lstrip("/")):
                return copy.deepcopy(self.container)
            return None
        return None

    def compose(self, *args):
        args = tuple(str(a) for a in args)
        self.compose_calls.append(args)
        sub = _extract_subcommand(args)

        if sub == "config":
            if "--hash" in args:
                return "central {}".format(_config_hash_for_image(self._current_compose_image()))
            if "--services" in args:
                return "\n".join(self._compose_config_dict()["services"].keys())
            if "--quiet" in args or "-q" in args:
                return ""
            return json.dumps(self._compose_config_dict())

        if sub == "ps":
            if self.container is None:
                return ""
            if "--format" in args and "json" in args:
                return json.dumps(
                    [
                        {
                            "ID": self.container["Id"],
                            "Service": self.container["Config"]["Labels"].get(
                                "com.docker.compose.service", "central"
                            ),
                            "State": self.container["State"]["Status"],
                        }
                    ]
                )
            return self.container["Id"]

        if sub == "port":
            return "127.0.0.1:{}".format(self.host_port)

        if sub == "up":
            image_ref = self._current_compose_image()
            if image_ref in self.fail_up_for_images:
                raise RuntimeError("simulated compose up failure for {}".format(image_ref))
            img = self.images.get(image_ref)
            if img is None:
                raise RuntimeError("image not found locally: {}".format(image_ref))
            self.container_seq += 1
            new_cid = "{:064x}".format(self.container_seq)
            self.container = _make_container_inspect(
                container_id=new_cid,
                image_ref=image_ref,
                image_id=img["Id"],
                working_dir=self.deploy_dir,
                config_files=self.compose_path,
                project_name=self.project_name,
                host_port=self.host_port,
            )
            return ""

        return ""

    def docker(self, *args, **kwargs):
        args = tuple(str(a) for a in args)
        stdin_obj = kwargs.get("stdin")
        stdin_bytes = None
        if stdin_obj is not None:
            if hasattr(stdin_obj, "read"):
                stdin_bytes = stdin_obj.read()
            else:
                stdin_bytes = bytes(stdin_obj)
        self.docker_calls.append((args, stdin_bytes is not None))

        if "load" in args:
            self.loaded_payloads.append(stdin_bytes)
            self.register_image(self.target_image_on_load)
            return "Loaded image: {}".format(NEW_IMAGE_REF)

        if "info" in args:
            if "--format" in args and "json" not in " ".join(args).lower():
                return "linux/amd64"
            return json.dumps({"OSType": "linux", "Architecture": "x86_64"})

        if "ps" in args:
            return self.container["Id"] if self.container else ""

        return ""

    def check_health(self, image_id):
        self.health_checks.append(image_id)
        if image_id in self.fail_health_for_images:
            raise RuntimeError("simulated health check timeout for {}".format(image_id))


class RuntimeUpdateTests(unittest.TestCase):
    def setUp(self):
        self.runtime = importlib.import_module("runtime")

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = os.path.realpath(self._tmp.name)

        self.deploy_dir = os.path.join(root, "diagspan-central")
        self.bundle_dir = os.path.join(root, "bundles")
        os.makedirs(os.path.join(self.deploy_dir, "certs", "device"))
        os.makedirs(os.path.join(self.deploy_dir, "certs", "web"))
        os.makedirs(os.path.join(self.deploy_dir, "edge"))
        os.makedirs(self.bundle_dir)

        self.compose_path = os.path.join(self.deploy_dir, "compose.yaml")
        self.env_path = os.path.join(self.deploy_dir, ".env")
        self.preserved_files = {
            self.env_path: ENV_BYTES,
            os.path.join(self.deploy_dir, "certs", "device", "server.pem"): DEVICE_CERT_BYTES,
            os.path.join(self.deploy_dir, "certs", "device", "server.key"): DEVICE_KEY_BYTES,
            os.path.join(self.deploy_dir, "certs", "web", "fullchain.pem"): WEB_CERT_BYTES,
            os.path.join(self.deploy_dir, "certs", "web", "privkey.pem"): WEB_KEY_BYTES,
            os.path.join(self.deploy_dir, "edge", "nginx.conf"): NGINX_CONF_BYTES,
        }
        self._write_bytes(self.compose_path, COMPOSE_030)
        for path, content in self.preserved_files.items():
            self._write_bytes(path, content)
        os.chmod(self.env_path, 0o600)
        os.chmod(os.path.join(self.deploy_dir, "certs", "device", "server.key"), 0o600)

        header = b"#!/usr/bin/env bash\n# DiagSpan self-extracting update stub\nexit 0\n__PAYLOAD__\n"
        self.payload = gzip.compress(b"stand-in-diagspan-central-0.3.1-docker-save-tar", mtime=0)
        self.offset = len(header)
        self.bundle_path = os.path.join(self.bundle_dir, "diagspan-update-0.3.1.run")
        self._write_bytes(self.bundle_path, header + self.payload)

        self.meta = {
            "from": OLD_VERSION,
            "to": NEW_VERSION,
            "compatible": True,
            "sha256": hashlib.sha256(self.payload).hexdigest(),
            "size": len(self.payload),
            "revision": NEW_REVISION,
            "layers": list(NEW_LAYERS),
        }

        self.env = FakeDockerEnv(self.deploy_dir)

        orig_cwd = os.getcwd()
        os.chdir(self.deploy_dir)
        self.addCleanup(os.chdir, orig_cwd)

    @staticmethod
    def _write_bytes(path, data):
        with open(path, "wb") as fh:
            fh.write(data)

    @staticmethod
    def _read_bytes(path):
        with open(path, "rb") as fh:
            return fh.read()

    def _run_main(self, args=None, meta=None, bundle_path=None, offset=None):
        args = [] if args is None else list(args)
        meta = copy.deepcopy(self.meta) if meta is None else meta
        bundle_path = self.bundle_path if bundle_path is None else bundle_path
        offset = self.offset if offset is None else offset

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        exc = None
        code = 0

        with contextlib.ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(self.runtime, "dock_inspect", side_effect=self.env.dock_inspect)
            )
            stack.enter_context(
                mock.patch.object(self.runtime, "compose", side_effect=self.env.compose)
            )
            stack.enter_context(
                mock.patch.object(self.runtime, "docker", side_effect=self.env.docker)
            )
            stack.enter_context(
                mock.patch.object(self.runtime, "check_health", side_effect=self.env.check_health)
            )
            stack.enter_context(contextlib.redirect_stdout(out_buf))
            stack.enter_context(contextlib.redirect_stderr(err_buf))
            try:
                rc = self.runtime.main(meta, bundle_path, offset, args)
                code = 0 if rc is None else rc
            except SystemExit as e:
                if e.code is None:
                    code = 0
                elif isinstance(e.code, int):
                    code = e.code
                else:
                    err_buf.write(str(e.code))
                    code = 1
            except Exception as e:
                exc = e
                err_buf.write(str(e))
                code = 1

        return code, out_buf.getvalue(), err_buf.getvalue(), exc

    def _assert_preserved_and_no_secrets(self, stdout, stderr):
        self.assertFalse(
            os.path.exists(os.path.join(self.deploy_dir, ENV_CANARY_NAME)),
            ".env must never be executed by a shell",
        )
        for path, expected in self.preserved_files.items():
            self.assertEqual(
                self._read_bytes(path),
                expected,
                "Preserved file was modified: {}".format(path),
            )
        self.assertEqual(stat.S_IMODE(os.stat(self.env_path).st_mode), 0o600)

        combined = stdout + "\n" + stderr
        for secret in ALL_SECRETS:
            self.assertNotIn(secret, combined, "Secret leaked in command output")

        backup_dir = os.path.join(self.deploy_dir, ".diagspan-updates")
        if os.path.isdir(backup_dir):
            self.assertEqual(
                stat.S_IMODE(os.stat(backup_dir).st_mode) & 0o077,
                0,
                ".diagspan-updates must be private (no group/other permissions)",
            )
            for walk_root, _, filenames in os.walk(backup_dir):
                for name in filenames:
                    content = self._read_bytes(os.path.join(walk_root, name))
                    for secret in ALL_SECRETS:
                        self.assertNotIn(
                            secret.encode("utf-8"),
                            content,
                            "Secret leaked into backup file {}".format(name),
                        )

    def _assert_no_destructive_commands(self):
        for args in self.env.compose_calls:
            sub = _extract_subcommand(args)
            self.assertNotIn(sub, ("down", "rm"), "Destructive compose command invoked: {}".format(args))
        for args, _ in self.env.docker_calls:
            self.assertNotIn("prune", args, "Destructive docker prune invoked: {}".format(args))
            self.assertNotIn("volume", args, "Destructive docker volume command invoked: {}".format(args))

    def _up_calls(self):
        return [args for args in self.env.compose_calls if _extract_subcommand(args) == "up"]

    def test_upgrade_success_preserves_files_and_exact_compose_bytes(self):
        code, stdout, stderr, exc = self._run_main([])
        self.assertEqual(code, 0, "Expected success, got code={} exc={} stderr={}".format(code, exc, stderr))
        self.assertIsNone(exc)

        self.assertEqual(len(self.env.loaded_payloads), 1)
        self.assertEqual(self.env.loaded_payloads[0], self.payload)
        self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_031)

        ups = self._up_calls()
        self.assertEqual(len(ups), 1)
        up_args = ups[0]
        self.assertIn("-d", up_args)
        self.assertIn("--no-build", up_args)
        self.assertIn("--no-deps", up_args)
        self.assertIn("central", up_args)
        self.assertTrue(
            ("--pull" in up_args and "never" in up_args) or ("--pull=never" in up_args),
            "compose up must enforce --pull never: {}".format(up_args),
        )

        self.assertEqual(self.env.health_checks, [NEW_IMAGE_ID])
        self.assertEqual(self.env.container["Image"], NEW_IMAGE_ID)
        self.assertTrue(os.path.isdir(os.path.join(self.deploy_dir, ".diagspan-updates")))
        self._assert_no_destructive_commands()
        self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_check_mode_is_read_only_no_write_load_or_up(self):
        before_entries = sorted(os.listdir(self.deploy_dir))
        code, stdout, stderr, exc = self._run_main(["--check"])
        self.assertEqual(code, 0, "Expected --check success, got code={} exc={} stderr={}".format(code, exc, stderr))
        self.assertIsNone(exc)

        self.assertEqual(self.env.loaded_payloads, [])
        self.assertEqual(self._up_calls(), [])
        self.assertEqual(self.env.health_checks, [])
        self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
        self.assertEqual(sorted(os.listdir(self.deploy_dir)), before_entries)
        self.assertFalse(os.path.exists(os.path.join(self.deploy_dir, ".diagspan-updates")))
        self._assert_no_destructive_commands()
        self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_help_is_read_only(self):
        code, stdout, stderr, exc = self._run_main(["--help"])
        self.assertEqual(code, 0, "Expected --help success, got code={} exc={} stderr={}".format(code, exc, stderr))
        self.assertIsNone(exc)
        self.assertTrue((stdout + stderr).strip())
        self.assertEqual(self.env.loaded_payloads, [])
        self.assertEqual(self._up_calls(), [])
        self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
        self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_payload_verification_and_compatibility_fail_closed_before_docker(self):
        cases = [
            ("bad_sha256", {"sha256": "0" * 64}),
            ("bad_size", {"size": len(self.payload) + 1}),
            ("incompatible", {"compatible": False}),
            ("non_forward_same_version", {"from": "0.3.0", "to": "0.3.0"}),
            ("downgrade", {"from": "0.3.1", "to": "0.3.0"}),
        ]
        for label, overrides in cases:
            with self.subTest(case=label):
                self.env = FakeDockerEnv(self.deploy_dir)
                bad_meta = copy.deepcopy(self.meta)
                bad_meta.update(overrides)
                code, stdout, stderr, _ = self._run_main([], meta=bad_meta)
                self.assertNotEqual(code, 0, "Case {} must fail closed".format(label))
                self.assertEqual(self.env.loaded_payloads, [])
                self.assertEqual(self._up_calls(), [])
                self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
                self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_foreign_image_or_wrong_source_version_fails_closed(self):
        cases = [
            ("foreign_repo", "otherorg/diagspan-central:0.3.0", "0.3.0"),
            ("wrong_source_version", "yufeiyohi/diagspan-central:0.3.2", "0.3.2"),
        ]
        for label, bad_ref, bad_ver in cases:
            with self.subTest(case=label):
                bad_compose = COMPOSE_030.replace(
                    OLD_IMAGE_REF.encode("utf-8"),
                    bad_ref.encode("utf-8"),
                    1,
                )
                self._write_bytes(self.compose_path, bad_compose)
                self.env = FakeDockerEnv(self.deploy_dir)
                self.env.register_image(
                    _make_image_inspect(bad_ref, OLD_IMAGE_ID, bad_ver, OLD_REVISION, OLD_LAYERS)
                )
                self.env.container["Config"]["Image"] = bad_ref

                code, stdout, stderr, _ = self._run_main([])
                self.assertNotEqual(code, 0, "Case {} must fail closed".format(label))
                self.assertEqual(self.env.loaded_payloads, [])
                self.assertEqual(self._up_calls(), [])
                self.assertEqual(self._read_bytes(self.compose_path), bad_compose)
                self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_foreign_project_labels_fail_closed(self):
        label_cases = [
            ("wrong_working_dir", "com.docker.compose.project.working_dir", "/opt/foreign-hub"),
            ("wrong_config_files", "com.docker.compose.project.config_files", "/opt/foreign-hub/compose.yaml"),
            ("wrong_service", "com.docker.compose.service", "other"),
        ]
        for case_name, label_key, label_val in label_cases:
            with self.subTest(case=case_name):
                self.env = FakeDockerEnv(self.deploy_dir)
                self.env.container["Config"]["Labels"][label_key] = label_val

                code, stdout, stderr, _ = self._run_main([])
                self.assertNotEqual(code, 0, "Case {} must fail closed".format(case_name))
                self.assertEqual(self.env.loaded_payloads, [])
                self.assertEqual(self._up_calls(), [])
                self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
                self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_target_tag_conflict_fails_closed(self):
        self.env.register_image(
            _make_image_inspect(
                NEW_IMAGE_REF,
                CONFLICT_IMAGE_ID,
                NEW_VERSION,
                CONFLICT_REVISION,
                ["sha256:" + ("8" * 64)],
            )
        )
        code, stdout, stderr, _ = self._run_main([])
        self.assertNotEqual(code, 0, "Conflicting local target tag must fail closed")
        self.assertEqual(self.env.loaded_payloads, [])
        self.assertEqual(self._up_calls(), [])
        self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
        self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_rollback_on_failed_new_health_check(self):
        self.env.fail_health_for_images.add(NEW_IMAGE_ID)

        code, stdout, stderr, _ = self._run_main([])
        self.assertNotEqual(code, 0, "Failed new health check must exit non-zero after rollback")
        self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
        self.assertEqual(self.env.container["Image"], OLD_IMAGE_ID)
        self.assertGreaterEqual(len(self._up_calls()), 2)
        self.assertEqual(self.env.health_checks, [NEW_IMAGE_ID, OLD_IMAGE_ID])
        self._assert_no_destructive_commands()
        self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_rollback_on_failed_compose_up(self):
        self.env.fail_up_for_images.add(NEW_IMAGE_REF)

        code, stdout, stderr, _ = self._run_main([])
        self.assertNotEqual(code, 0, "Failed compose up must exit non-zero after rollback")
        self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
        self.assertEqual(self.env.container["Image"], OLD_IMAGE_ID)
        self.assertGreaterEqual(len(self._up_calls()), 2)
        self.assertIn(OLD_IMAGE_ID, self.env.health_checks)
        self.assertNotIn(NEW_IMAGE_ID, self.env.health_checks)
        self._assert_no_destructive_commands()
        self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_explicit_rollback_restores_previous_version(self):
        code, stdout, stderr, exc = self._run_main([])
        self.assertEqual(code, 0, "Initial upgrade failed: code={} exc={} stderr={}".format(code, exc, stderr))
        self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_031)
        self.assertEqual(self.env.container["Image"], NEW_IMAGE_ID)

        loads_before_rollback = len(self.env.loaded_payloads)
        self.env.health_checks.clear()

        code, rb_stdout, rb_stderr, rb_exc = self._run_main(["--rollback"])
        self.assertEqual(
            code,
            0,
            "Explicit --rollback failed: code={} exc={} stderr={}".format(code, rb_exc, rb_stderr),
        )
        self.assertIsNone(rb_exc)
        self.assertEqual(len(self.env.loaded_payloads), loads_before_rollback)
        self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
        self.assertEqual(self.env.container["Image"], OLD_IMAGE_ID)
        self.assertEqual(self.env.health_checks, [OLD_IMAGE_ID])
        self._assert_no_destructive_commands()
        self._assert_preserved_and_no_secrets(stdout + rb_stdout, stderr + rb_stderr)

    def test_interrupted_upgrade_stale_state_fails_upgrade_and_recovers_via_rollback(self):
        # Interrupt upgrade: new health check fails AND automatic rollback up also fails.
        self.env.fail_health_for_images.add(NEW_IMAGE_ID)
        self.env.fail_up_for_images.add(OLD_IMAGE_REF)

        code, stdout1, stderr1, _ = self._run_main([])
        self.assertNotEqual(code, 0)
        self._assert_preserved_and_no_secrets(stdout1, stderr1)

        # Clear transient daemon errors; stale/interrupted state must still block a fresh upgrade.
        self.env.fail_health_for_images.clear()
        self.env.fail_up_for_images.clear()
        loads_before_retry = len(self.env.loaded_payloads)

        code, stdout2, stderr2, _ = self._run_main([])
        self.assertNotEqual(code, 0, "Stale/interrupted update state must fail closed on re-upgrade")
        self.assertEqual(len(self.env.loaded_payloads), loads_before_retry)
        self._assert_preserved_and_no_secrets(stdout2, stderr2)

        # Explicit --rollback must recover cleanly from the interrupted upgrade.
        self.env.health_checks.clear()
        code, stdout3, stderr3, exc3 = self._run_main(["--rollback"])
        self.assertEqual(
            code,
            0,
            "--rollback after interruption failed: code={} exc={} stderr={}".format(code, exc3, stderr3),
        )
        self.assertIsNone(exc3)
        self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
        self.assertEqual(self.env.container["Image"], OLD_IMAGE_ID)
        self.assertEqual(self.env.health_checks, [OLD_IMAGE_ID])
        self._assert_no_destructive_commands()
        self._assert_preserved_and_no_secrets(stdout3, stderr3)

    def test_stale_env_never_overwritten_unexecuted_and_certs_preserved_across_lifecycle(self):
        for args, expected_compose in (
            (["--check"], COMPOSE_030),
            ([], COMPOSE_031),
            (["--rollback"], COMPOSE_030),
        ):
            code, stdout, stderr, exc = self._run_main(args)
            self.assertEqual(
                code,
                0,
                "Step {} failed: code={} exc={} stderr={}".format(args, code, exc, stderr),
            )
            self.assertIsNone(exc)
            self.assertEqual(self._read_bytes(self.compose_path), expected_compose)
            self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_drifted_config_hash_fails_closed(self):
        cases = [
            ("drifted_hash", "0" * 64),
            ("missing_hash", None),
        ]
        for case_name, bad_hash in cases:
            with self.subTest(case=case_name):
                self.env = FakeDockerEnv(self.deploy_dir)
                labels = self.env.container["Config"]["Labels"]
                if bad_hash is None:
                    labels.pop("com.docker.compose.config-hash", None)
                else:
                    labels["com.docker.compose.config-hash"] = bad_hash

                code, stdout, stderr, _ = self._run_main([])
                self.assertNotEqual(code, 0, "Case {} must fail closed".format(case_name))
                self.assertEqual(self.env.loaded_payloads, [])
                self.assertEqual(self._up_calls(), [])
                self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
                self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_missing_or_wrong_dp_keys_mount_fails_closed(self):
        cases = [
            ("missing_mounts", lambda c: c.pop("Mounts", None)),
            ("empty_mounts", lambda c: c.__setitem__("Mounts", [])),
            ("wrong_volume_name", lambda c: c["Mounts"][0].__setitem__("Name", "other_central_dp_keys")),
            (
                "wrong_destination",
                lambda c: c["Mounts"][0].__setitem__("Destination", "/var/lib/diagspan-central/keys/"),
            ),
            ("readonly_mount", lambda c: c["Mounts"][0].__setitem__("RW", False)),
            ("bind_mount_type", lambda c: c["Mounts"][0].__setitem__("Type", "bind")),
        ]
        for case_name, mutate in cases:
            with self.subTest(case=case_name):
                self.env = FakeDockerEnv(self.deploy_dir)
                mutate(self.env.container)

                code, stdout, stderr, _ = self._run_main([])
                self.assertNotEqual(code, 0, "Case {} must fail closed".format(case_name))
                self.assertEqual(self.env.loaded_payloads, [])
                self.assertEqual(self._up_calls(), [])
                self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
                self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_wrong_old_image_oci_labels_fail_closed(self):
        cases = [
            (
                "wrong_source",
                lambda lbls: lbls.__setitem__(
                    "org.opencontainers.image.source", "https://github.com/other/diagspan"
                ),
            ),
            ("missing_source", lambda lbls: lbls.pop("org.opencontainers.image.source", None)),
            ("missing_version", lambda lbls: lbls.pop("org.opencontainers.image.version", None)),
            (
                "invalid_revision",
                lambda lbls: lbls.__setitem__("org.opencontainers.image.revision", "not-a-40-hex-sha"),
            ),
        ]
        for case_name, mutate in cases:
            with self.subTest(case=case_name):
                self.env = FakeDockerEnv(self.deploy_dir)
                bad_old = _make_image_inspect(
                    OLD_IMAGE_REF, OLD_IMAGE_ID, OLD_VERSION, OLD_REVISION, OLD_LAYERS
                )
                mutate(bad_old["Config"]["Labels"])
                self.env.register_image(bad_old)

                code, stdout, stderr, _ = self._run_main([])
                self.assertNotEqual(code, 0, "Case {} must fail closed".format(case_name))
                self.assertEqual(self.env.loaded_payloads, [])
                self.assertEqual(self._up_calls(), [])
                self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
                self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_external_compose_edit_after_load_not_clobbered(self):
        edited_compose = COMPOSE_030 + b"# external operator edit after docker load\n"
        orig_docker = self.env.docker

        def docker_with_edit(*args, **kwargs):
            result = orig_docker(*args, **kwargs)
            if "load" in args:
                self._write_bytes(self.compose_path, edited_compose)
            return result

        self.env.docker = docker_with_edit

        code, stdout, stderr, _ = self._run_main([])
        self.assertNotEqual(code, 0, "External edit after docker load must abort before switch")
        self.assertEqual(len(self.env.loaded_payloads), 1)
        self.assertEqual(self._up_calls(), [])
        self.assertEqual(self._read_bytes(self.compose_path), edited_compose)
        self.assertEqual(self.env.container["Image"], OLD_IMAGE_ID)
        self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_external_compose_edit_during_health_failure_not_clobbered_in_auto_rollback(self):
        edited_compose = COMPOSE_031 + b"# external operator edit during health check\n"

        def health_with_edit(image_id):
            self.env.health_checks.append(image_id)
            if image_id == NEW_IMAGE_ID:
                self._write_bytes(self.compose_path, edited_compose)
                raise self.runtime.UpdateError("simulated health failure")

        self.env.check_health = health_with_edit

        code, stdout, stderr, _ = self._run_main([])
        self.assertEqual(code, self.runtime.EXIT_RECOVERY_FAILED)
        self.assertIn("RECOVERY FAILED", stderr)
        self.assertEqual(self._read_bytes(self.compose_path), edited_compose)
        self.assertEqual(len(self._up_calls()), 1)
        self.assertEqual(self.env.health_checks, [NEW_IMAGE_ID])
        self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_misconfigured_stack_and_unsafe_journal_dir_fail_closed(self):
        config_cases = [
            (
                "empty_connection_string",
                lambda cfg: cfg["services"]["central"]["environment"].__setitem__(
                    "Central__Storage__ConnectionString", "   "
                ),
            ),
            (
                "missing_rendered_dp_keys_volume",
                lambda cfg: cfg["services"]["central"].__setitem__("volumes", []),
            ),
            (
                "wrong_top_level_volume_name",
                lambda cfg: cfg["volumes"]["central_dp_keys"].__setitem__("name", "wrong_vol"),
            ),
        ]
        for case_name, mutate_cfg in config_cases:
            with self.subTest(case=case_name):
                self.env = FakeDockerEnv(self.deploy_dir)
                orig_compose = self.env.compose

                def compose_mutated(*args):
                    out = orig_compose(*args)
                    if _extract_subcommand(args) == "config" and "--format" in args:
                        cfg = json.loads(out)
                        mutate_cfg(cfg)
                        return json.dumps(cfg)
                    return out

                self.env.compose = compose_mutated
                code, stdout, stderr, _ = self._run_main([])
                self.assertNotEqual(code, 0, "Case {} must fail closed".format(case_name))
                self.assertEqual(self.env.loaded_payloads, [])
                self.assertEqual(self._up_calls(), [])
                self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_030)
                self._assert_preserved_and_no_secrets(stdout, stderr)

        backup_dir = os.path.join(self.deploy_dir, ".diagspan-updates")

        with self.subTest(case="non_private_journal_dir"):
            self.env = FakeDockerEnv(self.deploy_dir)
            os.mkdir(backup_dir, 0o755)
            os.chmod(backup_dir, 0o755)
            code, stdout, stderr, _ = self._run_main([])
            self.assertNotEqual(code, 0)
            self.assertEqual(stat.S_IMODE(os.stat(backup_dir).st_mode), 0o755)
            self.assertEqual(self.env.loaded_payloads, [])
            self.assertEqual(self._up_calls(), [])
            os.rmdir(backup_dir)
            self._assert_preserved_and_no_secrets(stdout, stderr)

        with self.subTest(case="wrong_owner_journal_dir"):
            self.env = FakeDockerEnv(self.deploy_dir)
            os.mkdir(backup_dir, 0o700)
            os.chmod(backup_dir, 0o700)
            real_lstat = os.lstat

            def fake_lstat(path):
                st = real_lstat(path)
                if path == backup_dir:
                    return os.stat_result(
                        (
                            st.st_mode,
                            st.st_ino,
                            st.st_dev,
                            st.st_nlink,
                            os.geteuid() + 1,
                            st.st_gid,
                            st.st_size,
                            st.st_atime,
                            st.st_mtime,
                            st.st_ctime,
                        )
                    )
                return st

            with mock.patch("os.lstat", side_effect=fake_lstat):
                code, stdout, stderr, _ = self._run_main([])
            self.assertNotEqual(code, 0)
            self.assertEqual(self.env.loaded_payloads, [])
            self.assertEqual(self._up_calls(), [])
            os.rmdir(backup_dir)
            self._assert_preserved_and_no_secrets(stdout, stderr)

    def test_check_health_verifies_dp_keys_mount(self):
        with mock.patch.object(self.runtime, "compose", side_effect=self.env.compose), \
            mock.patch.object(self.runtime, "dock_inspect", side_effect=self.env.dock_inspect), \
            mock.patch.object(self.runtime, "_check_http_health", return_value=None), \
            mock.patch.object(self.runtime, "HEALTH_TIMEOUT_SECONDS", 0):
            self.runtime.check_health(OLD_IMAGE_ID)

            self.env.container["Mounts"] = []
            with self.assertRaises(self.runtime.UpdateError) as ctx:
                self.runtime.check_health(OLD_IMAGE_ID)
            self.assertIn("Mounts", str(ctx.exception))

    def test_rollback_rejects_effective_config_override(self):
        code, stdout, stderr, exc = self._run_main([])
        self.assertEqual(code, 0, "Initial upgrade failed: code={} exc={} stderr={}".format(code, exc, stderr))
        ups_before = len(self._up_calls())

        orig_compose = self.env.compose

        def compose_with_override(*args):
            out = orig_compose(*args)
            if _extract_subcommand(args) == "config" and "--format" in args:
                cfg = json.loads(out)
                cfg["services"]["central"]["environment"]["Central__LocalAdmin__Username"] = "override"
                return json.dumps(cfg)
            return out

        self.env.compose = compose_with_override
        code, rb_stdout, rb_stderr, _ = self._run_main(["--rollback"])
        self.assertNotEqual(code, 0, "Shell/effective config override must block rollback")
        self.assertEqual(self._read_bytes(self.compose_path), COMPOSE_031)
        self.assertEqual(len(self._up_calls()), ups_before)
        self._assert_preserved_and_no_secrets(stdout + rb_stdout, stderr + rb_stderr)


if __name__ == "__main__":
    unittest.main()
