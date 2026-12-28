import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import pilot


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _create_release_dir(
    root: Path,
    version: str = "0.3.0-pilot.1",
    central_id: str = "1111111111111111",
    mysql_id: str = "2222222222222222",
    edge_id: str = "3333333333333333",
    tamper_compose_build: bool = False,
    omit_pull_policy: bool = False,
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "edge").mkdir(exist_ok=True)

    central_img = f"diagspan-pilot/central:{central_id}"
    mysql_img = f"diagspan-pilot/mysql:{mysql_id}"
    edge_img = f"diagspan-pilot/edge:{edge_id}"

    pull_line = "" if omit_pull_policy else "    pull_policy: never\n"
    build_block = "    build:\n      context: ../..\n" if tamper_compose_build else ""

    compose_yml = (
        "services:\n"
        "  mysql:\n"
        f"    image: {mysql_img}\n"
        f"{pull_line}"
        "  central:\n"
        f"{build_block}"
        f"    image: {central_img}\n"
        f"{pull_line}"
        "    ports:\n"
        "      - \"127.0.0.1:8080:8080\"\n"
    )
    compose_mtls = (
        "services:\n"
        "  central:\n"
        "    ports:\n"
        "      - \"127.0.0.1:8443:8443\"\n"
    )
    compose_edge = (
        "services:\n"
        "  central:\n"
        "    ports: !reset []\n"
        "  edge:\n"
        f"    image: {edge_img}\n"
        f"{pull_line}"
        "    ports:\n"
        "      - \"${CENTRAL_EDGE_BIND_IP:-127.0.0.1}:${CENTRAL_EDGE_PORT:-443}:443\"\n"
    )
    nginx_conf = (
        "stream {\n"
        "  map \"$ssl_preread_server_name|$ssl_preread_alpn_protocols\" $stream_backend {\n"
        "    default 127.0.0.1:9449;\n"
        "    \"central.example.test|h2\" 127.0.0.1:9443;\n"
        "    \"central.example.test|http/1.1\" 127.0.0.1:9443;\n"
        "    \"central.example.test|h2,http/1.1\" 127.0.0.1:9443;\n"
        "    \"central.example.test|http/1.1,h2\" 127.0.0.1:9443;\n"
        "    \"central.example.test|\" 127.0.0.1:9444;\n"
        "  }\n"
        "}\n"
        "http {\n"
        "  server {\n"
        "    server_name central.example.test;\n"
        "  }\n"
        "}\n"
    )
    release_json = json.dumps(
        {
            "version": version,
            "images": {
                "central": central_img,
                "mysql": mysql_img,
                "edge": edge_img,
            },
        },
        separators=(",", ":"),
    )

    files = {
        "pilot.py": b"# pilot script placeholder\n",
        "README.zh-CN.md": b"# DiagSpan Central Pilot\n",
        ".env.example": b"CENTRAL_EDGE_BIND_IP=127.0.0.1\n",
        "compose.yml": compose_yml.encode("utf-8"),
        "compose.mtls.override.yml": compose_mtls.encode("utf-8"),
        "compose.edge.yml": compose_edge.encode("utf-8"),
        "edge/nginx.conf": nginx_conf.encode("utf-8"),
        "LICENSE": b"MIT\n",
        "images.tar.gz": b"\x1f\x8b\x08\x00fake-gzip-tarball",
        "release.json": release_json.encode("utf-8"),
    }

    sums_lines = []
    for rel, content in sorted(files.items()):
        target = root / rel
        target.write_bytes(content)
        sums_lines.append(f"{_sha256_bytes(content)}  {rel}")
    (root / "SHA256SUMS").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    return root


class FakeRunner:
    def __init__(
        self,
        image_ids: dict[str, str] | None = None,
        preloaded_images: dict[str, str] | None = None,
    ):
        self.calls: list[tuple[list[str], bytes | None, dict[str, str]]] = []
        self.image_ids: dict[str, str] = dict(image_ids or {})
        self.loaded_images: dict[str, str] = dict(preloaded_images or {})
        self.compose_version = "v2.24.4"
        self.docker_context_host = "unix:///var/run/docker.sock"
        self.occupied_containers = ""
        self.occupied_volumes = ""
        self.occupied_networks = ""
        self.fail_on_dump = False
        self.fail_on_up_release: str | None = None
        self.ps_output = "NAME\tSTATUS\ncentral\tUp (healthy)\nedge\tUp (healthy)\nmysql\tUp (healthy)\n"
        self.web_cert_expired = False
        self.web_cert_checkhost_match = True

    def run(
        self,
        argv: list[str],
        *,
        input_bytes: bytes | None = None,
        env: dict[str, str],
        check: bool = True,
    ) -> pilot.CommandResult:
        self.calls.append((list(argv), input_bytes, dict(env)))

        if argv[:3] == ["docker", "compose", "version"]:
            return pilot.CommandResult(0, f"{self.compose_version}\n".encode(), b"")

        if argv[:2] == ["openssl", "version"]:
            return pilot.CommandResult(0, b"OpenSSL 3.0.13\n", b"")

        if argv[:2] == ["docker", "ps"]:
            return pilot.CommandResult(0, self.occupied_containers.encode(), b"")

        if argv[:3] == ["docker", "volume", "ls"]:
            return pilot.CommandResult(0, self.occupied_volumes.encode(), b"")

        if argv[:3] == ["docker", "network", "ls"]:
            return pilot.CommandResult(0, self.occupied_networks.encode(), b"")

        if argv[:3] == ["docker", "context", "inspect"]:
            return pilot.CommandResult(0, f"{self.docker_context_host}\n".encode(), b"")

        if argv[:2] == ["docker", "load"]:
            self.loaded_images.update(self.image_ids)
            return pilot.CommandResult(0, b"Loaded image\n", b"")

        if argv[:3] == ["docker", "image", "inspect"]:
            alias = argv[-1]
            if alias not in self.loaded_images:
                res = pilot.CommandResult(1, b"", b"No such image")
                if check:
                    raise pilot.PilotError(f"docker image inspect failed for {alias}")
                return res
            return pilot.CommandResult(0, f"{self.loaded_images[alias]}\n".encode(), b"")

        if argv[:2] == ["docker", "run"] and argv[-1] == "hash-password":
            assert input_bytes is not None and len(input_bytes.strip()) > 0
            return pilot.CommandResult(0, b"AQAAAAIAAYagAAAAEFakeHashValue1234567890==\n", b"")

        if argv[0] == "openssl" and argv[1] == "req":
            out_cert = Path(argv[argv.index("-out") + 1])
            out_key = Path(argv[argv.index("-keyout") + 1])
            out_cert.write_text("DUMMY_TEST_CERT_DATA\n", encoding="utf-8")
            out_key.write_text("DUMMY_TEST_KEY_DATA_NEVER_LOG\n", encoding="utf-8")
            return pilot.CommandResult(0, b"", b"")

        if argv[:2] == ["openssl", "x509"] and "-pubkey" in argv:
            return pilot.CommandResult(0, b"DUMMY_TEST_PUBKEY\n", b"")

        if argv[:2] == ["openssl", "pkey"] and "-pubin" in argv:
            return pilot.CommandResult(0, b"DER-SPKI-BYTES-FOR-TEST", b"")

        if argv[:2] == ["openssl", "x509"] and "-checkend" in argv:
            if self.web_cert_expired:
                res = pilot.CommandResult(1, b"Certificate will expire\n", b"")
                if check:
                    raise pilot.PilotError("Certificate expired")
                return res
            return pilot.CommandResult(0, b"Certificate will not expire\n", b"")

        if argv[:2] == ["openssl", "x509"] and "-checkhost" in argv:
            host = argv[argv.index("-checkhost") + 1]
            if self.web_cert_checkhost_match:
                return pilot.CommandResult(0, f"Hostname {host} does match certificate\n".encode(), b"")
            # Intentionally return exit code 0 on mismatch (matching real OpenSSL behavior!).
            return pilot.CommandResult(0, f"Hostname {host} does NOT match certificate\n".encode(), b"")

        if argv[:2] == ["openssl", "x509"] and "-noout" in argv:
            return pilot.CommandResult(0, b"modulus=AA11\n", b"")

        if argv[:2] == ["openssl", "pkey"] and "-pubout" in argv:
            key_path = Path(argv[argv.index("-in") + 1])
            if "MISMATCH" in key_path.read_text(encoding="utf-8"):
                return pilot.CommandResult(0, b"DUMMY_OTHER_PUBKEY\n", b"")
            return pilot.CommandResult(0, b"DUMMY_TEST_PUBKEY\n", b"")

        if argv[:2] == ["openssl", "pkey"] and "-noout" in argv:
            return pilot.CommandResult(0, b"", b"")

        if argv[:2] == ["docker", "compose"] and "up" in argv:
            if self.fail_on_up_release and any(self.fail_on_up_release in a for a in argv):
                if check:
                    raise pilot.PilotError("Simulated compose up failure")
                return pilot.CommandResult(1, b"", b"failed")
            return pilot.CommandResult(0, b"Started\n", b"")

        if argv[:2] == ["docker", "compose"] and "ps" in argv:
            return pilot.CommandResult(0, self.ps_output.encode(), b"")

        if argv[:2] == ["docker", "compose"] and "exec" in argv and "mysql" in argv:
            if self.fail_on_dump:
                if check:
                    raise pilot.PilotError("Simulated mysqldump failure")
                return pilot.CommandResult(1, b"", b"mysqldump failed")
            return pilot.CommandResult(0, b"-- MySQL dump\nCREATE TABLE t (id INT);\n-- Dump completed on 2026-12-28\n", b"")

        if argv[:2] == ["docker", "compose"] and "exec" in argv and "central" in argv and "tar" in argv:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                info = tarfile.TarInfo("key-1.xml")
                payload = b"<key/>"
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            return pilot.CommandResult(0, buf.getvalue(), b"")

        raise AssertionError(f"Unexpected command in test: {argv}")


class PilotTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.v1_dir = _create_release_dir(self.base / "release-v1", version="0.3.0-pilot.1")
        self.v2_dir = _create_release_dir(
            self.base / "release-v2",
            version="0.3.0-pilot.2",
            central_id="4444444444444444",
            mysql_id="2222222222222222",
            edge_id="5555555555555555",
        )
        self.state_dir = self.base / "state"
        self.image_ids = {
            "diagspan-pilot/central:1111111111111111": "sha256:1111111111111111" + "a" * 48,
            "diagspan-pilot/mysql:2222222222222222": "sha256:2222222222222222" + "b" * 48,
            "diagspan-pilot/edge:3333333333333333": "sha256:3333333333333333" + "c" * 48,
            "diagspan-pilot/central:4444444444444444": "sha256:4444444444444444" + "d" * 48,
            "diagspan-pilot/edge:5555555555555555": "sha256:5555555555555555" + "e" * 48,
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_runtime(
        self,
        release_dir: Path,
        runner: FakeRunner,
        *,
        is_root: bool = True,
        platform: str = "linux",
        health_ok: bool = True,
        stdin_text: str = "PilotAdminPass2026!\n",
    ) -> tuple[pilot.PilotRuntime, io.StringIO, list[tuple[str, int, str, Path]]]:
        stdout = io.StringIO()
        health_calls: list[tuple[str, int, str, Path]] = []

        def fake_health(bind: str, port: int, host: str, ca_file: Path) -> None:
            health_calls.append((bind, port, host, ca_file))
            if not health_ok:
                raise pilot.PilotError("Health check failed")

        runtime = pilot.PilotRuntime(
            release_dir=release_dir,
            runner=runner,
            health_checker=fake_health,
            stdin=io.StringIO(stdin_text),
            stdout=stdout,
            stderr=io.StringIO(),
            geteuid=lambda: 0 if is_root else 1000,
            platform=platform,
            chown=lambda _path, _uid, _gid: None,
            host_env={
                "PATH": "/usr/bin:/bin",
                "CENTRAL_LOCAL_ADMIN_USERNAME": "POISON_HOST_ENV",
                "MYSQL_PASSWORD": "POISON_MYSQL_PASSWORD",
                "COMPOSE_PROJECT_NAME": "POISON_PROJECT",
            },
        )
        return runtime, stdout, health_calls

    def test_release_integrity_allowlist_hashes_offline_compose_and_image_id(self) -> None:
        runner = FakeRunner(self.image_ids)
        # Valid release verifies cleanly
        info = pilot.verify_release_dir(self.v1_dir)
        self.assertEqual("0.3.0-pilot.1", info.version)

        # Extra file fails allowlist
        (self.v1_dir / "unexpected.txt").write_text("bad", encoding="utf-8")
        with self.assertRaises(pilot.PilotError):
            pilot.verify_release_dir(self.v1_dir)
        (self.v1_dir / "unexpected.txt").unlink()

        # Tampered file fails SHA256SUMS
        (self.v1_dir / "LICENSE").write_text("TAMPERED\n", encoding="utf-8")
        with self.assertRaises(pilot.PilotError):
            pilot.verify_release_dir(self.v1_dir)

        # build: block in compose.yml fails closed
        bad_build = _create_release_dir(self.base / "bad-build", tamper_compose_build=True)
        with self.assertRaises(pilot.PilotError):
            pilot.verify_release_dir(bad_build)

        # Missing pull_policy: never fails closed
        no_pull = _create_release_dir(self.base / "no-pull", omit_pull_policy=True)
        with self.assertRaises(pilot.PilotError):
            pilot.verify_release_dir(no_pull)

        # Mismatched Docker .Id prefix fails closed
        bad_runner = FakeRunner({
            "diagspan-pilot/central:1111111111111111": "sha256:9999999999999999" + "a" * 48,
            "diagspan-pilot/mysql:2222222222222222": "sha256:2222222222222222" + "b" * 48,
            "diagspan-pilot/edge:3333333333333333": "sha256:3333333333333333" + "c" * 48,
        })
        fresh_v1 = _create_release_dir(self.base / "fresh-v1")
        rt, _, _ = self._make_runtime(fresh_v1, bad_runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(
                ["--state", str(self.state_dir), "--project", "dspilot", "install", "--password-stdin"],
                rt,
            )

    def test_prerequisites_and_path_validation_fail_closed(self) -> None:
        runner = FakeRunner(self.image_ids)

        # Non-root fails
        rt, _, _ = self._make_runtime(self.v1_dir, runner, is_root=False)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "status"], rt)

        # Non-Linux fails
        rt, _, _ = self._make_runtime(self.v1_dir, runner, platform="darwin")
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "status"], rt)

        # Compose < 2.24.4 fails
        old_compose = FakeRunner(self.image_ids)
        old_compose.compose_version = "v2.24.3"
        rt, _, _ = self._make_runtime(self.v1_dir, old_compose)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "status"], rt)

        # Relative state path fails
        rt, _, _ = self._make_runtime(self.v1_dir, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", "relative/state", "--project", "dspilot", "install", "--password-stdin"], rt)

        # State inside release dir fails
        with self.assertRaises(pilot.PilotError):
            pilot.execute(
                ["--state", str(self.v1_dir / "nested-state"), "--project", "dspilot", "install", "--password-stdin"],
                rt,
            )

        # Non-loopback IP without --web-certs fails closed
        with self.assertRaises(pilot.PilotError):
            pilot.execute(
                [
                    "--state", str(self.state_dir), "--project", "dspilot",
                    "install", "--host", "central.example.test", "--bind", "192.0.2.10", "--password-stdin",
                ],
                rt,
            )

        # Wildcard 0.0.0.0 rejected
        with self.assertRaises(pilot.PilotError):
            pilot.execute(
                [
                    "--state", str(self.state_dir), "--project", "dspilot",
                    "install", "--host", "central.example.test", "--bind", "0.0.0.0", "--password-stdin",
                ],
                rt,
            )

    def test_install_loopback_permissions_env_nginx_spki_health_and_occupied_refusal(self) -> None:
        runner = FakeRunner(self.image_ids)
        rt, out, health_calls = self._make_runtime(self.v1_dir, runner)

        rc = pilot.execute(
            [
                "--state", str(self.state_dir),
                "--project", "dspilot",
                "install",
                "--host", "localhost",
                "--port", "8443",
                "--bind", "127.0.0.1",
                "--admin", "admin",
                "--password-stdin",
            ],
            rt,
        )
        self.assertEqual(0, rc)

        # State dir 0700, .env 0600, private keys 0600/0400
        self.assertEqual(0o700, stat.S_IMODE(self.state_dir.stat().st_mode))
        env_file = self.state_dir / ".env"
        self.assertEqual(0o600, stat.S_IMODE(env_file.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((self.state_dir / "certs" / "web" / "privkey.pem").stat().st_mode))
        self.assertEqual(0o400, stat.S_IMODE((self.state_dir / "certs" / "device" / "device-server.key").stat().st_mode))

        # .env has absolute paths, random hex DB secrets, hashed password, NO plaintext password
        env_text = env_file.read_text(encoding="utf-8")
        env_map = pilot.parse_env_file(env_file)
        self.assertNotIn("PilotAdminPass2026!", env_text)
        self.assertIn("CENTRAL_LOCAL_ADMIN_USERNAME=admin\n", env_text)
        self.assertIn("CENTRAL_LOCAL_ADMIN_PASSWORD_HASH=AQAAAAIAAYagAAAAEFakeHashValue1234567890==\n", env_text)
        for mount_key in ("CENTRAL_EDGE_CERTS_HOST_DIR", "CENTRAL_DEVICE_CERTS_HOST_DIR", "CENTRAL_EDGE_NGINX_CONF"):
            self.assertTrue(os.path.isabs(env_map[mount_key]), f"{mount_key} must be an absolute path")
        self.assertEqual(str(self.state_dir / "certs" / "web"), env_map["CENTRAL_EDGE_CERTS_HOST_DIR"])
        self.assertEqual(str(self.state_dir / "certs" / "device"), env_map["CENTRAL_DEVICE_CERTS_HOST_DIR"])
        self.assertEqual(str(self.state_dir / "edge" / "nginx.conf"), env_map["CENTRAL_EDGE_NGINX_CONF"])
        self.assertEqual("8443", env_map["CENTRAL_EDGE_PORT"])

        # Device server certificate generation enforces CA:FALSE, digitalSignature, and serverAuth EKU
        dev_req_calls = [
            c[0] for c in runner.calls
            if c[0][:2] == ["openssl", "req"] and any("device-server.pem" in a for a in c[0])
        ]
        self.assertEqual(1, len(dev_req_calls))
        dev_req = dev_req_calls[0]
        self.assertIn("basicConstraints=critical,CA:FALSE", dev_req)
        self.assertIn("keyUsage=critical,digitalSignature", dev_req)
        self.assertIn("extendedKeyUsage=serverAuth", dev_req)

        # Rendered nginx.conf replaced placeholder with localhost
        rendered_nginx = (self.state_dir / "edge" / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn("server_name localhost;", rendered_nginx)
        self.assertNotIn("central.example.test", rendered_nginx)

        # Output includes SPKI fingerprint and NEVER leaks password or private key
        out_text = out.getvalue()
        expected_spki = hashlib.sha256(b"DER-SPKI-BYTES-FOR-TEST").hexdigest()
        self.assertIn(expected_spki, out_text)
        self.assertNotIn("PilotAdminPass2026!", out_text)
        self.assertNotIn("DUMMY_TEST_KEY_DATA_NEVER_LOG", out_text)

        # Subprocess env stripped poisoned host CENTRAL_/MYSQL_/COMPOSE_ vars
        for argv, _inp, env in runner.calls:
            self.assertNotIn("CENTRAL_LOCAL_ADMIN_USERNAME", env)
            self.assertNotIn("MYSQL_PASSWORD", env)
            self.assertNotIn("COMPOSE_PROJECT_NAME", env)
            self.assertNotIn("PilotAdminPass2026!", " ".join(argv))

        # Compose up used --wait --no-build --pull never and explicit -p dspilot
        up_calls = [c for c in runner.calls if c[0][:2] == ["docker", "compose"] and "up" in c[0]]
        self.assertEqual(1, len(up_calls))
        up_argv = up_calls[0][0]
        self.assertIn("-p", up_argv)
        self.assertIn("dspilot", up_argv)
        self.assertIn("--wait", up_argv)
        self.assertIn("--no-build", up_argv)
        self.assertIn("--pull", up_argv)
        self.assertIn("never", up_argv)

        # Offline HTTPS health check verified bind, port, host, web cert
        self.assertEqual([("127.0.0.1", 8443, "localhost", self.state_dir / "certs" / "web" / "fullchain.pem")], health_calls)

        # Second install into non-empty state MUST fail closed
        rt2, _, _ = self._make_runtime(self.v1_dir, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "install", "--password-stdin"], rt2)

        # Install into fresh state with occupied project volume MUST fail closed
        occ_runner = FakeRunner(self.image_ids)
        occ_runner.occupied_volumes = "dspilot_central_mysql_data\n"
        rt3, _, _ = self._make_runtime(self.v1_dir, occ_runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.base / "fresh-state"), "--project", "dspilot", "install", "--password-stdin"], rt3)

    def test_backup_no_argv_secrets_checksums_and_no_partial_success(self) -> None:
        runner = FakeRunner(self.image_ids)
        rt, _, _ = self._make_runtime(self.v1_dir, runner)
        pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "install", "--password-stdin"], rt)

        # Project mismatch refused
        rt_bad, _, _ = self._make_runtime(self.v1_dir, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "wrongproj", "backup"], rt_bad)

        # Failed mysqldump leaves ZERO partial backup dirs
        runner.fail_on_dump = True
        rt_fail, _, _ = self._make_runtime(self.v1_dir, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "backup"], rt_fail)
        backups_root = self.state_dir / "backups"
        if backups_root.exists():
            self.assertEqual([], list(backups_root.iterdir()))

        # Successful backup: exec -T without credentials in argv, valid checksums, 0600/0700 perms
        runner.fail_on_dump = False
        rt_ok, out_ok, _ = self._make_runtime(self.v1_dir, runner)
        self.assertEqual(0, pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "backup"], rt_ok))

        dump_calls = [c for c in runner.calls if c[0][:2] == ["docker", "compose"] and "exec" in c[0] and "mysql" in c[0]]
        self.assertTrue(len(dump_calls) >= 1)
        last_dump_argv, last_dump_stdin, _ = dump_calls[-1]
        self.assertIn("-T", last_dump_argv)
        self.assertNotIn("-p", [a for a in last_dump_argv if a.startswith("-p") and a != "-p"])
        self.assertIsNotNone(last_dump_stdin)
        self.assertIn(b"[client]\n", last_dump_stdin)
        self.assertIn(b"password=", last_dump_stdin)

        dirs = list(backups_root.iterdir())
        self.assertEqual(1, len(dirs))
        bdir = dirs[0]
        self.assertEqual(0o700, stat.S_IMODE(bdir.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((bdir / "database.sql").stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((bdir / "dp-keys.tar.gz").stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((bdir / "config-certs.tar.gz").stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE((bdir / "SHA256SUMS").stat().st_mode))
        self.assertIn(str(bdir), out_ok.getvalue())

    def test_upgrade_mysql_pin_recovery_on_failure_and_app_only_rollback(self) -> None:
        runner = FakeRunner(self.image_ids)
        rt1, _, _ = self._make_runtime(self.v1_dir, runner)
        pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "install", "--password-stdin"], rt1)
        orig_env = (self.state_dir / ".env").read_text(encoding="utf-8")

        # Upgrade with changed MySQL image MUST fail closed
        v2_bad_db = _create_release_dir(
            self.base / "release-v2-baddb",
            version="0.3.0-pilot.2",
            central_id="4444444444444444",
            mysql_id="9999999999999999",
            edge_id="5555555555555555",
        )
        rt_baddb, _, _ = self._make_runtime(v2_bad_db, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "upgrade"], rt_baddb)

        # Upgrade failure during v2 startup MUST recover prior v1 release automatically!
        runner.fail_on_up_release = str(self.v2_dir)
        rt_fail_up, _, _ = self._make_runtime(self.v2_dir, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "upgrade"], rt_fail_up)
        state_after_fail = json.loads((self.state_dir / "pilot-state.json").read_text(encoding="utf-8"))
        self.assertEqual("0.3.0-pilot.1", state_after_fail["current_version"])
        self.assertEqual(str(self.v1_dir), state_after_fail["current_release_dir"])

        # Successful upgrade preserves .env, takes pre-upgrade backup, records previous_release_dir
        runner.fail_on_up_release = None
        rt_up, _, _ = self._make_runtime(self.v2_dir, runner)
        self.assertEqual(0, pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "upgrade"], rt_up))
        self.assertEqual(orig_env, (self.state_dir / ".env").read_text(encoding="utf-8"))
        state_v2 = json.loads((self.state_dir / "pilot-state.json").read_text(encoding="utf-8"))
        self.assertEqual("0.3.0-pilot.2", state_v2["current_version"])
        self.assertEqual("0.3.0-pilot.1", state_v2["previous_version"])
        self.assertEqual(str(self.v1_dir), state_v2["previous_release_dir"])

        # Rollback switches app/release ONLY (never down -v, never SQL restore)
        calls_before_rb = len(runner.calls)
        rt_rb, _, _ = self._make_runtime(self.v2_dir, runner)
        self.assertEqual(0, pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "rollback"], rt_rb))
        rb_calls = runner.calls[calls_before_rb:]
        self.assertTrue(any("up" in c[0] and str(self.v1_dir) in " ".join(c[0]) for c in rb_calls))
        self.assertFalse(any("down" in c[0] or "rm" in c[0] or "DROP" in " ".join(c[0]) for c in rb_calls))
        self.assertFalse(any("exec" in c[0] and "mysql" in c[0] for c in rb_calls))

        state_rb = json.loads((self.state_dir / "pilot-state.json").read_text(encoding="utf-8"))
        self.assertEqual("0.3.0-pilot.1", state_rb["current_version"])
        self.assertEqual(str(self.v1_dir), state_rb["current_release_dir"])

    def test_status_reports_state_and_health(self) -> None:
        runner = FakeRunner(self.image_ids)
        rt1, _, _ = self._make_runtime(self.v1_dir, runner)
        pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "install", "--password-stdin"], rt1)

        rt_st, out_st, _ = self._make_runtime(self.v1_dir, runner)
        self.assertEqual(0, pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "status"], rt_st))
        text = out_st.getvalue()
        self.assertIn("0.3.0-pilot.1", text)
        self.assertIn("dspilot", text)
        self.assertIn("healthy", text.lower())
        self.assertNotIn("PilotAdminPass2026!", text)

    def test_non_loopback_web_certs_keypair_check_getpass_and_failed_install_no_state(self) -> None:
        runner = FakeRunner(self.image_ids)
        certs_src = self.base / "provided-certs"
        certs_src.mkdir()
        (certs_src / "fullchain.pem").write_text("DUMMY_PROVIDED_CERT\n", encoding="utf-8")
        (certs_src / "privkey.pem").write_text("DUMMY_KEY_MISMATCH\n", encoding="utf-8")

        # Mismatched web cert/key fails closed
        rt_mis, _, _ = self._make_runtime(self.v1_dir, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(
                [
                    "--state", str(self.base / "st-mis"), "--project", "dspilot",
                    "install", "--host", "central.example.test", "--bind", "192.0.2.10",
                    "--web-certs", str(certs_src), "--password-stdin",
                ],
                rt_mis,
            )

        # Matching web cert/key succeeds on explicit non-loopback IP with interactive getpass confirmation
        (certs_src / "privkey.pem").write_text("DUMMY_KEY_MATCHING\n", encoding="utf-8")
        prompts = iter(["StrongPass123!", "WrongConfirm!"])
        rt_badpass, _, _ = self._make_runtime(self.v1_dir, runner)
        rt_badpass.getpass_fn = lambda _p: next(prompts)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(
                [
                    "--state", str(self.base / "st-badpass"), "--project", "dspilot",
                    "install", "--host", "central.example.test", "--bind", "192.0.2.10",
                    "--web-certs", str(certs_src),
                ],
                rt_badpass,
            )

        prompts_ok = iter(["StrongPass123!", "StrongPass123!"])
        st_lan = self.base / "st-lan"
        rt_lan, _, health_calls = self._make_runtime(self.v1_dir, runner)
        rt_lan.getpass_fn = lambda _p: next(prompts_ok)
        rc = pilot.execute(
            [
                "--state", str(st_lan), "--project", "dspilot",
                "install", "--host", "central.example.test", "--bind", "192.0.2.10",
                "--web-certs", str(certs_src),
            ],
            rt_lan,
        )
        self.assertEqual(0, rc)
        self.assertEqual(0o600, stat.S_IMODE((st_lan / "certs" / "web" / "privkey.pem").stat().st_mode))
        self.assertEqual([("192.0.2.10", 443, "central.example.test", st_lan / "certs" / "web" / "fullchain.pem")], health_calls)

        # Failed health check during install MUST NOT write pilot-state.json
        st_unhealthy = self.base / "st-unhealthy"
        rt_unhealthy, _, _ = self._make_runtime(self.v1_dir, runner, health_ok=False)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(
                ["--state", str(st_unhealthy), "--project", "dspilot", "install", "--password-stdin"],
                rt_unhealthy,
            )
        self.assertFalse((st_unhealthy / "pilot-state.json").exists())

    def test_backup_checksums_verify_every_artifact_and_symlink_in_release_rejected(self) -> None:
        # Symlink inside release directory fails closed
        sym_rel = _create_release_dir(self.base / "sym-rel")
        (sym_rel / "extra-link").symlink_to(sym_rel / "LICENSE")
        with self.assertRaises(pilot.PilotError):
            pilot.verify_release_dir(sym_rel)

        # Backup SHA256SUMS matches actual hashes of every archived file
        runner = FakeRunner(self.image_ids)
        rt, _, _ = self._make_runtime(self.v1_dir, runner)
        pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "install", "--password-stdin"], rt)
        rt_bk, _, _ = self._make_runtime(self.v1_dir, runner)
        self.assertEqual(0, pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "backup"], rt_bk))
        bdir = next((self.state_dir / "backups").iterdir())
        for line in (bdir / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            expected_hex, fname = line.split("  ", 1)
            self.assertEqual(expected_hex, pilot.sha256_file(bdir / fname))

    def test_review1_edge_force_recreate_on_upgrade_rollback_recovery_and_active_release_verify(self) -> None:
        runner = FakeRunner(self.image_ids)
        rt1, _, _ = self._make_runtime(self.v1_dir, runner)
        pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "install", "--password-stdin"], rt1)

        # 1. Upgrade MUST verify active v1 release dir before pre-upgrade backup / switch
        orig_license = (self.v1_dir / "LICENSE").read_bytes()
        (self.v1_dir / "LICENSE").write_bytes(b"TAMPERED_V1\n")
        rt_tamp, _, _ = self._make_runtime(self.v2_dir, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "upgrade"], rt_tamp)
        (self.v1_dir / "LICENSE").write_bytes(orig_license)

        # 1b. Failed upgrade MUST recover v1 AND force-recreate edge for restored nginx.conf inode
        runner.fail_on_up_release = str(self.v2_dir)
        calls_before_fail_up = len(runner.calls)
        rt_fup, _, _ = self._make_runtime(self.v2_dir, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "upgrade"], rt_fup)
        runner.fail_on_up_release = None
        up_rec_calls = [
            c[0] for c in runner.calls[calls_before_fail_up:]
            if c[0][:2] == ["docker", "compose"] and "up" in c[0] and str(self.v1_dir) in " ".join(c[0])
        ]
        self.assertTrue(any("--force-recreate" in c and "--no-deps" in c and c[-1] == "edge" for c in up_rec_calls))

        # 2. Successful upgrade MUST force-recreate ONLY edge after central healthy (never mysql!)
        calls_before_up = len(runner.calls)
        rt_up, _, _ = self._make_runtime(self.v2_dir, runner)
        self.assertEqual(0, pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "upgrade"], rt_up))
        up_calls = [c[0] for c in runner.calls[calls_before_up:] if c[0][:2] == ["docker", "compose"] and "up" in c[0]]
        self.assertEqual(2, len(up_calls))
        self.assertNotIn("--force-recreate", up_calls[0])
        self.assertIn("--force-recreate", up_calls[1])
        self.assertIn("--no-deps", up_calls[1])
        self.assertEqual("edge", up_calls[1][-1])

        # 2b. Rollback MUST verify currently active v2 release dir before mutating
        orig_v2_license = (self.v2_dir / "LICENSE").read_bytes()
        (self.v2_dir / "LICENSE").write_bytes(b"TAMPERED_V2\n")
        rt_tamp_rb, _, _ = self._make_runtime(self.v2_dir, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "rollback"], rt_tamp_rb)
        (self.v2_dir / "LICENSE").write_bytes(orig_v2_license)

        # 3. Failed rollback MUST preserve prior nginx.conf and recover v2 (including edge force-recreate!)
        v2_nginx = (self.state_dir / "edge" / "nginx.conf").read_bytes()
        runner.fail_on_up_release = str(self.v1_dir)
        calls_before_fail_rb = len(runner.calls)
        rt_fail_rb, _, _ = self._make_runtime(self.v2_dir, runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "rollback"], rt_fail_rb)
        self.assertEqual(v2_nginx, (self.state_dir / "edge" / "nginx.conf").read_bytes())
        state_still_v2 = json.loads((self.state_dir / "pilot-state.json").read_text(encoding="utf-8"))
        self.assertEqual("0.3.0-pilot.2", state_still_v2["current_version"])
        rec_calls = [c[0] for c in runner.calls[calls_before_fail_rb:] if c[0][:2] == ["docker", "compose"] and "up" in c[0] and str(self.v2_dir) in " ".join(c[0])]
        self.assertTrue(any("--force-recreate" in c and c[-1] == "edge" for c in rec_calls))

        # 4. Successful rollback ALSO force-recreates edge to pick up new nginx.conf inode
        runner.fail_on_up_release = None
        calls_before_rb = len(runner.calls)
        rt_rb, _, _ = self._make_runtime(self.v2_dir, runner)
        self.assertEqual(0, pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "rollback"], rt_rb))
        rb_up_calls = [c[0] for c in runner.calls[calls_before_rb:] if c[0][:2] == ["docker", "compose"] and "up" in c[0]]
        self.assertEqual(2, len(rb_up_calls))
        self.assertIn("--force-recreate", rb_up_calls[1])
        self.assertEqual("edge", rb_up_calls[1][-1])

    def test_review2_state_path_guards_symlink_lock_local_docker_only_safe_errors_and_cert_checks(self) -> None:
        runner = FakeRunner(self.image_ids)
        rt, _, _ = self._make_runtime(self.v1_dir, runner)

        # Unsafe dotenv/bind characters in --state rejected (incl whitespace, $, #, :, control)
        for bad_name in ("has space", "has$dollar", "has#hash", "has:colon", "has\tctrl", "has\x07bell"):
            with self.assertRaises(pilot.PilotError):
                pilot.execute(["--state", str(self.base / bad_name), "--project", "dspilot", "install", "--password-stdin"], rt)

        # Install MUST recheck non-empty state (except pilot.lock) AND project occupancy UNDER pilot.lock
        race_state = self.base / "race-state"
        race_runner = FakeRunner(self.image_ids)
        rt_race, _, _ = self._make_runtime(self.v1_dir, race_runner)

        def inject_race_file(path: Path, _uid: int, _gid: int) -> None:
            if path == race_state:
                (race_state / "raced-file").write_text("concurrent", encoding="utf-8")

        rt_race.chown = inject_race_file
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(race_state), "--project", "dspilot", "install", "--password-stdin"], rt_race)
        self.assertFalse(any(c[0][:2] == ["docker", "load"] for c in race_runner.calls))

        occ_race_state = self.base / "occ-race-state"
        occ_race_runner = FakeRunner(self.image_ids)
        rt_occ_race, _, _ = self._make_runtime(self.v1_dir, occ_race_runner)

        def inject_project_occupancy(path: Path, _uid: int, _gid: int) -> None:
            if path == occ_race_state:
                occ_race_runner.occupied_volumes = "dspilot_central_mysql_data\n"

        rt_occ_race.chown = inject_project_occupancy
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(occ_race_state), "--project", "dspilot", "install", "--password-stdin"], rt_occ_race)
        self.assertFalse(any(c[0][:2] == ["docker", "load"] for c in occ_race_runner.calls))

        # Symlink parent component in --state rejected
        real_parent = self.base / "real-parent"
        real_parent.mkdir()
        sym_parent = self.base / "sym-parent"
        sym_parent.symlink_to(real_parent)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(sym_parent / "state"), "--project", "dspilot", "install", "--password-stdin"], rt)

        # Symlink pilot.lock rejected via O_NOFOLLOW
        lock_state = self.base / "sym-lock-state"
        lock_state.mkdir()
        (self.base / "outside-target").write_text("x", encoding="utf-8")
        (lock_state / "pilot.lock").symlink_to(self.base / "outside-target")
        with self.assertRaises(pilot.PilotError):
            with pilot.state_lock(lock_state, exclusive=True):
                pass

        # Remote DOCKER_HOST rejected and never forwarded
        rt_remote, _, _ = self._make_runtime(self.v1_dir, runner)
        rt_remote.host_env["DOCKER_HOST"] = "tcp://192.0.2.50:2375"
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "status"], rt_remote)
        self.assertNotIn("DOCKER_HOST", pilot.build_clean_env({"DOCKER_HOST": "unix:///var/run/docker.sock", "PATH": "/bin"}))

        # Remote active Docker context rejected
        remote_ctx_runner = FakeRunner(self.image_ids)
        remote_ctx_runner.docker_context_host = "ssh://ops@remote.example.test"
        rt_rctx, _, _ = self._make_runtime(self.v1_dir, remote_ctx_runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "status"], rt_rctx)

        # SubprocessRunner MUST NOT echo raw stderr secrets in PilotError
        real_runner = pilot.SubprocessRunner()
        with self.assertRaises(pilot.PilotError) as ctx:
            real_runner.run(
                [sys.executable, "-c", "import sys; sys.stderr.write('SECRET_STDERR_LEAK_999\\n'); sys.exit(2)"],
                env=pilot.build_clean_env(dict(os.environ)),
            )
        self.assertNotIn("SECRET_STDERR_LEAK_999", str(ctx.exception))

        # Supplied --web-certs: wrong hostname (even when openssl -checkhost exits 0!) and expired cert fail BEFORE compose up
        certs_src = self.base / "check-certs"
        certs_src.mkdir()
        (certs_src / "fullchain.pem").write_text("DUMMY_CERT\n", encoding="utf-8")
        (certs_src / "privkey.pem").write_text("DUMMY_KEY_MATCHING\n", encoding="utf-8")

        runner_wrong_host = FakeRunner(self.image_ids)
        runner_wrong_host.web_cert_checkhost_match = False
        rt_wh, _, _ = self._make_runtime(self.v1_dir, runner_wrong_host)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(
                [
                    "--state", str(self.base / "st-wh"), "--project", "dspilot",
                    "install", "--host", "central.example.test", "--bind", "192.0.2.10",
                    "--web-certs", str(certs_src), "--password-stdin",
                ],
                rt_wh,
            )
        self.assertFalse(any("up" in c[0] for c in runner_wrong_host.calls))

        runner_expired = FakeRunner(self.image_ids)
        runner_expired.web_cert_expired = True
        rt_exp, _, _ = self._make_runtime(self.v1_dir, runner_expired)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(
                [
                    "--state", str(self.base / "st-exp"), "--project", "dspilot",
                    "install", "--host", "central.example.test", "--bind", "192.0.2.10",
                    "--web-certs", str(certs_src), "--password-stdin",
                ],
                rt_exp,
            )
        self.assertFalse(any("up" in c[0] for c in runner_expired.calls))

    def test_review3_refuses_overwriting_conflicting_existing_image_alias_before_docker_load(self) -> None:
        conflict_runner = FakeRunner(
            self.image_ids,
            preloaded_images={
                "diagspan-pilot/central:1111111111111111": "sha256:deadbeefdeadbeef" + "0" * 48,
            },
        )
        rt, _, _ = self._make_runtime(self.v1_dir, conflict_runner)
        with self.assertRaises(pilot.PilotError):
            pilot.execute(["--state", str(self.state_dir), "--project", "dspilot", "install", "--password-stdin"], rt)
        self.assertFalse(any(c[0][:2] == ["docker", "load"] for c in conflict_runner.calls))

        # Pre-existing alias with IDENTICAL expected digest is allowed and skips redundant docker load when all match
        same_runner = FakeRunner(
            self.image_ids,
            preloaded_images={
                "diagspan-pilot/central:1111111111111111": self.image_ids["diagspan-pilot/central:1111111111111111"],
                "diagspan-pilot/mysql:2222222222222222": self.image_ids["diagspan-pilot/mysql:2222222222222222"],
                "diagspan-pilot/edge:3333333333333333": self.image_ids["diagspan-pilot/edge:3333333333333333"],
            },
        )
        rt_same, _, _ = self._make_runtime(self.v1_dir, same_runner)
        self.assertEqual(
            0,
            pilot.execute(["--state", str(self.base / "st-same"), "--project", "dspilot", "install", "--password-stdin"], rt_same),
        )
        self.assertFalse(any(c[0][:2] == ["docker", "load"] for c in same_runner.calls))


if __name__ == "__main__":
    unittest.main()
