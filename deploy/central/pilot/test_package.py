import gzip
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PILOT_DIR = Path(__file__).resolve().parent
if str(PILOT_DIR) not in sys.path:
    sys.path.insert(0, str(PILOT_DIR))

import package  # noqa: E402


SAMPLE_COMPOSE_YML = """services:
  mysql:
    image: mysql:8.4
    restart: unless-stopped
    networks:
      - central_db_internal

  central:
    build:
      context: ../..
      dockerfile: deploy/central/Dockerfile
    restart: unless-stopped
    depends_on:
      mysql:
        condition: service_healthy
    ports:
      - "127.0.0.1:${CENTRAL_HTTP_PORT:-8080}:8080"

networks:
  central_db_internal:
    internal: true
"""

SAMPLE_COMPOSE_EDGE_YML = """services:
  central:
    ports: !reset []

  edge:
    image: nginx:stable-alpine
    restart: unless-stopped
    ports:
      - "${CENTRAL_EDGE_BIND_IP:-127.0.0.1}:${CENTRAL_EDGE_PORT:-443}:443"
"""

SAMPLE_COMPOSE_MTLS_YML = """services:
  central:
    ports:
      - "127.0.0.1:8443:8443"
"""

SAMPLE_NGINX_CONF = """worker_processes auto;
events {}
"""

SAMPLE_ENV_EXAMPLE = """CENTRAL_HTTP_PORT=8080
MYSQL_DATABASE=diagspan_central
"""

CENTRAL_ID = "sha256:111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0001"
MYSQL_ID = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
EDGE_ID = "sha256:9999888877776666555544443333222211110000aaaabbbbccccddddeeee1234"


class FakeDockerRunner:
    """In-memory fake Docker CLI runner (never invokes real docker)."""

    def __init__(
        self,
        images: dict[str, dict[str, str]],
        *,
        save_chunks: list[bytes] | None = None,
        save_returncode: int = 0,
        save_stderr: bytes = b"",
        save_raise_oserror: bool = False,
    ) -> None:
        self.images = dict(images)
        self.save_chunks = (
            [b"fake-tar-header-", b"fake-layer-chunk"]
            if save_chunks is None
            else list(save_chunks)
        )
        self.save_returncode = save_returncode
        self.save_stderr = save_stderr
        self.save_raise_oserror = save_raise_oserror
        self.commands: list[list[str]] = []

    def run_cmd(self, cmd: list[str]) -> tuple[int, str, str]:
        self.commands.append(list(cmd))
        assert cmd[0] == "docker"
        # Ensure forbidden docker commands are never invoked
        for forbidden in ("build", "pull", "push", "rmi", "rm", "delete"):
            if forbidden in cmd[1:3]:
                raise AssertionError(f"Forbidden docker command invoked: {cmd}")

        if cmd[1:3] == ["image", "inspect"]:
            ref = cmd[-1]
            info = self.images.get(ref)
            if info is None:
                return 1, "", f"Error: No such image: {ref}\n"
            return 0, json.dumps(info), ""

        if cmd[1:3] == ["image", "tag"]:
            src, dst = cmd[3], cmd[4]
            info = self.images.get(src)
            if info is None:
                # Allow lookup by image Id
                for candidate in self.images.values():
                    if candidate.get("Id") == src:
                        info = candidate
                        break
            if info is None:
                return 1, "", f"No such source image: {src}\n"
            self.images[dst] = dict(info)
            return 0, "", ""

        raise AssertionError(f"Unexpected docker command: {cmd}")

    def popen_save(self, aliases: list[str]):
        cmd = ["docker", "image", "save", *aliases]
        self.commands.append(cmd)
        chunks = list(self.save_chunks)
        rc = self.save_returncode
        err_bytes = self.save_stderr
        raise_err = self.save_raise_oserror

        class FakeStdout:
            def __init__(self) -> None:
                self._idx = 0

            def read(self, _size: int = -1) -> bytes:
                if raise_err and self._idx == 1:
                    raise BrokenPipeError("Simulated broken pipe during docker save")
                if self._idx >= len(chunks):
                    return b""
                chunk = chunks[self._idx]
                self._idx += 1
                return chunk

            def close(self) -> None:
                pass

        class FakeProc:
            def __init__(self) -> None:
                self.stdout = FakeStdout()
                self.stderr = io.BytesIO(err_bytes)
                self._terminated = False

            def wait(self, timeout: float | None = None) -> int:
                return rc

            def terminate(self) -> None:
                self._terminated = True

            def kill(self) -> None:
                self._terminated = True

        return FakeProc()


def create_source_tree(root: Path) -> tuple[Path, Path, Path]:
    """Create a realistic integrated repo tree with decoy secrets that must never be copied."""
    central_dir = root / "deploy" / "central"
    pilot_dir = central_dir / "pilot"
    edge_dir = central_dir / "edge"
    pilot_dir.mkdir(parents=True)
    edge_dir.mkdir(parents=True)

    (root / "LICENSE").write_text("Apache License 2.0\n", encoding="utf-8")
    (central_dir / ".env.example").write_text(SAMPLE_ENV_EXAMPLE, encoding="utf-8")
    (central_dir / "compose.yml").write_text(SAMPLE_COMPOSE_YML, encoding="utf-8")
    (central_dir / "compose.mtls.override.yml").write_text(
        SAMPLE_COMPOSE_MTLS_YML, encoding="utf-8"
    )
    (central_dir / "compose.edge.yml").write_text(SAMPLE_COMPOSE_EDGE_YML, encoding="utf-8")
    (edge_dir / "nginx.conf").write_text(SAMPLE_NGINX_CONF, encoding="utf-8")

    (pilot_dir / "pilot.py").write_text("#!/usr/bin/env python3\nprint('pilot')\n", encoding="utf-8")
    (pilot_dir / "README.zh-CN.md").write_text("# 离线试点运维手册\n", encoding="utf-8")
    (pilot_dir / "package.py").write_text("# builder\n", encoding="utf-8")
    (pilot_dir / "test_package.py").write_text("# tests\n", encoding="utf-8")

    # Decoy sensitive/unwanted files that MUST NEVER appear in output
    (central_dir / ".env").write_text("MYSQL_PASSWORD=decoy-secret-do-not-pack\n", encoding="utf-8")
    (central_dir / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    (central_dir / "compose.external-mysql.yml").write_text("services: {}\n", encoding="utf-8")
    certs_dir = central_dir / "certs"
    certs_dir.mkdir()
    (certs_dir / "privkey.pem").write_text("DECOY PRIVATE KEY\n", encoding="utf-8")
    (pilot_dir / ".env").write_text("SECRET=decoy\n", encoding="utf-8")

    return repo_root_tuple(root, central_dir, pilot_dir)


def repo_root_tuple(root: Path, central_dir: Path, pilot_dir: Path) -> tuple[Path, Path, Path]:
    return root, central_dir, pilot_dir


def default_images() -> dict[str, dict[str, str]]:
    return {
        "diagspan-central:local": {
            "Id": CENTRAL_ID,
            "Os": "linux",
            "Architecture": "amd64",
        },
        "mysql:8.4": {
            "Id": MYSQL_ID,
            "Os": "linux",
            "Architecture": "amd64",
        },
        "nginx:stable-alpine": {
            "Id": EDGE_ID,
            "Os": "linux",
            "Architecture": "amd64",
        },
    }


class PackageBuilderTests(unittest.TestCase):
    def test_transforms_compose_files_and_publishes_exact_release_contract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_root, central_dir, pilot_dir = create_source_tree(base / "repo")
            out_dir = base / "releases" / "diagspan-pilot-0.3.0-pilot.1"
            out_dir.parent.mkdir(parents=True)

            fake = FakeDockerRunner(default_images())
            result = package.build_release(
                central_image="diagspan-central:local",
                mysql_image="mysql:8.4",
                edge_image="nginx:stable-alpine",
                version="0.3.0-pilot.1",
                output_dir=out_dir,
                pilot_dir=pilot_dir,
                central_dir=central_dir,
                repo_root=repo_root,
                docker_run=fake.run_cmd,
                docker_save_popen=fake.popen_save,
            )

            expected_aliases = {
                "central": "diagspan-pilot/central:1111222233334444",
                "mysql": "diagspan-pilot/mysql:abcdef0123456789",
                "edge": "diagspan-pilot/edge:9999888877776666",
            }
            self.assertEqual(result["version"], "0.3.0-pilot.1")
            self.assertEqual(result["images"], expected_aliases)

            # Exact allowlisted files only (no decoys, no .env, no certs, no Dockerfile, no package.py)
            actual_rel_files = sorted(
                p.relative_to(out_dir).as_posix()
                for p in out_dir.rglob("*")
                if p.is_file()
            )
            expected_files = sorted(
                [
                    ".env.example",
                    "LICENSE",
                    "README.zh-CN.md",
                    "SHA256SUMS",
                    "compose.edge.yml",
                    "compose.mtls.override.yml",
                    "compose.yml",
                    "edge/nginx.conf",
                    "images.tar.gz",
                    "pilot.py",
                    "release.json",
                ]
            )
            self.assertEqual(actual_rel_files, expected_files)

            # release.json exact schema
            release_json = json.loads((out_dir / "release.json").read_text(encoding="utf-8"))
            self.assertEqual(
                release_json,
                {
                    "version": "0.3.0-pilot.1",
                    "images": expected_aliases,
                },
            )

            # compose.yml stripped build block, hardcoded exact aliases & pull_policy: never
            compose_text = (out_dir / "compose.yml").read_text(encoding="utf-8")
            self.assertNotIn("build:", compose_text)
            self.assertNotIn("Dockerfile", compose_text)
            self.assertIn(f"    image: {expected_aliases['central']}\n    pull_policy: never\n", compose_text)
            self.assertIn(f"    image: {expected_aliases['mysql']}\n    pull_policy: never\n", compose_text)
            self.assertNotIn("image: mysql:8.4", compose_text)

            # compose.edge.yml hardcoded exact edge alias & pull_policy: never
            edge_text = (out_dir / "compose.edge.yml").read_text(encoding="utf-8")
            self.assertIn(f"    image: {expected_aliases['edge']}\n    pull_policy: never\n", edge_text)
            self.assertNotIn("image: nginx:stable-alpine", edge_text)

            # images.tar.gz is valid gzip containing streamed docker save bytes
            with gzip.open(out_dir / "images.tar.gz", "rb") as gz:
                self.assertEqual(gz.read(), b"fake-tar-header-fake-layer-chunk")

            # SHA256SUMS covers every file except itself in exact "<hex64>  <relpath>" format
            sums_lines = (out_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
            expected_sum_targets = [f for f in expected_files if f != "SHA256SUMS"]
            self.assertEqual(len(sums_lines), len(expected_sum_targets))
            for line, rel in zip(sums_lines, expected_sum_targets):
                parts = line.split("  ")
                self.assertEqual(len(parts), 2, f"Bad SHA256SUMS line: {line}")
                digest, fname = parts
                self.assertEqual(fname, rel)
                self.assertEqual(len(digest), 64)
                actual_digest = hashlib.sha256((out_dir / rel).read_bytes()).hexdigest()
                self.assertEqual(digest, actual_digest)

            # No leftover staging directories in output parent
            siblings = [p.name for p in out_dir.parent.iterdir()]
            self.assertEqual(siblings, [out_dir.name])

    def test_rejects_non_amd64_or_non_linux_images(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_root, central_dir, pilot_dir = create_source_tree(base / "repo")
            out_dir = base / "release-arm64"

            imgs = default_images()
            imgs["mysql:8.4"] = {"Id": MYSQL_ID, "Os": "linux", "Architecture": "arm64"}
            fake = FakeDockerRunner(imgs)

            with self.assertRaises(package.PackageError) as ctx:
                package.build_release(
                    central_image="diagspan-central:local",
                    mysql_image="mysql:8.4",
                    edge_image="nginx:stable-alpine",
                    version="0.3.0-pilot.1",
                    output_dir=out_dir,
                    pilot_dir=pilot_dir,
                    central_dir=central_dir,
                    repo_root=repo_root,
                    docker_run=fake.run_cmd,
                    docker_save_popen=fake.popen_save,
                )
            self.assertIn("amd64", str(ctx.exception))
            self.assertFalse(out_dir.exists())

    def test_refuses_to_overwrite_existing_alias_with_different_image_id(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_root, central_dir, pilot_dir = create_source_tree(base / "repo")
            out_dir = base / "release-collision"

            imgs = default_images()
            # Existing alias collides on first 16 hex chars but points to a DIFFERENT full Id!
            imgs["diagspan-pilot/central:1111222233334444"] = {
                "Id": "sha256:1111222233334444ffffffffffffffffffffffffffffffffffffffffffffffff",
                "Os": "linux",
                "Architecture": "amd64",
            }
            fake = FakeDockerRunner(imgs)

            with self.assertRaises(package.PackageError) as ctx:
                package.build_release(
                    central_image="diagspan-central:local",
                    mysql_image="mysql:8.4",
                    edge_image="nginx:stable-alpine",
                    version="0.3.0-pilot.1",
                    output_dir=out_dir,
                    pilot_dir=pilot_dir,
                    central_dir=central_dir,
                    repo_root=repo_root,
                    docker_run=fake.run_cmd,
                    docker_save_popen=fake.popen_save,
                )
            self.assertIn("different", str(ctx.exception).lower())
            self.assertFalse(out_dir.exists())
            # Must NOT have attempted docker image tag for colliding alias
            self.assertFalse(any(cmd[1:3] == ["image", "tag"] for cmd in fake.commands))

    def test_reuses_existing_alias_when_same_image_id_without_retagging(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_root, central_dir, pilot_dir = create_source_tree(base / "repo")
            out_dir = base / "release-idempotent"

            imgs = default_images()
            imgs["diagspan-pilot/central:1111222233334444"] = dict(imgs["diagspan-central:local"])
            fake = FakeDockerRunner(imgs)

            package.build_release(
                central_image="diagspan-central:local",
                mysql_image="mysql:8.4",
                edge_image="nginx:stable-alpine",
                version="0.3.0-pilot.1",
                output_dir=out_dir,
                pilot_dir=pilot_dir,
                central_dir=central_dir,
                repo_root=repo_root,
                docker_run=fake.run_cmd,
                docker_save_popen=fake.popen_save,
            )
            self.assertTrue(out_dir.is_dir())
            tag_targets = [cmd[4] for cmd in fake.commands if cmd[1:3] == ["image", "tag"]]
            self.assertNotIn("diagspan-pilot/central:1111222233334444", tag_targets)
            self.assertIn("diagspan-pilot/mysql:abcdef0123456789", tag_targets)
            self.assertIn("diagspan-pilot/edge:9999888877776666", tag_targets)

    def test_catches_docker_save_pipe_error_and_nonzero_exit_cleaning_up_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_root, central_dir, pilot_dir = create_source_tree(base / "repo")

            # Case 1: BrokenPipeError during streaming
            out_pipe = base / "release-pipe-err"
            fake_pipe = FakeDockerRunner(default_images(), save_raise_oserror=True)
            with self.assertRaises(package.PackageError):
                package.build_release(
                    central_image="diagspan-central:local",
                    mysql_image="mysql:8.4",
                    edge_image="nginx:stable-alpine",
                    version="0.3.0-pilot.1",
                    output_dir=out_pipe,
                    pilot_dir=pilot_dir,
                    central_dir=central_dir,
                    repo_root=repo_root,
                    docker_run=fake_pipe.run_cmd,
                    docker_save_popen=fake_pipe.popen_save,
                )
            self.assertFalse(out_pipe.exists())
            self.assertEqual([p.name for p in base.iterdir()], ["repo"])

            # Case 2: Nonzero exit from docker image save
            out_rc = base / "release-rc-err"
            fake_rc = FakeDockerRunner(
                default_images(),
                save_returncode=1,
                save_stderr=b"docker save failed: disk full\n",
            )
            with self.assertRaises(package.PackageError) as ctx:
                package.build_release(
                    central_image="diagspan-central:local",
                    mysql_image="mysql:8.4",
                    edge_image="nginx:stable-alpine",
                    version="0.3.0-pilot.1",
                    output_dir=out_rc,
                    pilot_dir=pilot_dir,
                    central_dir=central_dir,
                    repo_root=repo_root,
                    docker_run=fake_rc.run_cmd,
                    docker_save_popen=fake_rc.popen_save,
                )
            self.assertIn("save", str(ctx.exception).lower())
            self.assertFalse(out_rc.exists())
            self.assertEqual([p.name for p in base.iterdir()], ["repo"])

            # Case 3: Empty stream from docker image save
            out_empty = base / "release-empty-err"
            fake_empty = FakeDockerRunner(default_images(), save_chunks=[])
            with self.assertRaises(package.PackageError):
                package.build_release(
                    central_image="diagspan-central:local",
                    mysql_image="mysql:8.4",
                    edge_image="nginx:stable-alpine",
                    version="0.3.0-pilot.1",
                    output_dir=out_empty,
                    pilot_dir=pilot_dir,
                    central_dir=central_dir,
                    repo_root=repo_root,
                    docker_run=fake_empty.run_cmd,
                    docker_save_popen=fake_empty.popen_save,
                )
            self.assertFalse(out_empty.exists())

    def test_validates_paths_cli_args_existing_output_and_missing_source_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo_root, central_dir, pilot_dir = create_source_tree(base / "repo")

            # Relative output path rejected
            with self.assertRaises(package.PackageError):
                package.parse_args(
                    [
                        "--central",
                        "diagspan-central:local",
                        "--version",
                        "0.3.0-pilot.1",
                        "--output",
                        "relative/out",
                    ]
                )

            # Invalid version rejected
            with self.assertRaises(package.PackageError):
                package.parse_args(
                    [
                        "--central",
                        "diagspan-central:local",
                        "--version",
                        "../bad",
                        "--output",
                        str(base / "out"),
                    ]
                )

            # Existing output directory rejected
            existing_out = base / "already-exists"
            existing_out.mkdir()
            fake = FakeDockerRunner(default_images())
            with self.assertRaises(package.PackageError):
                package.build_release(
                    central_image="diagspan-central:local",
                    mysql_image="mysql:8.4",
                    edge_image="nginx:stable-alpine",
                    version="0.3.0-pilot.1",
                    output_dir=existing_out,
                    pilot_dir=pilot_dir,
                    central_dir=central_dir,
                    repo_root=repo_root,
                    docker_run=fake.run_cmd,
                    docker_save_popen=fake.popen_save,
                )

            # Missing required source file (pilot.py) rejected before docker calls
            (pilot_dir / "pilot.py").unlink()
            out_missing = base / "release-missing"
            fake_missing = FakeDockerRunner(default_images())
            with self.assertRaises(package.PackageError) as ctx:
                package.build_release(
                    central_image="diagspan-central:local",
                    mysql_image="mysql:8.4",
                    edge_image="nginx:stable-alpine",
                    version="0.3.0-pilot.1",
                    output_dir=out_missing,
                    pilot_dir=pilot_dir,
                    central_dir=central_dir,
                    repo_root=repo_root,
                    docker_run=fake_missing.run_cmd,
                    docker_save_popen=fake_missing.popen_save,
                )
            self.assertIn("pilot.py", str(ctx.exception))
            self.assertEqual(fake_missing.commands, [])

    def test_fails_closed_if_compose_missing_expected_build_or_image_blocks(self) -> None:
        with self.assertRaises(package.PackageError):
            package.transform_compose_yml(
                "services:\n  mysql:\n    image: mysql:8.4\n  central:\n    restart: always\n",
                central_alias="diagspan-pilot/central:1111222233334444",
                mysql_alias="diagspan-pilot/mysql:abcdef0123456789",
            )

        with self.assertRaises(package.PackageError):
            package.transform_compose_edge_yml(
                "services:\n  central:\n    ports: !reset []\n",
                edge_alias="diagspan-pilot/edge:9999888877776666",
            )


if __name__ == "__main__":
    unittest.main()
