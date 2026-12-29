"""Black-box package-level tests for deploy/central/update/package.py (no Docker daemon).

Exercises CLI validation, synthetic docker-save tar verification, artifact/checksum
generation, overwrite protection, tampered payload refusal before any docker call,
and invalid CWD refusal before docker load.
"""

import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

UPDATE_DIR = Path(__file__).resolve().parent
PACKAGE_PY = UPDATE_DIR / "package.py"
IMAGE_REPO = "yufeiyohi/diagspan-central"
DEFAULT_SOURCE_URL = "https://github.com/yufeiyohi/diagspan"
DEFAULT_REVISION = "0123456789abcdef0123456789abcdef01234567"


def _make_tar_bytes(entries: Sequence[Tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_image_spec(
    *,
    repo_tags: Sequence[str],
    version_label: Optional[str],
    source_label: Optional[str] = DEFAULT_SOURCE_URL,
    revision_label: Optional[str] = DEFAULT_REVISION,
    os_name: str = "linux",
    architecture: str = "amd64",
    user: str = "app",
    marker: str = "primary",
) -> Tuple[Dict[str, object], List[Tuple[str, bytes]]]:
    layer_tar = _make_tar_bytes(
        [(f"app/{marker}.txt", f"synthetic-layer:{marker}:{version_label or ''}\n".encode("utf-8"))]
    )
    layer_sha256 = hashlib.sha256(layer_tar).hexdigest()
    layer_path = f"{layer_sha256}/layer.tar"

    labels: Dict[str, str] = {}
    if version_label is not None:
        labels["org.opencontainers.image.version"] = version_label
    if source_label is not None:
        labels["org.opencontainers.image.source"] = source_label
    if revision_label is not None:
        labels["org.opencontainers.image.revision"] = revision_label

    config_obj = {
        "architecture": architecture,
        "os": os_name,
        "created": "2026-01-01T00:00:00Z",
        "config": {
            "User": user,
            "Labels": labels,
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [f"sha256:{layer_sha256}"],
        },
    }
    config_bytes = json.dumps(config_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    config_sha256 = hashlib.sha256(config_bytes).hexdigest()
    config_path = f"{config_sha256}.json"

    manifest_entry: Dict[str, object] = {
        "Config": config_path,
        "RepoTags": list(repo_tags),
        "Layers": [layer_path],
    }
    return manifest_entry, [(config_path, config_bytes), (layer_path, layer_tar)]


def _build_docker_save_tar(
    specs: Sequence[Tuple[Dict[str, object], List[Tuple[str, bytes]]]]
) -> bytes:
    manifest = [entry for entry, _ in specs]
    tar_entries: List[Tuple[str, bytes]] = []
    for _, files in specs:
        tar_entries.extend(files)
    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    tar_entries.append(("manifest.json", manifest_bytes))
    return _make_tar_bytes(tar_entries)


def _json_blob(obj: object) -> Tuple[bytes, str]:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return raw, f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _build_oci_save_tar(
    *,
    to_version: str = "0.3.1",
    attestation_kind: str = "docker29",
    attestation_tagged: bool = False,
    wrong_subject: bool = False,
    attestation_layers: Optional[List[Dict[str, object]]] = None,
    corrupt_attestation_blob: bool = False,
    wrong_attestation_size: bool = False,
    extra_image_manifest: bool = False,
    nested_index: bool = False,
) -> bytes:
    target_ref = f"{IMAGE_REPO}:{to_version}"
    layer_tar = _make_tar_bytes(
        [("app/primary.txt", f"synthetic-oci-layer:{to_version}\n".encode("utf-8"))]
    )
    layer_hex = hashlib.sha256(layer_tar).hexdigest()
    config_bytes, config_digest = _json_blob(
        {
            "architecture": "amd64",
            "os": "linux",
            "created": "2026-01-01T00:00:00Z",
            "config": {
                "User": "app",
                "Labels": {
                    "org.opencontainers.image.version": to_version,
                    "org.opencontainers.image.source": DEFAULT_SOURCE_URL,
                    "org.opencontainers.image.revision": DEFAULT_REVISION,
                },
            },
            "rootfs": {"type": "layers", "diff_ids": [f"sha256:{layer_hex}"]},
        }
    )
    config_hex = config_digest.split(":", 1)[1]

    main_manifest_bytes, main_manifest_digest = _json_blob(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": len(config_bytes),
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": f"sha256:{layer_hex}",
                    "size": len(layer_tar),
                }
            ],
        }
    )
    main_manifest_hex = main_manifest_digest.split(":", 1)[1]

    blobs: Dict[str, bytes] = {
        f"blobs/sha256/{config_hex}": config_bytes,
        f"blobs/sha256/{layer_hex}": layer_tar,
        f"blobs/sha256/{main_manifest_hex}": main_manifest_bytes,
    }

    main_desc: Dict[str, object] = {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": main_manifest_digest,
        "size": len(main_manifest_bytes),
        "platform": {"architecture": "amd64", "os": "linux"},
    }
    if not nested_index:
        main_desc["annotations"] = {
            "io.containerd.image.name": f"docker.io/{target_ref}",
            "org.opencontainers.image.ref.name": to_version,
        }

    manifests: List[Dict[str, object]] = [main_desc]
    if attestation_kind != "none":
        att_cfg_bytes, att_cfg_digest = _json_blob(
            {"architecture": "unknown", "os": "unknown"}
        )
        in_toto_bytes, in_toto_digest = _json_blob(
            {"_type": "https://in-toto.io/Statement/v0.1"}
        )
        layers = (
            attestation_layers
            if attestation_layers is not None
            else [
                {
                    "mediaType": "application/vnd.in-toto+json",
                    "digest": in_toto_digest,
                    "size": len(in_toto_bytes),
                }
            ]
        )
        att_manifest_bytes, att_manifest_digest = _json_blob(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": att_cfg_digest,
                    "size": len(att_cfg_bytes),
                },
                "layers": layers,
            }
        )
        att_manifest_hex = att_manifest_digest.split(":", 1)[1]
        blobs[f"blobs/sha256/{att_manifest_hex}"] = (
            att_manifest_bytes + b"\n"
            if corrupt_attestation_blob
            else att_manifest_bytes
        )

        subject = f"sha256:{'0' * 64}" if wrong_subject else main_manifest_digest
        att_annotations: Dict[str, object] = {}
        att_desc: Dict[str, object] = {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": att_manifest_digest,
            "size": len(att_manifest_bytes) + (1 if wrong_attestation_size else 0),
        }
        if attestation_kind == "docker29":
            att_annotations["io.containerd.manifest.subject"] = subject
        elif attestation_kind == "buildkit":
            att_annotations["vnd.docker.reference.type"] = "attestation-manifest"
            att_annotations["vnd.docker.reference.digest"] = subject
            att_desc["platform"] = {"architecture": "unknown", "os": "unknown"}
        elif attestation_kind == "buildkit_no_subject":
            att_annotations["vnd.docker.reference.type"] = "attestation-manifest"
            att_desc["platform"] = {"architecture": "unknown", "os": "unknown"}
        if attestation_tagged:
            att_annotations["org.opencontainers.image.ref.name"] = to_version
        att_desc["annotations"] = att_annotations
        manifests.append(att_desc)

    if extra_image_manifest:
        extra_cfg_bytes, extra_cfg_digest = _json_blob(
            {"architecture": "amd64", "os": "linux"}
        )
        extra_manifest_bytes, extra_manifest_digest = _json_blob(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": extra_cfg_digest,
                    "size": len(extra_cfg_bytes),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.oci.image.layer.v1.tar",
                        "digest": f"sha256:{layer_hex}",
                        "size": len(layer_tar),
                    }
                ],
            }
        )
        extra_manifest_hex = extra_manifest_digest.split(":", 1)[1]
        blobs[f"blobs/sha256/{extra_manifest_hex}"] = extra_manifest_bytes
        manifests.append(
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": extra_manifest_digest,
                "size": len(extra_manifest_bytes),
                "platform": {"architecture": "amd64", "os": "linux"},
            }
        )

    if nested_index:
        inner_index_bytes, inner_index_digest = _json_blob(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": manifests,
            }
        )
        inner_index_hex = inner_index_digest.split(":", 1)[1]
        blobs[f"blobs/sha256/{inner_index_hex}"] = inner_index_bytes
        top_manifests: List[Dict[str, object]] = [
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": inner_index_digest,
                "size": len(inner_index_bytes),
                "annotations": {
                    "io.containerd.image.name": f"docker.io/{target_ref}",
                    "org.opencontainers.image.ref.name": to_version,
                },
            }
        ]
    else:
        top_manifests = manifests

    index_bytes, _ = _json_blob(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": top_manifests,
        }
    )
    manifest_bytes = json.dumps(
        [
            {
                "Config": f"blobs/sha256/{config_hex}",
                "RepoTags": [target_ref],
                "Layers": [f"blobs/sha256/{layer_hex}"],
            }
        ],
        separators=(",", ":"),
    ).encode("utf-8")

    tar_entries: List[Tuple[str, bytes]] = list(blobs.items())
    tar_entries.append(("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'))
    tar_entries.append(("index.json", index_bytes))
    tar_entries.append(("manifest.json", manifest_bytes))
    return _make_tar_bytes(tar_entries)


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _write_builder_docker_stub(bin_dir: Path) -> None:
    """Create a PATH stub `docker` supporting only `docker [image] save`."""
    script = (
        f"#!{sys.executable}\n"
        "import json\n"
        "import os\n"
        "import sys\n"
        "\n"
        "args = sys.argv[1:]\n"
        "log_path = os.environ.get('STUB_DOCKER_LOG')\n"
        "if log_path:\n"
        "    with open(log_path, 'a', encoding='utf-8') as fh:\n"
        "        fh.write(json.dumps(args) + '\\n')\n"
        "\n"
        "forced_rc = int(os.environ.get('STUB_DOCKER_EXIT', '0'))\n"
        "if forced_rc != 0:\n"
        "    sys.stderr.write('stub docker forced failure\\n')\n"
        "    sys.exit(forced_rc)\n"
        "\n"
        "if len(args) >= 2 and args[0] == 'image' and args[1] == 'save':\n"
        "    rest = args[2:]\n"
        "elif len(args) >= 1 and args[0] == 'save':\n"
        "    rest = args[1:]\n"
        "else:\n"
        "    sys.stderr.write(\n"
        "        'stub docker: unsupported command %r (builder must use image save, not inspect)\\n'\n"
        "        % (args,)\n"
        "    )\n"
        "    sys.exit(99)\n"
        "\n"
        "output_path = None\n"
        "positional = []\n"
        "idx = 0\n"
        "while idx < len(rest):\n"
        "    tok = rest[idx]\n"
        "    if tok == '--platform':\n"
        "        if idx + 1 >= len(rest):\n"
        "            sys.stderr.write('stub docker: missing value for --platform\\n')\n"
        "            sys.exit(98)\n"
        "        platform_val = rest[idx + 1]\n"
        "        if platform_val != 'linux/amd64':\n"
        "            sys.stderr.write('stub docker: unexpected platform %r\\n' % (platform_val,))\n"
        "            sys.exit(98)\n"
        "        idx += 2\n"
        "    elif tok.startswith('--platform='):\n"
        "        platform_val = tok.split('=', 1)[1]\n"
        "        if platform_val != 'linux/amd64':\n"
        "            sys.stderr.write('stub docker: unexpected platform %r\\n' % (platform_val,))\n"
        "            sys.exit(98)\n"
        "        idx += 1\n"
        "    elif tok in ('-o', '--output'):\n"
        "        if idx + 1 >= len(rest):\n"
        "            sys.stderr.write('stub docker: missing value for output\\n')\n"
        "            sys.exit(98)\n"
        "        output_path = rest[idx + 1]\n"
        "        idx += 2\n"
        "    elif tok.startswith('--output='):\n"
        "        output_path = tok.split('=', 1)[1]\n"
        "        idx += 1\n"
        "    elif tok.startswith('-'):\n"
        "        sys.stderr.write('stub docker: unsupported save option %r\\n' % (tok,))\n"
        "        sys.exit(98)\n"
        "    else:\n"
        "        positional.append(tok)\n"
        "        idx += 1\n"
        "\n"
        "if len(positional) != 1:\n"
        "    sys.stderr.write('stub docker: expected single image ref, got %r\\n' % (positional,))\n"
        "    sys.exit(98)\n"
        "\n"
        "tar_path = os.environ.get('STUB_DOCKER_TAR', '')\n"
        "if not tar_path or not os.path.isfile(tar_path):\n"
        "    sys.stderr.write('stub docker: STUB_DOCKER_TAR not configured\\n')\n"
        "    sys.exit(97)\n"
        "\n"
        "with open(tar_path, 'rb') as fh:\n"
        "    payload = fh.read()\n"
        "\n"
        "if output_path:\n"
        "    with open(output_path, 'wb') as out_fh:\n"
        "        out_fh.write(payload)\n"
        "else:\n"
        "    sys.stdout.buffer.write(payload)\n"
        "    sys.stdout.buffer.flush()\n"
    )
    _write_executable(bin_dir / "docker", script)


def _write_sentinel_docker_stubs(bin_dir: Path) -> None:
    """Create `docker` and `docker-compose` stubs that record any call and fail."""
    for tool in ("docker", "docker-compose"):
        script = (
            f"#!{sys.executable}\n"
            "import json\n"
            "import os\n"
            "import sys\n"
            "\n"
            "log_path = os.environ.get('STUB_SENTINEL_LOG')\n"
            "if log_path:\n"
            "    with open(log_path, 'a', encoding='utf-8') as fh:\n"
            f"        fh.write(json.dumps([{tool!r}] + sys.argv[1:]) + '\\n')\n"
            f"sys.stderr.write('sentinel {tool} must not be invoked\\n')\n"
            "sys.exit(97)\n"
        )
        _write_executable(bin_dir / tool, script)


def _write_runtime_guard_stubs(bin_dir: Path) -> None:
    """Create runtime stubs allowing version/info probes while logging all calls and blocking load/mutations."""
    docker_script = (
        f"#!{sys.executable}\n"
        "import json\n"
        "import os\n"
        "import sys\n"
        "\n"
        "args = sys.argv[1:]\n"
        "log_path = os.environ.get('STUB_RUNTIME_LOG')\n"
        "if log_path:\n"
        "    with open(log_path, 'a', encoding='utf-8') as fh:\n"
        "        fh.write(json.dumps(['docker'] + args) + '\\n')\n"
        "\n"
        "if args in (['--version'], ['version']):\n"
        "    print('Docker version 24.0.9, build stub')\n"
        "    sys.exit(0)\n"
        "if len(args) >= 2 and args[0] == 'compose' and args[1] in ('version', '--version'):\n"
        "    print('Docker Compose version v2.24.6')\n"
        "    sys.exit(0)\n"
        "if args and args[0] == 'info':\n"
        "    fmt = None\n"
        "    for idx, tok in enumerate(args[1:], start=1):\n"
        "        if tok in ('-f', '--format') and idx + 1 < len(args):\n"
        "            fmt = args[idx + 1]\n"
        "        elif tok.startswith('--format='):\n"
        "            fmt = tok.split('=', 1)[1]\n"
        "    if fmt is not None:\n"
        "        if 'json' in fmt:\n"
        "            print(json.dumps({'OSType': 'linux', 'Architecture': 'x86_64', 'ServerVersion': '24.0.9'}))\n"
        "        else:\n"
        "            out = fmt.replace('{{.OSType}}', 'linux').replace('{{.Architecture}}', 'x86_64').replace('{{.ServerVersion}}', '24.0.9')\n"
        "            print(out)\n"
        "    else:\n"
        "        print('Server:')\n"
        "        print(' Server Version: 24.0.9')\n"
        "        print(' OSType: linux')\n"
        "        print(' Architecture: x86_64')\n"
        "    sys.exit(0)\n"
        "\n"
        "sys.stderr.write('runtime guard stub blocked docker %r\\n' % (args,))\n"
        "sys.exit(96)\n"
    )
    compose_script = (
        f"#!{sys.executable}\n"
        "import json\n"
        "import os\n"
        "import sys\n"
        "\n"
        "args = sys.argv[1:]\n"
        "log_path = os.environ.get('STUB_RUNTIME_LOG')\n"
        "if log_path:\n"
        "    with open(log_path, 'a', encoding='utf-8') as fh:\n"
        "        fh.write(json.dumps(['docker-compose'] + args) + '\\n')\n"
        "\n"
        "if args in (['--version'], ['version']):\n"
        "    print('docker-compose version 1.29.2, build stub')\n"
        "    sys.exit(0)\n"
        "\n"
        "sys.stderr.write('runtime guard stub blocked docker-compose %r\\n' % (args,))\n"
        "sys.exit(96)\n"
    )
    _write_executable(bin_dir / "docker", docker_script)
    _write_executable(bin_dir / "docker-compose", compose_script)


def _hub_compose_yaml(image_ref: str = f"{IMAGE_REPO}:0.3.0") -> str:
    return (
        "# External MySQL deployment option (pull-only image; no bundled MySQL container).\n"
        "services:\n"
        "  central:\n"
        f"    image: {image_ref}\n"
        "    restart: unless-stopped\n"
        "    ports:\n"
        '      - "127.0.0.1:${CENTRAL_HTTP_PORT:-8080}:8080"\n'
        "    environment:\n"
        '      LDAPTLS_REQCERT: "demand"\n'
        "      Central__Storage__ConnectionString: ${CENTRAL_MYSQL_CONNECTION_STRING:?Set connection string}\n"
        "    volumes:\n"
        "      - central_dp_keys:/var/lib/diagspan-central/keys\n"
        "    networks:\n"
        "      - central_egress\n"
        "\n"
        "networks:\n"
        "  central_egress:\n"
        "    driver: bridge\n"
        "\n"
        "volumes:\n"
        "  central_dp_keys:\n"
    )


def _read_jsonl(path: Path) -> List[List[str]]:
    if not path.exists():
        return []
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


class TestUpdatePackaging(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="diagspan-update-test-")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _base_env(self, bin_dir: Path, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("DOCKER_") and k != "COMPOSE_FILE"
        }
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '/usr/bin:/bin')}"
        env["DOCKER_HOST"] = "unix:///nonexistent-diagspan-update-test-docker.sock"
        if extra:
            env.update(extra)
        return env

    def _run_package(
        self,
        args: Sequence[str],
        *,
        bin_dir: Path,
        extra_env: Optional[Dict[str, str]] = None,
        cwd: Optional[Path] = None,
    ) -> subprocess.CompletedProcess:
        self.assertTrue(
            PACKAGE_PY.is_file(),
            f"Expected update packager at {PACKAGE_PY}",
        )
        return subprocess.run(
            [sys.executable, str(PACKAGE_PY), *args],
            cwd=str(cwd or self.root),
            env=self._base_env(bin_dir, extra_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )

    def _build_valid_package(
        self,
        *,
        from_version: str = "0.3.0",
        to_version: str = "0.3.1",
        tag_subdir: str = "valid",
    ) -> Tuple[Path, Path, Path, List[List[str]]]:
        case_dir = self.root / tag_subdir
        bin_dir = case_dir / "bin"
        out_dir = case_dir / "out"
        bin_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)

        _write_builder_docker_stub(bin_dir)
        tar_path = case_dir / f"image-{to_version}.tar"
        tar_path.write_bytes(
            _build_docker_save_tar(
                [
                    _make_image_spec(
                        repo_tags=[f"{IMAGE_REPO}:{to_version}"],
                        version_label=to_version,
                    )
                ]
            )
        )
        log_path = case_dir / "docker.log"
        proc = self._run_package(
            [
                "--from-version",
                from_version,
                "--to-version",
                to_version,
                "--rollback-compatible",
                "--output-dir",
                str(out_dir),
            ],
            bin_dir=bin_dir,
            extra_env={
                "STUB_DOCKER_TAR": str(tar_path),
                "STUB_DOCKER_LOG": str(log_path),
            },
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"package.py failed ({proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}",
        )
        run_path = out_dir / f"diagspan-update-{to_version}.run"
        sha_path = out_dir / f"diagspan-update-{to_version}.run.sha256"
        return run_path, sha_path, out_dir, _read_jsonl(log_path)

    def test_package_help(self) -> None:
        bin_dir = self.root / "help-bin"
        bin_dir.mkdir()
        _write_sentinel_docker_stubs(bin_dir)
        sentinel_log = self.root / "help-sentinel.log"

        proc = self._run_package(
            ["--help"],
            bin_dir=bin_dir,
            extra_env={"STUB_SENTINEL_LOG": str(sentinel_log)},
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        combined = proc.stdout + proc.stderr
        for flag in ("--from-version", "--to-version", "--rollback-compatible", "--output-dir"):
            self.assertIn(flag, combined)
        self.assertEqual(_read_jsonl(sentinel_log), [])

    def test_missing_or_invalid_compatibility_and_versions_rejected(self) -> None:
        bin_dir = self.root / "compat-bin"
        bin_dir.mkdir()
        _write_sentinel_docker_stubs(bin_dir)

        cases = [
            (
                "missing_rollback_compatible",
                ["--from-version", "0.3.0", "--to-version", "0.3.1"],
            ),
            (
                "abbreviated_rollback_compatible",
                ["--from-version", "0.3.0", "--to-version", "0.3.1", "--rollback"],
            ),
            (
                "unknown_compatibility_flag",
                ["--from-version", "0.3.0", "--to-version", "0.3.1", "--rollback-incompatible"],
            ),
            (
                "same_version",
                ["--from-version", "0.3.1", "--to-version", "0.3.1", "--rollback-compatible"],
            ),
            (
                "backward_version",
                ["--from-version", "0.3.2", "--to-version", "0.3.1", "--rollback-compatible"],
            ),
            (
                "numeric_backward_multidigit",
                ["--from-version", "0.3.10", "--to-version", "0.3.2", "--rollback-compatible"],
            ),
            (
                "source_outside_0_3_x",
                ["--from-version", "0.2.0", "--to-version", "0.3.1", "--rollback-compatible"],
            ),
            (
                "target_outside_0_3_x",
                ["--from-version", "0.3.0", "--to-version", "0.4.0", "--rollback-compatible"],
            ),
            (
                "prerelease_suffix",
                ["--from-version", "0.3.0", "--to-version", "0.3.1-beta.1", "--rollback-compatible"],
            ),
            (
                "leading_zero_patch",
                ["--from-version", "0.3.0", "--to-version", "0.3.01", "--rollback-compatible"],
            ),
            (
                "v_prefixed_version",
                ["--from-version", "0.3.0", "--to-version", "v0.3.1", "--rollback-compatible"],
            ),
        ]

        for name, base_args in cases:
            with self.subTest(case=name):
                out_dir = self.root / f"compat-out-{name}"
                out_dir.mkdir()
                sentinel_log = self.root / f"compat-sentinel-{name}.log"
                proc = self._run_package(
                    [*base_args, "--output-dir", str(out_dir)],
                    bin_dir=bin_dir,
                    extra_env={"STUB_SENTINEL_LOG": str(sentinel_log)},
                )
                self.assertNotEqual(proc.returncode, 0, msg=f"{name} unexpectedly succeeded")
                self.assertEqual(list(out_dir.iterdir()), [], msg=f"{name} left output files")
                self.assertEqual(
                    _read_jsonl(sentinel_log),
                    [],
                    msg=f"{name} invoked docker before rejecting CLI options",
                )

    def test_rejects_wrong_tag_version_arch_and_extra_images(self) -> None:
        bin_dir = self.root / "tar-bin"
        bin_dir.mkdir()
        _write_builder_docker_stub(bin_dir)

        cases = [
            (
                "wrong_tag_version",
                _build_docker_save_tar(
                    [
                        _make_image_spec(
                            repo_tags=[f"{IMAGE_REPO}:0.3.2"],
                            version_label="0.3.1",
                        )
                    ]
                ),
                0,
            ),
            (
                "wrong_repo_name",
                _build_docker_save_tar(
                    [
                        _make_image_spec(
                            repo_tags=["otheruser/diagspan-central:0.3.1"],
                            version_label="0.3.1",
                        )
                    ]
                ),
                0,
            ),
            (
                "missing_repo_tags",
                _build_docker_save_tar(
                    [
                        _make_image_spec(
                            repo_tags=[],
                            version_label="0.3.1",
                        )
                    ]
                ),
                0,
            ),
            (
                "multiple_repo_tags",
                _build_docker_save_tar(
                    [
                        _make_image_spec(
                            repo_tags=[f"{IMAGE_REPO}:0.3.1", f"{IMAGE_REPO}:latest"],
                            version_label="0.3.1",
                        )
                    ]
                ),
                0,
            ),
            (
                "wrong_version_label",
                _build_docker_save_tar(
                    [
                        _make_image_spec(
                            repo_tags=[f"{IMAGE_REPO}:0.3.1"],
                            version_label="0.3.0",
                        )
                    ]
                ),
                0,
            ),
            (
                "missing_version_label",
                _build_docker_save_tar(
                    [
                        _make_image_spec(
                            repo_tags=[f"{IMAGE_REPO}:0.3.1"],
                            version_label=None,
                        )
                    ]
                ),
                0,
            ),
            (
                "wrong_architecture_arm64",
                _build_docker_save_tar(
                    [
                        _make_image_spec(
                            repo_tags=[f"{IMAGE_REPO}:0.3.1"],
                            version_label="0.3.1",
                            architecture="arm64",
                        )
                    ]
                ),
                0,
            ),
            (
                "wrong_os_windows",
                _build_docker_save_tar(
                    [
                        _make_image_spec(
                            repo_tags=[f"{IMAGE_REPO}:0.3.1"],
                            version_label="0.3.1",
                            os_name="windows",
                        )
                    ]
                ),
                0,
            ),
            (
                "extra_image_in_manifest",
                _build_docker_save_tar(
                    [
                        _make_image_spec(
                            repo_tags=[f"{IMAGE_REPO}:0.3.1"],
                            version_label="0.3.1",
                            marker="primary",
                        ),
                        _make_image_spec(
                            repo_tags=["busybox:latest"],
                            version_label="1.36",
                            marker="extra",
                        ),
                    ]
                ),
                0,
            ),
            (
                "docker_save_failure",
                b"",
                1,
            ),
        ]

        for name, tar_bytes, exit_code in cases:
            with self.subTest(case=name):
                out_dir = self.root / f"tar-out-{name}"
                out_dir.mkdir()
                tar_path = self.root / f"tar-in-{name}.tar"
                tar_path.write_bytes(tar_bytes)
                log_path = self.root / f"tar-log-{name}.log"

                proc = self._run_package(
                    [
                        "--from-version",
                        "0.3.0",
                        "--to-version",
                        "0.3.1",
                        "--rollback-compatible",
                        "--output-dir",
                        str(out_dir),
                    ],
                    bin_dir=bin_dir,
                    extra_env={
                        "STUB_DOCKER_TAR": str(tar_path),
                        "STUB_DOCKER_LOG": str(log_path),
                        "STUB_DOCKER_EXIT": str(exit_code),
                    },
                )
                self.assertNotEqual(proc.returncode, 0, msg=f"{name} unexpectedly succeeded")
                self.assertEqual(list(out_dir.iterdir()), [], msg=f"{name} left output files")
                if exit_code != 0:
                    self.assertNotIn("stub docker forced failure", proc.stderr)
                    self.assertNotIn("stub docker forced failure", proc.stdout)
                calls = _read_jsonl(log_path)
                for call in calls:
                    self.assertNotIn("inspect", call, msg=f"Builder must not invoke docker inspect: {call}")

    def test_oci_attestation_accepted_and_invalid_rejected(self) -> None:
        bin_dir = self.root / "oci-bin"
        bin_dir.mkdir()
        _write_builder_docker_stub(bin_dir)

        accepted_cases = [
            ("docker29_provenance_no_platform", _build_oci_save_tar(attestation_kind="docker29")),
            (
                "buildkit_nested_index_attestation",
                _build_oci_save_tar(attestation_kind="buildkit", nested_index=True),
            ),
        ]
        for name, tar_bytes in accepted_cases:
            with self.subTest(accepted=name):
                out_dir = self.root / f"oci-ok-{name}"
                out_dir.mkdir()
                tar_path = self.root / f"oci-ok-{name}.tar"
                tar_path.write_bytes(tar_bytes)
                proc = self._run_package(
                    [
                        "--from-version",
                        "0.3.0",
                        "--to-version",
                        "0.3.1",
                        "--rollback-compatible",
                        "--output-dir",
                        str(out_dir),
                    ],
                    bin_dir=bin_dir,
                    extra_env={"STUB_DOCKER_TAR": str(tar_path)},
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"{name} failed: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                )
                self.assertTrue((out_dir / "diagspan-update-0.3.1.run").is_file())
                self.assertTrue((out_dir / "diagspan-update-0.3.1.run.sha256").is_file())

        rejected_cases = [
            (
                "tagged_provenance_attestation",
                _build_oci_save_tar(attestation_kind="docker29", attestation_tagged=True),
            ),
            (
                "wrong_subject_attestation",
                _build_oci_save_tar(attestation_kind="docker29", wrong_subject=True),
            ),
            (
                "non_in_toto_layer_attestation",
                _build_oci_save_tar(
                    attestation_kind="docker29",
                    attestation_layers=[
                        {
                            "mediaType": "application/vnd.in-toto+json",
                            "digest": f"sha256:{'1' * 64}",
                            "size": 2,
                        },
                        {
                            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                            "digest": f"sha256:{'2' * 64}",
                            "size": 2,
                        },
                    ],
                ),
            ),
            (
                "empty_layers_attestation",
                _build_oci_save_tar(attestation_kind="docker29", attestation_layers=[]),
            ),
            (
                "corrupt_attestation_blob_digest",
                _build_oci_save_tar(attestation_kind="docker29", corrupt_attestation_blob=True),
            ),
            (
                "wrong_attestation_blob_size",
                _build_oci_save_tar(attestation_kind="docker29", wrong_attestation_size=True),
            ),
            (
                "buildkit_annotation_without_subject",
                _build_oci_save_tar(attestation_kind="buildkit_no_subject", nested_index=True),
            ),
            (
                "extra_untagged_image_in_index",
                _build_oci_save_tar(attestation_kind="none", extra_image_manifest=True),
            ),
        ]
        for name, tar_bytes in rejected_cases:
            with self.subTest(rejected=name):
                out_dir = self.root / f"oci-bad-{name}"
                out_dir.mkdir()
                tar_path = self.root / f"oci-bad-{name}.tar"
                tar_path.write_bytes(tar_bytes)
                proc = self._run_package(
                    [
                        "--from-version",
                        "0.3.0",
                        "--to-version",
                        "0.3.1",
                        "--rollback-compatible",
                        "--output-dir",
                        str(out_dir),
                    ],
                    bin_dir=bin_dir,
                    extra_env={"STUB_DOCKER_TAR": str(tar_path)},
                )
                self.assertNotEqual(proc.returncode, 0, msg=f"{name} unexpectedly succeeded")
                self.assertEqual(list(out_dir.iterdir()), [], msg=f"{name} left output files")

    def test_positive_package_outputs_sha256_and_run_help(self) -> None:
        run_path, sha_path, out_dir, docker_calls = self._build_valid_package(
            from_version="0.3.0",
            to_version="0.3.1",
            tag_subdir="positive-031",
        )

        self.assertEqual(
            sorted(p.name for p in out_dir.iterdir()),
            ["diagspan-update-0.3.1.run", "diagspan-update-0.3.1.run.sha256"],
        )

        # Builder must save the exact target tag and never call docker inspect.
        self.assertGreaterEqual(len(docker_calls), 1)
        for call in docker_calls:
            self.assertNotIn("inspect", call)
        self.assertTrue(
            any("save" in call and f"{IMAGE_REPO}:0.3.1" in call for call in docker_calls),
            msg=f"Expected docker save for {IMAGE_REPO}:0.3.1, got {docker_calls}",
        )

        run_bytes = run_path.read_bytes()
        self.assertTrue(run_bytes.startswith(b"#!"), msg=".run must begin with a shell shebang")
        self.assertGreater(
            run_bytes.find(b"\x1f\x8b\x08"),
            0,
            msg=".run must embed an appended gzip docker save tar",
        )

        expected_sha = hashlib.sha256(run_bytes).hexdigest()
        sha_lines = sha_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(sha_lines), 1, msg=f"Unexpected .sha256 content: {sha_lines!r}")
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", sha_lines[0])
        self.assertIsNotNone(match, msg=f"Invalid sha256sum sidecar format: {sha_lines[0]!r}")
        assert match is not None
        self.assertEqual(match.group(1), expected_sha)
        self.assertEqual(match.group(2), run_path.name)

        # Running the generated .run with --help must succeed without touching docker.
        sentinel_bin = self.root / "run-help-bin"
        sentinel_bin.mkdir()
        _write_sentinel_docker_stubs(sentinel_bin)
        sentinel_log = self.root / "run-help-sentinel.log"

        help_proc = subprocess.run(
            ["bash", str(run_path), "--help"],
            cwd=str(self.root),
            env=self._base_env(sentinel_bin, {"STUB_SENTINEL_LOG": str(sentinel_log)}),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            help_proc.returncode,
            0,
            f".run --help failed: stdout={help_proc.stdout!r} stderr={help_proc.stderr!r}",
        )
        help_text = help_proc.stdout + help_proc.stderr
        self.assertIn("--check", help_text)
        self.assertIn("--rollback", help_text)
        self.assertEqual(_read_jsonl(sentinel_log), [])

        # Relative invocation with CDPATH set must resolve bundle cleanly.
        rel_help_proc = subprocess.run(
            ["bash", f"{out_dir.name}/{run_path.name}", "--help"],
            cwd=str(out_dir.parent),
            env=self._base_env(
                sentinel_bin,
                {"STUB_SENTINEL_LOG": str(sentinel_log), "CDPATH": str(self.root)},
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            rel_help_proc.returncode,
            0,
            f"relative .run --help with CDPATH failed: {rel_help_proc.stderr!r}",
        )
        self.assertEqual(_read_jsonl(sentinel_log), [])

    def test_positive_numeric_multidigit_forward_version(self) -> None:
        run_path, sha_path, _, _ = self._build_valid_package(
            from_version="0.3.2",
            to_version="0.3.10",
            tag_subdir="positive-0310",
        )
        self.assertTrue(run_path.is_file())
        self.assertTrue(sha_path.is_file())
        digest = hashlib.sha256(run_path.read_bytes()).hexdigest()
        self.assertEqual(
            sha_path.read_text(encoding="utf-8").strip(),
            f"{digest}  diagspan-update-0.3.10.run",
        )

    def test_no_overwrite_existing_artifacts(self) -> None:
        bin_dir = self.root / "no-overwrite-bin"
        bin_dir.mkdir()
        _write_builder_docker_stub(bin_dir)
        tar_path = self.root / "no-overwrite.tar"
        tar_path.write_bytes(
            _build_docker_save_tar(
                [_make_image_spec(repo_tags=[f"{IMAGE_REPO}:0.3.1"], version_label="0.3.1")]
            )
        )

        # Case 1: existing .run must not be overwritten, nor .run.sha256 created.
        out_run = self.root / "out-existing-run"
        out_run.mkdir()
        existing_run = out_run / "diagspan-update-0.3.1.run"
        existing_run.write_bytes(b"existing-run-sentinel\n")
        proc1 = self._run_package(
            [
                "--from-version",
                "0.3.0",
                "--to-version",
                "0.3.1",
                "--rollback-compatible",
                "--output-dir",
                str(out_run),
            ],
            bin_dir=bin_dir,
            extra_env={"STUB_DOCKER_TAR": str(tar_path)},
        )
        self.assertNotEqual(proc1.returncode, 0)
        self.assertEqual(existing_run.read_bytes(), b"existing-run-sentinel\n")
        self.assertFalse((out_run / "diagspan-update-0.3.1.run.sha256").exists())

        # Case 2: existing .run.sha256 must not be overwritten, nor .run created.
        out_sha = self.root / "out-existing-sha"
        out_sha.mkdir()
        existing_sha = out_sha / "diagspan-update-0.3.1.run.sha256"
        existing_sha.write_bytes(b"existing-sha-sentinel\n")
        proc2 = self._run_package(
            [
                "--from-version",
                "0.3.0",
                "--to-version",
                "0.3.1",
                "--rollback-compatible",
                "--output-dir",
                str(out_sha),
            ],
            bin_dir=bin_dir,
            extra_env={"STUB_DOCKER_TAR": str(tar_path)},
        )
        self.assertNotEqual(proc2.returncode, 0)
        self.assertEqual(existing_sha.read_bytes(), b"existing-sha-sentinel\n")
        self.assertFalse((out_sha / "diagspan-update-0.3.1.run").exists())

    def test_tampered_payload_refuses_before_any_docker(self) -> None:
        run_path, _, _, _ = self._build_valid_package(tag_subdir="tamper-base")
        raw = run_path.read_bytes()
        gzip_start = raw.find(b"\x1f\x8b\x08")
        self.assertGreater(gzip_start, 0)
        self.assertGreater(len(raw) - gzip_start, 40)

        corrupt_buf = bytearray(raw)
        corrupt_buf[gzip_start + 24] ^= 0xFF

        variants = {
            "truncated": raw[:-32],
            "appended": raw + b"\nEXTRA_TRAILING_BYTES\n",
            "corrupt": bytes(corrupt_buf),
        }

        sentinel_bin = self.root / "tamper-sentinel-bin"
        sentinel_bin.mkdir()
        _write_sentinel_docker_stubs(sentinel_bin)

        deploy_dir = self.root / "tamper-deploy"
        deploy_dir.mkdir()
        compose_path = deploy_dir / "compose.yaml"
        env_path = deploy_dir / ".env"
        compose_content = _hub_compose_yaml(f"{IMAGE_REPO}:0.3.0")
        env_content = "CENTRAL_HTTP_PORT=18080\nCENTRAL_INIT_SCHEMA=true\n"
        compose_path.write_text(compose_content, encoding="utf-8")
        env_path.write_text(env_content, encoding="utf-8")

        for variant_name, variant_bytes in variants.items():
            variant_path = self.root / f"tampered-{variant_name}.run"
            variant_path.write_bytes(variant_bytes)
            for mode_args in ([], ["--check"]):
                with self.subTest(variant=variant_name, mode=mode_args):
                    sentinel_log = self.root / f"tamper-log-{variant_name}-{len(mode_args)}.log"
                    proc = subprocess.run(
                        ["bash", str(variant_path), *mode_args],
                        cwd=str(deploy_dir),
                        env=self._base_env(
                            sentinel_bin,
                            {"STUB_SENTINEL_LOG": str(sentinel_log)},
                        ),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=30,
                    )
                    self.assertNotEqual(
                        proc.returncode,
                        0,
                        msg=f"Tampered {variant_name} ({mode_args}) unexpectedly succeeded",
                    )
                    self.assertEqual(
                        _read_jsonl(sentinel_log),
                        [],
                        msg=f"Tampered {variant_name} ({mode_args}) called docker before refusing",
                    )
                    self.assertEqual(compose_path.read_text(encoding="utf-8"), compose_content)
                    self.assertEqual(env_path.read_text(encoding="utf-8"), env_content)

    def test_invalid_cwd_fails_before_docker_load(self) -> None:
        run_path, _, _, _ = self._build_valid_package(tag_subdir="invalid-cwd-base")

        guard_bin = self.root / "runtime-guard-bin"
        guard_bin.mkdir()
        _write_runtime_guard_stubs(guard_bin)

        env_default = "CENTRAL_HTTP_PORT=18080\nCENTRAL_INIT_SCHEMA=true\n"
        extra_mysql_compose = _hub_compose_yaml(f"{IMAGE_REPO}:0.3.0").replace(
            "\nnetworks:\n",
            "\n  mysql:\n    image: mysql:8.4\n\nnetworks:\n",
        )
        build_compose = _hub_compose_yaml(f"{IMAGE_REPO}:0.3.0").replace(
            f"    image: {IMAGE_REPO}:0.3.0\n",
            "    build:\n      context: ../..\n",
        )

        cwd_cases: List[Tuple[str, Dict[str, str]]] = [
            ("empty_dir", {}),
            (
                "compose_file_env_without_compose_yaml",
                {
                    ".env": "COMPOSE_FILE=alt.yaml\nCENTRAL_HTTP_PORT=18080\n",
                    "alt.yaml": _hub_compose_yaml(f"{IMAGE_REPO}:0.3.0"),
                },
            ),
            (
                "wrong_source_version",
                {
                    ".env": env_default,
                    "compose.yaml": _hub_compose_yaml(f"{IMAGE_REPO}:0.3.2"),
                },
            ),
            (
                "already_target_version",
                {
                    ".env": env_default,
                    "compose.yaml": _hub_compose_yaml(f"{IMAGE_REPO}:0.3.1"),
                },
            ),
            (
                "bundled_mysql_extra_service",
                {
                    ".env": env_default,
                    "compose.yaml": extra_mysql_compose,
                },
            ),
            (
                "build_directive_instead_of_image",
                {
                    ".env": env_default,
                    "compose.yaml": build_compose,
                },
            ),
        ]

        forbidden_subcommands = {"load", "up", "down", "rm", "stop", "start", "restart", "prune"}

        for case_name, files in cwd_cases:
            with self.subTest(case=case_name):
                cwd_dir = self.root / f"invalid-cwd-{case_name}"
                cwd_dir.mkdir()
                for rel_name, content in files.items():
                    (cwd_dir / rel_name).write_text(content, encoding="utf-8")

                runtime_log = self.root / f"invalid-cwd-log-{case_name}.log"
                proc = subprocess.run(
                    ["bash", str(run_path)],
                    cwd=str(cwd_dir),
                    env=self._base_env(
                        guard_bin,
                        {"STUB_RUNTIME_LOG": str(runtime_log)},
                    ),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=30,
                )
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    msg=f"Invalid CWD {case_name} unexpectedly succeeded",
                )

                calls = _read_jsonl(runtime_log)
                for call in calls:
                    called_tokens = set(call[1:])
                    self.assertTrue(
                        called_tokens.isdisjoint(forbidden_subcommands),
                        msg=f"Invalid CWD {case_name} invoked forbidden docker op: {call}",
                    )

                for rel_name, expected_content in files.items():
                    self.assertEqual(
                        (cwd_dir / rel_name).read_text(encoding="utf-8"),
                        expected_content,
                        msg=f"Invalid CWD {case_name} mutated {rel_name}",
                    )


if __name__ == "__main__":
    unittest.main()
