#!/usr/bin/env python3
"""Offline Linux amd64 pilot release builder for DiagSpan Central (stdlib only).

Builds a flat, self-contained, read-only release directory without invoking
docker build, pull, push, or delete commands.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable

DEFAULT_MYSQL_IMAGE = "mysql:8.4"
DEFAULT_EDGE_IMAGE = "nginx:stable-alpine"
REQUIRED_OS = "linux"
REQUIRED_ARCH = "amd64"
STREAM_CHUNK_BYTES = 1024 * 1024  # 1 MiB fixed streaming chunk
MAX_STDERR_CAPTURE_BYTES = 16384

VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}$")
IMAGE_ID_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
ALIAS_RE = re.compile(r"^diagspan-pilot/(central|mysql|edge):[0-9a-f]{16}$")

EXPECTED_RELEASE_FILES = (
    ".env.example",
    "LICENSE",
    "README.zh-CN.md",
    "compose.edge.yml",
    "compose.mtls.override.yml",
    "compose.yml",
    "edge/nginx.conf",
    "images.tar.gz",
    "pilot.py",
    "release.json",
)


class PackageError(RuntimeError):
    """Raised when validation, Docker operations, or packaging fails."""


DockerRunFn = Callable[[list[str]], tuple[int, str, str]]
DockerSavePopenFn = Callable[[list[str]], Any]


def _default_docker_run(cmd: list[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise PackageError("docker CLI not found in PATH.") from exc
    except OSError as exc:
        raise PackageError(f"Failed to execute docker CLI: {exc}") from exc
    return proc.returncode, proc.stdout, proc.stderr


def _default_docker_save_popen(aliases: list[str]) -> subprocess.Popen[bytes]:
    cmd = ["docker", "image", "save", *aliases]
    try:
        return subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise PackageError("docker CLI not found in PATH.") from exc
    except OSError as exc:
        raise PackageError(f"Failed to start docker image save: {exc}") from exc


def validate_version(version: str) -> str:
    if not isinstance(version, str) or not VERSION_RE.match(version):
        raise PackageError(
            "Invalid --version: must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$."
        )
    if ".." in version:
        raise PackageError("Invalid --version: '..' is not allowed.")
    return version


def validate_image_ref(ref: str, label: str) -> str:
    if not isinstance(ref, str) or not IMAGE_REF_RE.match(ref):
        raise PackageError(f"Invalid {label} image reference: {ref!r}")
    return ref


def validate_output_path(output: str | Path) -> Path:
    raw = str(output)
    if not raw or "\x00" in raw:
        raise PackageError("Invalid --output path.")
    path = Path(raw)
    if not path.is_absolute():
        raise PackageError(f"--output must be an absolute path: {raw!r}")
    resolved_parent = path.parent
    if path == resolved_parent:
        raise PackageError("--output cannot be the filesystem root directory.")
    if path.exists() or path.is_symlink():
        raise PackageError(f"--output already exists (refusing to overwrite): {path}")
    if not resolved_parent.is_dir():
        raise PackageError(f"--output parent directory does not exist: {resolved_parent}")
    return path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="package.py",
        description="Build an offline Linux amd64 DiagSpan Central pilot release directory.",
    )
    parser.add_argument(
        "--central",
        required=True,
        help="Local Docker image reference for DiagSpan Central (linux/amd64).",
    )
    parser.add_argument(
        "--version",
        required=True,
        help="Pilot release version (e.g. 0.3.0-pilot.1).",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Absolute path to new release directory (must not already exist).",
    )
    parser.add_argument(
        "--mysql",
        default=DEFAULT_MYSQL_IMAGE,
        help=f"Local Docker image reference for MySQL (default: {DEFAULT_MYSQL_IMAGE}).",
    )
    parser.add_argument(
        "--edge",
        default=DEFAULT_EDGE_IMAGE,
        help=f"Local Docker image reference for Nginx edge (default: {DEFAULT_EDGE_IMAGE}).",
    )

    ns = parser.parse_args(argv)
    ns.central = validate_image_ref(ns.central, "--central")
    ns.mysql = validate_image_ref(ns.mysql, "--mysql")
    ns.edge = validate_image_ref(ns.edge, "--edge")
    ns.version = validate_version(ns.version)
    ns.output = validate_output_path(ns.output)
    return ns


def _inspect_image(ref: str, docker_run: DockerRunFn) -> dict[str, Any] | None:
    rc, stdout, _stderr = docker_run(["docker", "image", "inspect", "--format", "{{json .}}", ref])
    if rc != 0:
        return None
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise PackageError(f"Malformed JSON from docker image inspect for {ref}: {exc}") from exc
    if not isinstance(data, dict):
        raise PackageError(f"Unexpected inspect payload for {ref}.")
    return data


def resolve_and_tag_image(
    role: str,
    source_ref: str,
    docker_run: DockerRunFn,
) -> tuple[str, str]:
    """Validate source image (linux/amd64), check alias collision, and ensure exact alias tag."""
    info = _inspect_image(source_ref, docker_run)
    if info is None:
        raise PackageError(
            f"Local Docker image not found for {role}: {source_ref} (pulling is disabled)."
        )

    os_name = str(info.get("Os", "")).lower()
    arch = str(info.get("Architecture", "")).lower()
    if os_name != REQUIRED_OS or arch != REQUIRED_ARCH:
        raise PackageError(
            f"Image {source_ref} ({role}) must be {REQUIRED_OS}/{REQUIRED_ARCH}, "
            f"found {os_name or 'unknown'}/{arch or 'unknown'}."
        )

    raw_id = info.get("Id")
    if not isinstance(raw_id, str):
        raise PackageError(f"Image {source_ref} ({role}) is missing a valid Docker Id.")
    match = IMAGE_ID_RE.match(raw_id)
    if not match:
        raise PackageError(f"Image {source_ref} ({role}) has unexpected Docker Id format: {raw_id!r}")

    hex16 = match.group(1)[:16]
    alias = f"diagspan-pilot/{role}:{hex16}"
    if not ALIAS_RE.match(alias):
        raise PackageError(f"Generated invalid alias: {alias!r}")

    existing = _inspect_image(alias, docker_run)
    if existing is not None:
        existing_id = existing.get("Id")
        if existing_id == raw_id:
            return raw_id, alias
        raise PackageError(
            f"Refusing to overwrite existing alias {alias}: it points to a different image ID."
        )

    rc, _stdout, stderr = docker_run(["docker", "image", "tag", raw_id, alias])
    if rc != 0:
        err_msg = stderr.strip()[:300] or f"exit code {rc}"
        raise PackageError(f"Failed to tag {role} image as {alias}: {err_msg}")

    return raw_id, alias


def _leading_spaces(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def transform_compose_yml(
    content: str,
    *,
    central_alias: str,
    mysql_alias: str,
) -> str:
    """Strip central build block and hardcode exact aliases + pull_policy: never."""
    if not ALIAS_RE.match(central_alias) or not ALIAS_RE.match(mysql_alias):
        raise PackageError("Invalid image alias passed to transform_compose_yml.")

    lines = content.splitlines(keepends=True)
    out: list[str] = []

    in_services = False
    current_service: str | None = None
    service_indent = 0
    skip_build_indent: int | None = None

    mysql_replaced = False
    central_build_replaced = False

    for line in lines:
        stripped = line.strip()
        indent = _leading_spaces(line)

        # If currently skipping lines inside central's build: block
        if skip_build_indent is not None:
            if stripped == "" or indent > skip_build_indent:
                continue
            skip_build_indent = None

        # Track top-level YAML sections
        if stripped and not stripped.startswith("#") and indent == 0:
            in_services = stripped == "services:"
            current_service = None
            out.append(line)
            continue

        if in_services and stripped and not stripped.startswith("#"):
            # Detect service definitions directly under services:
            if indent == 2 and stripped.endswith(":") and not stripped.startswith("-"):
                current_service = stripped[:-1].strip()
                service_indent = indent
                out.append(line)
                continue

            if current_service == "mysql" and indent == service_indent + 2:
                if stripped.startswith("image:"):
                    pad = " " * indent
                    out.append(f"{pad}image: {mysql_alias}\n")
                    out.append(f"{pad}pull_policy: never\n")
                    mysql_replaced = True
                    continue
                if stripped.startswith("pull_policy:"):
                    continue

            if current_service == "central" and indent == service_indent + 2:
                if stripped == "build:" or stripped.startswith("build:"):
                    pad = " " * indent
                    out.append(f"{pad}image: {central_alias}\n")
                    out.append(f"{pad}pull_policy: never\n")
                    central_build_replaced = True
                    skip_build_indent = indent
                    continue
                if stripped.startswith("image:") or stripped.startswith("pull_policy:"):
                    continue

        out.append(line)

    if not mysql_replaced:
        raise PackageError("Failed to transform compose.yml: services.mysql image entry not found.")
    if not central_build_replaced:
        raise PackageError("Failed to transform compose.yml: services.central build block not found.")

    rendered = "".join(out)
    if re.search(r"^\s+build\s*:", rendered, flags=re.MULTILINE):
        raise PackageError("Failed to transform compose.yml: residual build: directive remains.")
    return rendered


def transform_compose_edge_yml(
    content: str,
    *,
    edge_alias: str,
) -> str:
    """Hardcode exact edge alias and pull_policy: never in compose.edge.yml."""
    if not ALIAS_RE.match(edge_alias):
        raise PackageError("Invalid edge alias passed to transform_compose_edge_yml.")

    lines = content.splitlines(keepends=True)
    out: list[str] = []

    in_services = False
    current_service: str | None = None
    service_indent = 0
    edge_replaced = False

    for line in lines:
        stripped = line.strip()
        indent = _leading_spaces(line)

        if stripped and not stripped.startswith("#") and indent == 0:
            in_services = stripped == "services:"
            current_service = None
            out.append(line)
            continue

        if in_services and stripped and not stripped.startswith("#"):
            if indent == 2 and stripped.endswith(":") and not stripped.startswith("-"):
                current_service = stripped[:-1].strip()
                service_indent = indent
                out.append(line)
                continue

            if current_service == "edge" and indent == service_indent + 2:
                if stripped.startswith("image:"):
                    pad = " " * indent
                    out.append(f"{pad}image: {edge_alias}\n")
                    out.append(f"{pad}pull_policy: never\n")
                    edge_replaced = True
                    continue
                if stripped.startswith("pull_policy:"):
                    continue

        out.append(line)

    if not edge_replaced:
        raise PackageError("Failed to transform compose.edge.yml: services.edge image entry not found.")
    return "".join(out)


def _drain_stream_bounded(stream: Any, bucket: bytearray, limit: int) -> None:
    if stream is None:
        return
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            remaining = limit - len(bucket)
            if remaining > 0:
                bucket.extend(chunk[:remaining])
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def stream_save_images_gzip(
    aliases: list[str],
    dest_path: Path,
    docker_save_popen: DockerSavePopenFn,
) -> None:
    """Stream `docker image save <aliases...>` directly to gzip on disk without buffering layers in RAM."""
    if len(aliases) != 3 or not all(ALIAS_RE.match(a) for a in aliases):
        raise PackageError("Expected 3 validated diagspan-pilot aliases for docker image save.")

    proc = docker_save_popen(aliases)
    stderr_buf = bytearray()
    stderr_thread = threading.Thread(
        target=_drain_stream_bounded,
        args=(getattr(proc, "stderr", None), stderr_buf, MAX_STDERR_CAPTURE_BYTES),
        daemon=True,
    )
    stderr_thread.start()

    total_raw_bytes = 0
    try:
        stdout_pipe = getattr(proc, "stdout", None)
        if stdout_pipe is None:
            raise PackageError("docker image save produced no stdout pipe.")

        with open(dest_path, "wb") as raw_out:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz_out:
                while True:
                    chunk = stdout_pipe.read(STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    gz_out.write(chunk)
                    total_raw_bytes += len(chunk)
            raw_out.flush()
    except (BrokenPipeError, OSError) as exc:
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except OSError:
                pass
        stderr_thread.join(timeout=2)
        raise PackageError(f"Pipe or I/O error while streaming docker image save: {exc}") from exc
    finally:
        stdout_pipe = getattr(proc, "stdout", None)
        if stdout_pipe is not None:
            try:
                stdout_pipe.close()
            except OSError:
                pass

    rc = proc.wait()
    stderr_thread.join(timeout=5)

    if rc != 0:
        err_text = stderr_buf.decode("utf-8", errors="replace").strip()[:300]
        raise PackageError(
            f"docker image save failed with exit code {rc}"
            + (f": {err_text}" if err_text else ".")
        )
    if total_raw_bytes <= 0:
        raise PackageError("docker image save produced an empty stream.")


def compute_sha256_streaming(file_path: Path) -> str:
    hasher = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def write_sha256sums(release_dir: Path, rel_paths: list[str]) -> None:
    lines: list[str] = []
    for rel in sorted(rel_paths):
        digest = compute_sha256_streaming(release_dir / rel)
        lines.append(f"{digest}  {rel}\n")
    (release_dir / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")


def _require_regular_file(path: Path, label: str) -> Path:
    if not path.exists() or not path.is_file():
        raise PackageError(f"Required source file missing: {label} ({path})")
    return path


def _copy_exact_file(src: Path, dst: Path, mode: int = 0o644) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    os.chmod(dst, mode)


def build_release(
    *,
    central_image: str,
    mysql_image: str,
    edge_image: str,
    version: str,
    output_dir: Path,
    pilot_dir: Path | None = None,
    central_dir: Path | None = None,
    repo_root: Path | None = None,
    docker_run: DockerRunFn = _default_docker_run,
    docker_save_popen: DockerSavePopenFn = _default_docker_save_popen,
) -> dict[str, Any]:
    """Assemble and atomically publish an offline Linux amd64 pilot release directory."""
    version = validate_version(version)
    central_image = validate_image_ref(central_image, "--central")
    mysql_image = validate_image_ref(mysql_image, "--mysql")
    edge_image = validate_image_ref(edge_image, "--edge")
    output_path = validate_output_path(output_dir)

    resolved_pilot_dir = (pilot_dir or Path(__file__).resolve().parent).resolve()
    resolved_central_dir = (central_dir or resolved_pilot_dir.parent).resolve()
    resolved_repo_root = (repo_root or resolved_central_dir.parent.parent).resolve()

    # Validate explicit allowlist source files before invoking Docker
    src_pilot_py = _require_regular_file(resolved_pilot_dir / "pilot.py", "pilot.py")
    src_readme = _require_regular_file(resolved_pilot_dir / "README.zh-CN.md", "README.zh-CN.md")
    src_env_example = _require_regular_file(resolved_central_dir / ".env.example", ".env.example")
    src_compose_yml = _require_regular_file(resolved_central_dir / "compose.yml", "compose.yml")
    src_compose_mtls = _require_regular_file(
        resolved_central_dir / "compose.mtls.override.yml",
        "compose.mtls.override.yml",
    )
    src_compose_edge = _require_regular_file(
        resolved_central_dir / "compose.edge.yml",
        "compose.edge.yml",
    )
    src_nginx_conf = _require_regular_file(
        resolved_central_dir / "edge" / "nginx.conf",
        "edge/nginx.conf",
    )
    src_license = _require_regular_file(resolved_repo_root / "LICENSE", "LICENSE")

    # Inspect, validate linux/amd64, check alias collisions, and tag aliases
    _, central_alias = resolve_and_tag_image("central", central_image, docker_run)
    _, mysql_alias = resolve_and_tag_image("mysql", mysql_image, docker_run)
    _, edge_alias = resolve_and_tag_image("edge", edge_image, docker_run)

    transformed_compose = transform_compose_yml(
        src_compose_yml.read_text(encoding="utf-8"),
        central_alias=central_alias,
        mysql_alias=mysql_alias,
    )
    transformed_edge = transform_compose_edge_yml(
        src_compose_edge.read_text(encoding="utf-8"),
        edge_alias=edge_alias,
    )

    release_metadata: dict[str, Any] = {
        "version": version,
        "images": {
            "central": central_alias,
            "mysql": mysql_alias,
            "edge": edge_alias,
        },
    }

    staging_dir = Path(
        tempfile.mkdtemp(
            prefix=f".{output_path.name}.staging-",
            dir=str(output_path.parent),
        )
    )

    try:
        os.chmod(staging_dir, 0o755)
        edge_out_dir = staging_dir / "edge"
        edge_out_dir.mkdir(mode=0o755)

        _copy_exact_file(src_pilot_py, staging_dir / "pilot.py", mode=0o755)
        _copy_exact_file(src_readme, staging_dir / "README.zh-CN.md", mode=0o644)
        _copy_exact_file(src_env_example, staging_dir / ".env.example", mode=0o644)
        _copy_exact_file(src_compose_mtls, staging_dir / "compose.mtls.override.yml", mode=0o644)
        _copy_exact_file(src_nginx_conf, edge_out_dir / "nginx.conf", mode=0o644)
        _copy_exact_file(src_license, staging_dir / "LICENSE", mode=0o644)

        (staging_dir / "compose.yml").write_text(transformed_compose, encoding="utf-8")
        os.chmod(staging_dir / "compose.yml", 0o644)

        (staging_dir / "compose.edge.yml").write_text(transformed_edge, encoding="utf-8")
        os.chmod(staging_dir / "compose.edge.yml", 0o644)

        (staging_dir / "release.json").write_text(
            json.dumps(release_metadata, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        os.chmod(staging_dir / "release.json", 0o644)

        stream_save_images_gzip(
            [central_alias, mysql_alias, edge_alias],
            staging_dir / "images.tar.gz",
            docker_save_popen,
        )
        os.chmod(staging_dir / "images.tar.gz", 0o644)

        # Verify exact file allowlist before writing SHA256SUMS
        staged_files = sorted(
            p.relative_to(staging_dir).as_posix()
            for p in staging_dir.rglob("*")
            if p.is_file()
        )
        if tuple(staged_files) != EXPECTED_RELEASE_FILES:
            raise PackageError(
                f"Staged release file set mismatch: {staged_files!r}"
            )

        write_sha256sums(staging_dir, staged_files)
        os.chmod(staging_dir / "SHA256SUMS", 0o644)

        # Atomic publish on same filesystem; refuses to overwrite if output_path raced into existence
        try:
            os.rename(staging_dir, output_path)
        except OSError as exc:
            raise PackageError(f"Failed to atomically publish release directory {output_path}: {exc}") from exc

        return release_metadata
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        metadata = build_release(
            central_image=args.central,
            mysql_image=args.mysql,
            edge_image=args.edge,
            version=args.version,
            output_dir=args.output,
        )
    except PackageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"Published DiagSpan Central pilot {metadata['version']} -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
