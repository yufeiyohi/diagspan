#!/usr/bin/env python3
"""Build self-contained offline update bundles for DiagSpan Central (0.3.x)."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

IMAGE_REPO = "yufeiyohi/diagspan-central"
EXPECTED_SOURCE = "https://github.com/yufeiyohi/diagspan"
VERSION_RE = re.compile(r"\A0\.3\.(0|[1-9][0-9]*)\Z")
REVISION_RE = re.compile(r"\A[0-9a-f]{40}\Z")
DIFF_ID_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
CONFIG_DIGEST_RE = re.compile(
    r"\A(?:([0-9a-f]{64})\.json|blobs/sha256/([0-9a-f]{64}))\Z"
)
OFFSET_WIDTH = 12
CHUNK_SIZE = 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024


class PackageError(Exception):
    """Expected build/validation error reported without a traceback."""


def _parse_version(value: str, flag_name: str) -> int:
    match = VERSION_RE.match(value)
    if not match:
        raise PackageError(
            f"Invalid {flag_name} {value!r}: expected strict 0.3.x numeric version."
        )
    return int(match.group(1))


def _norm_tar_name(name: str) -> str:
    norm = posixpath.normpath(name)
    if norm.startswith("/") or norm == ".." or norm.startswith("../"):
        raise PackageError(f"Unsafe tar member path: {name!r}")
    return norm


def _read_tar_json(
    tf: tarfile.TarFile,
    members: Dict[str, tarfile.TarInfo],
    path: str,
) -> Tuple[bytes, object]:
    norm = _norm_tar_name(path)
    member = members.get(norm)
    if member is None or not member.isfile():
        raise PackageError(f"Archive missing required regular file: {norm}")
    if member.size > MAX_JSON_BYTES:
        raise PackageError(f"Metadata file exceeds size limit: {norm}")
    fh = tf.extractfile(member)
    if fh is None:
        raise PackageError(f"Unable to read archive member: {norm}")
    raw = fh.read(MAX_JSON_BYTES + 1)
    if len(raw) > MAX_JSON_BYTES:
        raise PackageError(f"Metadata file exceeds size limit: {norm}")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackageError(f"Invalid JSON in {norm}: {exc}") from exc
    return raw, parsed


def _save_local_image(target_ref: str, tar_path: Path) -> None:
    cmd = ["docker", "save", "--platform", "linux/amd64", target_ref]
    try:
        with open(tar_path, "wb") as tar_fh:
            proc = subprocess.run(
                cmd,
                stdout=tar_fh,
                stderr=subprocess.DEVNULL,
                check=False,
            )
    except FileNotFoundError as exc:
        raise PackageError("docker CLI not found in PATH.") from exc
    except OSError as exc:
        raise PackageError(f"Failed to execute docker save: {exc}") from exc

    if proc.returncode != 0:
        raise PackageError(
            f"docker save failed for {target_ref} (exit {proc.returncode})."
        )
    if tar_path.stat().st_size == 0:
        raise PackageError(f"docker save produced an empty archive for {target_ref}")


def _has_only_in_toto_layers(blob_obj: Dict[str, object]) -> bool:
    layers = blob_obj.get("layers")
    return (
        isinstance(layers, list)
        and bool(layers)
        and all(
            isinstance(item, dict)
            and item.get("mediaType") == "application/vnd.in-toto+json"
            for item in layers
        )
    )


def _validate_oci_index(
    tf: tarfile.TarFile,
    members: Dict[str, tarfile.TarInfo],
    to_version: str,
    target_ref: str,
    config_sha256: str,
) -> None:
    _, index_obj = _read_tar_json(tf, members, "index.json")
    if not isinstance(index_obj, dict):
        raise PackageError("OCI index.json must be a JSON object.")
    manifests = index_obj.get("manifests")
    if not isinstance(manifests, list) or not manifests:
        raise PackageError("OCI index.json must contain a non-empty manifests list.")

    allowed_full_names = {target_ref, f"docker.io/{target_ref}"}
    allowed_ref_names = {to_version, target_ref, f"docker.io/{target_ref}"}
    expected_config_digest = f"sha256:{config_sha256}"

    def _validate_blob(desc: Dict[str, object]) -> Tuple[str, str, Dict[str, object]]:
        digest = desc.get("digest")
        if not isinstance(digest, str) or not DIFF_ID_RE.match(digest):
            raise PackageError(f"Invalid OCI descriptor digest: {digest!r}")
        blob_hex = digest.split(":", 1)[1]
        blob_path = f"blobs/sha256/{blob_hex}"
        blob_bytes, blob_obj = _read_tar_json(tf, members, blob_path)
        if hashlib.sha256(blob_bytes).hexdigest() != blob_hex:
            raise PackageError(f"OCI blob digest mismatch for {blob_path}")
        desc_size = desc.get("size")
        if desc_size is not None:
            if (
                not isinstance(desc_size, int)
                or isinstance(desc_size, bool)
                or len(blob_bytes) != desc_size
            ):
                raise PackageError(f"OCI blob size mismatch for {blob_path}")
        if not isinstance(blob_obj, dict):
            raise PackageError(f"OCI blob {blob_path} must be a JSON object.")
        return digest, blob_path, blob_obj

    def _validate_manifests(items: Sequence[object], depth: int, label: str) -> str:
        if depth > 2:
            raise PackageError("OCI index nesting depth exceeded.")

        tagged_count = 0
        target_digests: List[str] = []
        attestation_subjects: List[Tuple[str, Set[str]]] = []

        for desc in items:
            if not isinstance(desc, dict):
                raise PackageError("OCI manifest descriptor must be an object.")

            annotations = desc.get("annotations")
            if annotations is None:
                annotations = {}
            elif not isinstance(annotations, dict):
                raise PackageError("OCI descriptor annotations must be an object.")

            img_name = annotations.get("io.containerd.image.name")
            ref_name = annotations.get("org.opencontainers.image.ref.name")
            is_tagged = (img_name is not None) or (ref_name is not None)

            if img_name is not None and img_name not in allowed_full_names:
                raise PackageError(
                    f"OCI index contains unexpected image name: {img_name!r}"
                )
            if ref_name is not None and ref_name not in allowed_ref_names:
                raise PackageError(
                    f"OCI index contains unexpected ref name: {ref_name!r}"
                )

            digest, blob_path, blob_obj = _validate_blob(desc)

            plat = desc.get("platform")
            if plat is not None and not isinstance(plat, dict):
                raise PackageError("OCI descriptor platform must be an object.")
            is_unknown_plat = (
                isinstance(plat, dict)
                and plat.get("os") == "unknown"
                and plat.get("architecture") == "unknown"
            )

            ref_type = annotations.get("vnd.docker.reference.type")
            has_attestation_hint = (
                "io.containerd.manifest.subject" in annotations
                or "vnd.docker.reference.digest" in annotations
                or ref_type is not None
                or is_unknown_plat
                or ("subject" in blob_obj and _has_only_in_toto_layers(blob_obj))
            )

            if "manifests" in blob_obj:
                if has_attestation_hint:
                    raise PackageError(
                        f"Nested OCI index {blob_path} cannot be marked as an attestation."
                    )
                sub_manifests = blob_obj.get("manifests")
                if not isinstance(sub_manifests, list) or not sub_manifests:
                    raise PackageError(
                        f"Nested OCI index {blob_path} has empty manifests list."
                    )
                main_digest = _validate_manifests(
                    sub_manifests, depth + 1, f"Nested OCI index {blob_path}"
                )
                if is_tagged:
                    tagged_count += 1
                target_digests.append(main_digest)
                continue

            if has_attestation_hint:
                if is_tagged:
                    raise PackageError("OCI attestation descriptor must be untagged.")
                if plat is not None and not is_unknown_plat:
                    raise PackageError(
                        f"OCI attestation platform mismatch: {plat.get('os')}/{plat.get('architecture')}"
                    )
                if ref_type is not None and ref_type != "attestation-manifest":
                    raise PackageError(
                        f"Unexpected OCI reference type on {blob_path}: {ref_type!r}"
                    )
                if not _has_only_in_toto_layers(blob_obj):
                    raise PackageError(
                        f"OCI attestation {blob_path} must contain only application/vnd.in-toto+json layers."
                    )
                subjects: Set[str] = set()
                for key in (
                    "io.containerd.manifest.subject",
                    "vnd.docker.reference.digest",
                ):
                    if key in annotations:
                        val = annotations[key]
                        if not isinstance(val, str) or not DIFF_ID_RE.match(val):
                            raise PackageError(
                                f"Invalid OCI attestation subject digest in {key}: {val!r}"
                            )
                        subjects.add(val)
                if "subject" in blob_obj:
                    subj_obj = blob_obj["subject"]
                    subj_digest = (
                        subj_obj.get("digest") if isinstance(subj_obj, dict) else None
                    )
                    if not isinstance(subj_digest, str) or not DIFF_ID_RE.match(
                        subj_digest
                    ):
                        raise PackageError(
                            f"Invalid OCI attestation subject in {blob_path}: {subj_obj!r}"
                        )
                    subjects.add(subj_digest)
                if not subjects:
                    raise PackageError(
                        f"OCI attestation {blob_path} missing verified subject digest."
                    )
                attestation_subjects.append((blob_path, subjects))
                continue

            if plat is not None:
                if plat.get("os") != "linux" or plat.get("architecture") != "amd64":
                    raise PackageError(
                        f"OCI manifest platform mismatch: {plat.get('os')}/{plat.get('architecture')}"
                    )

            cfg_desc = blob_obj.get("config")
            if not isinstance(cfg_desc, dict):
                raise PackageError(
                    f"OCI image manifest {blob_path} missing config object."
                )
            if cfg_desc.get("digest") != expected_config_digest:
                raise PackageError(
                    f"OCI image manifest {blob_path} config digest does not match manifest.json."
                )
            if is_tagged:
                tagged_count += 1
            target_digests.append(digest)

        if tagged_count > 1:
            raise PackageError(f"{label} contains multiple tagged entries.")
        if len(target_digests) != 1:
            raise PackageError(
                f"{label} must reference exactly one target image (found {len(target_digests)})."
            )
        main_digest = target_digests[0]
        for att_path, subjects in attestation_subjects:
            if subjects != {main_digest}:
                raise PackageError(
                    f"OCI attestation {att_path} subject does not match target image manifest."
                )
        return main_digest

    _validate_manifests(manifests, 0, "OCI index.json")


def _validate_tar(
    tar_path: Path, to_version: str, target_ref: str
) -> Tuple[str, List[str]]:
    try:
        tf = tarfile.open(tar_path, mode="r:")
    except (tarfile.TarError, OSError) as exc:
        raise PackageError(f"Invalid docker save tar archive: {exc}") from exc

    with tf:
        members: Dict[str, tarfile.TarInfo] = {}
        for member in tf.getmembers():
            norm = _norm_tar_name(member.name)
            existing = members.get(norm)
            if existing is not None and not (existing.isdir() and member.isdir()):
                raise PackageError(f"Duplicate tar entry detected: {norm}")
            members[norm] = member

        _, manifest = _read_tar_json(tf, members, "manifest.json")
        if not isinstance(manifest, list) or len(manifest) != 1:
            raise PackageError(
                "manifest.json must contain exactly one image entry."
            )
        entry = manifest[0]
        if not isinstance(entry, dict):
            raise PackageError("manifest.json entry must be a JSON object.")

        repo_tags = entry.get("RepoTags")
        if not isinstance(repo_tags, list) or len(repo_tags) != 1:
            raise PackageError("manifest.json must declare exactly one RepoTag.")
        if repo_tags[0] != target_ref:
            raise PackageError(
                f"manifest.json RepoTag mismatch: expected {target_ref!r}, got {repo_tags[0]!r}"
            )

        config_path = entry.get("Config")
        if not isinstance(config_path, str) or not config_path:
            raise PackageError("manifest.json missing Config path.")
        norm_config_path = _norm_tar_name(config_path)

        manifest_layers = entry.get("Layers")
        if not isinstance(manifest_layers, list) or not manifest_layers:
            raise PackageError("manifest.json must declare non-empty Layers.")
        for layer_path in manifest_layers:
            if not isinstance(layer_path, str) or not layer_path:
                raise PackageError("manifest.json contains invalid layer entry.")
            norm_layer = _norm_tar_name(layer_path)
            layer_member = members.get(norm_layer)
            if layer_member is None:
                raise PackageError(f"Archive missing layer file: {norm_layer}")
            if layer_member.isfile():
                continue
            if layer_member.islnk():
                link_target = members.get(_norm_tar_name(layer_member.linkname))
                if link_target is not None and link_target.isfile():
                    continue
            raise PackageError(f"Layer entry is not a regular file: {norm_layer}")

        config_bytes, config_obj = _read_tar_json(tf, members, norm_config_path)
        config_sha256 = hashlib.sha256(config_bytes).hexdigest()
        cfg_match = CONFIG_DIGEST_RE.match(norm_config_path)
        if cfg_match:
            expected_hex = cfg_match.group(1) or cfg_match.group(2)
            if config_sha256 != expected_hex:
                raise PackageError("Config JSON content digest does not match filename.")

        if not isinstance(config_obj, dict):
            raise PackageError("Image Config must be a JSON object.")
        if config_obj.get("os") != "linux":
            raise PackageError(
                f"Image OS mismatch: expected 'linux', got {config_obj.get('os')!r}"
            )
        if config_obj.get("architecture") != "amd64":
            raise PackageError(
                "Image architecture mismatch: "
                f"expected 'amd64', got {config_obj.get('architecture')!r}"
            )

        cfg = config_obj.get("config")
        if not isinstance(cfg, dict):
            raise PackageError("Image Config missing 'config' object.")
        labels = cfg.get("Labels")
        if not isinstance(labels, dict):
            raise PackageError("Image Config missing 'config.Labels' object.")

        version_label = labels.get("org.opencontainers.image.version")
        if version_label != to_version:
            raise PackageError(
                "Image version label mismatch: "
                f"expected {to_version!r}, got {version_label!r}"
            )
        revision = labels.get("org.opencontainers.image.revision")
        if not isinstance(revision, str) or not REVISION_RE.match(revision):
            raise PackageError(
                "Image revision label must be a 40-character lowercase hex string."
            )
        source_label = labels.get("org.opencontainers.image.source")
        if source_label != EXPECTED_SOURCE:
            raise PackageError(
                "Image source label mismatch: "
                f"expected {EXPECTED_SOURCE!r}, got {source_label!r}"
            )

        rootfs = config_obj.get("rootfs")
        if not isinstance(rootfs, dict) or rootfs.get("type") != "layers":
            raise PackageError("Image Config missing valid rootfs (type='layers').")
        diff_ids = rootfs.get("diff_ids")
        if not isinstance(diff_ids, list) or not diff_ids:
            raise PackageError("Image Config missing non-empty rootfs.diff_ids.")
        validated_diff_ids: List[str] = []
        for diff_id in diff_ids:
            if not isinstance(diff_id, str) or not DIFF_ID_RE.match(diff_id):
                raise PackageError(f"Invalid rootfs.diff_ids entry: {diff_id!r}")
            validated_diff_ids.append(diff_id)
        if len(manifest_layers) != len(validated_diff_ids):
            raise PackageError(
                "Layer count mismatch between manifest.json and rootfs.diff_ids."
            )

        if "repositories" in members:
            _, repos = _read_tar_json(tf, members, "repositories")
            if not isinstance(repos, dict) or len(repos) != 1:
                raise PackageError("repositories file must declare a single repository.")
            repo_name, tag_map = next(iter(repos.items()))
            if repo_name not in (IMAGE_REPO, f"docker.io/{IMAGE_REPO}"):
                raise PackageError(f"Unexpected repository in repositories: {repo_name!r}")
            if not isinstance(tag_map, dict) or list(tag_map.keys()) != [to_version]:
                raise PackageError("Unexpected tags in repositories file.")

        if "index.json" in members:
            _validate_oci_index(tf, members, to_version, target_ref, config_sha256)

    return revision, validated_diff_ids


def _gzip_file(src_path: Path, dst_path: Path) -> Tuple[str, int]:
    with open(src_path, "rb") as src_fh, open(dst_path, "wb") as raw_dst:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_dst, mtime=0) as gz_fh:
            while True:
                chunk = src_fh.read(CHUNK_SIZE)
                if not chunk:
                    break
                gz_fh.write(chunk)

    hasher = hashlib.sha256()
    total = 0
    with open(dst_path, "rb") as gz_fh:
        while True:
            chunk = gz_fh.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
    return hasher.hexdigest(), total


def _load_runtime_bytes(runtime_path: Path) -> bytes:
    if not runtime_path.is_file():
        raise PackageError(f"Runtime script not found: {runtime_path}")
    try:
        raw = runtime_path.read_bytes()
    except OSError as exc:
        raise PackageError(f"Failed to read runtime script {runtime_path}: {exc}") from exc
    if b"\x00" in raw:
        raise PackageError("Runtime script must not contain NUL bytes.")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PackageError(f"Runtime script is not valid UTF-8: {exc}") from exc
    return raw


def _choose_heredoc_delim(runtime_bytes: bytes) -> str:
    base = "__DIAGSPAN_PYTHON_EOF__"
    lines = set(runtime_bytes.splitlines())
    candidate = base
    suffix = 0
    while candidate.encode("ascii") in lines:
        suffix += 1
        candidate = f"{base}_{suffix}"
    return candidate


_SHELL_PREFIX_TEMPLATE = r"""#!/usr/bin/env bash
set -eo pipefail
unset CDPATH
_ds_orig_cwd="$(pwd -P)"
_ds_self="$0"
case "$_ds_self" in
  */*) _ds_bundle="$_ds_self" ;;
  *)
    if [ -f "${_ds_orig_cwd%/}/$_ds_self" ]; then
      _ds_bundle="${_ds_orig_cwd%/}/$_ds_self"
    else
      _ds_bundle="$(type -P -- "$_ds_self" || true)"
    fi
    ;;
esac
if [ -z "$_ds_bundle" ]; then
  printf '%s\n' "Error: unable to resolve bundle path: $_ds_self" >&2
  exit 1
fi
case "$_ds_bundle" in
  */*)
    _ds_dir="${_ds_bundle%/*}"
    _ds_dir="$(cd -- "${_ds_dir:-/}" && pwd -P)"
    _ds_bundle="${_ds_dir%/}/${_ds_bundle##*/}"
    ;;
  *) _ds_bundle="${_ds_orig_cwd%/}/$_ds_bundle" ;;
esac
cd /
_ds_py=""
for _ds_cand in python3 python2 python; do
  if _ds_cand_path="$(type -P -- "$_ds_cand" 2>/dev/null)" && [ -n "$_ds_cand_path" ]; then
    if "$_ds_cand_path" -E -s -S -c 'import sys; v=sys.version_info[:2]; sys.exit(0 if (v >= (3, 6) or v == (2, 7)) else 1)' </dev/null >/dev/null 2>&1; then
      _ds_py="$_ds_cand_path"
      break
    fi
  fi
done
if [ -z "$_ds_py" ]; then
  printf '%s\n' "Error: Python 3.6+ or Python 2.7 is required." >&2
  exit 1
fi
exec "$_ds_py" -E -s -S - "$_ds_orig_cwd" "$_ds_bundle" ${@+"$@"} <<'__DELIM__'
# -*- coding: utf-8 -*-
"""


def _build_header(
    runtime_bytes: bytes, meta: Dict[str, object]
) -> Tuple[bytes, int]:
    delim = _choose_heredoc_delim(runtime_bytes)
    shell_prefix = _SHELL_PREFIX_TEMPLATE.replace("__DELIM__", delim).encode("utf-8")

    meta_json = json.dumps(meta, separators=(",", ":"), ensure_ascii=True)
    separator = b"\n" if runtime_bytes.endswith(b"\n") else b"\n\n"
    footer_before_offset = (
        "import json as _ds_json\n"
        "import os as _ds_os\n"
        "import sys as _ds_sys\n"
        "_ds_orig_cwd = _ds_sys.argv[1]\n"
        "_ds_bundle = _ds_os.path.abspath(_ds_sys.argv[2])\n"
        "_ds_args = _ds_sys.argv[3:]\n"
        "_ds_cwd_real = _ds_os.path.realpath(_ds_orig_cwd)\n"
        '_ds_sys.path[:] = [_ds_p for _ds_p in _ds_sys.path if _ds_p not in (str(""), str("."), _ds_orig_cwd, _ds_cwd_real)]\n'
        "_ds_os.chdir(_ds_orig_cwd)\n"
        f'_ds_sys.exit(main(_ds_json.loads({meta_json!r}), _ds_bundle, int("'
    ).encode("utf-8")
    footer_after_offset = (
        '"), _ds_args))\n'
        f"{delim}\n"
        "exit 1\n"
        "__DIAGSPAN_PAYLOAD_BELOW__\n"
    ).encode("utf-8")

    prefix = shell_prefix + runtime_bytes + separator + footer_before_offset
    offset = len(prefix) + OFFSET_WIDTH + len(footer_after_offset)
    offset_str = f"{offset:0{OFFSET_WIDTH}d}"
    if len(offset_str) != OFFSET_WIDTH:
        raise PackageError("Bundle header exceeds fixed offset width.")
    header = prefix + offset_str.encode("ascii") + footer_after_offset
    if len(header) != offset:
        raise PackageError("Internal error computing bundle offset.")
    return header, offset


def _write_outputs(
    output_dir: Path,
    run_name: str,
    header: bytes,
    gz_path: Path,
    expected_gz_sha: str,
    expected_gz_size: int,
) -> Tuple[Path, Path]:
    if os.path.lexists(output_dir) and not output_dir.is_dir():
        raise PackageError(f"Output path is not a directory: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    run_path = output_dir / run_name
    sha_path = output_dir / f"{run_name}.sha256"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)

    created_paths: List[Path] = []
    run_fd: Optional[int] = None
    sha_fd: Optional[int] = None
    try:
        try:
            run_fd = os.open(str(run_path), flags, 0o755)
            created_paths.append(run_path)
        except FileExistsError as exc:
            raise PackageError(
                f"Refusing to overwrite existing output file: {run_path}"
            ) from exc

        try:
            sha_fd = os.open(str(sha_path), flags, 0o644)
            created_paths.append(sha_path)
        except FileExistsError as exc:
            raise PackageError(
                f"Refusing to overwrite existing checksum file: {sha_path}"
            ) from exc

        run_hasher = hashlib.sha256()
        gz_hasher = hashlib.sha256()
        gz_written = 0

        with os.fdopen(run_fd, "wb") as run_fh:
            run_fd = None
            run_fh.write(header)
            run_hasher.update(header)
            with open(gz_path, "rb") as gz_fh:
                while True:
                    chunk = gz_fh.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    run_fh.write(chunk)
                    run_hasher.update(chunk)
                    gz_hasher.update(chunk)
                    gz_written += len(chunk)
            run_fh.flush()

        if gz_written != expected_gz_size or gz_hasher.hexdigest() != expected_gz_sha:
            raise PackageError("Payload integrity mismatch during bundle assembly.")

        sidecar = f"{run_hasher.hexdigest()}  {run_name}\n".encode("utf-8")
        with os.fdopen(sha_fd, "wb") as sha_fh:
            sha_fd = None
            sha_fh.write(sidecar)
            sha_fh.flush()
    except Exception:
        if run_fd is not None:
            os.close(run_fd)
        if sha_fd is not None:
            os.close(sha_fd)
        for path in created_paths:
            try:
                path.unlink()
            except OSError:
                pass
        raise

    return run_path, sha_path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="package.py",
        description="Build an offline DiagSpan Central 0.3.x update bundle (.run + .run.sha256).",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--from-version",
        required=True,
        help="Source 0.3.x version (e.g. 0.3.0).",
    )
    parser.add_argument(
        "--to-version",
        required=True,
        help="Target forward 0.3.x version (e.g. 0.3.1).",
    )
    parser.add_argument(
        "--rollback-compatible",
        action="store_true",
        help="Explicitly confirm target version is rollback-compatible with source.",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Destination directory for diagspan-update-<to>.run and .run.sha256.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if not args.rollback_compatible:
            raise PackageError(
                "--rollback-compatible is required to approve offline upgrade packaging."
            )
        from_patch = _parse_version(args.from_version, "--from-version")
        to_patch = _parse_version(args.to_version, "--to-version")
        if to_patch <= from_patch:
            raise PackageError(
                f"Target version {args.to_version} must be strictly greater than "
                f"source version {args.from_version}."
            )

        output_dir = Path(args.output_dir)
        if os.path.lexists(output_dir) and not output_dir.is_dir():
            raise PackageError(f"Output path is not a directory: {output_dir}")

        run_name = f"diagspan-update-{args.to_version}.run"
        run_path = output_dir / run_name
        sha_path = output_dir / f"{run_name}.sha256"
        if os.path.lexists(run_path):
            raise PackageError(f"Refusing to overwrite existing output file: {run_path}")
        if os.path.lexists(sha_path):
            raise PackageError(
                f"Refusing to overwrite existing checksum file: {sha_path}"
            )

        target_ref = f"{IMAGE_REPO}:{args.to_version}"
        runtime_path = Path(__file__).resolve().parent / "runtime.py"

        with tempfile.TemporaryDirectory(prefix="diagspan-update-pkg-") as tmp_dir:
            tmp_root = Path(tmp_dir)
            tar_path = tmp_root / "image.tar"
            gz_path = tmp_root / "image.tar.gz"

            _save_local_image(target_ref, tar_path)
            revision, layers = _validate_tar(tar_path, args.to_version, target_ref)
            runtime_bytes = _load_runtime_bytes(runtime_path)
            gz_sha256, gz_size = _gzip_file(tar_path, gz_path)

            meta: Dict[str, object] = {
                "from": args.from_version,
                "to": args.to_version,
                "compatible": True,
                "sha256": gz_sha256,
                "size": gz_size,
                "revision": revision,
                "layers": layers,
            }
            header, _ = _build_header(runtime_bytes, meta)
            written_run, written_sha = _write_outputs(
                output_dir, run_name, header, gz_path, gz_sha256, gz_size
            )

        print(f"Built {written_run} and {written_sha}")
        return 0
    except PackageError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
