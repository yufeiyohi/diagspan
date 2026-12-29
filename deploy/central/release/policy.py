#!/usr/bin/env python3
"""Load and validate the checked-in DiagSpan Central 0.3.x offline upgrade policy."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, Optional, Sequence

VERSION_RE = re.compile(r"\A0\.3\.(0|[1-9][0-9]*)\Z")
REQUIRED_KEYS = frozenset({"version", "from", "rollback_compatible"})
DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "upgrade-policy.json"


class PolicyError(Exception):
    """Raised when the checked-in upgrade policy is missing, stale, or invalid."""


def _parse_numeric_03x(value: object, label: str) -> int:
    if not isinstance(value, str):
        raise PolicyError(f"Invalid {label} {value!r}: expected strict numeric 0.3.x string.")
    match = VERSION_RE.match(value)
    if not match:
        raise PolicyError(f"Invalid {label} {value!r}: expected strict numeric 0.3.x version.")
    return int(match.group(1))


def load_upgrade_policy(
    target_version: str,
    policy_path: Path = DEFAULT_POLICY_PATH,
) -> Dict[str, object]:
    """Validate an explicit checked-in upgrade policy against target_version."""
    _parse_numeric_03x(target_version, "target version")

    path = Path(policy_path)
    if not path.is_file():
        raise PolicyError(f"Missing upgrade policy file: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"Unable to read upgrade policy {path}: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"Invalid JSON in upgrade policy {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError("Upgrade policy must be a JSON object.")

    keys = set(data.keys())
    if keys != REQUIRED_KEYS:
        missing = sorted(REQUIRED_KEYS - keys)
        extra = sorted(keys - REQUIRED_KEYS)
        raise PolicyError(
            f"Upgrade policy keys mismatch (missing={missing}, unexpected={extra})."
        )

    policy_version = data["version"]
    policy_from = data["from"]
    rollback_compatible = data["rollback_compatible"]

    to_patch = _parse_numeric_03x(policy_version, "policy 'version'")
    from_patch = _parse_numeric_03x(policy_from, "policy 'from'")

    if policy_version != target_version:
        raise PolicyError(
            f"Stale or mismatched upgrade policy: policy version {policy_version!r} "
            f"does not match target version {target_version!r}."
        )

    if to_patch <= from_patch:
        raise PolicyError(
            f"Upgrade policy must be strictly ascending numeric 0.3.x: "
            f"{policy_from} -> {policy_version}."
        )

    if type(rollback_compatible) is not bool or rollback_compatible is not True:
        raise PolicyError(
            "Upgrade policy must explicitly set boolean 'rollback_compatible': true; "
            "rollback approval is never inferred."
        )

    return {
        "from": policy_from,
        "version": policy_version,
        "rollback_compatible": True,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="policy.py",
        description="Validate checked-in DiagSpan Central 0.3.x upgrade policy.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version",
        required=True,
        help="Target Central numeric 0.3.x version being built/released.",
    )
    parser.add_argument(
        "--policy",
        default=str(DEFAULT_POLICY_PATH),
        help="Path to upgrade-policy.json.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        policy = load_upgrade_policy(args.version, Path(args.policy))
    except PolicyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(policy, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
