#!/usr/bin/env python3
"""Fail-closed license policy for the exact Cargo metadata inventory."""
import argparse
import json
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    metadata = json.loads(Path(args.metadata).read_text(encoding="utf-8"))
    policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
    workspace = policy["workspace_packages"]
    allowed = set(policy["allowed_third_party_spdx_expressions"])
    normalizations = policy["legacy_expression_normalization"]

    accepted = []
    normalized = []
    rejected = []

    for package in sorted(metadata.get("packages", []), key=lambda p: (p["name"], p["version"])):
        name = package["name"]
        version = package["version"]
        source = package.get("source")
        declared = package.get("license")
        record = {"name": name, "version": version, "source": source, "declared_license": declared}

        if not declared:
            rejected.append({**record, "reason": "missing license declaration"})
            continue

        if source is None:
            expected = workspace.get(name)
            if expected is None or declared != expected:
                rejected.append({**record, "reason": "unapproved workspace or local package license"})
                continue
            accepted.append({**record, "disposition": "approved proprietary workspace package"})
            continue

        effective = normalizations.get(declared, declared)
        if effective != declared:
            normalized.append({
                "name": name,
                "version": version,
                "declared_license": declared,
                "normalized_spdx_expression": effective,
                "reason": "legacy Cargo metadata slash separator normalized to SPDX OR"
            })

        if effective not in allowed:
            rejected.append({**record, "reason": "expression is not in the explicit third-party allowlist"})
            continue

        accepted.append({
            **record,
            "effective_spdx_expression": effective,
            "disposition": "approved third-party expression"
        })

    report = {
        "policy_version": policy["policy_version"],
        "policy_name": policy["policy_name"],
        "package_count": len(metadata.get("packages", [])),
        "accepted_count": len(accepted),
        "normalized_legacy_expression_count": len(normalized),
        "rejected_count": len(rejected),
        "accepted": accepted,
        "normalizations": normalized,
        "rejected": rejected
    }
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"License policy: {report['accepted_count']}/{report['package_count']} accepted; "
        f"{report['normalized_legacy_expression_count']} normalized; {report['rejected_count']} rejected"
    )
    if rejected:
        for item in rejected:
            print(f"DENY {item['name']} {item['version']}: {item['reason']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
