#!/usr/bin/env python3
"""Static contract audit for the G01/G02 T4.0 evidence map and negative vectors."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VECTOR = ROOT / "docs/architecture/a3/g01-g02-t4-0-conformance-v1.0.0.json"
MAPPING = ROOT / "docs/architecture/a3/G01-G02-T4.0-EVIDENCE-MAPPING-v1.0.0.md"
EXPECTED_COUNT = 35
REQUIRED_BOUNDARIES = {
    "g02_authority", "identity_escalation", "g02_source", "g02_freshness",
    "g02_validity", "g02_revocation", "g02_version", "g02_scope",
    "g02_delegation", "g02_owner_approval", "g01_reviewer_binding",
    "g01_reviewer_proof", "g01_revocation", "g01_tenant",
    "g01_tenant_version", "g01_trust", "revocation", "g02_consistency",
    "evidence_schema",
}
errors = []

try:
    data = json.loads(VECTOR.read_text(encoding="utf-8"))
except Exception as exc:
    print(f"T4_0_CONTRACT_AUDIT=FAIL\n- vector JSON: {exc}")
    sys.exit(1)

if not MAPPING.is_file():
    errors.append("field-level evidence mapping document is missing")
else:
    mapping = MAPPING.read_text(encoding="utf-8")
    for marker in ("UNSELECTED", "VerifiedPrincipal", "TenantContext",
                   "ReviewerProofPayload", "OwnerApprovalPayload",
                   "Version, freshness and revocation semantics",
                   "Negative conformance vector contract"):
        if marker not in mapping:
            errors.append(f"mapping document missing required marker: {marker}")

if data.get("contract_id") != "IROKA-G01-G02-T4.0-CONFORMANCE":
    errors.append("wrong contract_id")
if data.get("version") != "1.0.0":
    errors.append("wrong vector version")
if data.get("baseline_sha") != "f065a9dc68ceee193e541e8f3f411293ecd07a79":
    errors.append("vectors are not anchored to the accepted main baseline")
if data.get("authority_source_status") != "UNSELECTED":
    errors.append("authority source must remain explicitly UNSELECTED")

cases = data.get("cases")
if not isinstance(cases, list) or len(cases) != EXPECTED_COUNT:
    errors.append(f"expected exactly {EXPECTED_COUNT} conformance cases")
    cases = cases if isinstance(cases, list) else []

ids = []
boundaries = set()
for index, case in enumerate(cases):
    label = f"case[{index}]"
    if not isinstance(case, dict):
        errors.append(f"{label}: must be an object")
        continue
    case_id = case.get("case_id")
    if not isinstance(case_id, str) or not case_id.startswith("T4-0-N"):
        errors.append(f"{label}: invalid case_id")
    else:
        ids.append(case_id)
    if case.get("polarity") != "negative":
        errors.append(f"{label}: all T4.0 fixtures must be negative")
    boundary = case.get("boundary")
    if not isinstance(boundary, str):
        errors.append(f"{label}: boundary missing")
    else:
        boundaries.add(boundary)
    if not isinstance(case.get("scenario"), str) or not case["scenario"].strip():
        errors.append(f"{label}: scenario missing")
    if not isinstance(case.get("input"), dict):
        errors.append(f"{label}: input fixture must be an object")
    expected = case.get("expected")
    if not isinstance(expected, dict):
        errors.append(f"{label}: expected result missing")
        continue
    if expected.get("decision") not in {"deny", "reject", "escalate", "require_approval"}:
        errors.append(f"{label}: unsafe or unsupported expected decision")
    if not isinstance(expected.get("reason"), str) or not expected["reason"].strip():
        errors.append(f"{label}: expected reason missing")

if len(ids) != EXPECTED_COUNT or len(set(ids)) != EXPECTED_COUNT:
    errors.append("case IDs must be present and unique")
missing = REQUIRED_BOUNDARIES - boundaries
if missing:
    errors.append("missing boundary coverage: " + ", ".join(sorted(missing)))

if errors:
    print("T4_0_CONTRACT_AUDIT=FAIL")
    print("\n".join(f"- {error}" for error in errors))
    sys.exit(1)

print("T4_0_CONTRACT_AUDIT=PASS")
print(f"negative_vectors={len(cases)}; boundaries={len(boundaries)}; authority_source=UNSELECTED")
