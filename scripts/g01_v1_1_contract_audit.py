#!/usr/bin/env python3
"""Focused audit for additive G01 v1.1.0 schema and conformance artifacts."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "crates/iroka-kernel/igacms/schemas/a3/genes"
DOCS = ROOT / "docs/architecture/a3"
GENES = {
    "identity-root": (9, "g01.identity-root"),
    "compatibility": (11, "g01.compatibility"),
    "lineage": (11, "g01.lineage"),
}
errors = []

def load(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"{path.relative_to(ROOT)}: {exc}")
        return {}

def walk_refs(node, root, label):
    if isinstance(node, dict):
        ref = node.get("$ref")
        if ref and ref.startswith("#/"):
            cur = root
            try:
                for part in ref[2:].split("/"):
                    cur = cur[part.replace("~1", "/").replace("~0", "~")]
            except Exception:
                errors.append(f"{label}: unresolved local reference {ref}")
        elif ref:
            errors.append(f"{label}: external reference is not allowed in this self-contained contract: {ref}")
        for value in node.values():
            walk_refs(value, root, label)
    elif isinstance(node, list):
        for value in node:
            walk_refs(value, root, label)

for gene, (expected_cases, gene_id) in GENES.items():
    for direction in ("input", "output"):
        path = BASE / f"g01.{gene}.{direction}.schema.json"
        doc = load(path)
        label = path.relative_to(ROOT).as_posix()
        if doc.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            errors.append(f"{label}: expected Draft 2020-12")
        if doc.get("type") != "object" or doc.get("additionalProperties") is not False:
            errors.append(f"{label}: top-level object must be closed")
        if not isinstance(doc.get("required"), list):
            errors.append(f"{label}: required list missing")
        walk_refs(doc, doc, label)
    vectors_path = DOCS / f"g01-{gene}-conformance-v1.1.0.json"
    vectors = load(vectors_path)
    cases = vectors.get("cases", [])
    ids = [case.get("case_id") for case in cases]
    if vectors.get("gene_id") != gene_id or vectors.get("version") != "1.1.0":
        errors.append(f"{vectors_path.name}: wrong gene/version")
    if len(cases) != expected_cases or len(set(ids)) != expected_cases or None in ids:
        errors.append(f"{vectors_path.name}: expected {expected_cases} unique cases")
    if vectors.get("chromosome_count") != 12 or vectors.get("gene_count") != 36:
        errors.append(f"{vectors_path.name}: fixed genome dimensions changed")

if errors:
    print("G01_V1_1_AUDIT=FAIL")
    print("\n".join(f"- {e}" for e in errors))
    sys.exit(1)
print("G01_V1_1_AUDIT=PASS")
print("genes=3; schemas=6; conformance_cases=31; genome=12 chromosomes/36 genes")
