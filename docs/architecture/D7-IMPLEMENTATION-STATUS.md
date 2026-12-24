# D7 Implementation Status

**Current scope:** Bounded language front-end and tokenizer hardening source increment  
**Acceptance:** Pending exact-SHA local/static and runtime validation; GitHub Actions have not been authorized

| Work item | Status | Evidence |
|---|---|---|
| Workspace crate and public contract | Implemented in source | `crates/iroka-language` |
| Ethiopic-preserving normalization | Implemented in source | Unit test added |
| Ethiopic-script/English/mixed/unknown script identification | Implemented in source | Unit tests added |
| Sentence segmentation | Implemented in source | Unit test added |
| Unicode tokenization and byte offsets | Implemented in source | Unit test added |
| Deterministic byte-level BPE trainer and encoder/decoder | Implemented in source; not validated | `subword.rs`; tests source-present |
| Hard corpus-byte, entry-count, vocabulary, and cumulative pair-work limits | Implemented in source; not validated | Hard ceilings and checked counters in `subword.rs` |
| Checked corpus byte arithmetic | Implemented in source; not validated | `checked_add` corpus aggregation |
| Serialized-input and serialized-output size bounds | Implemented in source; not validated | 16 MiB serialization ceiling |
| Decoded-output bound | Implemented in source; not validated | 8 MiB decode ceiling |
| Duplicate token and merge-lineage rejection | Implemented in source; not validated | Deserializer structural checks |
| Adversarial tokenizer regression tests | Added in source; not executed | Resource-limit, duplicate-token, malformed-lineage, truncation, trailing-data, and decode-bound tests |
| Reproducibility manifest | Implemented in source; not validated | Schema/version, config, corpus entry count/provenance, framed corpus SHA-256, vocabulary SHA-256 |
| Integrity vs trusted provenance distinction | Documented | Digest is not signature/authenticity; signer and adoption policy remain outstanding |
| SHA-256 dependency and lockfile | Updated in source | `sha2 0.10.9` |
| Conservative intent candidates | Implemented in source | Unit tests added |
| Bounded input and clarification behavior | Implemented in source | Unit test added |
| Native neural model | Not started | — |
| Trained corpus vocabulary artifact | Not produced | No approved corpus or adopted artifact |
| Semantic/contextual understanding | Not started | — |
| Native-speaker evaluation benchmark | Not started | — |
| Formatting, compilation, tests, and Clippy | Not run | No execution evidence at the hardened exact SHA |
| Exact-SHA CI validation | Not run | GitHub Actions not authorized |

## Resource and artifact contract

- Training: at most 8 MiB of corpus text, 100,000 corpus entries, 32,768 vocabulary entries, and 64,000,000 cumulative pair-count and merge-replacement scan visits. Callers may lower the byte ceiling but cannot raise the hard ceiling.
- Serialized vocabulary: at most 16 MiB on both write and read.
- Decoded output: at most 8 MiB.
- Corpus and pair-work arithmetic is checked.
- Deserialization rejects duplicate token bytes, duplicate merge pairs, forward/cyclic lineage, inconsistent reconstructed bytes, truncation, and trailing bytes.
- Manifest corpus digest uses an explicit domain prefix and ordered 64-bit length-framed UTF-8 entries. Vocabulary digest covers exact serialized bytes.
- SHA-256 provides integrity comparison, not publisher authentication or trusted provenance. Signer lifecycle, independent custody, provenance review, and artifact adoption remain separate controls.

The deterministic lexical classifier remains a limited front-end, not proof that IROKA understands arbitrary natural language. Tokenizer source implementation and adversarial tests are not accepted until exact-SHA formatting, compilation, tests, production-feature checks, and Clippy have been run and reviewed. No GitHub Actions run, merge, deployment, or production change is authorized by this status update.
