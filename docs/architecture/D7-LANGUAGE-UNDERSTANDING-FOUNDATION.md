# D7 — IROKA Native Language Understanding Foundation

**Status:** Authorized implementation baseline; initial source increment delivered  
**Architecture parent:** D6 Independent Intelligence Architecture  
**Repository:** `akefadaka-git/iroka`  
**Branch:** `feat/brain-d5-inga-integration`

## 1. Objective

Develop an IROKA-owned, offline-first language subsystem beginning with Amharic and English. The subsystem must expose explicit, versioned language-analysis contracts and must not require a remote AI provider.

D7 is not complete merely because a deterministic parser or keyword classifier exists. The first increment is a bounded linguistic front-end. A trained neural language model, robust semantic understanding, contextual dialogue resolution, and generative language capability remain later deliverables.

## 2. Boundaries

The language subsystem:
- Accepts bounded UTF-8 text.
- Preserves original Ethiopic code points and punctuation.
- Normalizes line endings and horizontal whitespace only.
- Identifies Ethiopic-script, English, mixed Ethiopic-English, or unknown script.
- Segments sentences and tokenizes Unicode word sequences with byte offsets.
- Emits transparent, heuristic intent candidates and requests clarification when evidence is weak or conflicting.
- Has no network access, persistence, tool execution, authority, or protected effects.

The subsystem does not:
- Claim general natural-language understanding.
- Claim calibrated confidence or semantic certainty.
- Perform Unicode NFC/NFKC normalization.
- Infer that every non-Ethiopic Latin-script language is English.
- Treat lexical intent matches as authorization.
- Replace G03 cognitive reasoning or G01/G02/G07 authority controls.

## 3. Module contract

Crate: `iroka-language`

Public API:
- `normalize_text`
- `identify_language`
- `segment_sentences`
- `tokenize`
- `classify_intent`
- `analyze`
- `analyze_with_limit`

Schema identifier: `iroka.language.analysis.v1`

Analysis output includes language label, script evidence ratio, normalized text, sentence segments, token byte offsets, an intent candidate, and a clarification flag.

## 4. Amharic and Ethiopic safeguards

- Preserve source Unicode code points; do not strip Ethiopic combining marks.
- Keep punctuation and word order.
- Distinguish Ethiopic letters from Ethiopic punctuation when identifying script.
- Do not equate Ethiopic script with Amharic language identity; Tigrinya and other languages also use Ethiopic script.
- Treat unsupported scripts as unknown rather than silently labeling them English.
- Expand benchmark coverage to spelling variants, morphology, names, colloquial usage, code-switching, and Ethiopic punctuation before claiming production-quality Amharic support.
- Human-reviewed native-speaker evaluation is required.

## 5. Local intelligence and model ownership

The language front-end is deterministic and model-independent. It is not itself a neural language model.

Subsequent D7 increments must establish:
1. IROKA-owned tokenizer vocabulary and versioned encoding contract — first deterministic byte-level BPE trainer, encoder/decoder, and validated serialization format are now implemented in source.
2. Amharic/English linguistic and intent benchmark.
3. Model architecture and training-data provenance contract.
4. Reproducible local training and evaluation pipeline.
5. Model manifest, integrity, compatibility, and rollback contracts.
6. Offline inference adapter owned and controlled by IROKA.
7. Contextual understanding and generation evaluation.

External model APIs must not be required for core language operation. Any research reference model must be explicitly licensed, isolated, and never represented as IROKA's own model.

## 6. Subword tokenizer and vocabulary training

Crate module: `iroka_language::subword`.

The first tokenizer implementation uses byte-level BPE. The fixed 256-byte alphabet guarantees lossless round trips for valid UTF-8, including Ethiopic, English, mixed-script text, punctuation, and unseen input. Individual subword pieces are byte sequences and may end inside a UTF-8 code point; consumers must decode the complete token sequence rather than treating each token as standalone text.

Training is deterministic: pair frequencies are counted over the supplied corpus, the highest-frequency eligible pair is selected, and ties are resolved by bytewise token ordering. The vocabulary has stable reserved IDs (`PAD`, `UNK`, `BOS`, `EOS`), then the 256 base byte IDs, then merge IDs in learned order. The default target vocabulary is 512; the hard upper bound is 32,768 entries and the default corpus bound is 8 MiB. No random seed, third-party tokenizer, network access, filesystem write, or hidden normalization is involved. Corpus bytes are used verbatim.

The binary vocabulary format is versioned and deterministic. Loading validates the magic/version, reserved-token layout, base byte alphabet, vocabulary and merge counts, merge ancestry, reconstructed token bytes, duplicate token bytes, duplicate merge pairs, truncation, and trailing data. Serialized input is rejected above 16 MiB before parsing; decoded UTF-8 output is capped at 8 MiB. Serialization itself returns an explicit error if the artifact exceeds the same 16 MiB ceiling.

Training enforces non-overridable ceilings: 8 MiB total corpus bytes, 100,000 corpus entries, 32,768 vocabulary entries, and 64,000,000 cumulative pair-count and merge-replacement scan visits across all merge rounds. A caller may choose a lower byte limit, but cannot raise the hard ceiling. Corpus byte totals and pair counters use checked arithmetic. These bounds constrain the naive repeated full-corpus pair-counting algorithm; they are safety ceilings, not a performance guarantee.

The trainer can emit a reproducibility manifest containing the tokenizer schema and serialization version, exact training configuration, corpus entry count, corpus SHA-256, caller-supplied corpus provenance label, and serialized vocabulary SHA-256. The corpus digest is computed over the ordered entries using an explicit domain prefix and 64-bit little-endian length framing, so entry boundaries and order affect the digest. The vocabulary digest covers the exact serialized bytes.

**Integrity and trust are separate.** SHA-256 permits independent detection of byte changes and reproducibility comparison; it does not authenticate the publisher, prove that a corpus provenance label is true, or establish trusted origin. Signing, signer identity/lifecycle, independent corpus custody, approval, and artifact adoption policy remain separate governance requirements. The trainer creates an in-memory vocabulary only; persisting or adopting a trained artifact remains a separate controlled operation. This is a tokenizer/trainer foundation, not an Amharic morphology engine or a trained language model.

## 7. Security

- Language output is untrusted input to downstream planners and tools.
- Intent classification never grants permissions.
- Retrieved text and user content cannot change trust roots or policy.
- Model artifacts require provenance, integrity verification, and controlled adoption.
- Protected effects remain governed by the existing kernel and authorization interfaces.
- Input size and execution resource limits are mandatory.

## 8. Acceptance gates

The initial deterministic slice requires:
- Amharic-script, English, mixed-language, and unsupported-script unit tests.
- Ethiopic preservation and UTF-8 byte-offset correctness.
- Sentence segmentation and conservative intent classification tests.
- Empty and oversized input rejection.
- Tokenizer hard-limit tests for corpus bytes, entry count, vocabulary size, cumulative pair work, serialized artifact size, and decoded output.
- Adversarial artifact tests for duplicate token bytes, duplicate/noncanonical merge lineage, malformed records, truncation, and trailing data.
- Deterministic manifest/digest tests and explicit separation of integrity from trusted provenance.
- No network or persistence dependency.
- Exact-SHA formatting, compilation, tests, production-feature check, and Clippy evidence before acceptance.

The full D7 milestone additionally requires native-speaker-reviewed benchmarks, reproducible model training, offline inference, contextual dialogue tests, adversarial prompt-injection tests, and measured quality/resource results.

## 9. Current status

Implemented in this source increment:
- New `iroka-language` workspace crate with no third-party dependencies.
- Ethiopic-preserving text normalization.
- Conservative supported-script identification.
- Sentence segmentation and UTF-8-offset tokenization.
- Heuristic Amharic/English intent candidates with ambiguity handling.
- Bounded analysis API and unit tests.
- Deterministic byte-level BPE vocabulary trainer with fixed byte IDs, deterministic frequency merges, UTF-8 round-trip encoding/decoding, and versioned serialization validation.
- Non-overridable training, pair-work, serialization, and decode-output resource ceilings with checked counters.
- Strict duplicate-token and merge-lineage validation plus adversarial regression tests.
- Reproducibility manifest with ordered/framed corpus digest, vocabulary digest, schema/version, configuration, and provenance label.
- SHA-256 dependency and lockfile registration.

Not yet implemented or verified:
- No trained vocabulary artifact has yet been produced from a curated, provenance-reviewed corpus.
- Native neural language model.
- Semantic parsing beyond lexical heuristics.
- Robust morphology and syntax.
- Contextual conversation memory and reference resolution.
- Natural-language generation.
- Native-speaker benchmark and measured accuracy.
- Compilation, formatting, tests, and Clippy at the new exact SHA; the added tests are source-present but remain unexecuted.
- Trusted signer/provenance verification and controlled artifact adoption.

No workflow was run as part of this increment.
