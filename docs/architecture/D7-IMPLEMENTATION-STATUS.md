# D7 Implementation Status

**Current scope:** First bounded source increment  
**Acceptance:** Pending exact-SHA validation

| Work item | Status | Evidence |
|---|---|---|
| Workspace crate and public contract | Implemented in source | `crates/iroka-language` |
| Ethiopic-preserving normalization | Implemented in source | Unit test added |
| Ethiopic-script/English/mixed/unknown script identification | Implemented in source | Unit tests added |
| Sentence segmentation | Implemented in source | Unit test added |
| Unicode tokenization and byte offsets | Implemented in source | Unit test added |
| Deterministic byte-level BPE trainer and encoder/decoder | Implemented in source | Unit tests added; not executed |
| Versioned vocabulary serialization and validation | Implemented in source | Unit tests added; not executed |
| Conservative intent candidates | Implemented in source | Unit tests added |
| Bounded input and clarification behavior | Implemented in source | Unit test added |
| Native neural model | Not started | — |
| Trained corpus vocabulary artifact | Not produced | Trainer API is implemented; no approved corpus/artifact yet |
| Semantic/contextual understanding | Not started | — |
| Native-speaker evaluation benchmark | Not started | — |
| Formatting, compilation, tests, and Clippy | Not run | No local or CI validation evidence |
| Exact-SHA CI validation | Not run | No workflow authorized |

The deterministic lexical classifier is a limited front-end, not proof that IROKA understands arbitrary natural language.
