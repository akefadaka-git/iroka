//! Deterministic, byte-level BPE tokenizer and vocabulary trainer.
//!
//! The byte alphabet guarantees lossless UTF-8 round trips for Ethiopic,
//! English, mixed-script, punctuation, and previously unseen text. BPE tokens
//! may end inside a UTF-8 code point; callers must use decode() rather than
//! interpreting individual token byte pieces as strings.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use sha2::{Digest, Sha256};

pub const TOKENIZER_SCHEMA: &str = "iroka.tokenizer.byte-bpe.v1";
pub const SERIALIZATION_MAGIC: &[u8; 8] = b"IROKABPE";
pub const SERIALIZATION_VERSION: u32 = 1;
pub const PAD_ID: u32 = 0;
pub const UNK_ID: u32 = 1;
pub const BOS_ID: u32 = 2;
pub const EOS_ID: u32 = 3;
pub const BYTE_TOKEN_OFFSET: u32 = 4;
pub const BYTE_VOCAB_SIZE: usize = 256;
pub const BASE_VOCAB_SIZE: usize = BYTE_TOKEN_OFFSET as usize + BYTE_VOCAB_SIZE;
pub const DEFAULT_MAX_TRAINING_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_VOCAB_SIZE: usize = 32 * 1024;
/// Hard ceilings are enforced independently of caller-provided configuration.
pub const MAX_CORPUS_ENTRIES: usize = 100_000;
pub const MAX_PAIR_WORK: u64 = 64_000_000;
pub const MAX_SERIALIZED_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DECODED_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PROVENANCE_BYTES: usize = 4 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrainingConfig {
    pub target_vocab_size: usize,
    pub minimum_pair_frequency: u64,
    pub maximum_training_bytes: usize,
}

impl Default for TrainingConfig {
    fn default() -> Self {
        Self {
            target_vocab_size: 512,
            minimum_pair_frequency: 2,
            maximum_training_bytes: DEFAULT_MAX_TRAINING_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenizerError {
    EmptyCorpus,
    EmptyTrainingText,
    TrainingCorpusTooLarge { actual_bytes: usize, maximum_bytes: usize },
    TooManyCorpusEntries { actual_entries: usize, maximum_entries: usize },
    CorpusSizeOverflow,
    PairWorkBudgetExceeded { attempted_work: u64, maximum_work: u64 },
    SerializationTooLarge { actual_bytes: usize, maximum_bytes: usize },
    DecodedOutputTooLarge { attempted_bytes: usize, maximum_bytes: usize },
    InvalidProvenance,
    InvalidVocabularySize { requested: usize },
    InvalidMinimumFrequency,
    InvalidTokenId { id: u32 },
    SpecialTokenCannotBeDecoded { id: u32 },
    InvalidSerialization(&'static str),
    InvalidUtf8,
}

impl fmt::Display for TokenizerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCorpus => write!(f, "training corpus is empty"),
            Self::EmptyTrainingText => write!(f, "training corpus contains no text"),
            Self::TrainingCorpusTooLarge { actual_bytes, maximum_bytes } =>
                write!(f, "training corpus is {actual_bytes} bytes; maximum is {maximum_bytes}"),
            Self::TooManyCorpusEntries { actual_entries, maximum_entries } =>
                write!(f, "training corpus has {actual_entries} entries; maximum is {maximum_entries}"),
            Self::CorpusSizeOverflow => write!(f, "training corpus byte total overflowed"),
            Self::PairWorkBudgetExceeded { attempted_work, maximum_work } =>
                write!(f, "tokenizer pair work {attempted_work} exceeds maximum {maximum_work}"),
            Self::SerializationTooLarge { actual_bytes, maximum_bytes } =>
                write!(f, "serialized vocabulary is {actual_bytes} bytes; maximum is {maximum_bytes}"),
            Self::DecodedOutputTooLarge { attempted_bytes, maximum_bytes } =>
                write!(f, "decoded output would be {attempted_bytes} bytes; maximum is {maximum_bytes}"),
            Self::InvalidProvenance => write!(f, "corpus provenance must be non-empty and bounded"),
            Self::InvalidVocabularySize { requested } =>
                write!(f, "vocabulary size {requested} is outside {BASE_VOCAB_SIZE}..={MAX_VOCAB_SIZE}"),
            Self::InvalidMinimumFrequency => write!(f, "minimum pair frequency must be non-zero"),
            Self::InvalidTokenId { id } => write!(f, "token id {id} is outside the vocabulary"),
            Self::SpecialTokenCannotBeDecoded { id } =>
                write!(f, "special token id {id} is not valid in plain-text decoding"),
            Self::InvalidSerialization(reason) => write!(f, "invalid tokenizer serialization: {reason}"),
            Self::InvalidUtf8 => write!(f, "decoded token bytes are not valid UTF-8"),
        }
    }
}

impl std::error::Error for TokenizerError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeRule {
    pub left: u32,
    pub right: u32,
    pub result: u32,
}

/// Reproducibility record. Digests cover exact framed corpus bytes and serialized
/// vocabulary bytes; provenance is descriptive metadata, not proof of authenticity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrainingManifest {
    pub schema_id: &'static str,
    pub serialization_version: u32,
    pub target_vocab_size: usize,
    pub minimum_pair_frequency: u64,
    pub maximum_training_bytes: usize,
    pub corpus_entries: usize,
    pub corpus_sha256: String,
    pub corpus_provenance: String,
    pub vocabulary_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubwordTokenizer {
    tokens: Vec<Vec<u8>>,
    merges: Vec<MergeRule>,
}

impl SubwordTokenizer {
    /// Train byte-level BPE using deterministic frequency and bytewise tie-breaking.
    /// Corpus bytes are used verbatim: no Unicode normalization or language labels
    /// are inferred. Training is local and has no filesystem or network effects.
    pub fn train(corpus: &[&str], config: TrainingConfig) -> Result<Self, TokenizerError> {
        Self::train_with_work_limit(corpus, config, MAX_PAIR_WORK)
    }

    fn train_with_work_limit(
        corpus: &[&str],
        config: TrainingConfig,
        work_limit: u64,
    ) -> Result<Self, TokenizerError> {
        if corpus.is_empty() {
            return Err(TokenizerError::EmptyCorpus);
        }
        if corpus.len() > MAX_CORPUS_ENTRIES {
            return Err(TokenizerError::TooManyCorpusEntries {
                actual_entries: corpus.len(),
                maximum_entries: MAX_CORPUS_ENTRIES,
            });
        }
        if config.maximum_training_bytes > DEFAULT_MAX_TRAINING_BYTES {
            return Err(TokenizerError::TrainingCorpusTooLarge {
                actual_bytes: config.maximum_training_bytes,
                maximum_bytes: DEFAULT_MAX_TRAINING_BYTES,
            });
        }
        if config.target_vocab_size < BASE_VOCAB_SIZE
            || config.target_vocab_size > MAX_VOCAB_SIZE
        {
            return Err(TokenizerError::InvalidVocabularySize {
                requested: config.target_vocab_size,
            });
        }
        if config.minimum_pair_frequency == 0 {
            return Err(TokenizerError::InvalidMinimumFrequency);
        }

        let total_bytes = corpus.iter().try_fold(0usize, |total, text| {
            checked_add_corpus_bytes(total, text.len())
        })?;
        if total_bytes > config.maximum_training_bytes.min(DEFAULT_MAX_TRAINING_BYTES) {
            return Err(TokenizerError::TrainingCorpusTooLarge {
                actual_bytes: total_bytes,
                maximum_bytes: config.maximum_training_bytes,
            });
        }
        if total_bytes == 0 {
            return Err(TokenizerError::EmptyTrainingText);
        }

        let mut tokens = vec![Vec::new(); BASE_VOCAB_SIZE];
        for byte in 0..=u8::MAX {
            tokens[BYTE_TOKEN_OFFSET as usize + byte as usize] = vec![byte];
        }
        let mut sequences: Vec<Vec<u32>> = corpus
            .iter()
            .filter(|text| !text.is_empty())
            .map(|text| text.as_bytes().iter().map(|byte| BYTE_TOKEN_OFFSET + u32::from(*byte)).collect())
            .collect();
        let mut merges = Vec::new();
        let mut pair_work = 0u64;
        let mut known_tokens: BTreeSet<Vec<u8>> = tokens.iter().filter(|token| !token.is_empty()).cloned().collect();

        while tokens.len() < config.target_vocab_size {
            let mut frequencies: BTreeMap<(u32, u32), u64> = BTreeMap::new();
            for sequence in &sequences {
                for pair in sequence.windows(2) {
                    record_pair_work(&mut pair_work, work_limit)?;
                    let count = frequencies.entry((pair[0], pair[1])).or_insert(0);
                    *count = count.checked_add(1).ok_or(
                        TokenizerError::PairWorkBudgetExceeded {
                            attempted_work: u64::MAX,
                            maximum_work: work_limit,
                        }
                    )?;
                }
            }

            let selected = frequencies
                .iter()
                .filter(|(_, count)| **count >= config.minimum_pair_frequency)
                .filter(|((left, right), _)| {
                    let mut merged = tokens[*left as usize].clone();
                    merged.extend_from_slice(&tokens[*right as usize]);
                    !known_tokens.contains(&merged)
                })
                .max_by(|(pair_a, count_a), (pair_b, count_b)| {
                    count_a.cmp(count_b).then_with(|| {
                        let key_a = (&tokens[pair_a.0 as usize], &tokens[pair_a.1 as usize]);
                        let key_b = (&tokens[pair_b.0 as usize], &tokens[pair_b.1 as usize]);
                        key_b.cmp(&key_a)
                    })
                })
                .map(|(pair, count)| (*pair, *count));

            let Some(((left, right), _frequency)) = selected else {
                break;
            };

            let mut merged_bytes = tokens[left as usize].clone();
            merged_bytes.extend_from_slice(&tokens[right as usize]);
            let result = tokens.len() as u32;
            tokens.push(merged_bytes.clone());
            known_tokens.insert(merged_bytes);
            merges.push(MergeRule { left, right, result });

            for sequence in &mut sequences {
                let mut replaced = Vec::with_capacity(sequence.len());
                let mut index = 0;
                while index < sequence.len() {
                    record_pair_work(&mut pair_work, work_limit)?;
                    if index + 1 < sequence.len()
                        && sequence[index] == left
                        && sequence[index + 1] == right
                    {
                        replaced.push(result);
                        index += 2;
                    } else {
                        replaced.push(sequence[index]);
                        index += 1;
                    }
                }
                *sequence = replaced;
            }
        }

        Ok(Self { tokens, merges })
    }

    pub fn schema_id(&self) -> &'static str {
        TOKENIZER_SCHEMA
    }

    pub fn vocabulary_size(&self) -> usize {
        self.tokens.len()
    }

    pub fn merge_count(&self) -> usize {
        self.merges.len()
    }

    /// Encode arbitrary UTF-8 text. Output never contains reserved control IDs.
    pub fn encode(&self, text: &str) -> Vec<u32> {
        let mut sequence: Vec<u32> = text
            .as_bytes()
            .iter()
            .map(|byte| BYTE_TOKEN_OFFSET + u32::from(*byte))
            .collect();

        for merge in &self.merges {
            let mut replaced = Vec::with_capacity(sequence.len());
            let mut index = 0;
            while index < sequence.len() {
                if index + 1 < sequence.len()
                    && sequence[index] == merge.left
                    && sequence[index + 1] == merge.right
                {
                    replaced.push(merge.result);
                    index += 2;
                } else {
                    replaced.push(sequence[index]);
                    index += 1;
                }
            }
            sequence = replaced;
        }
        sequence
    }

    /// Decode token IDs back to their exact UTF-8 source text.
    pub fn decode(&self, ids: &[u32]) -> Result<String, TokenizerError> {
        let mut bytes = Vec::new();
        for id in ids {
            if (*id as usize) >= self.tokens.len() {
                return Err(TokenizerError::InvalidTokenId { id: *id });
            }
            if *id < BYTE_TOKEN_OFFSET {
                return Err(TokenizerError::SpecialTokenCannotBeDecoded { id: *id });
            }
            let token = &self.tokens[*id as usize];
            let attempted = bytes.len().checked_add(token.len()).ok_or(
                TokenizerError::DecodedOutputTooLarge {
                    attempted_bytes: usize::MAX,
                    maximum_bytes: MAX_DECODED_BYTES,
                }
            )?;
            if attempted > MAX_DECODED_BYTES {
                return Err(TokenizerError::DecodedOutputTooLarge {
                    attempted_bytes: attempted,
                    maximum_bytes: MAX_DECODED_BYTES,
                });
            }
            bytes.extend_from_slice(token);
        }
        String::from_utf8(bytes).map_err(|_| TokenizerError::InvalidUtf8)
    }

    /// Train and emit a reproducibility manifest over ordered, length-framed corpus bytes.
    pub fn train_with_manifest(
        corpus: &[&str],
        config: TrainingConfig,
        corpus_provenance: &str,
    ) -> Result<(Self, TrainingManifest), TokenizerError> {
        if corpus_provenance.trim().is_empty() || corpus_provenance.len() > MAX_PROVENANCE_BYTES {
            return Err(TokenizerError::InvalidProvenance);
        }
        let tokenizer = Self::train(corpus, config)?;
        let mut corpus_hasher = Sha256::new();
        corpus_hasher.update(b"IROKA-CORPUS-V1\0");
        for entry in corpus {
            let length = u64::try_from(entry.len()).map_err(|_| TokenizerError::CorpusSizeOverflow)?;
            corpus_hasher.update(length.to_le_bytes());
            corpus_hasher.update(entry.as_bytes());
        }
        let corpus_sha256 = format!("{:x}", corpus_hasher.finalize());
        let vocabulary_sha256 = format!("{:x}", Sha256::digest(tokenizer.to_bytes()?));
        let manifest = TrainingManifest {
            schema_id: TOKENIZER_SCHEMA,
            serialization_version: SERIALIZATION_VERSION,
            target_vocab_size: config.target_vocab_size,
            minimum_pair_frequency: config.minimum_pair_frequency,
            maximum_training_bytes: config.maximum_training_bytes,
            corpus_entries: corpus.len(),
            corpus_sha256,
            corpus_provenance: corpus_provenance.to_owned(),
            vocabulary_sha256,
        };
        Ok((tokenizer, manifest))
    }

    /// Stable, versioned binary format. Token bytes and ordered merge rules are
    /// persisted; no platform-dependent maps, timestamps, or random values exist.
    pub fn to_bytes(&self) -> Result<Vec<u8>, TokenizerError> {
        let mut required = 20usize;
        for token in &self.tokens {
            required = required.checked_add(4).and_then(|n| n.checked_add(token.len()))
                .ok_or(TokenizerError::SerializationTooLarge {
                    actual_bytes: usize::MAX, maximum_bytes: MAX_SERIALIZED_BYTES
                })?;
        }
        let merge_bytes = self.merges.len().checked_mul(12).ok_or(
            TokenizerError::SerializationTooLarge {
                actual_bytes: usize::MAX, maximum_bytes: MAX_SERIALIZED_BYTES
            }
        )?;
        required = required.checked_add(merge_bytes).ok_or(
            TokenizerError::SerializationTooLarge {
                actual_bytes: usize::MAX, maximum_bytes: MAX_SERIALIZED_BYTES
            }
        )?;
        if required > MAX_SERIALIZED_BYTES {
            return Err(TokenizerError::SerializationTooLarge {
                actual_bytes: required, maximum_bytes: MAX_SERIALIZED_BYTES
            });
        }
        let mut output = Vec::with_capacity(required);
        output.extend_from_slice(SERIALIZATION_MAGIC);
        output.extend_from_slice(&SERIALIZATION_VERSION.to_le_bytes());
        output.extend_from_slice(&(self.tokens.len() as u32).to_le_bytes());
        output.extend_from_slice(&(self.merges.len() as u32).to_le_bytes());
        for token in &self.tokens {
            output.extend_from_slice(&(token.len() as u32).to_le_bytes());
            output.extend_from_slice(token);
        }
        for merge in &self.merges {
            output.extend_from_slice(&merge.left.to_le_bytes());
            output.extend_from_slice(&merge.right.to_le_bytes());
            output.extend_from_slice(&merge.result.to_le_bytes());
        }
        Ok(output)
    }

    /// Load a serialized vocabulary only after checking structure and merge lineage.
    pub fn from_bytes(input: &[u8]) -> Result<Self, TokenizerError> {
        if input.len() > MAX_SERIALIZED_BYTES {
            return Err(TokenizerError::SerializationTooLarge {
                actual_bytes: input.len(), maximum_bytes: MAX_SERIALIZED_BYTES
            });
        }
        let mut cursor = 0usize;
        if take(input, &mut cursor, 8)? != &SERIALIZATION_MAGIC[..] {
            return Err(TokenizerError::InvalidSerialization("bad magic"));
        }
        let version = read_u32(input, &mut cursor)?;
        if version != SERIALIZATION_VERSION {
            return Err(TokenizerError::InvalidSerialization("unsupported version"));
        }
        let token_count = read_u32(input, &mut cursor)? as usize;
        let merge_count = read_u32(input, &mut cursor)? as usize;
        if !(BASE_VOCAB_SIZE..=MAX_VOCAB_SIZE).contains(&token_count)
            || merge_count != token_count - BASE_VOCAB_SIZE
        {
            return Err(TokenizerError::InvalidSerialization("inconsistent vocabulary counts"));
        }

        let mut tokens = Vec::with_capacity(token_count);
        let mut unique_tokens = BTreeSet::new();
        for _ in 0..token_count {
            let length = read_u32(input, &mut cursor)? as usize;
            if length > input.len().saturating_sub(cursor) {
                return Err(TokenizerError::InvalidSerialization("truncated token"));
            }
            let token = take(input, &mut cursor, length)?.to_vec();
            if !token.is_empty() && !unique_tokens.insert(token.clone()) {
                return Err(TokenizerError::InvalidSerialization("duplicate token bytes"));
            }
            tokens.push(token);
        }
        if tokens[..4].iter().any(|token| !token.is_empty()) {
            return Err(TokenizerError::InvalidSerialization("reserved token layout changed"));
        }
        for byte in 0..BYTE_VOCAB_SIZE {
            if tokens[BYTE_TOKEN_OFFSET as usize + byte] != [byte as u8] {
                return Err(TokenizerError::InvalidSerialization("base byte vocabulary changed"));
            }
        }

        let mut merges = Vec::with_capacity(merge_count);
        let mut unique_pairs = BTreeSet::new();
        for index in 0..merge_count {
            let left = read_u32(input, &mut cursor)?;
            let right = read_u32(input, &mut cursor)?;
            let result = read_u32(input, &mut cursor)?;
            let expected_result = (BASE_VOCAB_SIZE + index) as u32;
            if result != expected_result
                || left as usize >= result as usize
                || right as usize >= result as usize
                || tokens[left as usize].is_empty()
                || tokens[right as usize].is_empty()
                || !unique_pairs.insert((left, right))
            {
                return Err(TokenizerError::InvalidSerialization("invalid merge lineage"));
            }
            let mut expected = tokens[left as usize].clone();
            expected.extend_from_slice(&tokens[right as usize]);
            if tokens[result as usize] != expected {
                return Err(TokenizerError::InvalidSerialization("merge bytes do not match lineage"));
            }
            merges.push(MergeRule { left, right, result });
        }
        if cursor != input.len() {
            return Err(TokenizerError::InvalidSerialization("trailing bytes"));
        }
        Ok(Self { tokens, merges })
    }
}

fn record_pair_work(work: &mut u64, maximum: u64) -> Result<(), TokenizerError> {
    *work = work.checked_add(1).ok_or(TokenizerError::PairWorkBudgetExceeded {
        attempted_work: u64::MAX,
        maximum_work: maximum,
    })?;
    if *work > maximum {
        return Err(TokenizerError::PairWorkBudgetExceeded {
            attempted_work: *work,
            maximum_work: maximum,
        });
    }
    Ok(())
}

fn checked_add_corpus_bytes(total: usize, next: usize) -> Result<usize, TokenizerError> {
    total.checked_add(next).ok_or(TokenizerError::CorpusSizeOverflow)
}

fn take<'a>(input: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8], TokenizerError> {
    let end = cursor.checked_add(length)
        .ok_or(TokenizerError::InvalidSerialization("length overflow"))?;
    if end > input.len() {
        return Err(TokenizerError::InvalidSerialization("truncated input"));
    }
    let value = &input[*cursor..end];
    *cursor = end;
    Ok(value)
}

fn read_u32(input: &[u8], cursor: &mut usize) -> Result<u32, TokenizerError> {
    let bytes = take(input, cursor, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trained() -> SubwordTokenizer {
        SubwordTokenizer::train(
            &["hello hello", "hello there", "ሰላም ሰላም", "hello ሰላም"],
            TrainingConfig { target_vocab_size: 300, minimum_pair_frequency: 2, ..TrainingConfig::default() },
        ).unwrap()
    }

    #[test]
    fn byte_bpe_round_trips_ethiopic_english_and_mixed_text() {
        let tokenizer = trained();
        for text in ["ሰላም ዓለም።", "Hello, world!", "IROKA ሰላም 123"] {
            assert_eq!(tokenizer.decode(&tokenizer.encode(text)).unwrap(), text);
        }
    }

    #[test]
    fn training_is_deterministic_and_serialization_is_stable() {
        let corpus = ["hello hello", "hello there", "ሰላም ሰላም"];
        let config = TrainingConfig { target_vocab_size: 300, ..TrainingConfig::default() };
        let first = SubwordTokenizer::train(&corpus, config).unwrap();
        let second = SubwordTokenizer::train(&corpus, config).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.to_bytes().unwrap(), second.to_bytes().unwrap());
        let serialized = first.to_bytes().unwrap();
        let restored = SubwordTokenizer::from_bytes(&serialized).unwrap();
        assert_eq!(restored, first);
        assert_eq!(restored.encode("ሰላም hello"), first.encode("ሰላም hello"));
    }

    #[test]
    fn vocabulary_and_merge_ids_are_bounded_and_reserved() {
        let tokenizer = trained();
        assert!(tokenizer.vocabulary_size() > BASE_VOCAB_SIZE);
        assert!(tokenizer.merge_count() > 0);
        assert_eq!(tokenizer.merge_count(), tokenizer.vocabulary_size() - BASE_VOCAB_SIZE);
        assert_eq!(tokenizer.encode("").len(), 0);
        assert!(tokenizer.decode(&[PAD_ID]).is_err());
        assert!(tokenizer.decode(&[u32::MAX]).is_err());
    }

    #[test]
    fn training_rejects_empty_and_oversized_corpora() {
        assert_eq!(
            SubwordTokenizer::train(&[], TrainingConfig::default()).unwrap_err(),
            TokenizerError::EmptyCorpus
        );
        assert_eq!(
            SubwordTokenizer::train(&[""], TrainingConfig::default()).unwrap_err(),
            TokenizerError::EmptyTrainingText
        );
        let config = TrainingConfig { maximum_training_bytes: 2, ..TrainingConfig::default() };
        assert!(matches!(
            SubwordTokenizer::train(&["abc"], config),
            Err(TokenizerError::TrainingCorpusTooLarge { .. })
        ));
    }

    #[test]
    fn malformed_serialization_is_rejected() {
        let tokenizer = trained();
        let mut bytes = tokenizer.to_bytes().unwrap();
        bytes[0] = b'X';
        assert!(matches!(
            SubwordTokenizer::from_bytes(&bytes),
            Err(TokenizerError::InvalidSerialization("bad magic"))
        ));
    }
    #[test]
    fn hard_training_limits_cannot_be_raised_by_configuration() {
        let config = TrainingConfig {
            maximum_training_bytes: DEFAULT_MAX_TRAINING_BYTES + 1,
            ..TrainingConfig::default()
        };
        assert!(matches!(
            SubwordTokenizer::train(&["x"], config),
            Err(TokenizerError::TrainingCorpusTooLarge { .. })
        ));
        let entries = vec![""; MAX_CORPUS_ENTRIES + 1];
        assert!(matches!(
            SubwordTokenizer::train(&entries, TrainingConfig::default()),
            Err(TokenizerError::TooManyCorpusEntries { .. })
        ));
    }

    #[test]
    fn cumulative_pair_work_budget_is_enforced() {
        let config = TrainingConfig {
            target_vocab_size: BASE_VOCAB_SIZE + 8,
            minimum_pair_frequency: 1,
            maximum_training_bytes: 128,
        };
        assert!(matches!(
            SubwordTokenizer::train_with_work_limit(&["abcdefghabcdefgh"], config, 2),
            Err(TokenizerError::PairWorkBudgetExceeded { maximum_work: 2, .. })
        ));
        // Fifteen frequency windows fit exactly; replacement scanning must also
        // consume the same cumulative budget and therefore fails on its first visit.
        assert!(matches!(
            SubwordTokenizer::train_with_work_limit(&["abcdefghabcdefgh"], config, 15),
            Err(TokenizerError::PairWorkBudgetExceeded { maximum_work: 15, .. })
        ));
    }

    #[test]
    fn decode_rejects_output_over_hard_limit() {
        let mut tokens = vec![Vec::new(); BASE_VOCAB_SIZE];
        for byte in 0..=u8::MAX {
            tokens[BYTE_TOKEN_OFFSET as usize + byte as usize] = vec![byte];
        }
        tokens.push(vec![b'a'; MAX_DECODED_BYTES + 1]);
        let tokenizer = SubwordTokenizer { tokens, merges: Vec::new() };
        assert!(matches!(
            tokenizer.decode(&[BASE_VOCAB_SIZE as u32]),
            Err(TokenizerError::DecodedOutputTooLarge { .. })
        ));
    }

    #[test]
    fn deserializer_rejects_duplicate_tokens_and_malformed_merge_lineage() {
        let tokenizer = trained();
        let mut duplicate_tokens = vec![Vec::new(); BASE_VOCAB_SIZE];
        for byte in 0..=u8::MAX {
            duplicate_tokens[BYTE_TOKEN_OFFSET as usize + byte as usize] = vec![byte];
        }
        duplicate_tokens.push(vec![b'a']);
        let duplicate = SubwordTokenizer {
            tokens: duplicate_tokens,
            merges: vec![MergeRule {
                left: BYTE_TOKEN_OFFSET,
                right: BYTE_TOKEN_OFFSET + 1,
                result: BASE_VOCAB_SIZE as u32,
            }],
        };
        assert!(matches!(
            SubwordTokenizer::from_bytes(&duplicate.to_bytes().unwrap()),
            Err(TokenizerError::InvalidSerialization("duplicate token bytes"))
        ));

        let mut malformed = tokenizer.to_bytes().unwrap();
        let merge_offset = 20 + tokenizer.tokens.iter().map(|t| 4 + t.len()).sum::<usize>();
        malformed[merge_offset..merge_offset + 4]
            .copy_from_slice(&(BASE_VOCAB_SIZE as u32).to_le_bytes());
        assert!(matches!(
            SubwordTokenizer::from_bytes(&malformed),
            Err(TokenizerError::InvalidSerialization("invalid merge lineage"))
        ));
    }

    #[test]
    fn deserializer_rejects_truncation_and_trailing_data() {
        let bytes = trained().to_bytes().unwrap();
        assert!(matches!(
            SubwordTokenizer::from_bytes(&bytes[..bytes.len() - 1]),
            Err(TokenizerError::InvalidSerialization(_))
        ));
        let mut trailing = bytes;
        trailing.push(0);
        assert!(matches!(
            SubwordTokenizer::from_bytes(&trailing),
            Err(TokenizerError::InvalidSerialization("trailing bytes"))
        ));
    }

    #[test]
    fn manifest_is_deterministic_and_records_provenance_and_digests() {
        let corpus = ["ሰላም hello", "hello"];
        let config = TrainingConfig { target_vocab_size: 270, ..TrainingConfig::default() };
        let (first, manifest_a) = SubwordTokenizer::train_with_manifest(
            &corpus, config, "curated-test-fixture-v1"
        ).unwrap();
        let (second, manifest_b) = SubwordTokenizer::train_with_manifest(
            &corpus, config, "curated-test-fixture-v1"
        ).unwrap();
        assert_eq!(first.to_bytes().unwrap(), second.to_bytes().unwrap());
        assert_eq!(manifest_a, manifest_b);
        assert_eq!(manifest_a.schema_id, TOKENIZER_SCHEMA);
        assert_eq!(manifest_a.corpus_entries, corpus.len());
        assert_eq!(manifest_a.corpus_sha256.len(), 64);
        assert_eq!(manifest_a.vocabulary_sha256.len(), 64);
        assert!(SubwordTokenizer::train_with_manifest(&corpus, config, " ").is_err());
    }

    #[test]
    fn arithmetic_overflow_is_rejected_at_the_boundary() {
        assert_eq!(
            checked_add_corpus_bytes(usize::MAX, 1),
            Err(TokenizerError::CorpusSizeOverflow)
        );
        assert_eq!(checked_add_corpus_bytes(usize::MAX - 1, 1), Ok(usize::MAX));
    }

    #[test]
    fn serialized_input_and_output_limits_are_enforced() {
        let oversized_input = vec![0; MAX_SERIALIZED_BYTES + 1];
        assert!(matches!(
            SubwordTokenizer::from_bytes(&oversized_input),
            Err(TokenizerError::SerializationTooLarge { .. })
        ));

        let mut tokens = vec![Vec::new(); BASE_VOCAB_SIZE];
        for byte in 0..=u8::MAX {
            tokens[BYTE_TOKEN_OFFSET as usize + byte as usize] = vec![byte];
        }
        tokens.push(vec![b'z'; MAX_SERIALIZED_BYTES]);
        let oversized = SubwordTokenizer { tokens, merges: Vec::new() };
        assert!(matches!(
            oversized.to_bytes(),
            Err(TokenizerError::SerializationTooLarge { .. })
        ));
    }

    #[test]
    fn vocabulary_size_hard_ceiling_is_enforced() {
        let config = TrainingConfig {
            target_vocab_size: MAX_VOCAB_SIZE + 1,
            ..TrainingConfig::default()
        };
        assert!(matches!(
            SubwordTokenizer::train(&["some text"], config),
            Err(TokenizerError::InvalidVocabularySize { .. })
        ));
    }

}
