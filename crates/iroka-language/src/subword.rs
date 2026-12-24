//! Deterministic, byte-level BPE tokenizer and vocabulary trainer.
//!
//! The byte alphabet guarantees lossless UTF-8 round trips for Ethiopic,
//! English, mixed-script, punctuation, and previously unseen text. BPE tokens
//! may end inside a UTF-8 code point; callers must use decode() rather than
//! interpreting individual token byte pieces as strings.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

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
        if corpus.is_empty() {
            return Err(TokenizerError::EmptyCorpus);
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

        let total_bytes = corpus.iter().map(|text| text.len()).sum::<usize>();
        if total_bytes > config.maximum_training_bytes {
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
        let mut known_tokens: BTreeSet<Vec<u8>> = tokens.iter().filter(|token| !token.is_empty()).cloned().collect();

        while tokens.len() < config.target_vocab_size {
            let mut frequencies: BTreeMap<(u32, u32), u64> = BTreeMap::new();
            for sequence in &sequences {
                for pair in sequence.windows(2) {
                    *frequencies.entry((pair[0], pair[1])).or_insert(0) += 1;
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
            bytes.extend_from_slice(&self.tokens[*id as usize]);
        }
        String::from_utf8(bytes).map_err(|_| TokenizerError::InvalidUtf8)
    }

    /// Stable, versioned binary format. Token bytes and ordered merge rules are
    /// persisted; no platform-dependent maps, timestamps, or random values exist.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut output = Vec::new();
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
        output
    }

    /// Load a serialized vocabulary only after checking structure and merge lineage.
    pub fn from_bytes(input: &[u8]) -> Result<Self, TokenizerError> {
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
        for _ in 0..token_count {
            let length = read_u32(input, &mut cursor)? as usize;
            if length > input.len().saturating_sub(cursor) {
                return Err(TokenizerError::InvalidSerialization("truncated token"));
            }
            tokens.push(take(input, &mut cursor, length)?.to_vec());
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
        for index in 0..merge_count {
            let left = read_u32(input, &mut cursor)?;
            let right = read_u32(input, &mut cursor)?;
            let result = read_u32(input, &mut cursor)?;
            let expected_result = (BASE_VOCAB_SIZE + index) as u32;
            if result != expected_result
                || left as usize >= result as usize
                || right as usize >= result as usize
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
        assert_eq!(first.to_bytes(), second.to_bytes());
        let restored = SubwordTokenizer::from_bytes(&first.to_bytes()).unwrap();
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
        let mut bytes = tokenizer.to_bytes();
        bytes[0] = b'X';
        assert!(matches!(
            SubwordTokenizer::from_bytes(&bytes),
            Err(TokenizerError::InvalidSerialization("bad magic"))
        ));
    }
}
