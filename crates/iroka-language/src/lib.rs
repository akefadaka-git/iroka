//! IROKA D7 language foundation.
//!
//! This crate provides deterministic, offline text normalization, script-aware
//! language identification, sentence segmentation, tokenization, and a
//! deliberately conservative intent-candidate classifier. It is a linguistic
//! front-end, not a trained neural language model and not general semantic
//! understanding. Callers must treat intent output as a candidate only.

use std::fmt;

pub const LANGUAGE_ANALYSIS_SCHEMA: &str = "iroka.language.analysis.v1";
pub const DEFAULT_MAX_INPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    EthiopicScript,
    English,
    MixedEthiopicEnglish,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    Greeting,
    Question,
    Explain,
    Translate,
    Compare,
    Summarize,
    Analyze,
    Create,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub text: String,
    pub byte_start: usize,
    pub byte_end: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IntentCandidate {
    pub intent: Intent,
    /// Heuristic confidence only; not a calibrated probability.
    pub confidence: f32,
    pub matched_cues: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LanguageAnalysis {
    pub schema_id: &'static str,
    pub detected_language: Language,
    /// Script-count ratio supporting the language label, not model confidence.
    pub language_evidence_ratio: f32,
    pub normalized_text: String,
    pub sentences: Vec<String>,
    pub tokens: Vec<Token>,
    pub intent_candidate: IntentCandidate,
    pub requires_clarification: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanguageError {
    EmptyInput,
    InputTooLarge { actual_bytes: usize, maximum_bytes: usize },
}

impl fmt::Display for LanguageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "input is empty"),
            Self::InputTooLarge { actual_bytes, maximum_bytes } => {
                write!(f, "input is {actual_bytes} bytes; maximum is {maximum_bytes}")
            }
        }
    }
}

impl std::error::Error for LanguageError {}

/// Normalize line endings and horizontal whitespace while preserving the
/// original Unicode code points, Ethiopic marks, punctuation, and word order.
/// This intentionally does not claim Unicode NFC/NFKC normalization.
pub fn normalize_text(input: &str) -> String {
    let line_normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut output = String::with_capacity(line_normalized.len());
    for (line_index, line) in line_normalized.split('\n').enumerate() {
        if line_index > 0 {
            output.push('\n');
        }
        let mut pending_space = false;
        for ch in line.trim().chars() {
            if ch == ' ' || ch == '\t' || ch == '\u{00a0}' {
                pending_space = true;
            } else {
                if pending_space && !output.ends_with('\n') && !output.is_empty() {
                    output.push(' ');
                }
                pending_space = false;
                output.push(ch);
            }
        }
    }
    output
}

fn is_ethiopic_letter(ch: char) -> bool {
    matches!(ch as u32, 0x1200..=0x135A)
}

fn is_ethiopic_mark(ch: char) -> bool {
    matches!(ch as u32, 0x135D..=0x135F)
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || is_ethiopic_mark(ch)
}

/// Identify supported scripts conservatively. Ethiopic script is not sufficient
/// to distinguish Amharic from Tigrinya or other Ethiopic-script languages.
/// Non-ASCII scripts other than Ethiopic are not mislabeled as English.
pub fn identify_language(input: &str) -> (Language, f32) {
    let mut ethiopic = 0usize;
    let mut latin = 0usize;
    let mut other_letters = 0usize;
    for ch in input.chars() {
        if is_ethiopic_letter(ch) {
            ethiopic += 1;
        } else if ch.is_ascii_alphabetic() {
            latin += 1;
        } else if ch.is_alphabetic() {
            other_letters += 1;
        }
    }
    let supported = ethiopic + latin;
    if supported == 0 || other_letters > supported {
        return (Language::Unknown, 0.0);
    }
    let language = match (ethiopic > 0, latin > 0) {
        (true, true) => Language::MixedEthiopicEnglish,
        (true, false) => Language::EthiopicScript,
        (false, true) => Language::English,
        (false, false) => Language::Unknown,
    };
    let ratio = supported as f32 / (supported + other_letters) as f32;
    (language, ratio)
}

/// Split on common English/Ethiopic sentence terminators and line boundaries.
pub fn segment_sentences(input: &str) -> Vec<String> {
    let mut sentences = Vec::new();
    let mut start = 0usize;
    for (index, ch) in input.char_indices() {
        if matches!(ch, '.' | '!' | '?' | '።' | '፧' | '\n') {
            let end = index + ch.len_utf8();
            let part = input[start..end].trim();
            if !part.is_empty() {
                sentences.push(part.to_owned());
            }
            start = end;
        }
    }
    let tail = input[start..].trim();
    if !tail.is_empty() {
        sentences.push(tail.to_owned());
    }
    sentences
}

/// Tokenize Unicode alphanumeric sequences, retaining Ethiopic combining marks.
/// Offsets are UTF-8 byte offsets into the supplied normalized input.
pub fn tokenize(input: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut token_start: Option<usize> = None;
    let mut token_end = 0usize;
    for (index, ch) in input.char_indices() {
        if is_word_char(ch) {
            token_start.get_or_insert(index);
            token_end = index + ch.len_utf8();
        } else if let Some(start) = token_start.take() {
            tokens.push(Token {
                text: input[start..token_end].to_owned(),
                byte_start: start,
                byte_end: token_end,
            });
        }
    }
    if let Some(start) = token_start {
        tokens.push(Token {
            text: input[start..token_end].to_owned(),
            byte_start: start,
            byte_end: token_end,
        });
    }
    tokens
}

/// Return a conservative intent candidate using transparent lexical cues.
/// This is not a semantic model; unknown or weakly supported requests remain
/// Unknown and should be escalated to a later cognitive subsystem.
pub fn classify_intent(input: &str) -> IntentCandidate {
    let lower = input.to_lowercase();
    let cues: &[(Intent, &[&str])] = &[
        (Intent::Greeting, &["hello", "hi ", "good morning", "good evening", "ሰላም"]),
        (Intent::Translate, &["translate", "translation", "ተርጉም", "ትርጉም"]),
        (Intent::Compare, &["compare", "comparison", "versus", "አነጻጽር", "አወዳድር"]),
        (Intent::Summarize, &["summarize", "summary", "በአጭሩ", "አጠቃልል"]),
        (Intent::Explain, &["explain", "what does", "meaning of", "አብራራ", "ትርጉሙ"]),
        (Intent::Analyze, &["analyze", "analyse", "investigate", "why did", "ተንትን", "ለምን"]),
        (Intent::Create, &["create", "write", "prepare", "generate", "አዘጋጅ", "ጻፍ"]),
    ];
    let mut candidates: Vec<(Intent, Vec<&'static str>)> = cues
        .iter()
        .filter_map(|(intent, terms)| {
            let found: Vec<&'static str> = terms
                .iter()
                .copied()
                .filter(|term| lower.contains(&term.to_lowercase()))
                .collect();
            if found.is_empty() { None } else { Some((*intent, found)) }
        })
        .collect();

    if candidates.len() == 1 {
        let (intent, matched_cues) = candidates.remove(0);
        let confidence = if matched_cues.len() > 1 { 0.75 } else { 0.60 };
        return IntentCandidate { intent, confidence, matched_cues };
    }
    if candidates.len() > 1 {
        return IntentCandidate {
            intent: Intent::Unknown,
            confidence: 0.0,
            matched_cues: candidates.into_iter().flat_map(|(_, cues)| cues).collect(),
        };
    }
    if input.contains('?') || input.contains('፧') {
        return IntentCandidate {
            intent: Intent::Question,
            confidence: 0.55,
            matched_cues: vec!["question_punctuation"],
        };
    }
    IntentCandidate { intent: Intent::Unknown, confidence: 0.0, matched_cues: Vec::new() }
}

/// Run the deterministic offline language front-end under an explicit input bound.
pub fn analyze(input: &str) -> Result<LanguageAnalysis, LanguageError> {
    analyze_with_limit(input, DEFAULT_MAX_INPUT_BYTES)
}

pub fn analyze_with_limit(input: &str, maximum_bytes: usize) -> Result<LanguageAnalysis, LanguageError> {
    if input.len() > maximum_bytes {
        return Err(LanguageError::InputTooLarge {
            actual_bytes: input.len(),
            maximum_bytes,
        });
    }
    let normalized_text = normalize_text(input);
    if normalized_text.is_empty() {
        return Err(LanguageError::EmptyInput);
    }
    let (detected_language, language_evidence_ratio) = identify_language(&normalized_text);
    let tokens = tokenize(&normalized_text);
    let sentences = segment_sentences(&normalized_text);
    let intent_candidate = classify_intent(&normalized_text);
    let requires_clarification = detected_language == Language::Unknown
        || intent_candidate.intent == Intent::Unknown;
    Ok(LanguageAnalysis {
        schema_id: LANGUAGE_ANALYSIS_SCHEMA,
        detected_language,
        language_evidence_ratio,
        normalized_text,
        sentences,
        tokens,
        intent_candidate,
        requires_clarification,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_ethiopic_text_and_normalizes_line_endings() {
        let input = "  ሰላም   ዓለም\r\n  hello  ";
        let normalized = normalize_text(input);
        assert_eq!(normalized, "ሰላም ዓለም\nhello");
        assert!(normalized.contains('ሰ'));
    }

    #[test]
    fn identifies_supported_and_mixed_languages() {
        assert_eq!(identify_language("ሰላም ዓለም").0, Language::EthiopicScript);
        assert_eq!(identify_language("Hello world").0, Language::English);
        assert_eq!(identify_language("ሰላም hello").0, Language::MixedEthiopicEnglish);
        assert_eq!(identify_language("مرحبا").0, Language::Unknown);
    }

    #[test]
    fn token_offsets_are_utf8_byte_offsets() {
        let text = "ሰላም world";
        let tokens = tokenize(text);
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].text, "ሰላም");
        assert_eq!(&text[tokens[0].byte_start..tokens[0].byte_end], "ሰላም");
        assert_eq!(tokens[1].text, "world");
    }

    #[test]
    fn segments_ethiopic_and_english_sentences() {
        assert_eq!(segment_sentences("ሰላም። Hello! Next?"), vec!["ሰላም።", "Hello!", "Next?"]);
    }

    #[test]
    fn intent_classifier_is_conservative() {
        assert_eq!(classify_intent("Please explain this").intent, Intent::Explain);
        assert_eq!(classify_intent("እባክህ አብራራ").intent, Intent::Explain);
        assert_eq!(classify_intent("What is this?").intent, Intent::Question);
        assert_eq!(classify_intent("A completely unfamiliar request").intent, Intent::Unknown);
        assert_eq!(classify_intent("Explain and translate this").intent, Intent::Unknown);
    }

    #[test]
    fn analysis_is_bounded_and_requests_clarification() {
        assert!(matches!(analyze(""), Err(LanguageError::EmptyInput)));
        assert!(matches!(analyze_with_limit("12345", 4), Err(LanguageError::InputTooLarge { .. })));
        let result = analyze("Please explain this concept").unwrap();
        assert_eq!(result.detected_language, Language::English);
        assert_eq!(result.intent_candidate.intent, Intent::Explain);
        assert!(!result.requires_clarification);
    }

    #[test]
    fn unsupported_script_is_not_mislabeled_as_english() {
        let result = analyze("مرحبا بالعالم").unwrap();
        assert_eq!(result.detected_language, Language::Unknown);
        assert!(result.requires_clarification);
    }
}

/// Deterministic byte-level BPE tokenizer and vocabulary trainer.
pub mod subword;
