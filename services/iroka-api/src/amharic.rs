use unicode_normalization::UnicodeNormalization;

const SERIES: &[(u32, &str)] = &[
    (0x1200, "h"),
    (0x1208, "l"),
    (0x1210, "ḥ"),
    (0x1218, "m"),
    (0x1220, "ś"),
    (0x1228, "r"),
    (0x1230, "s"),
    (0x1238, "š"),
    (0x1240, "q"),
    (0x1250, "qh"),
    (0x1260, "b"),
    (0x1268, "v"),
    (0x1270, "t"),
    (0x1278, "č"),
    (0x1280, "x"),
    (0x1290, "n"),
    (0x1298, "ñ"),
    (0x12a0, "ʾ"),
    (0x12a8, "k"),
    (0x12b8, "kx"),
    (0x12c8, "w"),
    (0x12d0, "ʿ"),
    (0x12d8, "z"),
    (0x12e0, "ž"),
    (0x12e8, "y"),
    (0x12f0, "d"),
    (0x12f8, "ḍ"),
    (0x1300, "j"),
    (0x1308, "g"),
    (0x1318, "ġ"),
    (0x1320, "ṯ"),
    (0x1328, "č"),
    (0x1330, "pʰ"),
    (0x1338, "ts"),
    (0x1340, "tṣ"),
    (0x1348, "f"),
    (0x1350, "p"),
];

fn is_ethiopic(ch: char) -> bool {
    let cp = ch as u32;
    (0x1200..=0x137f).contains(&cp)
        || (0x1380..=0x139f).contains(&cp)
        || (0x2d80..=0x2ddf).contains(&cp)
        || (0xab00..=0xab2f).contains(&cp)
        || (0x1e7e0..=0x1e7ff).contains(&cp)
}

pub fn normalize(text: &str) -> String {
    text.nfc().collect()
}

fn is_punctuation(ch: char) -> bool {
    matches!(
        ch,
        '.' | ',' | ';' | ':' | '!' | '?' | '።' | '፣' | '፤' | '፥' | '፦' | '፧' | '፨' | '፠'
    )
}

pub fn clean(text: &str) -> String {
    let mut output = String::new();
    let mut pending_space = false;
    let mut after_punctuation = false;
    for ch in normalize(text).chars() {
        if ch == '\r' {
            continue;
        }
        if ch == '\n' {
            while output.ends_with(' ') {
                output.pop();
            }
            if !output.is_empty() && !output.ends_with("\n\n") {
                output.push('\n');
            }
            pending_space = false;
            after_punctuation = false;
            continue;
        }
        if ch.is_whitespace() || ch == '\u{1361}' {
            pending_space = true;
            continue;
        }
        if is_punctuation(ch) {
            while output.ends_with(' ') {
                output.pop();
            }
            output.push(ch);
            pending_space = false;
            after_punctuation = true;
            continue;
        }
        if (pending_space || after_punctuation) && !output.is_empty() && !output.ends_with('\n') {
            output.push(' ');
        }
        output.push(ch);
        pending_space = false;
        after_punctuation = false;
    }
    output.trim_end().to_owned()
}

fn romanize_char(ch: char) -> Option<String> {
    let cp = ch as u32;
    if cp == 0x1361 {
        return Some(" ".into());
    }
    let punctuation = match cp {
        0x1360 => Some("§"),
        0x1362 => Some("."),
        0x1363 => Some(","),
        0x1364 => Some(";"),
        0x1365 => Some(":"),
        0x1366..=0x1368 => Some("?"),
        0x1369..=0x1371 => {
            return Some(char::from_digit(cp - 0x1368, 10).unwrap_or(ch).to_string())
        }
        _ => None,
    };
    if let Some(value) = punctuation {
        return Some(value.into());
    }
    for (base, consonant) in SERIES {
        let Some(order) = cp.checked_sub(*base) else {
            continue;
        };
        if order <= 6 {
            let vowel = ["a", "u", "i", "a", "e", "", "o"][order as usize];
            return Some(format!("{consonant}{vowel}"));
        }
        if order == 7 {
            let vowel = if matches!(
                cp,
                0x1207 | 0x1247 | 0x1287 | 0x12af | 0x12cf | 0x12ef | 0x1347
            ) {
                "oa"
            } else {
                "wa"
            };
            return Some(format!("{consonant}{vowel}"));
        }
    }
    match cp {
        0x1248 => Some("qwa".into()),
        0x1258 => Some("qhwa".into()),
        0x1288 => Some("xwa".into()),
        0x12b0 => Some("kwa".into()),
        0x12c0 => Some("kxwa".into()),
        0x1347 => Some("tzoa".into()),
        0x1358 => Some("rya".into()),
        0x1359 => Some("mya".into()),
        0x135a => Some("fya".into()),
        _ => None,
    }
}

pub fn romanize(text: &str, scheme: &str) -> Result<String, &'static str> {
    if scheme != "iroka-phonetic-v1" {
        return Err("romanization_scheme_unsupported");
    }
    let mut output = String::new();
    for ch in normalize(text).chars() {
        if let Some(value) = romanize_char(ch) {
            output.push_str(&value);
        } else {
            output.push(ch);
        }
    }
    Ok(output)
}

pub fn analyze(text: &str) -> serde_json::Value {
    let mut ethiopic = 0usize;
    let mut latin = 0usize;
    let mut other = 0usize;
    for ch in text.chars() {
        if is_ethiopic(ch) {
            ethiopic += 1;
        } else if ch.is_ascii_alphabetic() {
            latin += 1;
        } else if !ch.is_whitespace() {
            other += 1;
        }
    }
    serde_json::json!({
        "characters": text.chars().count(),
        "ethiopic_characters": ethiopic,
        "latin_ascii_letters": latin,
        "other_non_whitespace_characters": other,
        "words": text.replace('\u{1361}', " ").split_whitespace().count(),
        "paragraphs": text.split("\n\n").filter(|part| !part.trim().is_empty()).count(),
        "contains_ethiopic": ethiopic > 0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_unicode_without_changing_visible_meaning() {
        assert_eq!(normalize("e\u{301}"), "é");
    }

    #[test]
    fn cleans_spacing_and_preserves_paragraphs() {
        assert_eq!(clean("  ሰላም   ዓለም ።  "), "ሰላም ዓለም።");
        assert_eq!(clean("ሰላም   ዓለም\n\n  እንዴት"), "ሰላም ዓለም\n\nእንዴት");
        assert_eq!(clean("ሰላም።ዓለም"), "ሰላም። ዓለም");
    }

    #[test]
    fn romanizes_common_amharic_syllables_with_named_scheme() {
        assert_eq!(romanize("ሰላም", "iroka-phonetic-v1").unwrap(), "salam");
        assert_eq!(
            romanize("ሰላም", "unknown"),
            Err("romanization_scheme_unsupported")
        );
    }

    #[test]
    fn analyzes_ethiopic_and_latin_script_counts() {
        let stats = analyze("ሰላም hello");
        assert_eq!(stats["ethiopic_characters"], 3);
        assert_eq!(stats["latin_ascii_letters"], 5);
        assert_eq!(stats["words"], 2);
        assert_eq!(analyze("ሰላም፡ዓለም")["words"], 2);
    }
}
