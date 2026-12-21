//! Rule definitions and the TOML format they are loaded from.
//!
//! A rule file looks like this:
//!
//! ```toml
//! [policy]
//! block_at = "high"      # findings at or above this severity block the input
//! warn_at = "medium"     # findings at or above this severity (below block_at) warn
//! redact = ["pii", "secret"]
//!
//! [[rules]]
//! id = "pii.email"
//! category = "pii"
//! severity = "medium"
//! description = "Email address"
//! pattern = '''[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'''
//! ```
//!
//! If a pattern contains a capture group, group 1 is reported as the finding;
//! otherwise the whole match is. This lets a rule anchor on context (for example
//! "not preceded by a digit") without the regex crate's lack of look-around.

use serde::{Deserialize, Serialize};

use crate::Error;

/// The bundled default rule set, as TOML.
pub const DEFAULT_RULES_TOML: &str = include_str!("../rules/default.toml");

/// The bundled `personal-ja` pack, as TOML: personal data as it appears in
/// Japanese free text (names with honorifics or titles, company names, street
/// addresses, postal codes, phone numbers without hyphens, URLs and handles).
///
/// It is not part of the defaults because it trades precision for recall: it
/// suits applications where people write about their own lives, and is noisy
/// on business documents.
pub const PERSONAL_JA_RULES_TOML: &str = include_str!("../rules/personal-ja.toml");

/// What kind of problem a rule detects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Category {
    /// Personally identifiable information (email, phone, card numbers...).
    Pii,
    /// Credentials and keys.
    Secret,
    /// Prompt-injection or jailbreak attempts, including obfuscation signals.
    Injection,
}

impl Category {
    /// Upper-case label used in default redaction markers.
    pub fn label(self) -> &'static str {
        match self {
            Category::Pii => "PII",
            Category::Secret => "SECRET",
            Category::Injection => "INJECTION",
        }
    }
}

/// How serious a finding is. Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational; worth logging.
    Low,
    /// Likely sensitive; usually warn.
    Medium,
    /// Sensitive or dangerous; usually block.
    High,
    /// Credentials or clear attacks; block.
    Critical,
}

impl Severity {
    /// The name used in rule files and reports.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// Extra validation applied to a regex match before it becomes a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Validator {
    /// The digits of the match must pass the Luhn checksum (payment cards).
    Luhn,
    /// The match must have 12 digits, the last of which is the check digit of
    /// a Japanese individual number (My Number).
    MyNumber,
}

impl Validator {
    /// Returns `true` if `matched` passes this validator.
    pub fn accepts(self, matched: &str) -> bool {
        match self {
            Validator::Luhn => luhn(matched),
            Validator::MyNumber => my_number(matched),
        }
    }
}

/// Luhn checksum over the ASCII digits of `s`; non-digits are ignored.
/// Requires 13 to 19 digits, the range used by payment card numbers.
fn luhn(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let dd = d * 2;
                if dd > 9 { dd - 9 } else { dd }
            } else {
                d
            }
        })
        .sum();
    sum % 10 == 0
}

/// Check digit of a Japanese individual number over the ASCII digits of `s`;
/// non-digits are ignored. Requires exactly 12 digits.
///
/// With the first eleven digits numbered 1 to 11 from the right, each is
/// multiplied by its number plus one (1 to 6) or minus five (7 to 11). The
/// check digit is 11 minus the sum modulo 11, or 0 when that remainder is 0 or 1.
fn my_number(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    let Some((&check, body)) = digits.split_last() else {
        return false;
    };
    if body.len() != 11 {
        return false;
    }
    let sum: u32 = body
        .iter()
        .rev()
        .zip(1u32..)
        .map(|(&d, n)| d * if n <= 6 { n + 1 } else { n - 5 })
        .sum();
    let expected = match sum % 11 {
        0 | 1 => 0,
        r => 11 - r,
    };
    check == expected
}

/// A single detection rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Stable identifier, e.g. `pii.email`. Must be unique within a rule set.
    pub id: String,
    /// Category of the finding.
    pub category: Category,
    /// Severity of the finding.
    pub severity: Severity,
    /// Human-readable description.
    #[serde(default)]
    pub description: String,
    /// Regular expression (regex crate syntax). Group 1, if present, is the finding.
    pub pattern: String,
    /// Optional extra validation of the matched text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator: Option<Validator>,
    /// Optional regular expression. A match whose reported text (group 1 if the
    /// pattern has one) matches it is dropped. This stands in for the negative
    /// look-around the regex crate does not have, e.g. "two to four kanji before
    /// さん, but not 上司 or 同僚".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<String>,
    /// Replacement used by [`Inspector::redact`](crate::Inspector::redact).
    /// Defaults to `[REDACTED:<CATEGORY>]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redact_with: Option<String>,
}

/// Decision thresholds and redaction settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// Findings at or above this severity make the decision [`Block`](crate::Decision::Block).
    pub block_at: Severity,
    /// Findings at or above this severity (and below `block_at`) make the decision
    /// [`Warn`](crate::Decision::Warn).
    pub warn_at: Severity,
    /// Categories that [`Inspector::redact`](crate::Inspector::redact) masks.
    pub redact: Vec<Category>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            block_at: Severity::High,
            warn_at: Severity::Medium,
            redact: vec![Category::Pii, Category::Secret],
        }
    }
}

/// A policy plus a list of rules; the unit that is loaded from TOML.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleSet {
    /// Decision thresholds.
    pub policy: Policy,
    /// Detection rules.
    pub rules: Vec<Rule>,
}

impl RuleSet {
    /// The bundled default rules.
    ///
    /// # Panics
    ///
    /// Never in practice: the bundled TOML is validated by the crate's tests.
    pub fn default_rules() -> Self {
        Self::from_toml(DEFAULT_RULES_TOML).expect("bundled rules must parse")
    }

    /// Names accepted by [`RuleSet::pack`].
    pub const PACKS: &'static [&'static str] = &["personal-ja"];

    /// A bundled optional rule pack by name, or `None` if there is no such pack.
    /// Add it to a rule set with [`RuleSet::add_rules`].
    ///
    /// # Panics
    ///
    /// Never in practice: the bundled TOML is validated by the crate's tests.
    pub fn pack(name: &str) -> Option<Self> {
        let toml_text = match name {
            "personal-ja" => PERSONAL_JA_RULES_TOML,
            _ => return None,
        };
        Some(Self::from_toml(toml_text).expect("bundled rules must parse"))
    }

    /// Appends the rules of `other` and keeps this set's policy.
    pub fn add_rules(&mut self, other: RuleSet) {
        self.rules.extend(other.rules);
    }

    /// Parses a rule set from TOML. Patterns are compiled later by
    /// [`Inspector::new`](crate::Inspector::new).
    pub fn from_toml(toml_text: &str) -> Result<Self, Error> {
        Ok(toml::from_str(toml_text)?)
    }

    /// Appends the rules of `other` and takes its policy.
    pub fn merge(&mut self, other: RuleSet) {
        self.policy = other.policy;
        self.rules.extend(other.rules);
    }

    /// Checks that ids are non-empty and unique.
    pub(crate) fn validate_ids(&self) -> Result<(), Error> {
        let mut seen = std::collections::HashSet::new();
        for (i, rule) in self.rules.iter().enumerate() {
            if rule.id.is_empty() {
                return Err(Error::EmptyRuleId(i));
            }
            if !seen.insert(rule.id.as_str()) {
                return Err(Error::DuplicateRuleId(rule.id.clone()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_accepts_known_test_numbers() {
        assert!(luhn("4111 1111 1111 1111"));
        assert!(luhn("5555-5555-5555-4444"));
        assert!(luhn("378282246310005"));
    }

    #[test]
    fn luhn_rejects_bad_checksum_and_wrong_length() {
        assert!(!luhn("4111 1111 1111 1112"));
        assert!(!luhn("1234"));
        assert!(!luhn("12345678901234567890"));
    }

    #[test]
    fn my_number_accepts_a_valid_check_digit_only() {
        // 12345678901: 1*6 + 2*5 + 3*4 + 4*3 + 5*2 + 6*7 + 7*6 + 8*5 + 9*4 + 0*3 + 1*2 = 212,
        // 212 mod 11 = 3, check digit 11 - 3 = 8.
        assert!(my_number("123456789018"));
        assert!(my_number("1234 5678 9018"));
        for wrong in ["123456789010", "123456789017", "123456789019"] {
            assert!(!my_number(wrong), "{wrong}");
        }
        // A remainder of 0 or 1 gives the check digit 0.
        assert!(my_number("000000000000"));
        assert!(!my_number("12345678901"));
        assert!(!my_number("1234567890188"));
    }

    #[test]
    fn default_rules_parse_and_have_unique_ids() {
        let rs = RuleSet::default_rules();
        assert!(rs.rules.len() >= 10);
        rs.validate_ids().unwrap();
    }

    #[test]
    fn every_pack_parses_and_can_be_added_to_the_defaults() {
        for name in RuleSet::PACKS {
            let pack = RuleSet::pack(name).unwrap();
            assert!(!pack.rules.is_empty(), "{name} is empty");
            let mut rs = RuleSet::default_rules();
            let policy = rs.policy.clone();
            rs.add_rules(pack);
            rs.validate_ids().unwrap();
            assert_eq!(rs.policy, policy);
        }
        assert!(RuleSet::pack("no-such-pack").is_none());
    }

    #[test]
    fn severity_is_ordered() {
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let rs = RuleSet::from_toml(
            r#"
            [[rules]]
            id = "a"
            category = "pii"
            severity = "low"
            pattern = "x"
            [[rules]]
            id = "a"
            category = "pii"
            severity = "low"
            pattern = "y"
            "#,
        )
        .unwrap();
        assert!(matches!(rs.validate_ids(), Err(Error::DuplicateRuleId(id)) if id == "a"));
    }
}
