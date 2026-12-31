use regex::Regex;
use std::sync::OnceLock;

/// Scrubs secrets, API keys, passwords, bearer tokens, private keys, and
/// Indian/global PII (Aadhaar, PAN, GSTIN, Indian phone numbers, emails, UPI IDs,
/// payment cards, JWTs, IFSC) before telemetry leaves the server, reaches an LLM
/// prompt, or is sent to an external alert channel.
pub fn redact_sensitive(input: &str) -> String {
    redact_sensitive_with_count(input).0
}

/// Same as `redact_sensitive`, but also returns the number of redactions made
/// for DPDP data-minimization metrics and audit visibility.
pub fn redact_sensitive_with_count(input: &str) -> (String, usize) {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        vec![
            (
                Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9\-\._~\+\/]+=*").unwrap(),
                "${1}[REDACTED_TOKEN]",
            ),
            (
                Regex::new(r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|token|aadhaar|pan|passport|voter[_-]?id|ssn)\s*[:=]\s*)[^\s&,;]+").unwrap(),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r"\b(sk-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{25,}|ghp_[0-9A-Za-z]{25,})\b").unwrap(),
                "[REDACTED_KEY]",
            ),
            // JWTs (header.payload.signature)
            (
                Regex::new(r"\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b").unwrap(),
                "[REDACTED_JWT]",
            ),
            (
                Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----").unwrap(),
                "[REDACTED_PRIVATE_KEY]",
            ),
            // Email addresses
            (
                Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b").unwrap(),
                "[REDACTED_EMAIL]",
            ),
            // Indian UPI IDs (common PSP handles)
            (
                Regex::new(r"(?i)\b[A-Za-z0-9._\-]{2,}@(okhdfcbank|okicici|okaxis|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|kotak|sbi|hdfcbank)\b").unwrap(),
                "[REDACTED_UPI]",
            ),
            // Indian GSTIN (15 chars)
            (
                Regex::new(r"\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1}\b").unwrap(),
                "[REDACTED_GSTIN]",
            ),
            // Indian PAN (Permanent Account Number: ABCDE1234F)
            (
                Regex::new(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b").unwrap(),
                "[REDACTED_PAN]",
            ),
            // Indian IFSC code (e.g. HDFC0001234)
            (
                Regex::new(r"\b[A-Z]{4}0[A-Z0-9]{6}\b").unwrap(),
                "[REDACTED_IFSC]",
            ),
            // Grouped payment card numbers (PCI-DSS) — must run BEFORE Aadhaar (3x4 digits)
            (
                Regex::new(r"\b(?:\d{4}[\s\-]){3}\d{4}\b").unwrap(),
                "[REDACTED_CARD]",
            ),
            // Aadhaar number (12 digits starting 2-9, spaced/dashed)
            (
                Regex::new(r"\b[2-9][0-9]{3}[\s\-][0-9]{4}[\s\-][0-9]{4}\b").unwrap(),
                "[REDACTED_AADHAAR]",
            ),
            // Indian mobile numbers (+91 / 0 prefix optional, starts 6-9)
            (
                Regex::new(r"(?:\+91[\s\-]?|\b0)[6-9][0-9]{9}\b").unwrap(),
                "[REDACTED_PHONE]",
            ),
            // US SSN format (global baseline)
            (
                Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap(),
                "[REDACTED_SSN]",
            ),
        ]
    });

    let mut out = input.to_string();
    let mut total = 0usize;
    for (re, replacement) in patterns {
        let matches = re.find_iter(&out).count();
        if matches > 0 {
            total += matches;
            out = re.replace_all(&out, *replacement).into_owned();
        }
    }
    (out, total)
}

#[cfg(test)]
mod tests {
    use super::{redact_sensitive, redact_sensitive_with_count};

    #[test]
    fn redacts_tokens_and_passwords() {
        let raw = "curl -H 'Authorization: Bearer abc.def.123' --data password=supersecret sk-1234567890abcdefghij";
        let clean = redact_sensitive(raw);
        assert!(!clean.contains("abc.def.123"));
        assert!(!clean.contains("supersecret"));
        assert!(!clean.contains("sk-1234567890abcdefghij"));
        assert!(clean.contains("[REDACTED_TOKEN]"));
        assert!(clean.contains("[REDACTED]"));
        assert!(clean.contains("[REDACTED_KEY]"));
    }

    #[test]
    fn redacts_indian_and_global_pii() {
        let raw = "user=meera@company.in aadhaar 2345 6789 0123 pan ABCDE1234F phone +919876543210 upi meera@okhdfcbank gstin 27ABCDE1234F1Z5 card 4111-1111-1111-1234";
        let (clean, count) = redact_sensitive_with_count(raw);
        assert!(count >= 7);
        assert!(!clean.contains("meera@company.in"));
        assert!(!clean.contains("2345 6789 0123"));
        assert!(!clean.contains("ABCDE1234F"));
        assert!(!clean.contains("9876543210"));
        assert!(!clean.contains("meera@okhdfcbank"));
        assert!(!clean.contains("27ABCDE1234F1Z5"));
        assert!(!clean.contains("4111-1111-1111-1234"));
        assert!(clean.contains("[REDACTED_EMAIL]"));
        assert!(clean.contains("[REDACTED_AADHAAR]"));
        assert!(clean.contains("[REDACTED_PAN]"));
        assert!(clean.contains("[REDACTED_PHONE]"));
        assert!(clean.contains("[REDACTED_UPI]"));
        assert!(clean.contains("[REDACTED_GSTIN]"));
        assert!(clean.contains("[REDACTED_CARD]"));
    }
}
