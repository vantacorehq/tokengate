//! tokengate — pure Rust AI/LLM gate.
//! Token accounting, rate limits, PII scrubbing. Zero dependencies.

use std::collections::HashMap;
use std::time::Instant;

const DEFAULT_MAX_TRACKED_USERS: usize = 100_000;
const MAX_USER_ID_BYTES: usize = 256;

/// Rate and budget limits.
#[derive(Debug, Clone, Copy)]
pub struct Limit {
    pub rpm: u32,
    pub tpm: u32,
    pub max_tokens_per_request: u32,
}

/// A reservation that must be committed or released.
#[derive(Debug)]
pub struct Reservation {
    user: String,
    reserved: u32,
    window: u64,
}

/// The gate.
pub struct Gate {
    limit: Limit,
    /// user → (window_start_ms, request_count, token_count)
    buckets: HashMap<String, (u64, u32, u32)>,
    window_started: Instant,
    current_window: u64,
    max_tracked_users: usize,
    overflow_tpm: u32,
}

impl Gate {
    pub fn new(limit: Limit) -> Self {
        Self::with_max_tracked_users(limit, DEFAULT_MAX_TRACKED_USERS)
    }

    /// Construct a gate with an explicit bound on distinct user buckets.
    /// Buckets are retained until the next minute window.
    pub fn with_max_tracked_users(limit: Limit, max_tracked_users: usize) -> Self {
        Self {
            limit,
            buckets: HashMap::new(),
            window_started: Instant::now(),
            current_window: 0,
            max_tracked_users,
            overflow_tpm: 0,
        }
    }

    fn advance_window(&mut self) -> u64 {
        let window = self.window_started.elapsed().as_secs() / 60;
        if window != self.current_window {
            self.buckets.clear();
            self.overflow_tpm = 0;
            self.current_window = window;
        }
        window
    }

    /// Reserve tokens. Returns error string on denial.
    pub fn reserve(&mut self, user: &str, estimated: u32) -> Result<Reservation, &'static str> {
        if user.trim().is_empty() {
            return Err("user must not be empty");
        }
        if user.len() > MAX_USER_ID_BYTES {
            return Err("user id too long");
        }
        if estimated > self.limit.max_tokens_per_request {
            return Err("exceeds max_tokens_per_request");
        }

        let window = self.advance_window(); // monotonic fixed 1-minute windows

        if !self.buckets.contains_key(user) && self.buckets.len() >= self.max_tracked_users {
            return Err("tracked user capacity reached");
        }

        let entry = self
            .buckets
            .entry(user.to_string())
            .or_insert((window, 0, 0));
        if entry.0 != window {
            *entry = (window, 0, 0);
        }

        if entry.1 >= self.limit.rpm {
            return Err("rpm exceeded");
        }
        if entry
            .2
            .saturating_add(estimated)
            .saturating_add(self.overflow_tpm)
            > self.limit.tpm
        {
            return Err("tpm exceeded");
        }

        entry.1 = entry.1.saturating_add(1);
        entry.2 = entry.2.saturating_add(estimated);

        Ok(Reservation {
            user: user.to_string(),
            reserved: estimated,
            window,
        })
    }

    /// Commit actual usage (may be less or more than reserved).
    pub fn commit(&mut self, res: Reservation, actual: u32) {
        let current_window = self.advance_window();
        if current_window != res.window {
            // The reservation's window has already been evicted. Preserve
            // actual usage in the current window instead of silently dropping
            // it, which would let long-running requests bypass TPM accounting.
            if let Some(entry) = self.buckets.get_mut(&res.user) {
                if entry.0 == current_window {
                    entry.2 = entry.2.saturating_add(actual);
                    return;
                }
            }
            if self.buckets.len() < self.max_tracked_users {
                self.buckets.insert(res.user, (current_window, 0, actual));
            } else {
                // Keep late usage bounded; this conservative shared charge
                // blocks reservations when un-attributable usage consumes TPM.
                self.overflow_tpm = self.overflow_tpm.saturating_add(actual);
            }
            return;
        }
        if let Some(entry) = self.buckets.get_mut(&res.user) {
            if entry.0 != res.window {
                return;
            }
            entry.2 = entry.2.saturating_sub(res.reserved).saturating_add(actual);
        }
    }

    /// Release a reservation without usage.
    pub fn release(&mut self, res: Reservation) {
        let current_window = self.advance_window();
        if current_window != res.window {
            return;
        }
        if let Some(entry) = self.buckets.get_mut(&res.user) {
            if entry.0 == res.window {
                entry.1 = entry.1.saturating_sub(1);
                entry.2 = entry.2.saturating_sub(res.reserved);
            }
        }
    }
}

/// Redact common PII patterns. Pure string scanning, no regex crate.
pub fn scrub_pii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if let Some(end) = find_email(bytes, i) {
            out.push_str("[REDACTED_EMAIL]");
            i = end;
            continue;
        }
        if let Some(end) = find_cc(bytes, i) {
            out.push_str("[REDACTED_CC]");
            i = end;
            continue;
        }
        if let Some(end) = find_phone(bytes, i) {
            out.push_str("[REDACTED_PHONE]");
            i = end;
            continue;
        }

        if let Some(c) = input[i..].chars().next() {
            out.push(c);
            i += c.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn find_email(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len()
        || (start > 0 && bytes[start - 1].is_ascii_alphanumeric())
        || start + 5 > bytes.len()
    {
        return None;
    }

    let at =
        (start..bytes.len().min(start.saturating_add(80))).find(|&index| bytes[index] == b'@')?;
    let local = &bytes[start..at];
    if local.is_empty()
        || local[0] == b'.'
        || local[local.len() - 1] == b'.'
        || local.windows(2).any(|pair| pair == b"..")
        || !local
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._%+-".contains(byte))
    {
        return None;
    }

    let domain_start = at + 1;
    let end = (domain_start..bytes.len())
        .find(|&index| {
            !bytes[index].is_ascii_alphanumeric() && bytes[index] != b'.' && bytes[index] != b'-'
        })
        .unwrap_or(bytes.len());
    let domain = &bytes[domain_start..end];
    if !domain.contains(&b'.')
        || domain.starts_with(b".")
        || domain.ends_with(b".")
        || domain.windows(2).any(|pair| pair == b"..")
        || domain
            .iter()
            .any(|byte| !byte.is_ascii_alphanumeric() && *byte != b'.' && *byte != b'-')
    {
        return None;
    }
    let last_label = domain.rsplit(|byte| *byte == b'.').next()?;
    if last_label.len() < 2 || !last_label.iter().all(u8::is_ascii_alphanumeric) {
        return None;
    }
    Some(end)
}

fn find_phone(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len()
        || (start > 0 && bytes[start - 1].is_ascii_alphanumeric())
        || !(bytes[start].is_ascii_digit()
            || (bytes[start] == b'+' && bytes.get(start + 1).is_some_and(u8::is_ascii_digit)))
    {
        return None;
    }
    let mut digits = 0usize;
    let mut index = start;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_digit() {
            digits += 1;
            if digits > 15 {
                return None;
            }
            index += 1;
        } else if matches!(byte, b' ' | b'-' | b'(' | b')' | b'+') {
            index += 1;
        } else {
            break;
        }
    }
    while index > start && matches!(bytes[index - 1], b' ' | b'-' | b'(' | b')' | b'+') {
        index -= 1;
    }
    if (10..=15).contains(&digits)
        && (index == bytes.len() || !bytes[index].is_ascii_alphanumeric())
    {
        Some(index)
    } else {
        None
    }
}

fn passes_luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for digit in digits.iter().rev() {
        let mut value = u32::from(*digit - b'0');
        if double {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn find_cc(bytes: &[u8], start: usize) -> Option<usize> {
    if start >= bytes.len()
        || (start > 0 && bytes[start - 1].is_ascii_alphanumeric())
        || !bytes[start].is_ascii_digit()
    {
        return None;
    }
    let mut digits = [0u8; 19];
    let mut digit_count = 0usize;
    let mut index = start;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_digit() {
            if digit_count == digits.len() {
                return None;
            }
            digits[digit_count] = byte;
            digit_count += 1;
            index += 1;
        } else if byte == b' ' || byte == b'-' {
            index += 1;
        } else {
            break;
        }
    }
    if (13..=19).contains(&digit_count)
        && passes_luhn(&digits[..digit_count])
        && (index == bytes.len() || !bytes[index].is_ascii_alphanumeric())
    {
        Some(index)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_email() {
        let s = scrub_pii("contact alice@example.com please");
        assert!(s.contains("[REDACTED_EMAIL]"));
        assert!(!s.contains("alice@"));
    }

    #[test]
    fn phone_scanner_recognizes_international_format() {
        assert_eq!(find_phone(b"+1 (555) 123-4567", 0), Some(17));
        assert_eq!(find_phone(b"call +1 (555) 123-4567 or use", 5), Some(22));
        assert_eq!(find_phone(b"call +1 (555) 123-4567 or use", 6), Some(22));
    }

    #[test]
    fn scrub_phone_and_cc() {
        let s = scrub_pii("call +1 (555) 123-4567 or use 4111111111111111");
        assert!(s.contains("[REDACTED_PHONE]"), "scrubbed output: {s:?}");
        assert!(s.contains("[REDACTED_CC]"));
    }

    #[test]
    fn scrubber_handles_unicode_and_validates_card_checksum() {
        let text = "привіт 🙂 contact alice@example.com, card 4111 1111 1111 1111";
        let scrubbed = scrub_pii(text);
        assert!(scrubbed.contains("привіт 🙂"));
        assert!(scrubbed.contains("[REDACTED_EMAIL]"));
        assert!(scrubbed.contains("[REDACTED_CC]"));
        assert!(!scrubbed.contains("4111"));
        assert_eq!(scrub_pii("order 123456789"), "order 123456789");
    }

    #[test]
    fn reserve_and_commit() {
        let mut g = Gate::new(Limit {
            rpm: 10,
            tpm: 1000,
            max_tokens_per_request: 500,
        });
        let r = g.reserve("u1", 100).unwrap();
        g.commit(r, 80);
    }

    #[test]
    fn stale_reservation_cannot_mutate_a_new_window() {
        let mut gate = Gate::new(Limit {
            rpm: 2,
            tpm: 100,
            max_tokens_per_request: 100,
        });
        gate.buckets.insert("u".to_string(), (0, 1, 40));
        let stale = Reservation {
            user: "u".to_string(),
            reserved: 30,
            window: 1,
        };
        gate.release(stale);
        assert_eq!(gate.buckets.get("u").unwrap().1, 1);
        assert_eq!(gate.buckets.get("u").unwrap().2, 40);
    }

    #[test]
    fn late_commit_is_charged_to_the_current_window() {
        let mut gate = Gate::new(Limit {
            rpm: 5,
            tpm: 100,
            max_tokens_per_request: 100,
        });
        let reservation = gate.reserve("u", 30).unwrap();

        // Simulate a request that starts in one minute and finishes after
        // the old window has expired.
        gate.window_started = Instant::now() - std::time::Duration::from_secs(120);
        gate.commit(reservation, 80);

        let bucket = gate.buckets.get("u").unwrap();
        assert_eq!(bucket.0, 2);
        assert_eq!(bucket.1, 0);
        assert_eq!(bucket.2, 80);
        assert!(gate.reserve("u", 30).is_err());
    }

    #[test]
    fn distinct_user_buckets_are_bounded() {
        let mut gate = Gate::with_max_tracked_users(
            Limit {
                rpm: 10,
                tpm: 100,
                max_tokens_per_request: 100,
            },
            1,
        );
        assert!(gate.reserve("first", 1).is_ok());
        assert!(matches!(
            gate.reserve("second", 1),
            Err("tracked user capacity reached")
        ));
        assert!(gate.reserve("first", 1).is_ok());
    }

    #[test]
    fn late_commits_cannot_bypass_user_bucket_bound() {
        let mut gate = Gate::with_max_tracked_users(
            Limit {
                rpm: 10,
                tpm: 100,
                max_tokens_per_request: 100,
            },
            1,
        );
        let late = gate.reserve("late-user", 10).unwrap();
        gate.window_started = Instant::now() - std::time::Duration::from_secs(120);
        assert!(gate.reserve("current-user", 10).is_ok());
        gate.commit(late, 80);
        assert_eq!(gate.overflow_tpm, 80);
        assert!(gate.reserve("current-user", 11).is_err());
    }

    #[test]
    fn zero_user_capacity_rejects_every_user() {
        let mut gate = Gate::with_max_tracked_users(
            Limit {
                rpm: 10,
                tpm: 100,
                max_tokens_per_request: 100,
            },
            0,
        );
        assert!(matches!(
            gate.reserve("first", 1),
            Err("tracked user capacity reached")
        ));
    }

    #[test]
    fn rejects_oversized_user_id() {
        let mut gate = Gate::new(Limit {
            rpm: 10,
            tpm: 100,
            max_tokens_per_request: 100,
        });
        assert!(matches!(
            gate.reserve(&"u".repeat(MAX_USER_ID_BYTES + 1), 1),
            Err("user id too long")
        ));
    }

    #[test]
    fn rejects_empty_user() {
        let mut gate = Gate::new(Limit {
            rpm: 1,
            tpm: 10,
            max_tokens_per_request: 10,
        });
        assert!(gate.reserve("  ", 1).is_err());
    }

    #[test]
    fn rpm_limit() {
        let mut g = Gate::new(Limit {
            rpm: 2,
            tpm: 10_000,
            max_tokens_per_request: 500,
        });
        assert!(g.reserve("u1", 10).is_ok());
        assert!(g.reserve("u1", 10).is_ok());
        assert!(g.reserve("u1", 10).is_err());
    }

    #[test]
    fn tpm_limit() {
        let mut g = Gate::new(Limit {
            rpm: 100,
            tpm: 150,
            max_tokens_per_request: 200,
        });
        assert!(g.reserve("u1", 100).is_ok());
        assert!(g.reserve("u1", 60).is_err());
    }

    #[test]
    fn release_frees_quota() {
        let mut g = Gate::new(Limit {
            rpm: 1,
            tpm: 1000,
            max_tokens_per_request: 500,
        });
        let r = g.reserve("u1", 50).unwrap();
        g.release(r);
        assert!(g.reserve("u1", 50).is_ok());
    }
}
