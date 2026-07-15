//! Short-lived, owner-opened pairing authorization.

use std::time::{Duration, Instant};

use c9_min::{canonical::Value, id::domain_hash};
use rand::{RngCore, rngs::OsRng};

pub const PAIRING_TTL_SECONDS: u64 = 300;

/// An in-memory, one-use pairing window. Only the display code's
/// domain-separated digest remains after [`PairingWindow::open`].
pub struct PairingWindow {
    digest: Option<[u8; 32]>,
    expires_at: Instant,
}

impl PairingWindow {
    /// Opens a window and returns the code the owner must show to one peer.
    pub fn open() -> (Self, String) {
        let mut random = [0_u8; 16];
        OsRng.fill_bytes(&mut random);

        let code = format_code(&random);
        let digest = pairing_digest(&random);
        random.fill(0);
        (
            Self {
                digest: Some(digest),
                expires_at: Instant::now() + Duration::from_secs(PAIRING_TTL_SECONDS),
            },
            code,
        )
    }

    /// Returns whether this window can still admit a peer.
    pub fn is_open(&self) -> bool {
        self.digest.is_some() && Instant::now() < self.expires_at
    }

    /// Checks the code. Success consumes it; failure cannot close another
    /// user's window. A 128-bit code expires after five minutes.
    pub fn consume(&mut self, supplied: &str) -> bool {
        if !self.is_open() {
            self.close();
            return false;
        }
        let Some(expected) = self.digest else {
            return false;
        };

        let actual = parse_code(supplied)
            .map(|mut code| {
                let digest = pairing_digest(&code);
                code.fill(0);
                digest
            })
            .unwrap_or_else(invalid_pairing_digest);
        let valid = constant_time_eq(&expected, &actual);

        if valid {
            self.close();
        }
        valid
    }

    fn close(&mut self) {
        if let Some(mut digest) = self.digest.take() {
            digest.fill(0);
        }
    }
}

fn format_code(random: &[u8; 16]) -> String {
    let mut code = String::with_capacity(39);
    for (index, byte) in random.iter().copied().enumerate() {
        if index != 0 && index % 2 == 0 {
            code.push('-');
        }
        use std::fmt::Write as _;
        write!(code, "{byte:02X}").expect("writing to a String cannot fail");
    }
    code
}

fn parse_code(supplied: &str) -> Option<[u8; 16]> {
    let mut code = [0_u8; 16];
    let mut nibble = 0_usize;
    for byte in supplied.bytes() {
        if byte == b'-' || byte.is_ascii_whitespace() {
            continue;
        }
        if nibble == 32 {
            return None;
        }
        let value = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return None,
        };
        if nibble.is_multiple_of(2) {
            code[nibble / 2] = value << 4;
        } else {
            code[nibble / 2] |= value;
        }
        nibble += 1;
    }
    (nibble == 32).then_some(code)
}

fn pairing_digest(code: &[u8; 16]) -> [u8; 32] {
    domain_hash(
        "c9.world-session.pairing-code",
        1,
        &Value::Bytes(code.to_vec()),
    )
    .expect("the fixed pairing digest domain and value are valid")
}

fn invalid_pairing_digest() -> [u8; 32] {
    domain_hash("c9.world-session.invalid-pairing-code", 1, &Value::Null)
        .expect("the fixed invalid-code digest domain and value are valid")
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::PairingWindow;

    #[test]
    fn correct_code_is_accepted_and_consumed() {
        let (mut window, code) = PairingWindow::open();

        assert!(window.is_open());
        assert!(window.consume(&code));
        assert!(!window.is_open());
    }

    #[test]
    fn wrong_code_is_rejected_without_closing_early() {
        let (mut window, code) = PairingWindow::open();
        let mut wrong = code.into_bytes();
        wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
        let wrong = String::from_utf8(wrong).expect("the code is ASCII");

        assert!(!window.consume(&wrong));
        assert!(window.is_open());
    }

    #[test]
    fn accepted_code_cannot_be_replayed() {
        let (mut window, code) = PairingWindow::open();

        assert!(window.consume(&code));
        assert!(!window.consume(&code));
    }

    #[test]
    fn junk_requests_cannot_close_an_owners_window() {
        let (mut window, _) = PairingWindow::open();

        for _ in 0..100 {
            assert!(!window.consume("not-a-pairing-code"));
        }
        assert!(window.is_open());
    }
}
