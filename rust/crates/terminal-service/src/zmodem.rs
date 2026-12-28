//! ws/_zmodem.py: ZMODEM (rz/sz) is detected on its frame header and always refused.
//! A frame begins ZPAD ZPAD ZDLE, `**\x18`, then a format byte `A`, `B` or `C`.

/// Eight CANs is the canonical ZMODEM abort; the backspaces clear the `**` the sender echoed.
pub fn cancel_bytes() -> Vec<u8> {
    let mut v = vec![0x18u8; 8];
    v.extend(std::iter::repeat_n(0x08u8, 10));
    v
}

/// True if this text contains the start of a ZMODEM frame.
pub fn detect(data: &str) -> bool {
    let b = data.as_bytes();
    b.windows(4)
        .any(|w| w[0] == b'*' && w[1] == b'*' && w[2] == 0x18 && matches!(w[3], b'A' | b'B' | b'C'))
}

/// What the operator sees in their terminal when a transfer is refused.
pub fn notice() -> String {
    "\r\n\x1b[33m[SeyalRun]\x1b[0m ZMODEM transfer blocked — rz/sz bypasses the audited file-transfer path.\r\n           Use the \x1b[1mFiles\x1b[0m panel (top right) to upload or download; it is authorized per host and recorded.\r\n".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_frame_headers() {
        assert!(detect("x**\x18B00000"));
        assert!(detect("**\x18A"));
        assert!(detect("**\x18C"));
        assert!(!detect("**\x18D"));
        assert!(!detect("*\x18B"));
    }
}
