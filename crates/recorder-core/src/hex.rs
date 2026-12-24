const DIGITS: &[u8; 16] = b"0123456789abcdef";

pub fn lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            if let Some(digit) = DIGITS.get(usize::from(nibble)) {
                encoded.push(char::from(*digit));
            }
        }
    }
    encoded
}

pub fn decode_lower_hex(encoded: &str) -> Option<Vec<u8>> {
    let (pairs, remainder) = encoded.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[high, low]| Some((nibble(*high)? << 4) | nibble(*low)?))
        .collect()
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => digit.checked_sub(b'0'),
        b'a'..=b'f' => digit.checked_sub(b'a')?.checked_add(10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_lower_hex, lower_hex};

    #[test]
    fn decoding_reverses_encoding_and_refuses_anything_else() {
        assert_eq!(
            decode_lower_hex("000fa5ff").unwrap(),
            [0x00, 0x0f, 0xa5, 0xff]
        );
        assert_eq!(decode_lower_hex("").unwrap(), Vec::<u8>::new());
        assert!(decode_lower_hex("abc").is_none());
        assert!(decode_lower_hex("0g").is_none());
        assert!(decode_lower_hex("AB").is_none());
    }

    #[test]
    fn encodes_every_nibble_in_lower_case() {
        assert_eq!(lower_hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(lower_hex(&[]), "");
    }
}
