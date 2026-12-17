use zeroize::Zeroizing;

use crate::Result;

const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!#$%&*+-=?@^_";

/// Random password of `length` characters (look-alikes like `l`/`1`/`O`/`0`
/// excluded) containing at least one character of every enabled class.
pub fn generate_password(length: usize, symbols: bool) -> Result<Zeroizing<String>> {
    let mut classes = vec![LOWER, UPPER, DIGITS];
    if symbols {
        classes.push(SYMBOLS);
    }
    let length = length.max(classes.len());
    let alphabet: Vec<u8> = classes.concat();
    // Largest multiple of the alphabet size that fits in a byte: rejecting
    // bytes above it keeps the pick unbiased.
    let limit = 256 - 256 % alphabet.len();

    loop {
        let mut out = Zeroizing::new(String::with_capacity(length));
        while out.len() < length {
            for b in Zeroizing::new(crypto::generate_random_bytes(length * 2)?).iter() {
                if (*b as usize) < limit && out.len() < length {
                    out.push(alphabet[*b as usize % alphabet.len()] as char);
                }
            }
        }
        if classes.iter().all(|c| out.bytes().any(|b| c.contains(&b))) {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_length_and_every_class() {
        for _ in 0..50 {
            let p = generate_password(16, true).unwrap();
            assert_eq!(p.len(), 16);
            for class in [LOWER, UPPER, DIGITS, SYMBOLS] {
                assert!(p.bytes().any(|b| class.contains(&b)), "{}", *p);
            }
        }
    }

    #[test]
    fn respects_symbol_flag_and_minimum_length() {
        let p = generate_password(40, false).unwrap();
        assert!(!p.bytes().any(|b| SYMBOLS.contains(&b)));
        assert_eq!(generate_password(1, true).unwrap().len(), 4);
        assert_ne!(
            *generate_password(20, true).unwrap(),
            *generate_password(20, true).unwrap()
        );
    }
}
