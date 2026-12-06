//! A delta-of-delta column reader for bytes another peer sent.
//!
//! It reads what `serde_columnar::DeltaOfDeltaEncoder` writes, as
//! `serde_columnar::DeltaOfDeltaDecoder` does, but a field cut short, a
//! bit count past its bytes or a sum past 64 bits is a decode error:
//! the upstream reader unwraps the missing bits and indexes past them, so
//! a hostile block panics a native import and traps a WebAssembly one.

use loro_common::{LoroError, LoroResult};

const MAX_DELTA_OF_DELTA: i64 = 1 << 20;

fn corrupt(what: &str) -> LoroError {
    LoroError::DecodeError(format!("Decode block error: {what}").into_boxed_str())
}

struct Bits<'a> {
    bytes: &'a [u8],
    /// Bits the column holds: every bit of its bytes but the unused tail
    /// of the last.
    total: usize,
    read: usize,
}

impl Bits<'_> {
    fn take(&mut self, count: u8) -> Option<u64> {
        let count = usize::from(count);
        if self.total - self.read < count {
            return None;
        }
        let mut out = 0u64;
        for _ in 0..count {
            let byte = self.bytes[self.read / 8];
            let bit = (byte >> (7 - self.read % 8)) & 1;
            out = (out << 1) | u64::from(bit);
            self.read += 1;
        }
        Some(out)
    }
}

/// The first `n` values of the column at the front of `bytes`, and the
/// bytes after it.
pub(super) fn take_n<T: TryFrom<i64>>(bytes: &[u8], n: usize) -> LoroResult<(Vec<T>, &[u8])> {
    let (head, rest) = postcard::take_from_bytes::<Option<i64>>(bytes)
        .map_err(|_| corrupt("invalid delta of delta head"))?;
    let (&last_used, bits) = rest
        .split_first()
        .ok_or_else(|| corrupt("invalid delta of delta input"))?;
    // The encoder writes 1 to 8 for a column with bits and 0 for one
    // with none. A column states no length: its bits run to the end of
    // `bytes`, as upstream reads them, the bytes after it included.
    let total = match (bits.len(), last_used) {
        (_, 0) | (0, _) => 0,
        (len, 1..=8) => (len - 1) * 8 + usize::from(last_used),
        _ => return Err(corrupt("invalid delta of delta bit count")),
    };
    let mut bits = Bits {
        bytes: bits,
        total,
        read: 0,
    };
    let short = || corrupt("delta of delta field ends before its value");
    let overflow = || corrupt("delta of delta value overflow");
    let mut out = Vec::with_capacity(n.min(total.saturating_add(1)));
    let mut head = head;
    let (mut value, mut delta) = (0i64, 0i64);
    for _ in 0..n {
        if let Some(first) = head.take() {
            value = first;
        } else {
            match bits.take(1) {
                None => return Err(short()),
                Some(0) => value = value.checked_add(delta).ok_or_else(overflow)?,
                Some(_) => {
                    let (width, bias) = if bits.take(1).ok_or_else(short)? == 0 {
                        (7, 63)
                    } else if bits.take(1).ok_or_else(short)? == 0 {
                        (9, 255)
                    } else if bits.take(1).ok_or_else(short)? == 0 {
                        (12, 2047)
                    } else if bits.take(1).ok_or_else(short)? == 0 {
                        (21, MAX_DELTA_OF_DELTA - 1)
                    } else {
                        (64, 0)
                    };
                    let raw = bits.take(width).ok_or_else(short)?;
                    let delta_of_delta = (raw as i64).checked_sub(bias).ok_or_else(overflow)?;
                    delta = delta.checked_add(delta_of_delta).ok_or_else(overflow)?;
                    value = value.checked_add(delta).ok_or_else(overflow)?;
                }
            }
        }
        out.push(T::try_from(value).map_err(|_| corrupt("delta of delta value out of range"))?);
    }
    let used = bits.read.div_ceil(8);
    Ok((out, &bits.bytes[used..]))
}

#[cfg(test)]
mod test {
    use super::*;
    use serde_columnar::{DeltaOfDeltaDecoder, DeltaOfDeltaEncoder};

    fn encoded(values: &[i64]) -> Vec<u8> {
        let mut encoder = DeltaOfDeltaEncoder::new();
        for v in values {
            encoder.append(*v).unwrap();
        }
        encoder.finish().unwrap()
    }

    #[test]
    fn it_reads_what_the_encoder_writes_as_upstream_does() {
        let cases: [&[i64]; 6] = [
            &[],
            &[7],
            &[1, 2, 3, 4, 5],
            &[0, 100, -300, 5_000, 2_000_000, i64::MAX / 4, -7],
            &[10, 10, 10, 11, 9, 1 << 40],
            &[i64::MIN / 2, 0, i64::MAX / 2],
        ];
        for values in cases {
            let mut bytes = encoded(values);
            bytes.extend_from_slice(b"after");
            let (ours, rest) = take_n::<i64>(&bytes, values.len()).unwrap();
            assert_eq!(ours, values);
            if values.is_empty() {
                continue;
            }
            let (theirs, their_rest) = DeltaOfDeltaDecoder::<i64>::new(&bytes)
                .unwrap()
                .take_n_finalize(values.len())
                .unwrap();
            assert_eq!(theirs, values);
            assert_eq!(rest, their_rest, "{values:?}");
        }
    }

    #[test]
    fn a_field_cut_short_is_an_error() {
        let values = [0i64, 100, -300, 5_000, 2_000_000, 1 << 40];
        let whole = encoded(&values);
        for keep in 0..whole.len() {
            let mut cut = whole[..keep].to_vec();
            // The last byte's count of used bits as the cut leaves it.
            if keep > 3 {
                cut[2] = 8;
            }
            assert!(
                take_n::<i64>(&cut, values.len()).is_err(),
                "kept {keep} of {} bytes",
                whole.len()
            );
        }
    }

    #[test]
    fn a_flag_past_its_bits_is_an_error() {
        // The head, then one flag bit saying a delta of delta follows and
        // nothing after it.
        let bytes = [1, 10, 1, 0b1000_0000];
        assert!(take_n::<i64>(&bytes, 2).is_err());
        assert!(take_n::<i64>(&bytes, 1).is_ok());
    }

    #[test]
    fn a_bit_count_past_a_byte_is_an_error() {
        let mut bytes = encoded(&[1, 2, 40]);
        bytes[2] = 200;
        assert!(take_n::<i64>(&bytes, 3).is_err());
        // A column that says it has no bits holds only its head.
        bytes[2] = 0;
        assert!(take_n::<i64>(&bytes, 1).is_ok());
        assert!(take_n::<i64>(&bytes, 2).is_err());
    }

    #[test]
    fn a_sum_past_64_bits_is_an_error() {
        // Nine bits after the head: a delta of delta of 1, then one more
        // zero bit, read as a third value at the same delta, past i64::MAX.
        let mut bytes = encoded(&[i64::MAX - 1, i64::MAX]);
        let flag = bytes.len() - 3;
        assert_eq!(bytes[flag], 1);
        assert!(take_n::<i64>(&bytes, 2).is_ok());
        bytes[flag] = 2;
        assert!(take_n::<i64>(&bytes, 3).is_err());
    }

    #[test]
    fn a_value_past_its_type_is_an_error() {
        let bytes = encoded(&[1, i64::from(u32::MAX) + 1]);
        assert!(take_n::<u32>(&bytes, 2).is_err());
    }
}
