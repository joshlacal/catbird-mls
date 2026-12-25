//! Streaming read side of the codec-2 byte-array packing in [`super::openmls_kv`].
//!
//! `encode_kv_value` stores every array of integers in `0..=255` as a byte string under CBOR tag
//! [`PACKED_BYTE_ARRAY_TAG`]. [`PackedByteArrayExpander`] turns that back into the array as the
//! decoder pulls bytes, so `decode_kv_value` never holds the array as one tree node per byte.
//! A ratchet tree row is almost entirely such arrays, and one node per byte costs about 30 times
//! the row, which the iOS notification extension cannot afford.

use std::io::{self, Read};

use super::openmls_kv::PACKED_BYTE_ARRAY_TAG;

pub(super) const MAJOR_BYTES: u8 = 2;
pub(super) const MAJOR_TEXT: u8 = 3;
pub(super) const MAJOR_ARRAY: u8 = 4;
const MAJOR_TAG: u8 = 6;
/// Additional-information value for an indefinite-length item.
pub(super) const INDEFINITE: u8 = 31;
pub(super) const BREAK: u8 = 0xff;
/// Initial byte of a CBOR unsigned integer whose value follows in one byte (`24..=255`).
pub(super) const UINT_ONE_BYTE: u8 = 0x18;
/// Longest CBOR item header: the initial byte and an eight-byte argument.
pub(super) const MAX_HEADER_LEN: usize = 9;

/// The head of one CBOR data item (RFC 8949 §3).
pub(super) struct Header {
    pub(super) major: u8,
    pub(super) info: u8,
    /// The argument: a length for strings and arrays, the number for a tag.
    pub(super) arg: u64,
    /// Bytes the header itself occupies.
    pub(super) len: usize,
}

impl Header {
    /// Reads the header at the start of `input`, or `None` when `input` ends inside it.
    pub(super) fn parse(input: &[u8]) -> Option<Self> {
        let first = *input.first()?;
        let info = first & 0x1f;
        let arg_len = match info {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => 0,
        };
        let arg_bytes = input.get(1..1 + arg_len)?;
        let arg = match arg_len {
            0 => u64::from(info),
            _ => arg_bytes
                .iter()
                .fold(0, |acc, byte| (acc << 8) | u64::from(*byte)),
        };
        Some(Self {
            major: first >> 5,
            info,
            arg,
            len: 1 + arg_len,
        })
    }

    /// Whether this is a string of `major` whose length is given up front.
    pub(super) const fn is_definite(&self, major: u8) -> bool {
        self.major == major && self.info < 28
    }

    fn payload_len(&self) -> usize {
        usize::try_from(self.arg).unwrap_or(usize::MAX)
    }
}

enum State {
    /// The next input byte starts an item header.
    Item,
    /// This many bytes of string payload pass through unchanged.
    Raw(usize),
    /// Each of this many payload bytes becomes one CBOR unsigned integer.
    Packed(usize),
}

/// Reads codec-2 CBOR and yields the same CBOR with every packed byte array expanded.
///
/// A byte string under tag [`PACKED_BYTE_ARRAY_TAG`] comes out as an array holding one unsigned
/// integer per byte; all other bytes pass through unchanged. The output is the CBOR encoding of
/// what `unpack_byte_arrays` produces from the parsed input.
pub(crate) struct PackedByteArrayExpander<'a> {
    input: &'a [u8],
    state: State,
    /// Inside a packed byte string of indefinite length: chunks follow until a break.
    in_indefinite_packed: bool,
    /// Output produced but not yet handed out: at most one header.
    staged: [u8; MAX_HEADER_LEN],
    staged_pos: usize,
    staged_len: usize,
}

impl<'a> PackedByteArrayExpander<'a> {
    pub(crate) const fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            state: State::Item,
            in_indefinite_packed: false,
            staged: [0; MAX_HEADER_LEN],
            staged_pos: 0,
            staged_len: 0,
        }
    }
}

impl PackedByteArrayExpander<'_> {
    /// Queues `header` as output and steps past `consumed` input bytes.
    fn stage(&mut self, header: &[u8], consumed: usize) {
        self.staged[..header.len()].copy_from_slice(header);
        self.staged_pos = 0;
        self.staged_len = header.len();
        self.input = &self.input[consumed..];
    }

    /// Handles the item header at the start of the input. `Ok(false)` means the input has ended.
    fn start_item(&mut self) -> io::Result<bool> {
        let input = self.input;
        let Some(&first) = input.first() else {
            return Ok(false);
        };
        let Some(header) = Header::parse(input) else {
            // Cut off inside a header: hand out what is left and let the decoder report it.
            self.state = State::Raw(input.len());
            return Ok(true);
        };
        if self.in_indefinite_packed {
            if first == BREAK {
                self.in_indefinite_packed = false;
                self.stage(&[BREAK], 1);
            } else if header.is_definite(MAJOR_BYTES) {
                self.state = State::Packed(header.payload_len());
                self.input = &input[header.len..];
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "packed byte string holds a chunk that is not a byte string",
                ));
            }
            return Ok(true);
        }
        if header.is_definite(MAJOR_BYTES) || header.is_definite(MAJOR_TEXT) {
            self.state = State::Raw(header.payload_len());
        } else if header.is_definite(MAJOR_TAG) && header.arg == PACKED_BYTE_ARRAY_TAG {
            match Header::parse(&input[header.len..]) {
                Some(bytes) if bytes.is_definite(MAJOR_BYTES) => {
                    // An array header carries its length exactly as a byte string header does.
                    let mut array = [0; MAX_HEADER_LEN];
                    let start = header.len;
                    array[..bytes.len].copy_from_slice(&input[start..start + bytes.len]);
                    array[0] = (MAJOR_ARRAY << 5) | bytes.info;
                    self.state = State::Packed(bytes.payload_len());
                    self.stage(&array[..bytes.len], header.len + bytes.len);
                    return Ok(true);
                }
                Some(bytes) if bytes.major == MAJOR_BYTES && bytes.info == INDEFINITE => {
                    self.in_indefinite_packed = true;
                    self.stage(&[(MAJOR_ARRAY << 5) | INDEFINITE], header.len + 1);
                    return Ok(true);
                }
                // Tag 6 on anything else is not a packed array; it passes through.
                _ => {}
            }
        }
        self.stage(&input[..header.len], header.len);
        Ok(true)
    }
}

impl Read for PackedByteArrayExpander<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut written = 0;
        while written < buf.len() {
            if self.staged_pos < self.staged_len {
                let count = (self.staged_len - self.staged_pos).min(buf.len() - written);
                let staged = &self.staged[self.staged_pos..self.staged_pos + count];
                buf[written..written + count].copy_from_slice(staged);
                self.staged_pos += count;
                written += count;
                continue;
            }
            match self.state {
                State::Item => {
                    if !self.start_item()? {
                        break;
                    }
                }
                State::Raw(0) | State::Packed(0) => self.state = State::Item,
                State::Raw(remaining) => {
                    let count = remaining.min(self.input.len()).min(buf.len() - written);
                    if count == 0 {
                        break;
                    }
                    buf[written..written + count].copy_from_slice(&self.input[..count]);
                    self.input = &self.input[count..];
                    self.state = State::Raw(remaining - count);
                    written += count;
                }
                State::Packed(remaining) => {
                    let Some((&byte, rest)) = self.input.split_first() else {
                        break;
                    };
                    self.input = rest;
                    self.state = State::Packed(remaining - 1);
                    if byte < UINT_ONE_BYTE {
                        buf[written] = byte;
                        written += 1;
                    } else {
                        self.stage(&[UINT_ONE_BYTE, byte], 0);
                    }
                }
            }
        }
        Ok(written)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::storage::openmls_kv::unpack_byte_arrays;
    use ciborium::Value;
    use proptest::collection::vec;
    use proptest::prelude::*;

    pub(in crate::storage) fn cbor(value: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).unwrap();
        out
    }

    fn packed(bytes: &[u8]) -> Value {
        Value::Tag(
            PACKED_BYTE_ARRAY_TAG,
            Box::new(Value::Bytes(bytes.to_vec())),
        )
    }

    fn ints(bytes: &[u8]) -> Value {
        Value::Array(bytes.iter().map(|b| Value::Integer((*b).into())).collect())
    }

    /// The expander's whole output, pulled `chunk` bytes at a time.
    fn expand(input: &[u8], chunk: usize) -> io::Result<Vec<u8>> {
        let mut reader = PackedByteArrayExpander::new(input);
        let mut out = Vec::new();
        let mut buf = vec![0; chunk];
        loop {
            match reader.read(&mut buf)? {
                0 => return Ok(out),
                n => out.extend_from_slice(&buf[..n]),
            }
        }
    }

    /// What the tree-based decode step this reader replaces makes of `input`.
    fn dom_unpacked(input: &[u8]) -> Result<Value, String> {
        let mut tree: Value = ciborium::from_reader(input).map_err(|e| e.to_string())?;
        unpack_byte_arrays(&mut tree);
        Ok(tree)
    }

    fn expanded(input: &[u8]) -> Result<Value, String> {
        ciborium::from_reader(PackedByteArrayExpander::new(input)).map_err(|e| e.to_string())
    }

    #[test]
    fn a_packed_byte_string_comes_out_as_an_array_of_integers() {
        let bytes = [0, 23, 24, 255];
        assert_eq!(
            expand(&cbor(&packed(&bytes)), 64).unwrap(),
            cbor(&ints(&bytes))
        );
    }

    #[test]
    fn untagged_strings_pass_through_even_when_they_contain_the_tag_byte() {
        // 0xC6 is the one-byte header of tag 6; inside a string payload it is only data.
        let value = Value::Array(vec![
            Value::Bytes(vec![0xC6, 0x41, 0x07, 0xC6]),
            Value::Text("\u{0186}".into()),
            Value::Tag(PACKED_BYTE_ARRAY_TAG, Box::new(Value::Text("x".into()))),
        ]);
        assert_eq!(expand(&cbor(&value), 64).unwrap(), cbor(&value));
    }

    #[test]
    fn a_packed_byte_string_of_indefinite_length_comes_out_as_one_array() {
        // tag 6, indefinite byte string with chunks [01 ff] and [20], break.
        let input = [0xC6, 0x5F, 0x42, 0x01, 0xFF, 0x41, 0x20, 0xFF];
        assert_eq!(expanded(&input).unwrap(), ints(&[0x01, 0xFF, 0x20]));
    }

    #[test]
    fn a_text_chunk_inside_a_packed_byte_string_is_refused() {
        let input = [0xC6, 0x5F, 0x61, 0x61, 0xFF];
        assert_eq!(
            expand(&input, 64).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_row_cut_short_inside_a_packed_byte_string_fails_to_decode() {
        let mut row = cbor(&packed(&[7; 40]));
        row.truncate(row.len() - 5);
        assert!(expanded(&row).is_err());
    }

    pub(in crate::storage) fn arb_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            any::<u64>().prop_map(|n| Value::Integer(n.into())),
            any::<i64>().prop_map(|n| Value::Integer(n.into())),
            any::<bool>().prop_map(Value::Bool),
            Just(Value::Null),
            (-1.0e9f64..1.0e9).prop_map(Value::Float),
            ".{0,40}".prop_map(Value::Text),
            vec(any::<u8>(), 0..600).prop_map(Value::Bytes),
            vec(any::<u8>(), 0..600).prop_map(|bytes| packed(&bytes)),
            vec(any::<u8>(), 0..300).prop_map(|bytes| ints(&bytes)),
        ];
        leaf.prop_recursive(4, 64, 8, |inner| {
            let tag = prop_oneof![Just(PACKED_BYTE_ARRAY_TAG), Just(2), Just(42), any::<u64>()];
            prop_oneof![
                vec(inner.clone(), 0..8).prop_map(Value::Array),
                vec((inner.clone(), inner.clone()), 0..6).prop_map(Value::Map),
                (tag, inner).prop_map(|(tag, value)| Value::Tag(tag, Box::new(value))),
            ]
        })
    }

    proptest! {
        #[test]
        fn any_value_expands_to_what_the_tree_decode_produced(value in arb_value()) {
            let input = cbor(&value);
            prop_assert_eq!(expanded(&input), dom_unpacked(&input));
        }

        #[test]
        fn output_does_not_depend_on_how_many_bytes_each_read_asks_for(
            value in arb_value(),
            chunk in 1usize..12,
        ) {
            let input = cbor(&value);
            prop_assert_eq!(expand(&input, chunk).unwrap(), expand(&input, 4096).unwrap());
        }

        #[test]
        fn a_damaged_row_decodes_or_fails_exactly_as_the_tree_decode_did(
            value in arb_value(),
            position in any::<prop::sample::Index>(),
            damage in prop_oneof![
                any::<u8>().prop_map(Some), // overwrite one byte
                Just(None),                 // cut the row short
            ],
        ) {
            let mut input = cbor(&value);
            let at = position.index(input.len());
            match damage {
                Some(byte) => input[at] = byte,
                None => input.truncate(at),
            }
            // Compared as re-encoded bytes so that NaN equals itself.
            let reencoded = |value: Result<Value, String>| value.ok().map(|v| cbor(&v));
            prop_assert_eq!(reencoded(expanded(&input)), reencoded(dom_unpacked(&input)));
        }
    }
}
