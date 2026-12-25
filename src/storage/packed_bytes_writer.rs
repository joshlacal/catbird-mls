//! Streaming write side of the codec-2 byte-array packing in [`super::openmls_kv`].
//!
//! Serde writes a `Vec<u8>` as an array of integers. [`ByteArrayPacker`] sits between the CBOR
//! serializer and the output and replaces every non-empty array whose items are all integers in
//! `0..=255` with a byte string under CBOR tag [`PACKED_BYTE_ARRAY_TAG`], as the bytes pass. The
//! value is never held as a tree with one node per byte, which costs about 30 times the row.

use std::io::{self, Write};

use super::openmls_kv::PACKED_BYTE_ARRAY_TAG;
use super::packed_bytes_reader::{
    Header, BREAK, INDEFINITE, MAJOR_ARRAY, MAJOR_BYTES, MAJOR_TEXT, MAX_HEADER_LEN, UINT_ONE_BYTE,
};

const MAJOR_UINT: u8 = 0;
const EMPTY_ARRAY: u8 = MAJOR_ARRAY << 5;

/// An array whose items so far are all integers in `0..=255`, held back until it is known whether
/// the whole array can be packed.
struct Candidate {
    header: [u8; MAX_HEADER_LEN],
    header_len: usize,
    /// Item count from the header; `None` for an array that ends with a break.
    expected: Option<u64>,
    items: Vec<u8>,
}

/// Passes CBOR through to `out`, packing byte-valued arrays on the way.
///
/// The output is the CBOR encoding of what `pack_byte_arrays` produces from the parsed input,
/// except that an array or map the serializer wrote with indefinite length keeps that form when it
/// is not packed.
pub(crate) struct ByteArrayPacker<W: Write> {
    out: W,
    /// Bytes of an item header that has not arrived completely yet.
    partial: [u8; MAX_HEADER_LEN],
    partial_len: usize,
    /// String payload bytes still to pass through unchanged.
    raw_remaining: u64,
    candidate: Option<Candidate>,
}

impl<W: Write> ByteArrayPacker<W> {
    pub(crate) const fn new(out: W) -> Self {
        Self {
            out,
            partial: [0; MAX_HEADER_LEN],
            partial_len: 0,
            raw_remaining: 0,
            candidate: None,
        }
    }

    /// Ends the value. Fails if the serializer stopped in the middle of an item.
    pub(crate) fn finish(self) -> io::Result<W> {
        if self.partial_len > 0 || self.raw_remaining > 0 || self.candidate.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CBOR value ended inside an item",
            ));
        }
        Ok(self.out)
    }

    fn write_header(&mut self, major: u8, arg: u64) -> io::Result<()> {
        let lead = major << 5;
        match arg {
            0..=23 => self.out.write_all(&[lead | arg as u8]),
            24..=0xff => self.out.write_all(&[lead | 24, arg as u8]),
            0x100..=0xffff => {
                self.out.write_all(&[lead | 25])?;
                self.out.write_all(&(arg as u16).to_be_bytes())
            }
            0x1_0000..=0xffff_ffff => {
                self.out.write_all(&[lead | 26])?;
                self.out.write_all(&(arg as u32).to_be_bytes())
            }
            _ => {
                self.out.write_all(&[lead | 27])?;
                self.out.write_all(&arg.to_be_bytes())
            }
        }
    }

    fn write_packed(&mut self, items: &[u8]) -> io::Result<()> {
        self.write_header(6, PACKED_BYTE_ARRAY_TAG)?;
        self.write_header(MAJOR_BYTES, items.len() as u64)?;
        self.out.write_all(items)
    }

    /// Writes a held-back array as the plain array it turned out to be.
    fn write_unpacked(&mut self, candidate: &Candidate) -> io::Result<()> {
        self.out
            .write_all(&candidate.header[..candidate.header_len])?;
        for &item in &candidate.items {
            if item < UINT_ONE_BYTE {
                self.out.write_all(&[item])?;
            } else {
                self.out.write_all(&[UINT_ONE_BYTE, item])?;
            }
        }
        Ok(())
    }

    /// Handles one complete item header.
    fn item(&mut self, bytes: &[u8], header: &Header) -> io::Result<()> {
        if let Some(mut candidate) = self.candidate.take() {
            if header.major == MAJOR_UINT && header.info < 28 && header.arg <= 0xff {
                candidate.items.push(header.arg as u8);
                if candidate.expected == Some(candidate.items.len() as u64) {
                    return self.write_packed(&candidate.items);
                }
                self.candidate = Some(candidate);
                return Ok(());
            }
            if candidate.expected.is_none() && bytes[0] == BREAK {
                return match candidate.items.is_empty() {
                    true => self.out.write_all(&[EMPTY_ARRAY]),
                    false => self.write_packed(&candidate.items),
                };
            }
            self.write_unpacked(&candidate)?;
        }
        let indefinite_array = header.major == MAJOR_ARRAY && header.info == INDEFINITE;
        if indefinite_array || (header.is_definite(MAJOR_ARRAY) && header.arg > 0) {
            let mut held = [0; MAX_HEADER_LEN];
            held[..bytes.len()].copy_from_slice(bytes);
            self.candidate = Some(Candidate {
                header: held,
                header_len: bytes.len(),
                expected: (!indefinite_array).then_some(header.arg),
                items: Vec::new(),
            });
            return Ok(());
        }
        if header.is_definite(MAJOR_BYTES) || header.is_definite(MAJOR_TEXT) {
            self.raw_remaining = header.arg;
        }
        self.out.write_all(bytes)
    }
}

impl<W: Write> Write for ByteArrayPacker<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut rest = buf;
        while !rest.is_empty() {
            if self.raw_remaining > 0 {
                let count = usize::try_from(self.raw_remaining)
                    .unwrap_or(usize::MAX)
                    .min(rest.len());
                self.out.write_all(&rest[..count])?;
                self.raw_remaining -= count as u64;
                rest = &rest[count..];
                continue;
            }
            // Collect the header, which may arrive split across calls.
            self.partial[self.partial_len] = rest[0];
            self.partial_len += 1;
            rest = &rest[1..];
            let partial = self.partial;
            if let Some(header) = Header::parse(&partial[..self.partial_len]) {
                self.partial_len = 0;
                self.item(&partial[..header.len], &header)?;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::openmls_kv::pack_byte_arrays;
    use crate::storage::packed_bytes_reader::tests::{arb_value, cbor};
    use ciborium::Value;
    use proptest::prelude::*;

    /// The packer's output for `input`, fed `chunk` bytes at a time.
    fn pack(input: &[u8], chunk: usize) -> io::Result<Vec<u8>> {
        let mut packer = ByteArrayPacker::new(Vec::new());
        for piece in input.chunks(chunk) {
            packer.write_all(piece)?;
        }
        packer.finish()
    }

    /// What the tree-based encode step this writer replaces stored for `value`.
    fn tree_packed(value: &Value) -> Vec<u8> {
        let mut tree = value.clone();
        pack_byte_arrays(&mut tree);
        cbor(&tree)
    }

    #[test]
    fn an_array_of_byte_values_is_written_as_a_tagged_byte_string() {
        // [0, 23, 24, 255] -> tag 6, byte string of four bytes.
        let input = [0x84, 0x00, 0x17, 0x18, 0x18, 0x18, 0xFF];
        assert_eq!(pack(&input, 64).unwrap(), [0xC6, 0x44, 0, 23, 24, 255]);
    }

    #[test]
    fn an_array_with_one_larger_item_is_written_unchanged() {
        // [1, 2, 256]
        let input = [0x83, 0x01, 0x02, 0x19, 0x01, 0x00];
        assert_eq!(pack(&input, 64).unwrap(), input);
    }

    #[test]
    fn an_array_of_indefinite_length_is_packed_when_its_break_arrives() {
        let bytes = [0x9F, 0x01, 0x18, 0xFF, 0xFF];
        assert_eq!(pack(&bytes, 64).unwrap(), [0xC6, 0x42, 1, 255]);
        assert_eq!(pack(&[0x9F, 0xFF], 64).unwrap(), [0x80]);
        let mixed = [0x9F, 0x01, 0x61, 0x61, 0xFF];
        assert_eq!(pack(&mixed, 64).unwrap(), mixed);
    }

    #[test]
    fn a_value_that_stops_inside_an_array_is_refused() {
        let error = pack(&[0x83, 0x01, 0x02], 64).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    proptest! {
        #[test]
        fn any_value_is_written_as_the_tree_encode_wrote_it(
            value in arb_value(),
            chunk in 1usize..12,
        ) {
            let input = cbor(&value);
            let expected = tree_packed(&value);
            prop_assert_eq!(pack(&input, chunk).unwrap(), expected.clone());
            prop_assert_eq!(pack(&input, 4096).unwrap(), expected);
        }
    }
}
