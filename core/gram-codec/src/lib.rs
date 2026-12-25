#![forbid(unsafe_code)]

//! One canonical, length-delimited typed binary codec.
//! It deliberately has no serde, JSON, generic maps or alternative encodings.

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodecError {
    UnexpectedEof,
    TrailingBytes,
    LengthLimit { len: usize, max: usize },
    InvalidBool(u8),
    ValueOutOfRange,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CodecError {}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
        }
    }

    pub fn put_u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub fn put_u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub fn put_u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub fn put_u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub fn put_bool(&mut self, value: bool) {
        self.put_u8(u8::from(value));
    }

    pub fn put_fixed<const N: usize>(&mut self, value: &[u8; N]) {
        self.bytes.extend_from_slice(value);
    }

    /// A `u32` length prefix followed by exactly that many bytes.
    pub fn put_bytes(&mut self, value: &[u8]) {
        let len = u32::try_from(value.len()).expect("length must fit u32");
        self.put_u32(len);
        self.bytes.extend_from_slice(value);
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

#[derive(Clone, Debug)]
pub struct Decoder<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.input.len() - self.position
    }

    pub fn take_fixed<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let end = self
            .position
            .checked_add(N)
            .ok_or(CodecError::UnexpectedEof)?;
        if end > self.input.len() {
            return Err(CodecError::UnexpectedEof);
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.input[self.position..end]);
        self.position = end;
        Ok(out)
    }

    fn take_bytes(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(CodecError::UnexpectedEof)?;
        if end > self.input.len() {
            return Err(CodecError::UnexpectedEof);
        }
        let out = &self.input[self.position..end];
        self.position = end;
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take_fixed::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.take_fixed()?))
    }

    pub fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.take_fixed()?))
    }

    pub fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.take_fixed()?))
    }

    pub fn bool(&mut self) -> Result<bool, CodecError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(CodecError::InvalidBool(other)),
        }
    }

    /// Reads a canonical `u32` length and refuses values above `max` before
    /// attempting allocation or slicing.
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8], CodecError> {
        let len_u32 = self.u32()?;
        let len = usize::try_from(len_u32).map_err(|_| CodecError::ValueOutOfRange)?;
        if len > max {
            return Err(CodecError::LengthLimit { len, max });
        }
        self.take_bytes(len)
    }

    pub fn finish(self) -> Result<(), CodecError> {
        if self.position == self.input.len() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitive_roundtrip_is_exact() {
        let mut e = Encoder::new();
        e.put_u8(0xfe);
        e.put_u16(0x1234);
        e.put_u32(0x89abcdef);
        e.put_u64(0x0123456789abcdef);
        e.put_bool(true);
        e.put_bool(false);
        e.put_fixed(&[7u8; 64]);
        e.put_bytes(&[1, 2, 3, 4]);
        let bytes = e.finish();
        let mut d = Decoder::new(&bytes);
        assert_eq!(d.u8().unwrap(), 0xfe);
        assert_eq!(d.u16().unwrap(), 0x1234);
        assert_eq!(d.u32().unwrap(), 0x89abcdef);
        assert_eq!(d.u64().unwrap(), 0x0123456789abcdef);
        assert!(d.bool().unwrap());
        assert!(!d.bool().unwrap());
        assert_eq!(d.take_fixed::<64>().unwrap(), [7u8; 64]);
        assert_eq!(d.bytes(4).unwrap(), &[1, 2, 3, 4]);
        d.finish().unwrap();
    }

    #[test]
    fn malformed_values_are_rejected_without_alternatives() {
        assert_eq!(Decoder::new(&[2]).bool(), Err(CodecError::InvalidBool(2)));
        assert_eq!(Decoder::new(&[1]).u64(), Err(CodecError::UnexpectedEof));
        assert_eq!(Decoder::new(&[0]).finish(), Err(CodecError::TrailingBytes));
        assert_eq!(
            Decoder::new(&[3, 0, 0, 0, 1, 2]).bytes(2),
            Err(CodecError::LengthLimit { len: 3, max: 2 })
        );
        assert_eq!(
            Decoder::new(&[2, 0, 0, 0, 1]).bytes(2),
            Err(CodecError::UnexpectedEof)
        );
        assert_eq!(Decoder::new(&[0xff, 0xff, 0xff, 0xff]).bytes(16), Err(CodecError::LengthLimit { len: u32::MAX as usize, max: 16 }));
    }

    #[test]
    fn encoder_length_is_not_a_choice() {
        let mut a = Encoder::new();
        a.put_u32(1);
        a.put_u8(9);
        let mut b = Encoder::new();
        b.put_u32(2);
        b.put_u8(9);
        assert_ne!(a.finish(), b.finish());
    }
}
