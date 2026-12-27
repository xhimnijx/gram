//! Phase V1-4 address and payment URI codecs (`gram1`, `tgram1`, `rgram1`).

use gram_crypto::ml_kem;
use gram_pow::{decode_digest_v1, encode_digest_v1, DigestV1, DIGEST_V1_BYTES};
use gram_crypto::sha512;

use crate::WalletError;

pub const ADDRESS_VERSION_V1: u8 = 0x01;
pub const ADDRESS_PAYLOAD_LEN_V1: usize = 1 + 1 + DIGEST_V1_BYTES + 1568; // 1618
pub const ADDRESS_CHECKSUM_LEN_V1: usize = 8;
pub const ADDRESS_PK_OFFSET_V1: usize = 2;
pub const ADDRESS_EK_OFFSET_V1: usize = 50;
pub const ADDRESS_CHECKSUM_DOMAIN_V1: &[u8] = b"gram/v1/address-checksum";

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NetworkId {
    Mainnet = 0,
    Testnet = 1,
    Regtest = 2,
}

impl NetworkId {
    pub fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => "gram1",
            Self::Testnet => "tgram1",
            Self::Regtest => "rgram1",
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::Mainnet),
            1 => Some(Self::Testnet),
            2 => Some(Self::Regtest),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressV1 {
    pub network: NetworkId,
    pub pk: DigestV1,
    pub ek: [u8; 1568],
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, WalletError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv = (1u32 << to) - 1;
    let mut out = Vec::new();
    for value in data {
        let value = u32::from(*value);
        if value >> from != 0 {
            return Err(WalletError::InvalidAddress);
        }
        acc = (acc << from) | value;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return Err(WalletError::InvalidAddress);
    }
    Ok(out)
}

fn valid_ml_kem_public_key(ek: &[u8; 1568]) -> bool {
    // `encapsulate` validates the key before any output is used. The produced
    // ciphertext is discarded; only validity is consumed.
    ml_kem::encapsulate(ek, &[0u8; 32]).is_ok()
}

pub fn encode_address_v1(address: &AddressV1) -> Result<String, WalletError> {
    encode_digest_v1(&address.pk).map_err(|_| WalletError::InvalidAddress)?;
    if !valid_ml_kem_public_key(&address.ek) {
        return Err(WalletError::InvalidAddress);
    }
    let mut payload = Vec::with_capacity(ADDRESS_PAYLOAD_LEN_V1);
    payload.push(ADDRESS_VERSION_V1);
    payload.push(address.network as u8);
    payload.extend_from_slice(&encode_digest_v1(&address.pk).map_err(|_| WalletError::InvalidAddress)?);
    payload.extend_from_slice(&address.ek);
    debug_assert_eq!(payload.len(), ADDRESS_PAYLOAD_LEN_V1);
    let hrp = address.network.hrp();
    let checksum = sha512(&[ADDRESS_CHECKSUM_DOMAIN_V1, hrp.as_bytes(), &payload]);
    let mut data = payload;
    data.extend_from_slice(&checksum[..ADDRESS_CHECKSUM_LEN_V1]);
    let chars = convert_bits(&data, 8, 5, true)?;
    let mut out = String::with_capacity(hrp.len() + chars.len());
    out.push_str(hrp);
    for value in chars {
        out.push(BECH32_CHARSET[value as usize] as char);
    }
    Ok(out)
}

pub fn decode_address_v1(address: &str) -> Result<AddressV1, WalletError> {
    if address.is_empty() || address != address.to_ascii_lowercase() {
        return Err(WalletError::InvalidAddress);
    }
    let candidates = [
        (NetworkId::Mainnet, "gram1"),
        (NetworkId::Testnet, "tgram1"),
        (NetworkId::Regtest, "rgram1"),
    ];
    let (network, hrp, data_text) = candidates
        .iter()
        .filter_map(|(network, hrp)| {
            address
                .strip_prefix(hrp)
                .map(|rest| (*network, *hrp, rest))
        })
        .next()
        .ok_or(WalletError::InvalidAddress)?;
    let mut data5 = Vec::with_capacity(data_text.len());
    for character in data_text.bytes() {
        let index = BECH32_CHARSET
            .iter()
            .position(|candidate| *candidate == character)
            .ok_or(WalletError::InvalidAddress)?;
        data5.push(index as u8);
    }
    let data = convert_bits(&data5, 5, 8, false)?;
    if data.len() != ADDRESS_PAYLOAD_LEN_V1 + ADDRESS_CHECKSUM_LEN_V1 {
        return Err(WalletError::InvalidAddress);
    }
    let (payload, checksum) = data.split_at(ADDRESS_PAYLOAD_LEN_V1);
    let expected = sha512(&[ADDRESS_CHECKSUM_DOMAIN_V1, hrp.as_bytes(), payload]);
    if checksum != &expected[..ADDRESS_CHECKSUM_LEN_V1] {
        return Err(WalletError::InvalidAddress);
    }
    if payload[0] != ADDRESS_VERSION_V1 {
        return Err(WalletError::InvalidAddress);
    }
    if payload[1] != network as u8 {
        return Err(WalletError::InvalidAddress);
    }
    let pk = decode_digest_v1(&payload[ADDRESS_PK_OFFSET_V1..ADDRESS_PK_OFFSET_V1 + DIGEST_V1_BYTES])
        .map_err(|_| WalletError::InvalidAddress)?;
    let mut ek = [0u8; 1568];
    ek.copy_from_slice(&payload[ADDRESS_EK_OFFSET_V1..]);
    if !valid_ml_kem_public_key(&ek) {
        return Err(WalletError::InvalidAddress);
    }
    Ok(AddressV1 { network, pk, ek })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentUriV1 {
    pub address: String,
    pub amount_atoms: Option<u64>,
    pub memo: Option<String>,
}

fn percent_encode_v1(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::new();
    for byte in input {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn percent_decode_v1(input: &str) -> Result<String, WalletError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(WalletError::InvalidAddress);
                }
                let high = (bytes[index + 1] as char).to_digit(16).ok_or(WalletError::InvalidAddress)?;
                let low = (bytes[index + 2] as char).to_digit(16).ok_or(WalletError::InvalidAddress)?;
                out.push(((high << 4) | low) as u8);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| WalletError::InvalidAddress)
}

impl PaymentUriV1 {
    pub fn format(&self) -> Result<String, WalletError> {
        decode_address_v1(&self.address)?;
        if self.amount_atoms == Some(0) {
            return Err(WalletError::InvalidAddress);
        }
        if let Some(memo) = &self.memo {
            if memo.len() > 224 {
                return Err(WalletError::InvalidAddress);
            }
        }
        let mut out = format!("gram:{}", self.address);
        let mut query: Vec<String> = Vec::new();
        if let Some(amount) = self.amount_atoms {
            query.push(format!("amount={amount}"));
        }
        if let Some(memo) = &self.memo {
            query.push(format!("memo={}", percent_encode_v1(memo.as_bytes())));
        }
        if !query.is_empty() {
            out.push('?');
            out.push_str(&query.join("&"));
        }
        Ok(out)
    }

    pub fn parse(uri: &str) -> Result<Self, WalletError> {
        let rest = uri.strip_prefix("gram:").ok_or(WalletError::InvalidAddress)?;
        let (address, query) = match rest.split_once('?') {
            Some((address, query)) => (address, Some(query)),
            None => (rest, None),
        };
        decode_address_v1(address)?;
        let mut amount_atoms = None;
        let mut memo = None;
        if let Some(query) = query {
            if query.is_empty() {
                return Err(WalletError::InvalidAddress);
            }
            for pair in query.split('&') {
                let (key, value) = pair.split_once('=').ok_or(WalletError::InvalidAddress)?;
                match key {
                    "amount" => {
                        if amount_atoms.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(WalletError::InvalidAddress);
                        }
                        let amount = value.parse::<u64>().map_err(|_| WalletError::InvalidAddress)?;
                        if amount == 0 {
                            return Err(WalletError::InvalidAddress);
                        }
                        amount_atoms = Some(amount);
                    }
                    "memo" => {
                        if memo.is_some() {
                            return Err(WalletError::InvalidAddress);
                        }
                        let decoded = percent_decode_v1(value)?;
                        if decoded.len() > 224 {
                            return Err(WalletError::InvalidAddress);
                        }
                        memo = Some(decoded);
                    }
                    _ => return Err(WalletError::InvalidAddress),
                }
            }
        }
        Ok(Self {
            address: address.to_string(),
            amount_atoms,
            memo,
        })
    }
}
