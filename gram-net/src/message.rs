//! Canonical pool_v1 P2P message grammar and bounded encoder/decoder.
//!
//! Every multi-byte integer is little-endian. Variable-length lists carry a
//! width-appropriate count and are bounded by named constants before any
//! allocation. Decoding rejects unknown tags, non-canonical trailing bytes,
//! duplicates/ordering violations where the grammar requires order, and every
//! length above its hard cap.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::block::CompactBlock;
use crate::{
    HeaderBytes, Hash, NetError, MAX_ADDR_PER_MESSAGE, MAX_BLOCK_BYTES, MAX_COINBASE_BYTES,
    MAX_GETBLOCKTXN_INDICES, MAX_HEADERS_PER_MESSAGE, MAX_LOCATOR_HASHES, MAX_P2P_FRAME_BYTES,
    MAX_SHORT_IDS, MAX_TX_BYTES,
};

pub const DEFAULT_MAX_LOCATOR_HASHES: usize = MAX_LOCATOR_HASHES;
const MAX_INV_ITEMS: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum InventoryKind {
    Transaction = 1,
    Block = 2,
}

impl InventoryKind {
    fn from_u8(value: u8) -> Result<Self, NetError> {
        match value {
            1 => Ok(Self::Transaction),
            2 => Ok(Self::Block),
            other => Err(NetError::MalformedMessage(format!(
                "unknown inventory kind {other}"
            ))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NotFoundKind {
    Transaction = 1,
    Block = 2,
    CompactBlock = 3,
}

impl NotFoundKind {
    fn from_u8(value: u8) -> Result<Self, NetError> {
        match value {
            1 => Ok(Self::Transaction),
            2 => Ok(Self::Block),
            3 => Ok(Self::CompactBlock),
            other => Err(NetError::MalformedMessage(format!(
                "unknown not-found kind {other}"
            ))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InvItem {
    pub kind: InventoryKind,
    pub hash: Hash,
}

impl InvItem {
    pub const fn transaction(hash: Hash) -> Self {
        Self {
            kind: InventoryKind::Transaction,
            hash,
        }
    }

    pub const fn block(hash: Hash) -> Self {
        Self {
            kind: InventoryKind::Block,
            hash,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetAddr {
    V4([u8; 4], u16),
    V6([u8; 16], u16),
}

impl NetAddr {
    pub fn from_socket(addr: SocketAddr) -> Self {
        match addr.ip() {
            IpAddr::V4(ip) => Self::V4(ip.octets(), addr.port()),
            IpAddr::V6(ip) => Self::V6(ip.octets(), addr.port()),
        }
    }

    pub fn to_socket(self) -> SocketAddr {
        match self {
            Self::V4(bytes, port) => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(bytes)), port)
            }
            Self::V6(bytes, port) => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(bytes)), port)
            }
        }
    }

    pub fn port(self) -> u16 {
        match self {
            Self::V4(_, port) | Self::V6(_, port) => port,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetHeaders {
    pub locator: Vec<Hash>,
    pub stop_hash: Hash,
    pub max_headers: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderList {
    pub headers: Vec<HeaderBytes>,
}

impl HeaderList {
    pub fn new(headers: Vec<HeaderBytes>) -> Result<Self, NetError> {
        if headers.len() > MAX_HEADERS_PER_MESSAGE {
            return Err(NetError::MessageLimitExceeded {
                field: "headers",
                actual: headers.len(),
                max: MAX_HEADERS_PER_MESSAGE,
            });
        }
        Ok(Self { headers })
    }

    pub fn len(&self) -> usize {
        self.headers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Ping { nonce: u64 },
    Pong { nonce: u64 },
    GetHeaders(GetHeaders),
    Headers(HeaderList),
    GetBlock { block_id: Hash },
    Block { block: Vec<u8> },
    CompactBlock(CompactBlock),
    GetBlockTxn { block_id: Hash, indices: Vec<u16> },
    BlockTxn { block_id: Hash, transactions: Vec<Vec<u8>> },
    GetAddr,
    Addr { addresses: Vec<NetAddr> },
    Inv { items: Vec<InvItem> },
    GetData { items: Vec<InvItem> },
    GetTx { txid: Hash },
    Tx { txid: Hash, transaction: Vec<u8> },
    /// Dandelion++ stem relay. Unlike `Tx` (fluff/solicited GetTx response),
    /// this message is the only wire path that may feed the incoming-stem
    /// Dandelion state machine.
    StemTx { txid: Hash, transaction: Vec<u8> },
    NotFound { kind: NotFoundKind, hash: Hash },
}

impl Message {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Ping { .. } => "ping",
            Self::Pong { .. } => "pong",
            Self::GetHeaders(_) => "getheaders",
            Self::Headers(_) => "headers",
            Self::GetBlock { .. } => "getblock",
            Self::Block { .. } => "block",
            Self::CompactBlock(_) => "compactblock",
            Self::GetBlockTxn { .. } => "getblocktxn",
            Self::BlockTxn { .. } => "blocktxn",
            Self::GetAddr => "getaddr",
            Self::Addr { .. } => "addr",
            Self::Inv { .. } => "inv",
            Self::GetData { .. } => "getdata",
            Self::GetTx { .. } => "gettx",
            Self::Tx { .. } => "tx",
            Self::StemTx { .. } => "stemtx",
            Self::NotFound { .. } => "notfound",
        }
    }
}

struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    fn new(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity.min(MAX_P2P_FRAME_BYTES)),
        }
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn raw(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    fn len_u16(&mut self, len: usize, field: &'static str, max: usize) -> Result<(), NetError> {
        if len > max || len > u16::MAX as usize {
            return Err(NetError::MessageLimitExceeded {
                field,
                actual: len,
                max,
            });
        }
        self.u16(len as u16);
        Ok(())
    }

    fn len_u32(&mut self, len: usize, field: &'static str, max: usize) -> Result<(), NetError> {
        if len > max || len > u32::MAX as usize {
            return Err(NetError::MessageLimitExceeded {
                field,
                actual: len,
                max,
            });
        }
        self.u32(len as u32);
        Ok(())
    }

    fn finish(self) -> Result<Vec<u8>, NetError> {
        if self.bytes.is_empty() {
            return Err(NetError::MalformedMessage("empty message".into()));
        }
        if self.bytes.len() > MAX_P2P_FRAME_BYTES {
            return Err(NetError::FrameTooLarge {
                actual: self.bytes.len(),
                max: MAX_P2P_FRAME_BYTES,
            });
        }
        Ok(self.bytes)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], NetError> {
        let end = self.at.checked_add(len).ok_or_else(|| {
            NetError::MalformedMessage("message field length overflow".into())
        })?;
        if end > self.bytes.len() {
            return Err(NetError::MalformedMessage("truncated message field".into()));
        }
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, NetError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, NetError> {
        let mut out = [0u8; 2];
        out.copy_from_slice(self.take(2)?);
        Ok(u16::from_le_bytes(out))
    }

    fn u32(&mut self) -> Result<u32, NetError> {
        let mut out = [0u8; 4];
        out.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(out))
    }

    fn u64(&mut self) -> Result<u64, NetError> {
        let mut out = [0u8; 8];
        out.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(out))
    }

    fn hash(&mut self) -> Result<Hash, NetError> {
        let mut out = [0u8; 64];
        out.copy_from_slice(self.take(64)?);
        Ok(out)
    }

    fn header(&mut self) -> Result<HeaderBytes, NetError> {
        let mut out = [0u8; 316];
        out.copy_from_slice(self.take(316)?);
        Ok(out)
    }

    fn bytes_u16(&mut self, field: &'static str, max: usize) -> Result<Vec<u8>, NetError> {
        let len = self.u16()? as usize;
        if len > max {
            return Err(NetError::MessageLimitExceeded {
                field,
                actual: len,
                max,
            });
        }
        // The remaining-length check comes before allocating/copying.
        if self.remaining() < len {
            return Err(NetError::MalformedMessage(format!(
                "truncated {field} bytes"
            )));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn bytes_u32(&mut self, field: &'static str, max: usize) -> Result<Vec<u8>, NetError> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(NetError::MessageLimitExceeded {
                field,
                actual: len,
                max,
            });
        }
        if self.remaining() < len {
            return Err(NetError::MalformedMessage(format!(
                "truncated {field} bytes"
            )));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn finish(&self) -> Result<(), NetError> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(NetError::MalformedMessage("trailing message bytes".into()))
        }
    }
}

fn encode_message_inner(message: &Message) -> Result<Vec<u8>, NetError> {
    let mut out = Writer::new(64);
    match message {
        Message::Ping { nonce } => {
            out.u8(1);
            out.u64(*nonce);
        }
        Message::Pong { nonce } => {
            out.u8(2);
            out.u64(*nonce);
        }
        Message::GetHeaders(value) => {
            out.u8(3);
            if value.locator.is_empty() || value.locator.len() > MAX_LOCATOR_HASHES {
                return Err(NetError::MessageLimitExceeded {
                    field: "locator",
                    actual: value.locator.len(),
                    max: MAX_LOCATOR_HASHES,
                });
            }
            if value.max_headers == 0 || value.max_headers as usize > MAX_HEADERS_PER_MESSAGE {
                return Err(NetError::MessageLimitExceeded {
                    field: "max_headers",
                    actual: value.max_headers as usize,
                    max: MAX_HEADERS_PER_MESSAGE,
                });
            }
            out.u16(value.locator.len() as u16);
            for hash in &value.locator {
                out.raw(hash);
            }
            out.raw(&value.stop_hash);
            out.u16(value.max_headers);
        }
        Message::Headers(list) => {
            out.u8(4);
            out.len_u16(list.headers.len(), "headers", MAX_HEADERS_PER_MESSAGE)?;
            for header in &list.headers {
                out.raw(header);
            }
        }
        Message::GetBlock { block_id } => {
            out.u8(5);
            out.raw(block_id);
        }
        Message::Block { block } => {
            out.u8(6);
            if block.is_empty() || block.len() > MAX_BLOCK_BYTES {
                return Err(NetError::MessageLimitExceeded {
                    field: "block",
                    actual: block.len(),
                    max: MAX_BLOCK_BYTES,
                });
            }
            out.len_u32(block.len(), "block", MAX_BLOCK_BYTES)?;
            out.raw(block);
        }
        Message::CompactBlock(compact) => {
            out.u8(7);
            out.raw(&compact.header);
            if compact.coinbase.is_empty() || compact.coinbase.len() > MAX_COINBASE_BYTES {
                return Err(NetError::MessageLimitExceeded {
                    field: "compact_coinbase",
                    actual: compact.coinbase.len(),
                    max: MAX_COINBASE_BYTES,
                });
            }
            out.len_u16(
                compact.coinbase.len(),
                "compact_coinbase",
                MAX_COINBASE_BYTES,
            )?;
            out.raw(&compact.coinbase);
            out.u64(compact.nonce);
            out.len_u16(compact.short_ids.len(), "short_ids", MAX_SHORT_IDS)?;
            for short_id in &compact.short_ids {
                out.u64(*short_id);
            }
        }
        Message::GetBlockTxn { block_id, indices } => {
            out.u8(8);
            out.raw(block_id);
            if indices.len() > MAX_GETBLOCKTXN_INDICES {
                return Err(NetError::MessageLimitExceeded {
                    field: "indices",
                    actual: indices.len(),
                    max: MAX_GETBLOCKTXN_INDICES,
                });
            }
            out.u16(indices.len() as u16);
            let mut previous: Option<u16> = None;
            for index in indices {
                if let Some(last) = previous {
                    if *index <= last {
                        return Err(NetError::MalformedMessage(
                            "getblocktxn indices must be strictly increasing".into(),
                        ));
                    }
                }
                previous = Some(*index);
                out.u16(*index);
            }
        }
        Message::BlockTxn {
            block_id,
            transactions,
        } => {
            out.u8(9);
            out.raw(block_id);
            out.len_u16(
                transactions.len(),
                "transactions",
                MAX_GETBLOCKTXN_INDICES,
            )?;
            for transaction in transactions {
                if transaction.is_empty() || transaction.len() > MAX_TX_BYTES {
                    return Err(NetError::MessageLimitExceeded {
                        field: "transaction",
                        actual: transaction.len(),
                        max: MAX_TX_BYTES,
                    });
                }
                out.len_u32(transaction.len(), "transaction", MAX_TX_BYTES)?;
                out.raw(transaction);
            }
        }
        Message::GetAddr => {
            out.u8(10);
        }
        Message::Addr { addresses } => {
            out.u8(11);
            if addresses.len() > MAX_ADDR_PER_MESSAGE {
                return Err(NetError::MessageLimitExceeded {
                    field: "addresses",
                    actual: addresses.len(),
                    max: MAX_ADDR_PER_MESSAGE,
                });
            }
            out.u8(addresses.len() as u8);
            for address in addresses {
                match address {
                    NetAddr::V4(bytes, port) => {
                        out.u8(4);
                        out.raw(bytes);
                        out.u16(*port);
                    }
                    NetAddr::V6(bytes, port) => {
                        out.u8(6);
                        out.raw(bytes);
                        out.u16(*port);
                    }
                }
            }
        }
        Message::Inv { items } => {
            out.u8(12);
            out.len_u16(items.len(), "inv_items", MAX_INV_ITEMS)?;
            for item in items {
                out.u8(item.kind as u8);
                out.raw(&item.hash);
            }
        }
        Message::GetData { items } => {
            out.u8(13);
            out.len_u16(items.len(), "getdata_items", MAX_INV_ITEMS)?;
            for item in items {
                out.u8(item.kind as u8);
                out.raw(&item.hash);
            }
        }
        Message::GetTx { txid } => {
            out.u8(14);
            out.raw(txid);
        }
        Message::Tx { txid, transaction } => {
            out.u8(15);
            out.raw(txid);
            if transaction.is_empty() || transaction.len() > MAX_TX_BYTES {
                return Err(NetError::MessageLimitExceeded {
                    field: "transaction",
                    actual: transaction.len(),
                    max: MAX_TX_BYTES,
                });
            }
            out.len_u32(transaction.len(), "transaction", MAX_TX_BYTES)?;
            out.raw(transaction);
        }
        Message::StemTx { txid, transaction } => {
            out.u8(17);
            out.raw(txid);
            if transaction.is_empty() || transaction.len() > MAX_TX_BYTES {
                return Err(NetError::MessageLimitExceeded {
                    field: "transaction",
                    actual: transaction.len(),
                    max: MAX_TX_BYTES,
                });
            }
            out.len_u32(transaction.len(), "transaction", MAX_TX_BYTES)?;
            out.raw(transaction);
        }
        Message::NotFound { kind, hash } => {
            out.u8(16);
            out.u8(*kind as u8);
            out.raw(hash);
        }
    }
    out.finish()
}

/// Encode one canonical message. The returned bytes are the plaintext frame
/// payload (not the encrypted wire frame). The length cap is enforced before
/// returning.
pub fn encode_message(message: &Message) -> Result<Vec<u8>, NetError> {
    encode_message_inner(message)
}

fn decode_inv_list(r: &mut Reader<'_>, field: &'static str) -> Result<Vec<InvItem>, NetError> {
    let count = r.u16()? as usize;
    if count > MAX_INV_ITEMS {
        return Err(NetError::MessageLimitExceeded {
            field,
            actual: count,
            max: MAX_INV_ITEMS,
        });
    }
    if r.remaining() < count.saturating_mul(65) {
        return Err(NetError::MalformedMessage(format!(
            "truncated {field} list"
        )));
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = InventoryKind::from_u8(r.u8()?)?;
        let hash = r.hash()?;
        items.push(InvItem { kind, hash });
    }
    Ok(items)
}

/// Decode exactly one message. Every declared length is checked against its
/// hard cap and the remaining input before a body allocation.
pub fn decode_message(bytes: &[u8]) -> Result<Message, NetError> {
    if bytes.is_empty() {
        return Err(NetError::MalformedMessage("empty message".into()));
    }
    if bytes.len() > MAX_P2P_FRAME_BYTES {
        return Err(NetError::FrameTooLarge {
            actual: bytes.len(),
            max: MAX_P2P_FRAME_BYTES,
        });
    }
    let tag = bytes[0];
    let mut r = Reader::new(&bytes[1..]);
    let message = match tag {
        1 => Message::Ping { nonce: r.u64()? },
        2 => Message::Pong { nonce: r.u64()? },
        3 => {
            let count = r.u16()? as usize;
            if count == 0 || count > MAX_LOCATOR_HASHES {
                return Err(NetError::MessageLimitExceeded {
                    field: "locator",
                    actual: count,
                    max: MAX_LOCATOR_HASHES,
                });
            }
            if r.remaining() < count.saturating_mul(64) + 64 + 2 {
                return Err(NetError::MalformedMessage("truncated getheaders".into()));
            }
            let mut locator = Vec::with_capacity(count);
            for _ in 0..count {
                locator.push(r.hash()?);
            }
            let stop_hash = r.hash()?;
            let max_headers = r.u16()?;
            if max_headers == 0 || max_headers as usize > MAX_HEADERS_PER_MESSAGE {
                return Err(NetError::MessageLimitExceeded {
                    field: "max_headers",
                    actual: max_headers as usize,
                    max: MAX_HEADERS_PER_MESSAGE,
                });
            }
            Message::GetHeaders(GetHeaders {
                locator,
                stop_hash,
                max_headers,
            })
        }
        4 => {
            let count = r.u16()? as usize;
            if count > MAX_HEADERS_PER_MESSAGE {
                return Err(NetError::MessageLimitExceeded {
                    field: "headers",
                    actual: count,
                    max: MAX_HEADERS_PER_MESSAGE,
                });
            }
            if r.remaining() < count.saturating_mul(316) {
                return Err(NetError::MalformedMessage("truncated headers list".into()));
            }
            let mut headers = Vec::with_capacity(count);
            for _ in 0..count {
                headers.push(r.header()?);
            }
            Message::Headers(HeaderList { headers })
        }
        5 => Message::GetBlock {
            block_id: r.hash()?,
        },
        6 => {
            let block = r.bytes_u32("block", MAX_BLOCK_BYTES)?;
            Message::Block { block }
        }
        7 => {
            let header = r.header()?;
            let coinbase = r.bytes_u16("compact_coinbase", MAX_COINBASE_BYTES)?;
            if coinbase.is_empty() {
                return Err(NetError::MalformedMessage(
                    "compact block coinbase is empty".into(),
                ));
            }
            let nonce = r.u64()?;
            let count = r.u16()? as usize;
            if count > MAX_SHORT_IDS {
                return Err(NetError::MessageLimitExceeded {
                    field: "short_ids",
                    actual: count,
                    max: MAX_SHORT_IDS,
                });
            }
            if r.remaining() < count.saturating_mul(8) {
                return Err(NetError::MalformedMessage("truncated short ids".into()));
            }
            let mut short_ids = Vec::with_capacity(count);
            for _ in 0..count {
                short_ids.push(r.u64()?);
            }
            Message::CompactBlock(CompactBlock {
                header,
                coinbase,
                nonce,
                short_ids,
            })
        }
        8 => {
            let block_id = r.hash()?;
            let count = r.u16()? as usize;
            if count > MAX_GETBLOCKTXN_INDICES {
                return Err(NetError::MessageLimitExceeded {
                    field: "indices",
                    actual: count,
                    max: MAX_GETBLOCKTXN_INDICES,
                });
            }
            if r.remaining() < count.saturating_mul(2) {
                return Err(NetError::MalformedMessage("truncated indices".into()));
            }
            let mut indices = Vec::with_capacity(count);
            let mut previous: Option<u16> = None;
            for _ in 0..count {
                let index = r.u16()?;
                if let Some(last) = previous {
                    if index <= last {
                        return Err(NetError::MalformedMessage(
                            "getblocktxn indices must be strictly increasing".into(),
                        ));
                    }
                }
                previous = Some(index);
                indices.push(index);
            }
            Message::GetBlockTxn { block_id, indices }
        }
        9 => {
            let block_id = r.hash()?;
            let count = r.u16()? as usize;
            if count > MAX_GETBLOCKTXN_INDICES {
                return Err(NetError::MessageLimitExceeded {
                    field: "transactions",
                    actual: count,
                    max: MAX_GETBLOCKTXN_INDICES,
                });
            }
            let mut transactions = Vec::with_capacity(count);
            for _ in 0..count {
                transactions.push(r.bytes_u32("transaction", MAX_TX_BYTES)?);
            }
            Message::BlockTxn {
                block_id,
                transactions,
            }
        }
        10 => Message::GetAddr,
        11 => {
            let count = r.u8()? as usize;
            if count > MAX_ADDR_PER_MESSAGE {
                return Err(NetError::MessageLimitExceeded {
                    field: "addresses",
                    actual: count,
                    max: MAX_ADDR_PER_MESSAGE,
                });
            }
            let mut addresses = Vec::with_capacity(count);
            for _ in 0..count {
                match r.u8()? {
                    4 => {
                        let mut ip = [0u8; 4];
                        ip.copy_from_slice(r.take(4)?);
                        let port = r.u16()?;
                        addresses.push(NetAddr::V4(ip, port));
                    }
                    6 => {
                        let mut ip = [0u8; 16];
                        ip.copy_from_slice(r.take(16)?);
                        let port = r.u16()?;
                        addresses.push(NetAddr::V6(ip, port));
                    }
                    family => {
                        return Err(NetError::MalformedMessage(format!(
                            "unknown address family {family}"
                        )))
                    }
                }
            }
            Message::Addr { addresses }
        }
        12 => Message::Inv {
            items: decode_inv_list(&mut r, "inv_items")?,
        },
        13 => Message::GetData {
            items: decode_inv_list(&mut r, "getdata_items")?,
        },
        14 => Message::GetTx { txid: r.hash()? },
        15 => {
            let txid = r.hash()?;
            let transaction = r.bytes_u32("transaction", MAX_TX_BYTES)?;
            if transaction.is_empty() {
                return Err(NetError::MalformedMessage("empty transaction".into()));
            }
            Message::Tx { txid, transaction }
        }
        16 => {
            let kind = NotFoundKind::from_u8(r.u8()?)?;
            let hash = r.hash()?;
            Message::NotFound { kind, hash }
        }
        17 => {
            let txid = r.hash()?;
            let transaction = r.bytes_u32("transaction", MAX_TX_BYTES)?;
            if transaction.is_empty() {
                return Err(NetError::MalformedMessage("empty transaction".into()));
            }
            Message::StemTx { txid, transaction }
        }
        other => return Err(NetError::UnknownMessage(other)),
    };
    r.finish()?;
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_roundtrips_and_bounds_are_enforced() {
        let mut locator = Vec::new();
        locator.push([1u8; 64]);
        let get_headers = Message::GetHeaders(GetHeaders {
            locator,
            stop_hash: [0u8; 64],
            max_headers: 2000,
        });
        let encoded = encode_message(&get_headers).unwrap();
        assert_eq!(decode_message(&encoded).unwrap(), get_headers);

        let too_many = Message::Headers(HeaderList {
            headers: vec![[0u8; 316]; MAX_HEADERS_PER_MESSAGE + 1],
        });
        assert!(matches!(
            encode_message(&too_many),
            Err(NetError::MessageLimitExceeded { field: "headers", .. })
        ));

        let mut oversized = vec![4u8];
        oversized.extend_from_slice(&(MAX_HEADERS_PER_MESSAGE as u16 + 1).to_le_bytes());
        assert!(matches!(
            decode_message(&oversized),
            Err(NetError::MessageLimitExceeded { field: "headers", .. })
        ));

        let mut trailing = encode_message(&Message::GetAddr).unwrap();
        trailing.push(0);
        assert!(matches!(
            decode_message(&trailing),
            Err(NetError::MalformedMessage(_))
        ));
    }

    #[test]
    fn blocktxn_indices_are_strictly_increasing_and_limited() {
        let good = Message::GetBlockTxn {
            block_id: [3u8; 64],
            indices: vec![1, 2, 5],
        };
        let encoded = encode_message(&good).unwrap();
        assert_eq!(decode_message(&encoded).unwrap(), good);

        let bad = Message::GetBlockTxn {
            block_id: [3u8; 64],
            indices: vec![2, 2],
        };
        assert!(matches!(
            encode_message(&bad),
            Err(NetError::MalformedMessage(_))
        ));
    }

    #[test]
    fn stemtx_is_distinct_from_fluff_tx_and_bounded() {
        let stem = Message::StemTx {
            txid: [7u8; 64],
            transaction: vec![0x42; 17],
        };
        let encoded = encode_message(&stem).unwrap();
        assert_eq!(decode_message(&encoded).unwrap(), stem);
        assert_eq!(encoded[0], 17);
        let tx = Message::Tx {
            txid: [7u8; 64],
            transaction: vec![0x42; 17],
        };
        assert_ne!(encode_message(&tx).unwrap()[0], 17);
        assert!(matches!(
            encode_message(&Message::StemTx {
                txid: [7u8; 64],
                transaction: Vec::new()
            }),
            Err(NetError::MessageLimitExceeded { .. })
        ));
    }
}
