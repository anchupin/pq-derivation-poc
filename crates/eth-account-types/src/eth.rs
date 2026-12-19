//! Ethereum primitives: Keccak-256, CREATE2, EIP-55, the BIP-39 seed and the BIP-44 owner.

use bip32::{DerivationPath, XPrv};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use tiny_keccak::{Hasher, Keccak};

pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut keccak = Keccak::v256();
    for part in parts {
        keccak.update(part);
    }

    let mut out = [0u8; 32];
    keccak.finalize(&mut out);
    out
}

/// EIP-1014: the last 20 bytes of `keccak256(0xff || factory || salt || initHash)`.
pub fn create2(factory: &[u8; 20], salt: &[u8; 32], init_hash: &[u8; 32]) -> [u8; 20] {
    let hash = keccak256(&[&[0xff], factory, salt, init_hash]);
    hash[12..].try_into().unwrap()
}

/// EIP-55 mixed-case checksum encoding.
pub fn eip55(address: &[u8; 20]) -> String {
    let lower = hex::encode(address);
    let hash = keccak256(&[lower.as_bytes()]);

    let checksummed: String = lower
        .chars()
        .enumerate()
        .map(|(i, c)| {
            let nibble = (hash[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
            if c.is_ascii_alphabetic() && nibble >= 8 { c.to_ascii_uppercase() } else { c }
        })
        .collect();
    format!("0x{checksummed}")
}

/// BIP-39: PBKDF2-HMAC-SHA512 of the phrase, 2048 iterations, salt "mnemonic" || passphrase.
/// The phrase is taken as given (no word list or checksum check).
pub fn bip39_seed(phrase: &str, passphrase: &str) -> [u8; 64] {
    let salt = format!("mnemonic{passphrase}");
    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(phrase.as_bytes(), salt.as_bytes(), 2048, &mut seed);
    seed
}

/// The Ethereum address of the secp256k1 key at BIP-32 `m/44'/60'/account'/0/0`, the `owner`
/// of the hybrid Lean Account.
pub fn owner_address(seed: &[u8; 64], account: u32) -> [u8; 20] {
    let path: DerivationPath = format!("m/44'/60'/{account}'/0/0").parse().expect("valid BIP-32 path");
    let key = XPrv::derive_from_path(seed, &path).expect("BIP-32 derivation");

    let point = key.public_key().public_key().to_encoded_point(false);
    let hash = keccak256(&[&point.as_bytes()[1..]]);
    hash[12..].try_into().unwrap()
}

/// 20 bytes from a `0x` hex string; panics on malformed constants.
pub(crate) fn address(hex_value: &str) -> [u8; 20] {
    bytes(hex_value).try_into().expect("20-byte address")
}

pub(crate) fn bytes(hex_value: &str) -> Vec<u8> {
    hex::decode(hex_value.trim().trim_start_matches("0x")).expect("valid hex")
}

// ABI words.

pub(crate) fn word_address(address: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address);
    word
}

pub(crate) fn word_u64(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

/// `len || data` padded with zeros to a multiple of 32: the tail of a dynamic `bytes`.
pub(crate) fn bytes_tail(data: &[u8]) -> Vec<u8> {
    let mut tail = word_u64(data.len() as u64).to_vec();
    tail.extend_from_slice(data);
    tail.resize(32 + data.len().div_ceil(32) * 32, 0);
    tail
}
