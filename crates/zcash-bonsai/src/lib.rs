//! Bonsai (ZPQ-B2SB-160) keys of Zcash transparent post-quantum outputs, derived under
//! SLIP-0028 with the proposed SLIP-0027 registry entry.
//!
//! Path of the inputs of one key pair (UTXO form of SLIP-0028, Zcash coin type 133):
//!
//! ```text
//! K  m / "SLIP-0028" / "133" / account / script type / scheme / change / index / "K" / "0"   (bytes 0..32)
//!    m / "SLIP-0028" / "133" / account / script type / scheme / change / index / "K" / "1"   (bytes 32..40)
//! S  m / "SLIP-0028" / "133" / account / script type / scheme / change / index / "S"         (20 bytes)
//! ```
//!
//! | Mode | Script type | Scheme label |
//! | --- | --- | --- |
//! | regular | `zip273-bonsai` | `ZPQ-B2SB-160-regular` |
//! | high-volume | `zip273-bonsai-hv` | `ZPQ-B2SB-160-high-volume` |
//!
//! The script type labels are provisional: ZIP 273 names no script types. The key and address
//! follow ZIP 274 (keygen from `K`, `S` and the mode) and ZIP 273 (the 33-byte receiver).
//! Zcash's own draft, ZIP 333, derives `K` and `S` with ZIP 32 instead, so these keys differ
//! from the ones a ZIP 333 wallet derives from the same seed.

use blake2b_simd::Params;
use slip21::{Node, Slip28UtxoPath, input_value};
use zeroize::Zeroize;
pub use zpq_blake2_160::{KeyMode, PUBLIC_KEY_BYTES, SigningKey};

/// SLIP-0044 coin type of Zcash.
pub const ZCASH: u32 = 133;

/// ZIP 273 scheme byte of Bonsai.
pub const SCHEME_BONSAI: u8 = 1;

/// Discovery stops after this many unused addresses in a row, per change (as in BIP 44).
pub const GAP_LIMIT: u32 = 20;

/// The key mode of ZIP 274, fixed by the script type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Builds 512 leaves of the top tree. Signing budget 2^21.
    Regular,
    /// Builds all 65,536 leaves of the top tree. Signing budget 2^28.
    HighVolume,
}

impl Mode {
    pub const ALL: [Mode; 2] = [Mode::Regular, Mode::HighVolume];

    pub fn script_type(self) -> &'static str {
        match self {
            Mode::Regular => "zip273-bonsai",
            Mode::HighVolume => "zip273-bonsai-hv",
        }
    }

    /// The SLIP-0027 scheme label proposed for the registry.
    pub fn scheme(self) -> &'static str {
        match self {
            Mode::Regular => "ZPQ-B2SB-160-regular",
            Mode::HighVolume => "ZPQ-B2SB-160-high-volume",
        }
    }

    pub fn key_mode(self) -> KeyMode {
        match self {
            Mode::Regular => KeyMode::Regular,
            Mode::HighVolume => KeyMode::Custody,
        }
    }
}

/// The two SLIP-0027 input values of a Bonsai key pair: the 40-byte secret `K` and the
/// 20-byte public seed `S` (ZIP 274, "Key generation"). `K` is wiped on drop.
pub struct Inputs {
    pub k: [u8; 40],
    pub s: [u8; 20],
}

impl Drop for Inputs {
    fn drop(&mut self) {
        self.k.zeroize();
    }
}

/// The SLIP-0028 path of the key pair, without its input labels.
pub fn path(account: u32, mode: Mode, change: u32, index: u32) -> Slip28UtxoPath<'static> {
    Slip28UtxoPath {
        coin: ZCASH,
        account,
        script_type: mode.script_type(),
        scheme: mode.scheme(),
        change,
        address_index: index,
    }
}

/// `K` and `S` of the key pair, from the node `m / "SLIP-0028"`.
pub fn inputs(root: &Node, account: u32, mode: Mode, change: u32, index: u32) -> Inputs {
    let key_pair = path(account, mode, change, index).key_pair_node(root);
    let mut inputs = Inputs { k: [0; 40], s: [0; 20] };

    input_value(&key_pair, b"K", &mut inputs.k);
    input_value(&key_pair, b"S", &mut inputs.s);
    inputs
}

/// Bonsai key generation (ZIP 274) from the input values. Wipes nothing it does not own:
/// the copy of `K` passed to the reference implementation is wiped by it.
pub fn keygen(inputs: &Inputs, mode: Mode) -> SigningKey {
    let mut k = inputs.k;
    SigningKey::from_seed(mode.key_mode(), &mut k, inputs.s)
}

/// The ZIP 273 receiver of a single-key output: scheme byte, then the commitment
/// `BLAKE2b-256("ZcashIP273Script", 0x28 || pk || 0xba)`.
pub fn receiver(public_key: &[u8; PUBLIC_KEY_BYTES]) -> [u8; 33] {
    let mut body = [0u8; 2 + PUBLIC_KEY_BYTES];
    body[0] = 0x28;
    body[1..1 + PUBLIC_KEY_BYTES].copy_from_slice(public_key);
    body[1 + PUBLIC_KEY_BYTES] = 0xba;

    let commitment = Params::new().hash_length(32).personal(b"ZcashIP273Script").hash(&body);

    let mut receiver = [0u8; 33];
    receiver[0] = SCHEME_BONSAI;
    receiver[1..].copy_from_slice(commitment.as_bytes());
    receiver
}

/// The public key and receiver of one address.
pub fn address(root: &Node, account: u32, mode: Mode, change: u32, index: u32) -> ([u8; PUBLIC_KEY_BYTES], [u8; 33]) {
    let inputs = inputs(root, account, mode, change, index);
    let public_key = keygen(&inputs, mode).public_key();
    (public_key, receiver(&public_key))
}

#[derive(Debug, Default)]
pub struct Restored {
    /// (change, index, receiver) of every used address found.
    pub used: Vec<(u32, u32, [u8; 33])>,
    pub keygens: usize,
}

/// Discovers the used addresses of one script type in an account, as SLIP-0028 describes it
/// for Bitcoin: change 0 and change 1, each in order of the index, until `GAP_LIMIT` unused
/// addresses in a row. `is_used` stands for the chain lookup.
pub fn restore(root: &Node, account: u32, mode: Mode, mut is_used: impl FnMut(u32, u32, &[u8; 33]) -> bool) -> Restored {
    let mut restored = Restored::default();

    for change in [0, 1] {
        let mut unused = 0;
        let mut index = 0;

        while unused < GAP_LIMIT {
            let (_, receiver) = address(root, account, mode, change, index);
            restored.keygens += 1;

            if is_used(change, index, &receiver) {
                restored.used.push((change, index, receiver));
                unused = 0;
            } else {
                unused += 1;
            }

            index += 1;
        }
    }

    restored
}
