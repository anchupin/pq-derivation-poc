//! SLIP-0021 symmetric key derivation and the SLIP-0028 path layout.
//!
//! SLIP-0021: the master node is `HMAC-SHA512(key = "Symmetric key seed", msg = S)`, a child
//! is `HMAC-SHA512(key = N[0..32], msg = 0x00 || label)`, and `Key(N) = N[32..64]`. SLIP-0028
//! uses the BIP-39 seed directly as `S`.
//!
//! `no_std` and allocation-free, so the same code can run in a phone app or on a hardware wallet.

#![no_std]

use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha512 = Hmac<Sha512>;

/// SLIP-0028 caps every label below "SLIP-0028" at 110 bytes, so `0x00 || label` and the
/// SHA-512 padding fit one block.
pub const MAX_LABEL_BYTES: usize = 110;

/// A SLIP-0021 node: 32 bytes of chain key, then 32 bytes of `Key(N)`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Node([u8; 64]);

impl Node {
    /// The master node of the master secret `seed` (for SLIP-0028: the 64-byte BIP-39 seed).
    pub fn master(seed: &[u8]) -> Node {
        let mut mac = HmacSha512::new_from_slice(b"Symmetric key seed").expect("HMAC takes any key length");
        mac.update(seed);
        Node(mac.finalize().into_bytes().into())
    }

    /// A node received from elsewhere, for example a level-1 node a hardware wallet returns.
    pub fn from_bytes(bytes: [u8; 64]) -> Node {
        Node(bytes)
    }

    pub fn child(&self, label: &[u8]) -> Node {
        let mut mac = HmacSha512::new_from_slice(&self.0[..32]).expect("HMAC takes any key length");
        mac.update(&[0]);
        mac.update(label);
        Node(mac.finalize().into_bytes().into())
    }

    pub fn derive(&self, labels: &[&[u8]]) -> Node {
        let mut node = self.clone();
        for label in labels {
            node = node.child(label);
        }
        node
    }

    /// `Key(N)`, the right half of the node.
    pub fn key(&self) -> [u8; 32] {
        let mut key = [0u8; 32];
        key.copy_from_slice(&self.0[32..]);
        key
    }

    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// An integer label of SLIP-0027/0028: ASCII decimal in the fewest digits.
pub struct IntLabel {
    buf: [u8; 10],
    start: usize,
}

impl IntLabel {
    pub fn new(mut value: u32) -> IntLabel {
        let mut buf = [0u8; 10];
        let mut start = buf.len();

        loop {
            start -= 1;
            buf[start] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }

        IntLabel { buf, start }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[self.start..]
    }
}

/// The SLIP-0028 path of an account-based coin:
/// `m / "SLIP-0028" / coin / account / script type / scheme / key index / input label`.
#[derive(Clone, Copy, Debug)]
pub struct Slip28Path<'a> {
    pub coin: u32,
    pub account: u32,
    pub script_type: &'a str,
    pub scheme: &'a str,
    pub key_index: u32,
    pub input: &'a str,
}

impl<'a> Slip28Path<'a> {
    pub const ROOT_LABEL: &'static [u8] = b"SLIP-0028";

    /// `Key(N)` at this path, starting from the master secret.
    pub fn key(&self, seed: &[u8]) -> [u8; 32] {
        self.key_from_root(&Node::master(seed).child(Self::ROOT_LABEL))
    }

    /// `Key(N)` at this path, starting from the node `m / "SLIP-0028"`. This is what a device
    /// that only exposes level-1 SLIP-0021 nodes to an app gives the app.
    pub fn key_from_root(&self, root: &Node) -> [u8; 32] {
        let coin = IntLabel::new(self.coin);
        let account = IntLabel::new(self.account);
        let key_index = IntLabel::new(self.key_index);
        let labels: [&[u8]; 6] = [
            coin.as_bytes(),
            account.as_bytes(),
            self.script_type.as_bytes(),
            self.scheme.as_bytes(),
            key_index.as_bytes(),
            self.input.as_bytes(),
        ];

        for label in labels {
            assert!(label.len() <= MAX_LABEL_BYTES, "SLIP-0028 label longer than 110 bytes");
        }

        root.derive(&labels).key()
    }
}

/// The SLIP-0028 path of a key pair on a UTXO-based coin, without its input labels:
/// `m / "SLIP-0028" / coin / account / script type / scheme / change / address index`.
#[derive(Clone, Copy, Debug)]
pub struct Slip28UtxoPath<'a> {
    pub coin: u32,
    pub account: u32,
    pub script_type: &'a str,
    pub scheme: &'a str,
    pub change: u32,
    pub address_index: u32,
}

impl<'a> Slip28UtxoPath<'a> {
    /// The node of the key pair, starting from the node `m / "SLIP-0028"`. Its children are
    /// the nodes of the input labels; see [`input_value`].
    pub fn key_pair_node(&self, root: &Node) -> Node {
        let coin = IntLabel::new(self.coin);
        let account = IntLabel::new(self.account);
        let change = IntLabel::new(self.change);
        let address_index = IntLabel::new(self.address_index);
        let labels: [&[u8]; 6] = [
            coin.as_bytes(),
            account.as_bytes(),
            self.script_type.as_bytes(),
            self.scheme.as_bytes(),
            change.as_bytes(),
            address_index.as_bytes(),
        ];

        for label in labels {
            assert!(label.len() <= MAX_LABEL_BYTES, "SLIP-0028 label longer than 110 bytes");
        }

        root.derive(&labels)
    }
}

/// The SLIP-0027 input value with the input label `label` of the key pair at `key_pair`,
/// written to `out`, whose length is the length of the value in the registry.
///
/// Up to 32 bytes it is `Key(N)[0:length]` with `N = key_pair / label`. A longer value is
/// `Key(N / "0") || Key(N / "1") || ...`, truncated to its length: the block extension of the
/// proposed SLIP-0027 change, needed by the 40-byte `K` of Bonsai.
pub fn input_value(key_pair: &Node, label: &[u8], out: &mut [u8]) {
    let node = key_pair.child(label);

    if out.len() <= 32 {
        out.copy_from_slice(&node.key()[..out.len()]);
        return;
    }

    for (block, chunk) in out.chunks_mut(32).enumerate() {
        let mut key = node.child(IntLabel::new(block as u32).as_bytes()).key();
        chunk.copy_from_slice(&key[..chunk.len()]);
        key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // SLIP-0021, "Example": the seed of "all all all all all all all all all all all all".
    const SEED: &str = "c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8";

    #[test]
    fn slip21_vectors() {
        let seed = hex::decode(SEED).unwrap();
        let master = Node::master(&seed);

        let check = |labels: &[&[u8]], expected: &str| {
            assert_eq!(hex::encode(master.derive(labels).key()), expected);
        };
        check(&[], "dbf12b44133eaab506a740f6565cc117228cbf1dd70635cfa8ddfdc9af734756");
        check(&[b"SLIP-0021"], "1d065e3ac1bbe5c7fad32cf2305f7d709dc070d672044a19e610c77cdf33de0d");
        check(
            &[b"SLIP-0021", b"Master encryption key"],
            "ea163130e35bbafdf5ddee97a17b39cef2be4b4f390180d65b54cf05c6a82fde",
        );
        check(
            &[b"SLIP-0021", b"Authentication key"],
            "47194e938ab24cc82bfa25f6486ed54bebe79c40ae2a5a32ea6db294d81861a6",
        );
    }

    #[test]
    fn integer_labels() {
        assert_eq!(IntLabel::new(0).as_bytes(), b"0");
        assert_eq!(IntLabel::new(60).as_bytes(), b"60");
        assert_eq!(IntLabel::new(u32::MAX).as_bytes(), b"4294967295");
    }

    #[test]
    fn path_from_root_matches_path_from_seed() {
        let seed = hex::decode(SEED).unwrap();
        let path = Slip28Path {
            coin: 60,
            account: 3,
            script_type: "default",
            scheme: "ML-DSA-65",
            key_index: 0,
            input: "seed",
        };

        let root = Node::master(&seed).child(Slip28Path::ROOT_LABEL);
        assert_eq!(path.key(&seed), path.key_from_root(&root));
    }
}
