//! Key generation of leanSPHINCS, the hash-based signature scheme of
//! [ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs).
//!
//! A line-by-line port of `keygen` in `evm/sphincs.py` at revision
//! `79f5ff35279a9925965e460dd00649b293465926`, the revision the ERC-8499 Lean Account
//! fixtures pin. Parameter set `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`. Only key
//! generation is ported: signing and verification are out of scope here.
//!
//! Key generation builds the kept part of the top tree: `2^b` WOTS+C public keys (each 36
//! chains of 15 Keccak-256 calls) and the Merkle tree over them. With the STANDARD profile
//! (`b = 10`) that is about 560 000 Keccak-f[1600] permutations; with AUTOMATED (`b = 18`)
//! it is 256 times more. The tree is built with a stack (treehash), so memory stays at a
//! few hundred bytes whatever `b` is.
//!
//! `no_std`, no allocation.

#![no_std]

/// Bytes of a hash value.
pub const N: usize = 18;
/// Height of the top tree.
pub const TOP_HEIGHT: u32 = 18;
/// WOTS+C: chains per one-time key.
pub const V: usize = 36;
/// WOTS+C: positions per chain.
pub const W: u32 = 16;
/// Bytes of a public key: public seed `P` then root.
pub const PUBLIC_KEY_BYTES: usize = 2 * N;

pub const CONTEXT: &[u8] = b"leanSPHINCS:n18:h5.5.18:k16a10w16v36T340";
const TAG: &[u8; 11] = b"leanSPHINCS";

// Address types (FIPS 205's 0 to 6, then leanSPHINCS's own).
const CHAIN: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const WOTS_PRF: u8 = 5;
const SURROGATE: u8 = 8;
const KEYS: u8 = 9;

/// The pruning profile: the signer keeps the first `2^b` leaves of the top tree. It changes
/// the public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// `b = 10`, the profile the Lean Account fixtures use.
    Standard,
    /// `b = 18`, the whole top tree.
    Automated,
}

impl Profile {
    pub fn kept_height(self) -> u32 {
        match self {
            Profile::Standard => 10,
            Profile::Automated => 18,
        }
    }
}

/// `keygen(S, b)`: the 36-byte public key (`P || root`) of the 32-byte seed `S`.
pub fn keygen(seed: &[u8; 32], profile: Profile) -> [u8; PUBLIC_KEY_BYTES] {
    let b = profile.kept_height();

    // P and the PRF key: one SHAKE256 call with the profile in P's place, so each profile
    // gets its own key. The PRF key is only used by the signer.
    let mut prefix = [0u8; N];
    prefix[..TAG.len()].copy_from_slice(TAG);
    prefix[N - 1] = b as u8;
    let mut o = [0u8; N + 32];
    shake256(&[&prefix, &adrs(0, 0, KEYS, 0, 0, 0), seed], &mut o);
    let mut p = [0u8; N];
    p.copy_from_slice(&o[..N]);

    // The kept part of the top tree (layer 2, tree 0), with a treehash stack.
    let mut stack = [([0u8; N], 0u32); TOP_HEIGHT as usize + 1];
    let mut depth = 0;
    for leaf in 0..(1u32 << b) {
        let mut node = wots_pk(&p, seed, 2, 0, leaf);
        let mut height = 0;
        while depth > 0 && stack[depth - 1].1 == height {
            depth -= 1;
            height += 1;
            node = tree_node(&p, 2, 0, height, leaf >> height, &stack[depth].0, &node);
        }
        stack[depth] = (node, height);
        depth += 1;
    }
    debug_assert_eq!(depth, 1);
    let mut root = stack[0].0;

    // The surrogates of the top tree from height b up: blocks of one SHAKE256 call.
    if b < TOP_HEIGHT {
        let count = (TOP_HEIGHT - b) as usize;
        let mut surrogates = [0u8; N * TOP_HEIGHT as usize];
        shake256(&[&p, &adrs(2, 0, SURROGATE, 0, 0, 0), seed], &mut surrogates[..count * N]);

        for (z, surrogate) in surrogates[..count * N].chunks_exact(N).enumerate() {
            let height = b + 1 + z as u32;
            root = tree_node(&p, 2, 0, height, 0, &root, surrogate.try_into().unwrap());
        }
    }

    let mut public_key = [0u8; PUBLIC_KEY_BYTES];
    public_key[..N].copy_from_slice(&p);
    public_key[N..].copy_from_slice(&root);
    public_key
}

/// The WOTS+C public key at (layer, tree, leaf).
fn wots_pk(p: &[u8; N], seed: &[u8; 32], layer: u8, tree: u64, leaf: u32) -> [u8; N] {
    let mut secrets = [0u8; V * N];
    shake256(&[p, &adrs(layer, tree, WOTS_PRF, leaf, 0, 0), seed], &mut secrets);

    // Each chain end is W - 1 hashes from its secret.
    let mut ends = [0u8; V * N];
    for i in 0..V {
        let mut value: [u8; N] = secrets[i * N..(i + 1) * N].try_into().unwrap();
        for j in 0..W - 1 {
            value = th(p, &adrs(layer, tree, CHAIN, leaf, i as u32, j), &[&value]);
        }
        ends[i * N..(i + 1) * N].copy_from_slice(&value);
    }

    th(p, &adrs(layer, tree, WOTS_PK, leaf, 0, 0), &[&ends])
}

fn tree_node(p: &[u8; N], layer: u8, tree: u64, height: u32, index: u32, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    th(p, &adrs(layer, tree, TREE, 0, height, index), &[left, right])
}

/// The 22-byte compressed address of FIPS 205 (ADRSc): layer (1), tree (8), type (1), key
/// pair, word 2 and word 3 (4 each), big-endian.
fn adrs(layer: u8, tree: u64, typ: u8, keypair: u32, word2: u32, word3: u32) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[0] = layer;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = typ;
    a[10..14].copy_from_slice(&keypair.to_be_bytes());
    a[14..18].copy_from_slice(&word2.to_be_bytes());
    a[18..22].copy_from_slice(&word3.to_be_bytes());
    a
}

/// `th(P, ADRS, x) = Keccak-256(P || ADRS || x)[..N]`.
fn th(p: &[u8; N], address: &[u8; 22], x: &[&[u8]]) -> [u8; N] {
    let mut sponge = Sponge::new();
    sponge.absorb(p);
    sponge.absorb(address);
    for part in x {
        sponge.absorb(part);
    }

    let mut digest = [0u8; 32];
    sponge.squeeze(0x01, &mut digest);
    digest[..N].try_into().unwrap()
}

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut sponge = Sponge::new();
    for part in parts {
        sponge.absorb(part);
    }
    sponge.squeeze(0x1F, out);
}

/// Keccak-256 (suffix 0x01) and SHAKE256 (suffix 0x1F) share this sponge: rate 136 bytes.
pub struct Sponge {
    state: [u64; 25],
    block: [u8; RATE],
    len: usize,
}

const RATE: usize = 136;

impl Sponge {
    pub fn new() -> Sponge {
        Sponge { state: [0; 25], block: [0; RATE], len: 0 }
    }

    pub fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (RATE - self.len).min(data.len());
            self.block[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len == RATE {
                self.absorb_block();
            }
        }
    }

    fn absorb_block(&mut self) {
        for (lane, bytes) in self.state.iter_mut().zip(self.block.chunks_exact(8)) {
            *lane ^= u64::from_le_bytes(bytes.try_into().unwrap());
        }
        keccak::f1600(&mut self.state);
        self.len = 0;
    }

    /// Pads with `suffix`, then writes `out.len()` bytes of output.
    pub fn squeeze(mut self, suffix: u8, out: &mut [u8]) {
        self.block[self.len..].fill(0);
        self.block[self.len] ^= suffix;
        self.block[RATE - 1] ^= 0x80;
        self.absorb_block();

        let mut written = 0;
        loop {
            for lane in &self.state[..RATE / 8] {
                for byte in lane.to_le_bytes() {
                    if written == out.len() {
                        return;
                    }
                    out[written] = byte;
                    written += 1;
                }
            }
            keccak::f1600(&mut self.state);
        }
    }
}

impl Default for Sponge {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `keygen(bytes(32), STANDARD)` of evm/sphincs.py at the pinned revision.
    #[test]
    fn keygen_matches_the_python_reference() {
        let public_key = keygen(&[0u8; 32], Profile::Standard);
        assert_eq!(
            hex::encode(public_key),
            "bfa620a555fbb192a36d609f2004d659b720b63e4d20df2634c6115701c4ffffa4897b29"
        );
    }

    #[test]
    fn sponges_match_known_digests() {
        let mut out = [0u8; 32];
        Sponge::new().squeeze(0x01, &mut out);
        assert_eq!(hex::encode(out), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");

        let mut out = [0u8; 4];
        Sponge::new().squeeze(0x1F, &mut out);
        assert_eq!(hex::encode(out), "46b9dd2b");

        // Longer than one block in and out.
        let mut long = [0u8; 300];
        let mut sponge = Sponge::new();
        sponge.absorb(&[0x61; 200]);
        sponge.squeeze(0x1F, &mut long);
        let mut split = [0u8; 300];
        let mut sponge = Sponge::new();
        sponge.absorb(&[0x61; 7]);
        sponge.absorb(&[0x61; 193]);
        sponge.squeeze(0x1F, &mut split);
        assert_eq!(long, split);
        assert_eq!(&hex::encode(long)[..32], "e49647491c9d12d125a2f75826c96f63");
    }
}
