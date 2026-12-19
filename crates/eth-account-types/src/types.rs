//! The address formulas of the registry's four account types.

use std::sync::LazyLock;

use crate::eth::{address, bytes, bytes_tail, create2, keccak256, word_address, word_u64};

/// The post-quantum scheme of an account type, with its SLIP-0028 scheme label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// leanSPHINCS STANDARD; the 36-byte public seed and root.
    LeanSphincs,
    /// ML-DSA-65 (FIPS 204); the 1952-byte public key.
    MlDsa65,
}

impl Scheme {
    pub fn label(self) -> &'static str {
        match self {
            Scheme::LeanSphincs => "erc-8499/lean-sphincs-v1",
            Scheme::MlDsa65 => "ML-DSA-65",
        }
    }
}

#[derive(Clone, Debug)]
pub enum Formula {
    /// Lean Account v1 bootloader: an ERC-1967 proxy from the UniversalAccountFactory.
    /// `salt = keccak256(abi.encode(initial, nonce))`, `initial` = [(ecdsa verifier, owner)]
    /// when `ecdsa_verifier` is set, then (pq verifier, lean key).
    Lean {
        factory: [u8; 20],
        pq_verifier: [u8; 20],
        ecdsa_verifier: Option<[u8; 20]>,
        proxy_hash: [u8; 32],
    },
    /// Direct ML-DSA-65 account: `K = keccak256(pk)`,
    /// `create2(factory, K, keccak256(creationCode || abi.encode(K)))`.
    MlDsa65Direct { factory: [u8; 20], creation_code: &'static [u8] },
    /// PACE proxy with one ML-DSA-65 admin: `create2(factory, K, keccak256(ERC1967Proxy ||
    /// abi.encode(implementation, initialize([(K, (authenticator, scope))]))))`.
    Pace {
        factory: [u8; 20],
        implementation: [u8; 20],
        authenticator: [u8; 20],
        scope: u16,
        creation_code: &'static [u8],
    },
}

#[derive(Clone, Debug)]
pub struct AccountType {
    /// The registry label: the SLIP-0028 script type under [`crate::Layout::PerType`].
    pub label: String,
    pub scheme: Scheme,
    pub formula: Formula,
}

impl AccountType {
    /// Whether the address also needs the BIP-44 secp256k1 owner.
    pub fn needs_owner(&self) -> bool {
        matches!(self.formula, Formula::Lean { ecdsa_verifier: Some(_), .. })
    }

    /// The predicted address at deployment nonce `nonce` (only the Lean types take one).
    pub fn address(&self, pq_key: &[u8], owner: Option<&[u8; 20]>, nonce: u64) -> [u8; 20] {
        match &self.formula {
            Formula::Lean { factory, proxy_hash, .. } => create2(factory, &self.salt(pq_key, owner, nonce), proxy_hash),
            Formula::MlDsa65Direct { factory, creation_code } => {
                let actor_id = keccak256(&[pq_key]);
                let init_hash = keccak256(&[creation_code, &actor_id]);
                create2(factory, &actor_id, &init_hash)
            }
            Formula::Pace { factory, implementation, authenticator, scope, creation_code } => {
                let actor_id = keccak256(&[pq_key]);
                let init_hash = keccak256(&[creation_code, &pace_args(implementation, &actor_id, authenticator, *scope)]);
                create2(factory, &actor_id, &init_hash)
            }
        }
    }

    /// The salt or actor ID, for checking against the published intermediate values.
    pub fn salt(&self, pq_key: &[u8], owner: Option<&[u8; 20]>, nonce: u64) -> [u8; 32] {
        match &self.formula {
            Formula::Lean { pq_verifier, ecdsa_verifier, .. } => {
                let ecdsa = ecdsa_verifier.as_ref().map(|verifier| (verifier, &owner.expect("hybrid type needs the owner")[..]));
                lean_salt(ecdsa, pq_verifier, pq_key, nonce)
            }
            Formula::MlDsa65Direct { .. } | Formula::Pace { .. } => keccak256(&[pq_key]),
        }
    }
}

/// `keccak256(abi.encode((address,bytes)[] initial, uint256 nonce))`.
fn lean_salt(ecdsa: Option<(&[u8; 20], &[u8])>, pq_verifier: &[u8; 20], pq_key: &[u8], nonce: u64) -> [u8; 32] {
    let mut signers: Vec<(&[u8; 20], &[u8])> = Vec::with_capacity(2);
    signers.extend(ecdsa);
    signers.push((pq_verifier, pq_key));

    // Each (address, bytes) tuple is dynamic: address, offset 0x40, then the bytes.
    let elements: Vec<Vec<u8>> = signers
        .iter()
        .map(|(verifier, key)| [&word_address(verifier)[..], &word_u64(0x40), &bytes_tail(key)].concat())
        .collect();

    let mut encoded = Vec::with_capacity(512);
    encoded.extend_from_slice(&word_u64(0x40));
    encoded.extend_from_slice(&word_u64(nonce));
    encoded.extend_from_slice(&word_u64(elements.len() as u64));
    let mut offset = 32 * elements.len();
    for element in &elements {
        encoded.extend_from_slice(&word_u64(offset as u64));
        offset += element.len();
    }
    for element in &elements {
        encoded.extend_from_slice(element);
    }

    keccak256(&[&encoded])
}

/// `abi.encode(address implementation, bytes initializer)` with
/// `initializer = initialize([(actorId, (authenticator, scope))])`.
fn pace_args(implementation: &[u8; 20], actor_id: &[u8; 32], authenticator: &[u8; 20], scope: u16) -> Vec<u8> {
    let selector = &keccak256(&[b"initialize((bytes32,(address,uint16))[])"])[..4];

    // The element tuple is static, so the array is offset, length, then the words inline.
    let initializer = [
        selector,
        &word_u64(0x20),
        &word_u64(1),
        actor_id,
        &word_address(authenticator),
        &word_u64(scope as u64),
    ]
    .concat();

    [&word_address(implementation)[..], &word_u64(0x40), &bytes_tail(&initializer)].concat()
}

static MLDSA65_CREATION: LazyLock<Vec<u8>> =
    LazyLock::new(|| bytes(include_str!("../registry/mldsa65-v1/creation.hex")));
static PACE_CREATION: LazyLock<Vec<u8>> =
    LazyLock::new(|| bytes(include_str!("../registry/pace-mldsa65-v1/creation.hex")));

const LEAN_FACTORY: &str = "0x63a7df216925153a05D7dEE46b20fcA58D02cBc3";
const LEAN_PQ_VERIFIER: &str = "0x7866f1D939bCb0FD32e61762aE7f99090E32B5E0";
const LEAN_ECDSA_VERIFIER: &str = "0x0DdB9b0137405910e5f69682EC0b275e73acbafc";
const LEAN_PROXY_HASH: &str = "0xcfe07877754a8fc77055037503ba2819cf1aabf4d413e16d90a7821edb5b0cd0";

/// The four account types of the registry, with its constants (local deployments).
pub fn registry() -> Vec<AccountType> {
    let proxy_hash: [u8; 32] = bytes(LEAN_PROXY_HASH).try_into().unwrap();

    vec![
        AccountType {
            label: "lean-v1-pq".into(),
            scheme: Scheme::LeanSphincs,
            formula: Formula::Lean {
                factory: address(LEAN_FACTORY),
                pq_verifier: address(LEAN_PQ_VERIFIER),
                ecdsa_verifier: None,
                proxy_hash,
            },
        },
        AccountType {
            label: "lean-v1-hybrid".into(),
            scheme: Scheme::LeanSphincs,
            formula: Formula::Lean {
                factory: address(LEAN_FACTORY),
                pq_verifier: address(LEAN_PQ_VERIFIER),
                ecdsa_verifier: Some(address(LEAN_ECDSA_VERIFIER)),
                proxy_hash,
            },
        },
        AccountType {
            label: "mldsa65-v1".into(),
            scheme: Scheme::MlDsa65,
            formula: Formula::MlDsa65Direct {
                factory: address("0xF2E246BB76DF876Cef8b38ae84130F4F55De395b"),
                creation_code: &MLDSA65_CREATION,
            },
        },
        AccountType {
            label: "pace-mldsa65-v1".into(),
            scheme: Scheme::MlDsa65,
            formula: Formula::Pace {
                factory: address("0xB9816fC57977D5A786E654c7CF76767be63b966e"),
                implementation: address("0x51a240271AB8AB9f9a21C82d9a85396b704E164d"),
                authenticator: address("0xDe09E74d4888Bc4e65F589e8c13Bce9F71DdF4c7"),
                scope: 0,
                creation_code: &PACE_CREATION,
            },
        },
    ]
}

/// A made-up leanSPHINCS account type for the scaling benchmark: `lean-v1-pq` with its own
/// label and a different factory address. Not a real deployment.
pub fn synthetic_lean_type(n: u32) -> AccountType {
    let mut factory = address(LEAN_FACTORY);
    factory[16..].copy_from_slice(&n.to_be_bytes());

    AccountType {
        label: format!("synthetic-lean-{n}"),
        scheme: Scheme::LeanSphincs,
        formula: Formula::Lean {
            factory,
            pq_verifier: address(LEAN_PQ_VERIFIER),
            ecdsa_verifier: None,
            proxy_hash: bytes(LEAN_PROXY_HASH).try_into().unwrap(),
        },
    }
}
