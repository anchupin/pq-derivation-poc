//! Restore: from the seed and an account index to one predicted address per account type.

use pq_crypto::lean_sphincs::{self, Profile};
use slip21::{Node, Slip28Path};

use crate::eth::owner_address;
use crate::types::{AccountType, Scheme};

const ETHEREUM: u32 = 60;

/// Which label sits at the script type level of the SLIP-0028 path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// `m / "SLIP-0028" / "60" / account / "default" / scheme / "0" / "seed"`
    Default,
    /// `m / "SLIP-0028" / "60" / account / <account type label> / scheme / "0" / "seed"`
    PerType,
}

impl Layout {
    pub fn script_type(self, account_type: &AccountType) -> &str {
        match self {
            Layout::Default => "default",
            Layout::PerType => &account_type.label,
        }
    }
}

/// What a restore session derives once from the phrase: the BIP-39 seed (for BIP-32) and
/// the SLIP-21 node `m / "SLIP-0028"`.
pub struct Root {
    seed: [u8; 64],
    slip28: Node,
}

impl Root {
    pub fn new(seed: &[u8; 64]) -> Root {
        Root { seed: *seed, slip28: Node::master(seed).child(Slip28Path::ROOT_LABEL) }
    }
}

#[derive(Debug, Default)]
pub struct Restored {
    /// (account type label, predicted address at deployment nonce 0)
    pub addresses: Vec<(String, [u8; 20])>,
    pub lean_keygens: usize,
    pub mldsa_keygens: usize,
    pub ecdsa_keygens: usize,
}

/// The addresses of every account type at `account`, deployment nonce 0. A key is generated
/// once per distinct (script type label, scheme) pair, so under [`Layout::Default`] the types
/// of one scheme share it.
pub fn restore(root: &Root, account: u32, types: &[AccountType], layout: Layout) -> Restored {
    let mut restored = Restored::default();
    let mut keys: Vec<(&str, Scheme, Vec<u8>)> = Vec::new();
    let mut owner = None;

    for account_type in types {
        let script_type = layout.script_type(account_type);
        let scheme = account_type.scheme;

        let cached = keys.iter().position(|(label, s, _)| *label == script_type && *s == scheme);
        let index = match cached {
            Some(index) => index,
            None => {
                let public_key = generate(root, account, script_type, scheme, &mut restored);
                keys.push((script_type, scheme, public_key));
                keys.len() - 1
            }
        };

        if account_type.needs_owner() && owner.is_none() {
            owner = Some(owner_address(&root.seed, account));
            restored.ecdsa_keygens += 1;
        }

        let address = account_type.address(&keys[index].2, owner.as_ref(), 0);
        restored.addresses.push((account_type.label.clone(), address));
    }

    restored
}

fn generate(root: &Root, account: u32, script_type: &str, scheme: Scheme, restored: &mut Restored) -> Vec<u8> {
    let path = Slip28Path {
        coin: ETHEREUM,
        account,
        script_type,
        scheme: scheme.label(),
        key_index: 0,
        input: "seed",
    };
    let seed = path.key_from_root(&root.slip28);

    match scheme {
        Scheme::LeanSphincs => {
            restored.lean_keygens += 1;
            lean_sphincs::keygen(&seed, Profile::Standard).to_vec()
        }
        Scheme::MlDsa65 => {
            restored.mldsa_keygens += 1;
            pq_crypto::public_key(pq_crypto::Algorithm::MlDsa65, &seed).expect("32-byte seed")
        }
    }
}
