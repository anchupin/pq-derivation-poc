//! Reproduces the published vectors of the registry (per-type labels) from the test phrase:
//! the derived public inputs, the salt or actor ID, and the predicted address.

use eth_account_types::{Layout, Root, Scheme, bip39_seed, eip55, keccak256, owner_address, registry, restore};
use pq_crypto::lean_sphincs::{self, Profile};
use serde_json::Value;
use slip21::Slip28Path;

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

fn vectors(label: &str) -> Vec<Value> {
    let path = format!("{}/registry/{label}/vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex_of(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

/// The public key the per-type path gives, checked against the vector's path.
fn public_key(seed: &[u8; 64], label: &str, scheme: Scheme, account: u32, vector_path: &Value) -> Vec<u8> {
    let path = Slip28Path {
        coin: 60,
        account,
        script_type: label,
        scheme: scheme.label(),
        key_index: 0,
        input: "seed",
    };
    let labels = [
        "SLIP-0028".to_string(),
        "60".into(),
        account.to_string(),
        label.into(),
        scheme.label().into(),
        "0".into(),
        "seed".into(),
    ];
    assert_eq!(vector_path, &serde_json::json!(labels));

    let key = path.key(seed);
    match scheme {
        Scheme::LeanSphincs => lean_sphincs::keygen(&key, Profile::Standard).to_vec(),
        Scheme::MlDsa65 => pq_crypto::public_key(pq_crypto::Algorithm::MlDsa65, &key).unwrap(),
    }
}

#[test]
fn registry_vectors_reproduce() {
    let seed = bip39_seed(PHRASE, "");
    let mut checked = 0;

    for account_type in registry() {
        for vector in vectors(&account_type.label) {
            let account = vector["account"].as_u64().unwrap() as u32;
            let inputs = &vector["inputs"];
            let expected = &vector["expected"];

            // The post-quantum public input from the phrase.
            let (input_name, salt_name, address_name) = match account_type.scheme {
                Scheme::LeanSphincs => ("key", "salt", "account"),
                Scheme::MlDsa65 => ("publicKey", "actorId", "address"),
            };
            let key = public_key(&seed, &account_type.label, account_type.scheme, account, &vector["paths"][input_name]);
            assert_eq!(key, hex_of(&inputs[input_name]), "{} public key", account_type.label);

            // The owner, for the hybrid type.
            let owner = account_type.needs_owner().then(|| owner_address(&seed, account));
            if let Some(owner) = &owner {
                assert_eq!(vector["paths"]["owner"], format!("m/44'/60'/{account}'/0/0"));
                assert_eq!(eip55(owner), inputs["owner"].as_str().unwrap());
            }

            let nonce = inputs.get("nonce").map_or(0, |n| u64::from_str_radix(n.as_str().unwrap().trim_start_matches("0x"), 16).unwrap());
            let salt = account_type.salt(&key, owner.as_ref(), nonce);
            assert_eq!(salt.to_vec(), hex_of(&expected[salt_name]), "{} salt", account_type.label);

            let address = account_type.address(&key, owner.as_ref(), nonce);
            assert_eq!(eip55(&address), expected[address_name].as_str().unwrap(), "{} address", account_type.label);
            checked += 1;
        }
    }

    assert_eq!(checked, 8);
}

#[test]
fn restore_per_type_gives_the_published_addresses() {
    let root = Root::new(&bip39_seed(PHRASE, ""));
    let restored = restore(&root, 0, &registry(), Layout::PerType);

    let addresses: Vec<(String, String)> = restored.addresses.iter().map(|(label, a)| (label.clone(), eip55(a))).collect();
    assert_eq!(
        addresses,
        [
            ("lean-v1-pq".to_string(), "0x1A1f8c2D2Ec6bC85c6d061860002DCD44e160f6B".to_string()),
            ("lean-v1-hybrid".into(), "0xbbee931f0099D8Ff6360Ffd5A57a0BAde1A0C868".into()),
            ("mldsa65-v1".into(), "0x97dDF08F5387548004F429642a2E8FF540f42fa0".into()),
            ("pace-mldsa65-v1".into(), "0xEFb37F3a8B293868985707b661F3761792d63265".into()),
        ]
    );
    assert_eq!((restored.lean_keygens, restored.mldsa_keygens, restored.ecdsa_keygens), (2, 2, 1));
}

#[test]
fn restore_default_shares_one_key_per_scheme() {
    let root = Root::new(&bip39_seed(PHRASE, ""));
    let restored = restore(&root, 0, &registry(), Layout::Default);

    assert_eq!((restored.lean_keygens, restored.mldsa_keygens, restored.ecdsa_keygens), (1, 1, 1));
    assert_eq!(restored.addresses.len(), 4);
}

#[test]
fn creation_code_hashes_match_the_manifests() {
    for label in ["mldsa65-v1", "pace-mldsa65-v1"] {
        let dir = format!("{}/registry/{label}", env!("CARGO_MANIFEST_DIR"));
        let manifest: Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/manifest.json")).unwrap()).unwrap();
        let code = hex::decode(std::fs::read_to_string(format!("{dir}/creation.hex")).unwrap().trim().trim_start_matches("0x")).unwrap();

        assert_eq!(keccak256(&[&code]).to_vec(), hex_of(&manifest["creationCodeKeccak256"]));
    }
}
