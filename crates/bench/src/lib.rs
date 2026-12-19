//! What the criterion benchmark (`benches/restore.rs`) and the report (`src/bin/report.rs`)
//! share: the test phrase, the scenarios and the names of the step benchmarks.

use eth_account_types::{AccountType, Scheme, registry, synthetic_lean_type};

/// The registry's test phrase: 23 × "abandon" + "art", empty passphrase.
pub const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

/// Account indices restored in the end-to-end benchmark.
pub const ACCOUNT_COUNTS: [u32; 3] = [1, 3, 5];

/// leanSPHINCS account types in the scaling benchmark.
pub const LEAN_TYPE_COUNTS: std::ops::RangeInclusive<u32> = 1..=10;

/// Criterion function ids of the two layouts.
pub const LAYOUT_A: &str = "A_default";
pub const LAYOUT_B: &str = "B_per_type";

/// The step benchmarks: criterion id, what it measures, how often a restore runs it.
pub const STEPS: [(&str, &str, &str); 12] = [
    ("bip39_seed", "BIP-39 seed (PBKDF2-HMAC-SHA512, 2048 rounds)", "once"),
    ("slip21_root", "SLIP-21 node `m/\"SLIP-0028\"` from the seed", "once"),
    ("slip21_key", "SLIP-21 `Key(N)` 6 levels below it", "once per key"),
    ("ecdsa_owner", "secp256k1 owner: BIP-32 `m/44'/60'/a'/0/0` + address", "once per account index"),
    ("mldsa65_keygen", "ML-DSA-65 keygen (FIPS 204, `ml-dsa` 0.1.3)", "once per ML-DSA-65 key"),
    ("lean_sphincs_keygen", "leanSPHINCS keygen, STANDARD (b = 10)", "once per leanSPHINCS key"),
    ("create2_lean-v1-pq", "CREATE2 formula `lean-v1-pq`", "once per type and nonce"),
    ("create2_lean-v1-hybrid", "CREATE2 formula `lean-v1-hybrid`", "once per type and nonce"),
    ("create2_mldsa65-v1", "CREATE2 formula `mldsa65-v1`", "once per type"),
    ("create2_pace-mldsa65-v1", "CREATE2 formula `pace-mldsa65-v1`", "once per type"),
    ("ref_slh_dsa_sha2_128s_keygen", "_For scale: SLH-DSA-SHA2-128s keygen_", "not used"),
    ("ref_lean_sphincs_automated_keygen", "_For scale: leanSPHINCS keygen, AUTOMATED (b = 18)_", "not used by the registry"),
];

/// The two ML-DSA-65 types, plus `lean_types` leanSPHINCS types: `lean-v1-pq`,
/// `lean-v1-hybrid`, then synthetic copies of `lean-v1-pq` with other factories.
pub fn scaled_types(lean_types: u32) -> Vec<AccountType> {
    let registry = registry();
    let mut types: Vec<AccountType> = registry.iter().filter(|t| t.scheme == Scheme::MlDsa65).cloned().collect();

    let lean = registry.into_iter().filter(|t| t.scheme == Scheme::LeanSphincs);
    types.extend(lean.take(lean_types as usize));
    types.extend((3..=lean_types).map(synthetic_lean_type));
    types
}
