//! Cross-implementation vectors.
//!
//! - ton.json: NIST ACVP keyGen vectors and TON wallet reserve-key commitments, both from
//!   ton-org/ton-crypto v4.0.0 (which signs with @noble/post-quantum).
//! - noble.json: every parameter set, made by @noble/post-quantum 0.7.1 with noble-gen.mjs.
//!   ML-DSA and SLH-DSA signatures with the same randomness must match byte for byte;
//!   Falcon signatures are randomized differently, so each side verifies the other's.

use pq_crypto::{Algorithm, PqError, public_key, sign, verify};
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};

fn algorithm(name: &str) -> Algorithm {
    match name {
        "ML-DSA-44" => Algorithm::MlDsa44,
        "ML-DSA-65" => Algorithm::MlDsa65,
        "ML-DSA-87" => Algorithm::MlDsa87,
        "SLH-DSA-SHA2-128s" => Algorithm::SlhDsaSha2_128s,
        "SLH-DSA-SHAKE-128s" => Algorithm::SlhDsaShake128s,
        "SLH-DSA-SHA2-192s" => Algorithm::SlhDsaSha2_192s,
        "Falcon-512" => Algorithm::Falcon512,
        "Falcon-1024" => Algorithm::Falcon1024,
        other => panic!("unknown algorithm {other}"),
    }
}

fn bytes(hex_value: &str) -> Vec<u8> {
    hex::decode(hex_value).unwrap()
}

#[derive(Deserialize)]
struct TonVectors {
    acvp_keygen: Vec<AcvpKeygen>,
    commitments: Vec<Commitment>,
}

#[derive(Deserialize)]
struct AcvpKeygen {
    algorithm: String,
    #[serde(rename = "tcId")]
    tc_id: u32,
    seed: String,
    public_key: String,
}

#[derive(Deserialize)]
struct Commitment {
    algorithm: String,
    seed: String,
    public_key_sha512: String,
}

#[derive(Deserialize)]
struct NobleVector {
    algorithm: String,
    seed: String,
    public_key_sha256: String,
    message: String,
    context: Option<String>,
    randomness: Option<String>,
    signature_sha256: Option<String>,
    signature: Option<String>,
}

fn ton_vectors() -> TonVectors {
    serde_json::from_str(include_str!("vectors/ton.json")).unwrap()
}

fn noble_vectors() -> Vec<NobleVector> {
    serde_json::from_str(include_str!("vectors/noble.json")).unwrap()
}

#[test]
fn acvp_keygen_matches() {
    for vector in ton_vectors().acvp_keygen {
        let public_key = public_key(algorithm(&vector.algorithm), &bytes(&vector.seed)).unwrap();

        assert_eq!(hex::encode(public_key), vector.public_key, "tcId {}", vector.tc_id);
    }
}

#[test]
fn ton_reserve_key_commitments_match() {
    for vector in ton_vectors().commitments {
        let public_key = public_key(algorithm(&vector.algorithm), &bytes(&vector.seed)).unwrap();

        assert_eq!(hex::encode(Sha512::digest(public_key)), vector.public_key_sha512);
    }
}

#[test]
fn noble_keys_and_signatures_match() {
    for vector in noble_vectors() {
        let algorithm = algorithm(&vector.algorithm);
        let seed = bytes(&vector.seed);
        let message = bytes(&vector.message);
        let context = vector.context.as_deref().map(bytes).unwrap_or_default();
        let public_key = public_key(algorithm, &seed).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&public_key)), vector.public_key_sha256, "{algorithm:?}");

        if let Some(expected) = &vector.signature_sha256 {
            let randomness = bytes(vector.randomness.as_deref().unwrap());
            let signature = sign(algorithm, &seed, &message, &context, &randomness).unwrap();
            assert_eq!(hex::encode(Sha256::digest(&signature)), *expected, "{algorithm:?}");
            assert!(verify(algorithm, &public_key, &message, &context, &signature).unwrap());
        }

        // A Falcon signature noble made verifies here.
        if let Some(signature) = &vector.signature {
            assert!(verify(algorithm, &public_key, &message, &context, &bytes(signature)).unwrap());
        }
    }
}

#[test]
fn every_algorithm_signs_and_rejects_tampering() {
    let message = b"tamper me";
    let randomness = [7u8; 32];

    for algorithm in Algorithm::ALL {
        let seed = vec![0x42u8; algorithm.seed_len()];
        let context: &[u8] = if algorithm.takes_context() { b"ctx" } else { b"" };
        let public_key = public_key(algorithm, &seed).unwrap();
        let signature = sign(algorithm, &seed, message, context, &randomness).unwrap();

        assert_eq!(public_key.len(), algorithm.public_key_len(), "{algorithm:?}");
        assert!(signature.len() <= algorithm.max_signature_len(), "{algorithm:?}");
        assert!(verify(algorithm, &public_key, message, context, &signature).unwrap());
        assert!(!verify(algorithm, &public_key, b"tamper you", context, &signature).unwrap());

        let mut flipped = signature.clone();
        let last = flipped.len() - 1;
        flipped[last / 2] ^= 0x01;
        assert!(!verify(algorithm, &public_key, message, context, &flipped).unwrap());
        assert!(!verify(algorithm, &public_key, message, context, &signature[..last]).unwrap());

        // Another key's signature does not verify.
        let other = sign(algorithm, &vec![0x43u8; algorithm.seed_len()], message, context, &randomness).unwrap();
        assert!(!verify(algorithm, &public_key, message, context, &other).unwrap());

        if algorithm.takes_context() {
            assert!(!verify(algorithm, &public_key, message, b"other", &signature).unwrap());
        }
    }
}

#[test]
fn signing_is_a_function_of_its_inputs() {
    for algorithm in Algorithm::ALL {
        let seed = vec![0x11u8; algorithm.seed_len()];
        let first = sign(algorithm, &seed, b"m", b"", &[1u8; 32]).unwrap();
        let again = sign(algorithm, &seed, b"m", b"", &[1u8; 32]).unwrap();
        let other = sign(algorithm, &seed, b"m", b"", &[2u8; 32]).unwrap();

        assert_eq!(first, again, "{algorithm:?}");
        assert_ne!(first, other, "{algorithm:?}");
    }
}

#[test]
fn bad_inputs_are_refused() {
    assert_eq!(Algorithm::from_id(0x7f), Err(PqError::UnknownAlgorithm(0x7f)));

    let seed = [0u8; 32];
    assert!(matches!(
        public_key(Algorithm::MlDsa44, &seed[..31]),
        Err(PqError::InvalidLength { what: "seed", .. })
    ));
    assert!(matches!(
        sign(Algorithm::MlDsa44, &seed, b"m", b"", &[0u8; 31]),
        Err(PqError::InvalidLength { what: "randomness", .. })
    ));
    assert_eq!(
        sign(Algorithm::MlDsa44, &seed, b"m", &[0u8; 256], &[0u8; 32]),
        Err(PqError::ContextTooLong(256))
    );
    assert_eq!(
        sign(Algorithm::Falcon512, &[0u8; 48], b"m", b"ctx", &[0u8; 32]),
        Err(PqError::ContextNotSupported(Algorithm::Falcon512))
    );
    assert!(matches!(
        verify(Algorithm::SlhDsaSha2_192s, &[0u8; 47], b"m", b"", &[0u8; 16224]),
        Err(PqError::InvalidLength { what: "public key", .. })
    ));
}
