//! Post-quantum signatures for chain-kit.
//!
//! One surface for every scheme: a key pair is a pure function of a seed the host keeps
//! (`public_key`), a signature is a function of that seed, the message, a context string
//! and 32 bytes of randomness the host draws (`sign`), and `verify` needs only public
//! data. Nothing here reads an OS random source.
//!
//! - ML-DSA-44/65/87: FIPS 204. The seed is ξ of ML-DSA.KeyGen_internal (32 bytes); the
//!   signature is the hedged ML-DSA.Sign with `rnd` = the host's randomness.
//! - SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s, SLH-DSA-SHA2-192s: FIPS 205. The seed is
//!   `SK.seed ‖ SK.prf ‖ PK.seed` of slh_keygen_internal (3n bytes); the signature is the
//!   randomized slh_sign with `opt_rand` = the first n bytes of the host's randomness.
//! - Falcon-512/1024: round-3 Falcon, the reference C code (falcon/VENDORED.md), the one
//!   TRON, EIP-8052 and Algorand verify. The seed (48 bytes) seeds the SHAKE256 stream
//!   keygen draws from, as in the reference KATs, PQClean and BouncyCastle. Round-3 Falcon
//!   has no context string. The signature is the compressed encoding (header `0x30 + logn`
//!   ‖ 40-byte nonce ‖ compressed s), whose length varies.
//! - leanSPHINCS: key generation only, re-exported as [`lean_sphincs`].

mod falcon;

/// leanSPHINCS key generation (ethereum/lean-sphincs), see the `lean-sphincs` crate.
pub use lean_sphincs;

use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use slh_dsa::signature::Keypair as _;
use slh_dsa::{ParameterSet, Sha2_128s, Sha2_192s, Shake128s};
use zeroize::Zeroize;

/// What the host draws for one signature, whatever the scheme.
pub const SIGN_RANDOMNESS_BYTES: usize = 32;

/// FIPS 204 and FIPS 205 both cap the context string at 255 bytes.
pub const MAX_CONTEXT_BYTES: usize = 255;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PqError {
    #[error("unknown post-quantum algorithm id {0}")]
    UnknownAlgorithm(u8),
    #[error("{what} is {actual} bytes, expected {expected}")]
    InvalidLength { what: &'static str, expected: usize, actual: usize },
    #[error("context is {0} bytes, at most 255 allowed")]
    ContextTooLong(usize),
    #[error("{0:?} takes no context")]
    ContextNotSupported(Algorithm),
    #[error("key generation failed")]
    KeyGenerationFailed,
    #[error("signing failed")]
    SigningFailed,
}

/// The schemes and parameter sets this crate signs with. The ids are the FFI's and
/// Kotlin's: a stable wire contract, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Algorithm {
    MlDsa44 = 0x01,
    MlDsa65 = 0x02,
    MlDsa87 = 0x03,
    SlhDsaSha2_128s = 0x11,
    SlhDsaShake128s = 0x12,
    SlhDsaSha2_192s = 0x13,
    Falcon512 = 0x21,
    Falcon1024 = 0x22,
}

impl Algorithm {
    pub const ALL: [Algorithm; 8] = [
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::SlhDsaSha2_128s,
        Algorithm::SlhDsaShake128s,
        Algorithm::SlhDsaSha2_192s,
        Algorithm::Falcon512,
        Algorithm::Falcon1024,
    ];

    pub fn from_id(id: u8) -> Result<Self, PqError> {
        Self::ALL
            .into_iter()
            .find(|algorithm| *algorithm as u8 == id)
            .ok_or(PqError::UnknownAlgorithm(id))
    }

    pub fn id(self) -> u8 {
        self as u8
    }

    pub fn seed_len(self) -> usize {
        match self {
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => 32,
            Algorithm::SlhDsaSha2_128s | Algorithm::SlhDsaShake128s => 48,
            Algorithm::SlhDsaSha2_192s => 72,
            Algorithm::Falcon512 | Algorithm::Falcon1024 => falcon::SEED_BYTES,
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            Algorithm::MlDsa44 => 1312,
            Algorithm::MlDsa65 => 1952,
            Algorithm::MlDsa87 => 2592,
            Algorithm::SlhDsaSha2_128s | Algorithm::SlhDsaShake128s => 32,
            Algorithm::SlhDsaSha2_192s => 48,
            Algorithm::Falcon512 => falcon::public_key_len(falcon::LOGN_512),
            Algorithm::Falcon1024 => falcon::public_key_len(falcon::LOGN_1024),
        }
    }

    /// The longest signature: the exact length for ML-DSA and SLH-DSA, the bound of the
    /// compressed encoding for Falcon.
    pub fn max_signature_len(self) -> usize {
        match self {
            Algorithm::MlDsa44 => 2420,
            Algorithm::MlDsa65 => 3309,
            Algorithm::MlDsa87 => 4627,
            Algorithm::SlhDsaSha2_128s | Algorithm::SlhDsaShake128s => 7856,
            Algorithm::SlhDsaSha2_192s => 16224,
            Algorithm::Falcon512 => falcon::max_signature_len(falcon::LOGN_512),
            Algorithm::Falcon1024 => falcon::max_signature_len(falcon::LOGN_1024),
        }
    }

    pub fn takes_context(self) -> bool {
        !matches!(self, Algorithm::Falcon512 | Algorithm::Falcon1024)
    }
}

/// The public key of the key pair `seed` makes.
pub fn public_key(algorithm: Algorithm, seed: &[u8]) -> Result<Vec<u8>, PqError> {
    ensure_len("seed", seed, algorithm.seed_len())?;

    let public_key = match algorithm {
        Algorithm::MlDsa44 => ml_dsa_public_key::<MlDsa44>(seed),
        Algorithm::MlDsa65 => ml_dsa_public_key::<MlDsa65>(seed),
        Algorithm::MlDsa87 => ml_dsa_public_key::<MlDsa87>(seed),
        Algorithm::SlhDsaSha2_128s => slh_dsa_key::<Sha2_128s>(seed).verifying_key().to_vec(),
        Algorithm::SlhDsaShake128s => slh_dsa_key::<Shake128s>(seed).verifying_key().to_vec(),
        Algorithm::SlhDsaSha2_192s => slh_dsa_key::<Sha2_192s>(seed).verifying_key().to_vec(),
        Algorithm::Falcon512 => falcon::public_key(falcon::LOGN_512, seed)?,
        Algorithm::Falcon1024 => falcon::public_key(falcon::LOGN_1024, seed)?,
    };
    debug_assert_eq!(public_key.len(), algorithm.public_key_len());
    Ok(public_key)
}

/// Signs `message` under `context` with the key pair `seed` makes.
pub fn sign(
    algorithm: Algorithm,
    seed: &[u8],
    message: &[u8],
    context: &[u8],
    randomness: &[u8],
) -> Result<Vec<u8>, PqError> {
    ensure_len("seed", seed, algorithm.seed_len())?;
    ensure_len("randomness", randomness, SIGN_RANDOMNESS_BYTES)?;
    ensure_context(algorithm, context)?;

    let signature = match algorithm {
        Algorithm::MlDsa44 => ml_dsa_sign::<MlDsa44>(seed, message, context, randomness),
        Algorithm::MlDsa65 => ml_dsa_sign::<MlDsa65>(seed, message, context, randomness),
        Algorithm::MlDsa87 => ml_dsa_sign::<MlDsa87>(seed, message, context, randomness),
        Algorithm::SlhDsaSha2_128s => slh_dsa_sign::<Sha2_128s>(seed, message, context, randomness)?,
        Algorithm::SlhDsaShake128s => slh_dsa_sign::<Shake128s>(seed, message, context, randomness)?,
        Algorithm::SlhDsaSha2_192s => slh_dsa_sign::<Sha2_192s>(seed, message, context, randomness)?,
        Algorithm::Falcon512 => falcon::sign(falcon::LOGN_512, seed, message, randomness)?,
        Algorithm::Falcon1024 => falcon::sign(falcon::LOGN_1024, seed, message, randomness)?,
    };
    debug_assert!(signature.len() <= algorithm.max_signature_len());
    Ok(signature)
}

/// Whether `signature` signs `message` under `context` for `public_key`. A key of the
/// wrong size or a context the scheme cannot take is an error; a signature that does not
/// decode, whatever its size, is one that does not verify.
pub fn verify(
    algorithm: Algorithm,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<bool, PqError> {
    ensure_len("public key", public_key, algorithm.public_key_len())?;
    ensure_context(algorithm, context)?;

    Ok(match algorithm {
        Algorithm::MlDsa44 => ml_dsa_verify::<MlDsa44>(public_key, message, context, signature),
        Algorithm::MlDsa65 => ml_dsa_verify::<MlDsa65>(public_key, message, context, signature),
        Algorithm::MlDsa87 => ml_dsa_verify::<MlDsa87>(public_key, message, context, signature),
        Algorithm::SlhDsaSha2_128s => slh_dsa_verify::<Sha2_128s>(public_key, message, context, signature),
        Algorithm::SlhDsaShake128s => slh_dsa_verify::<Shake128s>(public_key, message, context, signature),
        Algorithm::SlhDsaSha2_192s => slh_dsa_verify::<Sha2_192s>(public_key, message, context, signature),
        Algorithm::Falcon512 => falcon::verify(falcon::LOGN_512, public_key, message, signature),
        Algorithm::Falcon1024 => falcon::verify(falcon::LOGN_1024, public_key, message, signature),
    })
}

fn ensure_len(what: &'static str, bytes: &[u8], expected: usize) -> Result<(), PqError> {
    if bytes.len() != expected {
        return Err(PqError::InvalidLength { what, expected, actual: bytes.len() });
    }
    Ok(())
}

fn ensure_context(algorithm: Algorithm, context: &[u8]) -> Result<(), PqError> {
    if !algorithm.takes_context() && !context.is_empty() {
        return Err(PqError::ContextNotSupported(algorithm));
    }
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(PqError::ContextTooLong(context.len()));
    }
    Ok(())
}

// The signing keys below hold the expanded secret. Both crates wipe them on drop under
// their `zeroize` feature; this stops compiling if a version bump or a dropped feature
// takes that away.
const _: () = {
    const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ExpandedSigningKey<MlDsa44>>();
    assert_zeroize_on_drop::<ExpandedSigningKey<MlDsa65>>();
    assert_zeroize_on_drop::<ExpandedSigningKey<MlDsa87>>();
    assert_zeroize_on_drop::<slh_dsa::SigningKey<Sha2_128s>>();
    assert_zeroize_on_drop::<slh_dsa::SigningKey<Shake128s>>();
    assert_zeroize_on_drop::<slh_dsa::SigningKey<Sha2_192s>>();
};

// ML-DSA (FIPS 204)

fn ml_dsa_key<P: MlDsaParams>(seed: &[u8]) -> ExpandedSigningKey<P> {
    let mut xi = ml_dsa::Seed::default();
    xi.copy_from_slice(seed);
    let key = ExpandedSigningKey::<P>::from_seed(&xi);
    xi.zeroize();
    key
}

fn ml_dsa_public_key<P: MlDsaParams>(seed: &[u8]) -> Vec<u8> {
    ml_dsa_key::<P>(seed).verifying_key().encode().to_vec()
}

fn ml_dsa_sign<P: MlDsaParams>(
    seed: &[u8],
    message: &[u8],
    context: &[u8],
    randomness: &[u8],
) -> Vec<u8> {
    let key = ml_dsa_key::<P>(seed);
    let mut rnd = ml_dsa::B32::default();
    rnd.copy_from_slice(randomness);

    // ML-DSA.Sign (Algorithm 2) is Sign_internal over M' = 0 ‖ |ctx| ‖ ctx ‖ M.
    let context_len = [0u8, context.len() as u8];
    let signature = key.sign_internal(&[&context_len, context, message], &rnd);
    rnd.zeroize();
    signature.encode().to_vec()
}

fn ml_dsa_verify<P: MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(encoded) = EncodedVerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    let Ok(signature) = ml_dsa::Signature::<P>::try_from(signature) else {
        return false;
    };
    ml_dsa::VerifyingKey::<P>::decode(&encoded).verify_with_context(message, context, &signature)
}

// SLH-DSA (FIPS 205)

fn slh_dsa_key<P: ParameterSet>(seed: &[u8]) -> slh_dsa::SigningKey<P> {
    let n = seed.len() / 3;
    slh_dsa::SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..2 * n], &seed[2 * n..])
}

fn slh_dsa_sign<P: ParameterSet>(
    seed: &[u8],
    message: &[u8],
    context: &[u8],
    randomness: &[u8],
) -> Result<Vec<u8>, PqError> {
    let key = slh_dsa_key::<P>(seed);
    let n = seed.len() / 3;

    let signature = key
        .try_sign_with_context(message, context, Some(&randomness[..n]))
        .map_err(|_| PqError::SigningFailed)?;
    Ok(signature.to_vec())
}

fn slh_dsa_verify<P: ParameterSet>(
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(key) = slh_dsa::VerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    let Ok(signature) = slh_dsa::Signature::<P>::try_from(signature) else {
        return false;
    };
    key.try_verify_with_context(message, context, &signature).is_ok()
}
