//! Round-3 Falcon over the vendored reference C code (falcon/VENDORED.md).

use crate::PqError;
use core::ffi::{c_int, c_uint, c_void};
use zeroize::Zeroizing;

pub(crate) const LOGN_512: u32 = 9;
pub(crate) const LOGN_1024: u32 = 10;

/// The reference KATs, PQClean and BouncyCastle all seed keygen with 48 bytes.
pub(crate) const SEED_BYTES: usize = 48;

const SIG_COMPRESSED: c_int = 1;

/// falcon.h: the signature did not fit the encoding (checked against the header in tests).
const FALCON_ERR_SIZE: c_int = -2;

/// How many times a signature that does not compress is made again from fresh
/// randomness. A miss is astronomically rare (an s2 coefficient past ±2047), and the
/// reference signer only retries for the padded encoding.
const SIGN_ATTEMPTS: usize = 8;

/// falcon.h: `typedef struct { uint64_t opaque_contents[26]; } shake256_context;`
#[repr(C)]
struct Shake256Context {
    opaque_contents: [u64; 26],
}

impl Shake256Context {
    /// A SHAKE256 stream over `seed`, as `shake256_init_prng_from_seed` makes it.
    fn from_seed(seed: &[u8]) -> Self {
        let mut context = Shake256Context { opaque_contents: [0; 26] };
        unsafe { shake256_init_prng_from_seed(&mut context, seed.as_ptr().cast(), seed.len()) };
        context
    }
}

impl Drop for Shake256Context {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.opaque_contents);
    }
}

// build.rs compiles the C code with every public name prefixed with chainkit_pq_.
unsafe extern "C" {
    #[link_name = "chainkit_pq_shake256_init_prng_from_seed"]
    fn shake256_init_prng_from_seed(sc: *mut Shake256Context, seed: *const c_void, seed_len: usize);

    #[link_name = "chainkit_pq_falcon_keygen_make"]
    fn falcon_keygen_make(
        rng: *mut Shake256Context,
        logn: c_uint,
        privkey: *mut c_void,
        privkey_len: usize,
        pubkey: *mut c_void,
        pubkey_len: usize,
        tmp: *mut c_void,
        tmp_len: usize,
    ) -> c_int;

    #[link_name = "chainkit_pq_falcon_sign_dyn"]
    fn falcon_sign_dyn(
        rng: *mut Shake256Context,
        sig: *mut c_void,
        sig_len: *mut usize,
        sig_type: c_int,
        privkey: *const c_void,
        privkey_len: usize,
        data: *const c_void,
        data_len: usize,
        tmp: *mut c_void,
        tmp_len: usize,
    ) -> c_int;

    #[link_name = "chainkit_pq_falcon_verify"]
    fn falcon_verify(
        sig: *const c_void,
        sig_len: usize,
        sig_type: c_int,
        pubkey: *const c_void,
        pubkey_len: usize,
        data: *const c_void,
        data_len: usize,
        tmp: *mut c_void,
        tmp_len: usize,
    ) -> c_int;
}

// The size macros of falcon.h, for logn 9 and 10.

const fn private_key_len(logn: u32) -> usize {
    (((10 - (logn >> 1)) << (logn - 2)) + (1 << logn) + 1) as usize
}

pub(crate) const fn public_key_len(logn: u32) -> usize {
    ((7 << (logn - 2)) + 1) as usize
}

pub(crate) const fn max_signature_len(logn: u32) -> usize {
    (((((11 << logn) + (101 >> (10 - logn))) + 7) >> 3) + 41) as usize
}

const fn keygen_tmp_len(logn: u32) -> usize {
    ((28 << logn) + (3 << logn) + 7) as usize
}

const fn sign_tmp_len(logn: u32) -> usize {
    ((78 << logn) + 7) as usize
}

const fn verify_tmp_len(logn: u32) -> usize {
    ((8 << logn) + 1) as usize
}

/// The private key (zeroized on drop) and the public key `seed` makes.
fn key_pair(logn: u32, seed: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PqError> {
    let mut rng = Shake256Context::from_seed(seed);
    let mut private_key = Zeroizing::new(vec![0u8; private_key_len(logn)]);
    let mut public_key = vec![0u8; public_key_len(logn)];
    let mut tmp = Zeroizing::new(vec![0u8; keygen_tmp_len(logn)]);

    let status = unsafe {
        falcon_keygen_make(
            &mut rng,
            logn,
            private_key.as_mut_ptr().cast(),
            private_key.len(),
            public_key.as_mut_ptr().cast(),
            public_key.len(),
            tmp.as_mut_ptr().cast(),
            tmp.len(),
        )
    };
    if status != 0 {
        return Err(PqError::KeyGenerationFailed);
    }
    Ok((private_key, public_key))
}

pub(crate) fn public_key(logn: u32, seed: &[u8]) -> Result<Vec<u8>, PqError> {
    Ok(key_pair(logn, seed)?.1)
}

/// Signs with the key pair `seed` makes. The key pair is made again for every signature,
/// which costs more than the signing itself (about 25 ms of 40 for Falcon-1024 on wasm):
/// the price of holding no key between calls.
pub(crate) fn sign(
    logn: u32,
    seed: &[u8],
    message: &[u8],
    randomness: &[u8],
) -> Result<Vec<u8>, PqError> {
    let (private_key, _) = key_pair(logn, seed)?;

    // The 40-byte nonce and the sampler seed are drawn from the host's randomness; a retry
    // reads on along the same stream, so the signature stays a function of the inputs.
    let mut rng = Shake256Context::from_seed(randomness);
    sign_with_retries(logn, &private_key, message, &mut rng, max_signature_len(logn))
}

/// Up to [SIGN_ATTEMPTS] compressed signatures of at most `capacity` bytes, drawing on
/// along `rng` after one that does not fit.
fn sign_with_retries(
    logn: u32,
    private_key: &[u8],
    message: &[u8],
    rng: &mut Shake256Context,
    capacity: usize,
) -> Result<Vec<u8>, PqError> {
    let mut tmp = Zeroizing::new(vec![0u8; sign_tmp_len(logn)]);
    for _ in 0..SIGN_ATTEMPTS {
        #[cfg(test)]
        tests::SIGN_CALLS.with(|calls| calls.set(calls.get() + 1));
        let mut signature = vec![0u8; capacity];
        let mut signature_len = signature.len();
        let status = unsafe {
            falcon_sign_dyn(
                rng,
                signature.as_mut_ptr().cast(),
                &mut signature_len,
                SIG_COMPRESSED,
                private_key.as_ptr().cast(),
                private_key.len(),
                message.as_ptr().cast(),
                message.len(),
                tmp.as_mut_ptr().cast(),
                tmp.len(),
            )
        };
        match status {
            0 => {
                signature.truncate(signature_len);
                return Ok(signature);
            }
            FALCON_ERR_SIZE => continue,
            _ => return Err(PqError::SigningFailed),
        }
    }
    Err(PqError::SigningFailed)
}

/// Only the compressed encoding verifies: the one `sign` makes and the chains carry.
pub(crate) fn verify(logn: u32, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if signature.is_empty() || signature.len() > max_signature_len(logn) {
        return false;
    }

    let mut tmp = vec![0u8; verify_tmp_len(logn)];
    let status = unsafe {
        falcon_verify(
            signature.as_ptr().cast(),
            signature.len(),
            SIG_COMPRESSED,
            public_key.as_ptr().cast(),
            public_key.len(),
            message.as_ptr().cast(),
            message.len(),
            tmp.as_mut_ptr().cast(),
            tmp.len(),
        )
    };
    status == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// How many times sign_with_retries called the C signer on this test's thread.
        pub(super) static SIGN_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    /// The value of `#define name value` in the vendored falcon.h.
    fn header_constant(name: &str) -> i64 {
        include_str!("../falcon/falcon.h")
            .lines()
            .find_map(|line| {
                let mut words = line.split_whitespace();
                (words.next() == Some("#define") && words.next() == Some(name))
                    .then(|| words.next().unwrap().parse().unwrap())
            })
            .unwrap_or_else(|| panic!("{name} is not in falcon.h"))
    }

    #[test]
    fn constants_match_falcon_h() {
        assert_eq!(i64::from(FALCON_ERR_SIZE), header_constant("FALCON_ERR_SIZE"));
        assert_eq!(i64::from(SIG_COMPRESSED), header_constant("FALCON_SIG_COMPRESSED"));
    }

    #[test]
    fn a_signature_that_does_not_fit_is_retried_then_refused() {
        let (private_key, public_key) = key_pair(LOGN_512, &[7u8; SEED_BYTES]).unwrap();
        let mut rng = Shake256Context::from_seed(&[1u8; 32]);

        // 200 bytes passes falcon_sign_dyn's own checks; every compressed signature is longer,
        // so each attempt fails the way an s2 that does not compress would.
        SIGN_CALLS.with(|calls| calls.set(0));
        let too_small = sign_with_retries(LOGN_512, &private_key, b"m", &mut rng, 200);
        let attempts = SIGN_CALLS.with(|calls| calls.get());

        let signature =
            sign_with_retries(LOGN_512, &private_key, b"m", &mut rng, max_signature_len(LOGN_512))
                .unwrap();

        assert_eq!(too_small, Err(PqError::SigningFailed));
        assert_eq!(attempts, SIGN_ATTEMPTS);
        assert!(verify(LOGN_512, &public_key, b"m", &signature));
    }

    #[test]
    fn another_failure_is_not_retried() {
        let mut rng = Shake256Context::from_seed(&[1u8; 32]);

        // A private key of the wrong length is FALCON_ERR_FORMAT: retrying cannot help.
        SIGN_CALLS.with(|calls| calls.set(0));
        let result = sign_with_retries(LOGN_512, &[0u8; 10], b"m", &mut rng, max_signature_len(LOGN_512));

        assert_eq!(result, Err(PqError::SigningFailed));
        assert_eq!(SIGN_CALLS.with(|calls| calls.get()), 1);
    }

    #[test]
    fn sizes_match_falcon_h() {
        assert_eq!(private_key_len(LOGN_512), 1281);
        assert_eq!(private_key_len(LOGN_1024), 2305);
        assert_eq!(public_key_len(LOGN_512), 897);
        assert_eq!(public_key_len(LOGN_1024), 1793);
        assert_eq!(max_signature_len(LOGN_512), 752);
        assert_eq!(max_signature_len(LOGN_1024), 1462);
    }
}
