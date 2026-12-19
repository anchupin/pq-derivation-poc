/* Freestanding stand-in for wasm32-unknown-unknown: rng.c includes it, nothing asserts. */
#ifndef PQ_CRYPTO_WASM_ASSERT_H
#define PQ_CRYPTO_WASM_ASSERT_H
#define assert(x) ((void)0)
#endif
