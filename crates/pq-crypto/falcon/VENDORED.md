# Falcon reference implementation (vendored)

The round-3 Falcon reference implementation by the Falcon Project (Thomas Pornin), MIT
licensed (see the header of every file), taken unmodified from
<https://falcon-sign.info/Falcon-impl-20211101.zip> (SHA-256
`d9f982bd825b9903b57b686d6d26018dac173a1dff09f224cc39302f9d85a595`, version 2020-09-30).
`test_falcon.c`, `speed.c` and the `Makefile` are left out.

This is the Falcon the chains deployed it on sign with: TRON (TIP-899, through
BouncyCastle), EIP-8052, Algorand. The pure-Rust `fn-dsa` crate follows the FIPS 206 draft
instead (its message representative hashes the key and a context), so its signatures do
not verify there.

`build.rs` compiles it with:

- `FALCON_FPEMU=1`: the integer emulation of IEEE-754, on every target. A seed gives the
  same key on every platform (no native-FPU or FMA differences) and the sampler stays
  constant-time without relying on the FPU.
- `FALCON_RAND_*=0`: no OS random source. Seeds and signing randomness always come from
  the host.
- `wasm-include/`: freestanding `string.h`, `stdlib.h` and `assert.h` for
  `wasm32-unknown-unknown`, whose `memcpy` and friends come from Rust's compiler-builtins.

Do not edit these files: replace them with a newer upstream release and update this note.
