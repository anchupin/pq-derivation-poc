# Restore cost of SLIP-0028 for Ethereum post-quantum accounts: `"default"` vs a label per account type

A wallet that restores from a phrase has to generate every post-quantum key it might have used,
then compute the account addresses from those keys. Post-quantum key generation is slow, so the
question is how many keys a restore has to generate. That depends on what sits at the
`<script type>` level of the [SLIP-0028](https://github.com/satoshilabs/slips/pull/2136) path.

This repo measures it in Rust for the four Ethereum account types of Johann Barbie's
[ethereum-account-types](https://github.com/johba37/ethereum-account-types) registry.

## The two layouts

SLIP-0028 path: `m / "SLIP-0028" / <coin> / <account> / <script type> / <scheme> / <key index> / <input label>`.
The BIP-39 seed is the SLIP-0021 master secret, and the key generator takes the 32-byte `Key(N)`.

**A: `"default"`.** One key per scheme per account index. Every account type computes its address from it.

```text
leanSPHINCS  m / "SLIP-0028" / "60" / account / "default" / "erc-8499/lean-sphincs-v1" / "0" / "seed"
ML-DSA-65    m / "SLIP-0028" / "60" / account / "default" / "ML-DSA-65" / "0" / "seed"
secp256k1    m / 44' / 60' / account' / 0 / 0          (BIP-32, owner of the hybrid type)
```

**B: label per type** (the registry as published). One key per (account type, scheme) pair.

```text
lean-v1-pq       m / "SLIP-0028" / "60" / account / "lean-v1-pq"      / "erc-8499/lean-sphincs-v1" / "0" / "seed"
lean-v1-hybrid   m / "SLIP-0028" / "60" / account / "lean-v1-hybrid"  / "erc-8499/lean-sphincs-v1" / "0" / "seed"
                 m / 44' / 60' / account' / 0 / 0     (BIP-32 owner)
mldsa65-v1       m / "SLIP-0028" / "60" / account / "mldsa65-v1"      / "ML-DSA-65" / "0" / "seed"
pace-mldsa65-v1  m / "SLIP-0028" / "60" / account / "pace-mldsa65-v1" / "ML-DSA-65" / "0" / "seed"
```

Keys generated per account index for the 4 types:

| | leanSPHINCS | ML-DSA-65 | secp256k1 | Addresses (CREATE2) |
| --- | ---: | ---: | ---: | ---: |
| A: `"default"` | 1 | 1 | 1 | 4 |
| B: label per type | 2 | 2 | 1 | 4 |

Both layouts give one address per account type, so the network part of a restore (balance and
code checks) is the same in both. It is left out of the measurements.

## What is here

| Crate | What it is |
| --- | --- |
| `crates/slip21` | SLIP-0021 derivation and the SLIP-0028 path, `no_std`. Tested against the SLIP-0021 vectors. |
| `crates/lean-sphincs` | leanSPHINCS key generation, a port of `keygen` in [`evm/sphincs.py`](https://github.com/ethereum/lean-sphincs/blob/79f5ff35279a9925965e460dd00649b293465926/evm/sphincs.py) at the revision the registry pins. `no_std`, keygen only. |
| `crates/pq-crypto` | Post-quantum keys and signatures (ML-DSA-44/65/87, SLH-DSA, Falcon), copied from chain-kit, plus the leanSPHINCS keygen. Meant as a shared library to build on. |
| `crates/eth-account-types` | The four address formulas, the BIP-32 owner, and `restore()` under both layouts. `registry/` holds the registry's manifests, vectors and creation code. |
| `crates/bench` | The criterion benchmark and the tools that print the tables below. |

`cargo test` reproduces every published vector of the registry (commit `d863362`) from the
test phrase (23 × `abandon` + `art`, empty passphrase), using layout B as published:

| Type | Vectors | Checked |
| --- | ---: | --- |
| `lean-v1-pq` | 2 (nonce 0 and 1) | leanSPHINCS public key, salt, address |
| `lean-v1-hybrid` | 2 (nonce 0 and 1) | leanSPHINCS public key, owner, salt, address |
| `mldsa65-v1` | 2 (account 0 and 1) | ML-DSA-65 public key, actor ID, address (`0x97dD…2fa0` for account 0) |
| `pace-mldsa65-v1` | 2 (account 0 and 1) | ML-DSA-65 public key, actor ID, address (`0xEFb3…3265` for account 0) |

The leanSPHINCS port is a real implementation, not a stand-in: it gives the registry's
leanSPHINCS keys, and its key for an all-zero seed matches the Python reference.

## How to run

```sh
cargo test                                         # SLIP-0021 vectors, registry vectors, pq-crypto vectors
cargo bench -p bench --bench restore               # criterion, about 10 minutes
LEAN_AUTOMATED=1 cargo bench -p bench --bench restore   # also leanSPHINCS AUTOMATED: 4 more minutes
cargo run --release -p bench --bin report          # tables -> bench-results/results.md, summary.json
cargo run --release -p bench --bin addresses       # addresses of the test phrase under A and B
```

## Results

Machine: Apple M5 (10 cores: 4 performance, 6 efficiency), 24 GB, macOS 27.2.1 (26B131), on AC
power. rustc 1.96.0. Release profile with `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`,
no `target-cpu` flag (the default `aarch64-apple-darwin` target features). Keccak is the portable
`keccak` 0.1.6 crate, without its optional ARMv8 SHA-3 assembly.

**Single thread.** The measured code starts no threads, none of the crates has a parallel feature
turned on, and criterion is built without its default features (which would add rayon to its
analysis). macOS cannot pin a thread to a core; a busy thread normally runs on a performance core.

Every number is from [criterion](https://github.com/criterion-rs/criterion.rs) 0.8: 3 s warm-up,
then 100 samples for the steps (100 × 7 = 700 keys for leanSPHINCS STANDARD), 30 samples per
restore scenario, 20 per scaling point, and 10 for leanSPHINCS AUTOMATED. Each iteration gets fresh
inputs (another account index, seed or nonce). A restore starts from the phrase: BIP-39 seed,
`m/"SLIP-0028"`, then for each account index every key and one address per type at deployment
nonce 0. The tables show criterion's median of the per-iteration time with its bootstrap 95%
confidence interval; p5 – p95 are percentiles of the per-sample means. (The `time:` line in
criterion's console log is its mean or slope estimate, so it can differ slightly.) The console log and the raw
estimates and samples are in [`bench-results/`](bench-results/), and
`cargo run --release -p bench --bin report` regenerates these tables from them.

These are desktop numbers. A phone is slower, and a hardware wallet much slower, but both layouts
do the same kind of work, so the ratio between A and B is what carries over.

### Cost of each step

| Step | Median | 95% CI of median | p5 – p95 | Samples × iterations per sample | Runs per restore |
| --- | ---: | ---: | ---: | ---: | --- |
| BIP-39 seed (PBKDF2-HMAC-SHA512, 2048 rounds) | 608.94 µs | 593.04 µs – 615.35 µs | 582.64 µs – 1.22 ms | 100 × 101 | once |
| SLIP-21 node `m/"SLIP-0028"` from the seed | 1.14 µs | 1.14 µs – 1.15 µs | 1.13 µs – 1.25 µs | 100 × 39996 | once |
| SLIP-21 `Key(N)` 6 levels below it | 3.54 µs | 3.53 µs – 3.55 µs | 3.46 µs – 3.75 µs | 100 × 14291 | once per key |
| secp256k1 owner: BIP-32 `m/44'/60'/a'/0/0` + address | 126.63 µs | 126.15 µs – 127.12 µs | 122.82 µs – 132.12 µs | 100 × 404 | once per account index |
| ML-DSA-65 keygen (FIPS 204, `ml-dsa` 0.1.3) | 107.57 µs | 107.33 µs – 107.91 µs | 105.88 µs – 111.24 µs | 100 × 454 | once per ML-DSA-65 key |
| leanSPHINCS keygen, STANDARD (b = 10) | 88.95 ms | 88.68 ms – 89.45 ms | 87.84 ms – 99.46 ms | 100 × 7 | once per leanSPHINCS key |
| CREATE2 formula `lean-v1-pq` | 774 ns | 770 ns – 776 ns | 761 ns – 788 ns | 100 × 63882 | once per type and nonce |
| CREATE2 formula `lean-v1-hybrid` | 988 ns | 985 ns – 990 ns | 966 ns – 1.04 µs | 100 × 49944 | once per type and nonce |
| CREATE2 formula `mldsa65-v1` | 5.11 µs | 5.10 µs – 5.12 µs | 5.09 µs – 5.26 µs | 100 × 9544 | once per type |
| CREATE2 formula `pace-mldsa65-v1` | 3.85 µs | 3.83 µs – 3.88 µs | 3.77 µs – 4.01 µs | 100 × 12877 | once per type |
| _For scale: SLH-DSA-SHA2-128s keygen_ | 7.56 ms | 7.53 ms – 7.60 ms | 7.41 ms – 7.71 ms | 50 × 40 | not used |
| _For scale: leanSPHINCS keygen, AUTOMATED (b = 18)_ | 22.65 s | 22.54 s – 22.93 s | 22.46 s – 23.15 s | 10 × 1 | not used by the registry |

### Restore with the registry's 4 types

| Account indices | A: "default", median (95% CI) | B: label per type, median (95% CI) | B / A |
| ---: | ---: | ---: | ---: |
| 1 | 88.37 ms (88.31 ms – 88.88 ms) | 177.40 ms (177.08 ms – 178.42 ms) | 2.01× |
| 3 | 266.09 ms (264.20 ms – 269.07 ms) | 526.98 ms (525.85 ms – 530.10 ms) | 1.98× |
| 5 | 439.14 ms (438.81 ms – 440.40 ms) | 925.16 ms (910.12 ms – 934.75 ms) | 2.11× |

### Scaling with the number of leanSPHINCS account types (1 account index)

| leanSPHINCS types | A: "default", median (95% CI) | B: label per type, median (95% CI) | B / A |
| ---: | ---: | ---: | ---: |
| 1 | 90.29 ms (88.98 ms – 91.67 ms) | 89.87 ms (89.51 ms – 90.85 ms) | 1.00× |
| 2 | 90.70 ms (89.78 ms – 91.40 ms) | 181.70 ms (181.20 ms – 183.64 ms) | 2.00× |
| 3 | 88.84 ms (88.48 ms – 89.16 ms) | 266.35 ms (265.99 ms – 268.67 ms) | 3.00× |
| 4 | 89.17 ms (89.00 ms – 89.42 ms) | 353.74 ms (353.08 ms – 357.73 ms) | 3.97× |
| 5 | 89.43 ms (89.14 ms – 89.84 ms) | 448.38 ms (444.50 ms – 450.00 ms) | 5.01× |
| 6 | 92.26 ms (90.70 ms – 93.12 ms) | 528.53 ms (527.75 ms – 530.31 ms) | 5.73× |
| 7 | 89.01 ms (88.55 ms – 89.27 ms) | 619.53 ms (618.19 ms – 621.16 ms) | 6.96× |
| 8 | 89.25 ms (89.02 ms – 89.68 ms) | 716.66 ms (713.89 ms – 720.55 ms) | 8.03× |
| 9 | 89.18 ms (88.98 ms – 89.59 ms) | 824.33 ms (822.04 ms – 831.34 ms) | 9.24× |
| 10 | 90.21 ms (89.74 ms – 91.10 ms) | 912.03 ms (904.76 ms – 916.46 ms) | 10.11× |

The Python reference (`evm/sphincs.py` with its own pure-Python Keccak) takes 92 s and 103 s for
the two keys it was checked on; it is a specification, not an implementation to time.

## Conclusion

Generating leanSPHINCS keys is the whole cost of a restore: about 89 ms per key on this machine,
against 0.1 ms for ML-DSA-65, 0.13 ms for the BIP-32 owner and at most 5 µs for a CREATE2 formula.
With "default" (A), a restore costs one leanSPHINCS key per account index however many account
types use it, so it stayed at 89–92 ms for 1 to 10 types. With a label per type (B), it costs one
key per type: 2.0× A for the registry's four types and 10.1× A with ten leanSPHINCS types. A was
never slower than B: they are equal when only one type uses the scheme.

## Caveats

- **leanSPHINCS is real but pinned.** The port covers key generation only, at the revision and
  STANDARD profile the registry pins, with the 36-byte public key. Lean Account has since moved to
  40-byte keys; a new parameter set changes the absolute cost, not which layout generates more keys.
  The AUTOMATED profile (b = 18) costs about 255 times more per key (22.7 s here); a type that used it
  would add that much per account index under B.
- **One thread.** leanSPHINCS keygen splits into 1,024 independent leaves and different keys are
  independent, so a wallet can use several cores. That shortens both layouts' wall time; B still
  does k times the work of A.
- **Not measured:** network calls (the same number of addresses in both layouts), WebAssembly,
  phones, hardware wallets, signing, and nonce or key-index scanning (more nonces only add CREATE2
  formulas, a few µs each).
- **Fixtures.** The account types, constants and addresses are Johann's local experimental
  fixtures (local deployments, not mainnet). Types 3 to 10 of the scaling table are synthetic
  copies of `lean-v1-pq` with another factory. Layout A addresses (below) are not in the registry;
  they come from this code only.

Addresses of the test phrase at deployment nonce 0 (`cargo run --release -p bench --bin addresses`):

| Account | Type | A: "default" | B: label per type |
| ---: | --- | --- | --- |
| 0 | `lean-v1-pq` | `0x8B2010eCA13F183322F86d0923C29730b3062Fb8` | `0x1A1f8c2D2Ec6bC85c6d061860002DCD44e160f6B` |
| 0 | `lean-v1-hybrid` | `0xc3BEFAd486A7360C0D35f775227a3924752c2e05` | `0xbbee931f0099D8Ff6360Ffd5A57a0BAde1A0C868` |
| 0 | `mldsa65-v1` | `0x7647E9157C8641b35277E273c864FF48De89F829` | `0x97dDF08F5387548004F429642a2E8FF540f42fa0` |
| 0 | `pace-mldsa65-v1` | `0xFe3C9Dc63F75f6375545B07b6aD386f55db8c616` | `0xEFb37F3a8B293868985707b661F3761792d63265` |
| 1 | `lean-v1-pq` | `0xA16a96229a34983994678D08D14DbB64655b16f7` | `0x9c8FBC3F5aee744B7682d1701784E31DFE2973Ec` |
| 1 | `lean-v1-hybrid` | `0x46e99f657796B2D54c77DCbB1Dca1278b9c1ffb2` | `0x2bdb2e99cA9b7799Bce2A5b8859dFE9F9e4dE4DA` |
| 1 | `mldsa65-v1` | `0x1d4EBA74E39E1D095840ed9157028e42d7E0F35b` | `0x5067663c4b1f5bcBc970f87809C815E8f816458F` |
| 1 | `pace-mldsa65-v1` | `0x2923563070c80D8a4476a90C24bc39b35132b162` | `0xdDf0596a9f4F9b1adC1992049f033ef0DAdE48a7` |
