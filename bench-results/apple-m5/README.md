# Apple M5 (desktop)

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
inputs (another account index, seed or nonce). The tables show criterion's median of the
per-iteration time with its bootstrap 95% confidence interval; p5 – p95 are percentiles of the
per-sample means. (The `time:` line in criterion's console log is its mean or slope estimate, so
it can differ slightly.)

How it was run, from the repository root:

```sh
LEAN_AUTOMATED=1 cargo bench -p bench --bench restore   # one run, about 14 minutes
cargo run --release -p bench --bin report -- target/criterion bench-results/apple-m5
```

Files: [`console.log`](console.log) (criterion's console output), [`criterion/`](criterion/) (raw
estimates and samples), [`results.md`](results.md) and [`summary.json`](summary.json) (made by
`cargo run --release -p bench --bin report -- bench-results/apple-m5`).

## Cost of each step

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

## Restore with the registry's 4 types

| Account indices | A: "default", median (95% CI) | B: label per type, median (95% CI) | B / A |
| ---: | ---: | ---: | ---: |
| 1 | 88.37 ms (88.31 ms – 88.88 ms) | 177.40 ms (177.08 ms – 178.42 ms) | 2.01× |
| 3 | 266.09 ms (264.20 ms – 269.07 ms) | 526.98 ms (525.85 ms – 530.10 ms) | 1.98× |
| 5 | 439.14 ms (438.81 ms – 440.40 ms) | 925.16 ms (910.12 ms – 934.75 ms) | 2.11× |

## Scaling with the number of leanSPHINCS account types (1 account index)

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
