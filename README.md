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
| `crates/slip21` | SLIP-0021 derivation and the SLIP-0028 paths (account-based and UTXO form), plus input values longer than 32 bytes, `no_std`. Tested against the SLIP-0021 vectors. |
| `crates/lean-sphincs` | leanSPHINCS key generation, a port of `keygen` in [`evm/sphincs.py`](https://github.com/ethereum/lean-sphincs/blob/79f5ff35279a9925965e460dd00649b293465926/evm/sphincs.py) at the revision the registry pins. `no_std`, keygen only. |
| `crates/pq-crypto` | Post-quantum keys and signatures (ML-DSA-44/65/87, SLH-DSA, Falcon), copied from chain-kit, plus the leanSPHINCS keygen. Meant as a shared library to build on. |
| `crates/eth-account-types` | The four address formulas, the BIP-32 owner, and `restore()` under both layouts. `registry/` holds the registry's manifests, vectors and creation code. |
| `crates/zcash-bonsai` | Bonsai (ZPQ-B2SB-160) keys of Zcash transparent post-quantum outputs under SLIP-0028, and their ZIP 273 receivers. See [Zcash: Bonsai under SLIP-0028](#zcash-bonsai-under-slip-0028). |
| `crates/bench` | The criterion benchmarks (`restore`, `zcash`) and the tools that print the tables below. |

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
cargo bench -p bench --bench restore               # criterion, about 10 minutes on an M5
LEAN_AUTOMATED=1 cargo bench -p bench --bench restore   # also leanSPHINCS AUTOMATED: 4 more minutes
cargo bench -p bench --bench zcash                 # Zcash Bonsai under SLIP-0028, about 5 minutes
cargo run --release -p bench --bin report -- target/criterion bench-results/<device>
                                                   # raw data + results.md, summary.json for a device
cargo run --release -p bench --bin report -- bench-results/<device>   # tables again from the committed data
cargo run --release -p bench --bin addresses       # addresses of the test phrase under A and B
```

Each device has a folder in [`bench-results/`](bench-results/) with its raw criterion data, the
console log, `results.md` (the tables) and a README with the machine and how it was run.

### On an Android phone

The benchmark runs as a native executable over `adb shell`, without root and without an APK.
[`scripts/android-bench.sh`](scripts/android-bench.sh) builds it for `aarch64-linux-android` with
the NDK's clang as linker and as the C compiler of the Falcon sources (no `.cargo/config.toml`
needed), pushes it to `/data/local/tmp/pqbench`, runs it pinned to one core with `taskset` in chunks
with a 20 s pause between them (`COOL_MIN`, `COOL_MAX` to wait for temperatures instead), logs the
core's frequency residency and the temperatures per chunk (`RETRIES` reruns a throttled chunk),
pulls criterion's output back and deletes `/data/local/tmp/pqbench`. It needs
`rustup target add aarch64-linux-android` and an NDK.

```sh
export ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/29.0.13599879
export ADB=~/Library/Android/sdk/platform-tools/adb
# every group on cpu8 (the Pixel 8a's Cortex-X3), logs to the device folder
scripts/android-bench.sh 8 bench-results/android-pixel8a/x3
# or chosen benchmarks only: each argument is a criterion regex, run as one chunk
scripts/android-bench.sh 4 bench-results/android-pixel8a/a715 '^step/' '^step_slow/'
cargo run --release -p bench --bin report -- target/criterion-android/cpu8 bench-results/android-pixel8a/x3
```

Check the core layout first (`/sys/devices/system/cpu/cpu*/cpufreq/cpuinfo_max_freq` and
`related_cpus`); the script reads temperatures from `dumpsys thermalservice`, since the sysfs
thermal zones need root.

## Results: Pixel 8a (Tensor G3)

Device: Google Pixel 8a (`akita`), Google Tensor G3, Android 17 (build CP3A.261005.005), on
charge. Core: **cpu8, the single Cortex-X3** (up to 2.914 GHz), pinned with `taskset 100`. The
layout was read from the phone, not assumed: cpufreq gives cpu0–3 at up to 1.704 GHz, cpu4–7 at
2.367 GHz and cpu8 at 2.914 GHz as three separate policies (`related_cpus`), and `/proc/cpuinfo`
gives the part numbers 0xd46 (Cortex-A510), 0xd4d (Cortex-A715) and 0xd4e (Cortex-X3).

Build: rustc 1.96.0 for `aarch64-linux-android`, NDK 29.0.13599879 clang (API 30) as linker and
as the C compiler, the same release profile as the desktop (`opt-level = 3`, `lto = "fat"`,
`codegen-units = 1`, no `target-cpu`), criterion 0.8 without default features. The criterion
benchmark runs as a native executable over `adb shell` from `/data/local/tmp/pqbench`, without
root and without an APK, and that directory is deleted afterwards
([`scripts/android-bench.sh`](scripts/android-bench.sh)). Each chunk is one invocation:

```sh
cd /data/local/tmp/pqbench && CRITERION_HOME=/data/local/tmp/pqbench/criterion \
  taskset 100 ./restore --bench --noplot '<criterion regex>'
```

Same criterion settings as on the desktop: 3 s warm-up, 100 samples per step (100 × 4 = 400
leanSPHINCS keys), 50 for SLH-DSA, 30 per restore scenario, 20 per scaling point. Not run on the
phone: leanSPHINCS AUTOMATED, and scaling beyond 5 leanSPHINCS types (the desktop table goes to 10).

**Thermal throttling.** On charge, the phone caps the X3 after about 1.5 to 3 minutes of
continuous load on that one core (the cooling device `thermal-cpufreq-2` engages and the core
drops to 2.15–2.36 GHz). So the run is split into chunks: the two step groups (about 100 s each),
then every restore and scaling point on its own. For every chunk, `thermal.log` has the core's
frequency every 10 s, the seconds it spent at each frequency (cpufreq `time_in_state`), and the
thermal HAL's temperatures before and after (`dumpsys thermalservice`; the sysfs thermal zones
need root). The BIG (X3) sensor read 35–39 °C idle on charge and 44–50 °C after a chunk; the skin
33–37 °C. Cooldown between chunks: at least 60 s and until the BIG and skin sensors were back within 1–2 °C of the start, for the step groups, the restores and scaling A; a fixed 20 s pause for scaling B (the script's default now); the two reruns of B/5 and A/1 started after the phone was back at idle temperatures.

What throttled or was disturbed, and what was done about it:
- In a first pass that ran whole groups, the restore group throttled after about 3 minutes, during
  its last point: `restore/B_per_type/5` took 2.16 s at the capped frequency. It was rerun alone
  after cooling: 1.87 s, the number in the table.
- A first scaling chunk of five points throttled after about 90 s and was thrown away; scaling was
  then run one point per chunk.
- With the 20 s pause, `scaling/B_per_type/5` throttled (32 s of its 50 s below 2.914 GHz). It was
  rerun once the phone was back at idle temperatures.
- `scaling/A_default/1` was disturbed: something else already kept cpu8 at 2.9 GHz, with the BIG
  sensor at 60 °C, when it started, and it took 203 ms against 185 ms for the same work in the
  restore table. It was rerun: 187 ms.
- Every number below was measured at 2.914 GHz: its chunk spent at most 0.7 s below it, except
  the first-pass restore chunk, whose cap came after its first 180 s, which covered the other
  five restore points (the frequency samples every 10 s show it). The replaced runs are still in
  `console.log` and `thermal.log`.

The tables show criterion's median of the per-iteration time with its bootstrap 95% confidence interval; p5 – p95 are percentiles of the per-sample means. Each iteration gets fresh inputs (another account index, seed or nonce). A restore starts from the phrase: BIP-39 seed, `m/"SLIP-0028"`, then for each account index every key and one address per type at deployment nonce 0. Raw data and logs: [`bench-results/android-pixel8a/`](bench-results/android-pixel8a/).

Phone against the M5 (one performance core): leanSPHINCS keygen 184.85 ms against 88.95 ms, **2.08×** slower; ML-DSA-65 keygen 260.96 µs against 107.57 µs, **2.43×** slower.

### Cost of each step

| Step | Median | 95% CI of median | p5 – p95 | Samples × iterations per sample | Runs per restore |
| --- | ---: | ---: | ---: | ---: | --- |
| BIP-39 seed (PBKDF2-HMAC-SHA512, 2048 rounds) | 938.55 µs | 938.10 µs – 939.30 µs | 935.51 µs – 942.26 µs | 100 × 101 | once |
| SLIP-21 node `m/"SLIP-0028"` from the seed | 1.86 µs | 1.86 µs – 1.86 µs | 1.84 µs – 1.87 µs | 100 × 26411 | once |
| SLIP-21 `Key(N)` 6 levels below it | 5.58 µs | 5.58 µs – 5.59 µs | 5.56 µs – 7.65 µs | 100 × 8837 | once per key |
| secp256k1 owner: BIP-32 `m/44'/60'/a'/0/0` + address | 301.59 µs | 301.43 µs – 301.71 µs | 300.76 µs – 302.51 µs | 100 × 202 | once per account index |
| ML-DSA-65 keygen (FIPS 204, `ml-dsa` 0.1.3) | 260.96 µs | 260.81 µs – 261.05 µs | 259.53 µs – 262.19 µs | 100 × 202 | once per ML-DSA-65 key |
| leanSPHINCS keygen, STANDARD (b = 10) | 184.85 ms | 184.69 ms – 184.99 ms | 184.03 ms – 187.66 ms | 100 × 4 | once per leanSPHINCS key |
| CREATE2 formula `lean-v1-pq` | 1.68 µs | 1.67 µs – 1.68 µs | 1.65 µs – 1.70 µs | 100 × 28886 | once per type and nonce |
| CREATE2 formula `lean-v1-hybrid` | 2.16 µs | 2.15 µs – 2.16 µs | 2.12 µs – 2.18 µs | 100 × 22624 | once per type and nonce |
| CREATE2 formula `mldsa65-v1` | 9.91 µs | 9.89 µs – 9.96 µs | 9.73 µs – 10.07 µs | 100 × 4444 | once per type |
| CREATE2 formula `pace-mldsa65-v1` | 7.54 µs | 7.47 µs – 7.58 µs | 7.36 µs – 7.67 µs | 100 × 5807 | once per type |
| _For scale: SLH-DSA-SHA2-128s keygen_ | 24.77 ms | 24.75 ms – 24.94 ms | 24.19 ms – 25.49 ms | 50 × 13 | not used |

### Restore with the registry's 4 types

| Account indices | A: "default", median (95% CI) | B: label per type, median (95% CI) | B / A |
| ---: | ---: | ---: | ---: |
| 1 | 185.38 ms (185.14 ms – 186.75 ms) | 372.60 ms (372.56 ms – 374.49 ms) | 2.01× |
| 3 | 565.48 ms (562.62 ms – 569.40 ms) | 1.12 s (1.12 s – 1.13 s) | 1.99× |
| 5 | 940.83 ms (939.16 ms – 943.62 ms) | 1.88 s (1.87 s – 1.88 s) | 1.99× |

### Scaling with the number of leanSPHINCS account types (1 account index)

| leanSPHINCS types | A: "default", median (95% CI) | B: label per type, median (95% CI) | B / A |
| ---: | ---: | ---: | ---: |
| 1 | 187.25 ms (186.90 ms – 187.35 ms) | 186.61 ms (186.09 ms – 190.13 ms) | 1.00× |
| 2 | 186.77 ms (186.43 ms – 187.18 ms) | 377.01 ms (374.21 ms – 377.67 ms) | 2.02× |
| 3 | 186.52 ms (186.15 ms – 186.88 ms) | 562.29 ms (559.31 ms – 564.98 ms) | 3.01× |
| 4 | 186.98 ms (186.72 ms – 187.17 ms) | 756.05 ms (750.12 ms – 758.24 ms) | 4.04× |
| 5 | 186.83 ms (186.50 ms – 187.05 ms) | 934.51 ms (930.85 ms – 936.80 ms) | 5.00× |

### Other devices

Each folder has the machine, how it was run, the full tables and the raw data.

- [Apple M5, one performance core](bench-results/apple-m5/) (macOS, desktop): leanSPHINCS keygen 88.95 ms; restore of the 4 types for one account index 88.37 ms under A, 177.40 ms under B (B/A 2.01×); scaling 1–10 leanSPHINCS types, B/A up to 10.11×.

## Conclusion

Generating leanSPHINCS keys is the whole cost of a restore: about 185 ms per key on the Pixel 8a's
Cortex-X3 core (89 ms on an Apple M5), against 0.26 ms for ML-DSA-65, 0.30 ms for the BIP-32 owner
and at most 10 µs for a CREATE2 formula. With "default" (A), a restore costs one leanSPHINCS key per
account index however many account types use it, so on the phone it stayed at 187 ms for 1 to 5
leanSPHINCS types. With a label per type (B), it costs one key per type: 2.0× A for the registry's
four types (373 ms against 185 ms for one account index, 1.88 s against 0.94 s for five) and 5.0×
A with five leanSPHINCS types (935 ms against 187 ms; on the M5, 10.1× with ten). A was never
slower than B: they are equal when only one type uses the scheme.

## Zcash: Bonsai under SLIP-0028

[Bonsai](https://zips.z.cash/zip-0274) (ZPQ-B2SB-160, ZIP 274) is the hash-based signature
proposed for Zcash transparent outputs ([ZIP 273](https://zips.z.cash/zip-0273)). Its key
generation takes a 40-byte secret `K`, a 20-byte public seed `S` and a mode: regular (512 leaves of
the top tree, signing budget 2^21) or high-volume (all 65,536 leaves, 2^28). `crates/zcash-bonsai`
derives `K` and `S` under the UTXO form of SLIP-0028, with the scheme labels of the proposed
SLIP-0027 registry entry (`slip27-bonsai` branch of the slips repository):

```text
K   m / "SLIP-0028" / "133" / account / script type / scheme / change / index / "K" / "0"   bytes 0..32
    m / "SLIP-0028" / "133" / account / script type / scheme / change / index / "K" / "1"   bytes 32..40
S   m / "SLIP-0028" / "133" / account / script type / scheme / change / index / "S"
```

| Mode | Script type (provisional) | Scheme label (proposed) |
| --- | --- | --- |
| regular | `zip273-bonsai` | `ZPQ-B2SB-160-regular` |
| high-volume | `zip273-bonsai-hv` | `ZPQ-B2SB-160-high-volume` |

`K` is the first input value longer than the 32 bytes of a SLIP-0021 key, so it takes the block
labels `"0"`, `"1"` that SLIP-0027 had only envisaged. The two modes are two scheme labels, since
the same `K` and `S` give different public keys in the two modes. The key itself comes from the
reference implementation, [`zpq-blake2-160`](https://github.com/valargroup/bonsai) `=0.4.0`
(the revision whose parameter hash ZIP 333 pins), built without `std` so that a high-volume key
is built on one thread. The receiver is ZIP 273's: scheme byte 1, then
`BLAKE2b-256("ZcashIP273Script", 0x28 || pk || 0xba)`.

`cargo test -p zcash-bonsai` checks: the ZIP 273 worked example of a commitment; public keys of
the reference KAT (`vectors/kat.json`) in both modes; that `K` and `S` are the SLIP-0021 keys at
the full path, derived label by label from the master secret; the two Bonsai vectors of the
proposed `slip-0027/vectors.json`, whose public key hashes come from a separate Python keygen in
`testvectors.py`; and the discovery gap (40 keys for an empty account, 44 with one used address
at external index 3).

**Not ZIP 333.** Zcash's own draft for these keys, [ZIP 333](https://zips.z.cash/zip-0333),
derives `K || S` with ZIP 32 registered key derivation
(`m_pq / 333' / coin_type' / account' / scope' / (index', [scheme, mode])`), not with SLIP-0028.
The same phrase therefore gives different Bonsai keys here and in a ZIP 333 wallet.

### Results: Apple M5, `cargo bench -p bench --bench zcash`

One performance core, same release profile as above. Log in
[`bench-results/apple-m5/zcash-console.log`](bench-results/apple-m5/zcash-console.log).

| Step | Time | Per restore |
| --- | ---: | --- |
| SLIP-0028 `K` and `S` from `m/"SLIP-0028"` (10 HMAC-SHA512) | 5.72 µs | once per address |
| ZIP 273 receiver (BLAKE2b-256) | 71 ns | once per address |
| Bonsai keygen, regular | 15.15 ms | once per address |
| Bonsai keygen, high-volume (one thread) | 1.976 s | once per address |
| Restore of an empty regular account (2 × 20 addresses) | 607.6 ms | |
| Restore of a regular account, one used address (41 addresses) | 632.0 ms | |

Key generation is the whole cost again: the SLIP-0028 derivation is 0.04 % of a regular key.
Because of the gap limit, the smallest restore of one script type in one account builds 40 keys,
and the restore stops at the first account with no used address, so a restored regular wallet
pays at least 0.6 s on the M5. The same restore with high-volume keys would build 40 keys of
about 2 s each, about 79 s on one core (not measured as a whole). Not run on the phone yet.

## SLIP-0028 check of this repo

Every post-quantum key in this repo is generated from a SLIP-0021 key at a SLIP-0028 path:
`Slip28Path::key_from_root` (Ethereum, account-based form) and `Slip28UtxoPath` with
`input_value` (Zcash, UTXO form), both from the node `m / "SLIP-0028"` of the BIP-39 seed. Integer
labels are encoded in decimal ASCII, and every label is checked against the 110-byte limit. What
does not follow the current drafts:

- **Layout A uses `"default"` for a coin with four address kinds.** SLIP-0028 says a wallet
  SHOULD use `"default"` only when the addresses of a coin are all of one kind. Layout B, a label
  per account type, is what the draft asks for; A is here as the measured alternative.
- **`erc-8499/lean-sphincs-v1` is not a SLIP-0027 scheme label.** leanSPHINCS has no row in the
  registry, and its input label `"seed"` is ours. It needs a registry row, as Bonsai now has one in
  the proposed change.
- **The secp256k1 owner of `lean-v1-hybrid`** is BIP-32 `m/44'/60'/account'/0/0`. SLIP-0028
  allows this for an existing address or public derivation, with the same account index, which it
  has.
- **The benchmarks' scaffolding** derives timing seeds under the scheme label `"bench"`, and the
  SLH-DSA reference keygen takes one 48-byte blob, not the three input values `SK.seed`, `SK.prf`
  and `PK.seed` of SLIP-0027. Neither is a wallet key.
- **Account discovery** is implemented for Zcash (gap of 20 per change). The Ethereum restore
  derives fixed account indices for the measurement and does not stop at the first unused account.

## Caveats

- **leanSPHINCS is real but pinned.** The port covers key generation only, at the revision and
  STANDARD profile the registry pins, with the 36-byte public key. Lean Account has since moved to
  40-byte keys; a new parameter set changes the absolute cost, not which layout generates more keys.
  The AUTOMATED profile (b = 18) costs about 255 times more per key (22.7 s on the M5; not run
  on the phone); a type that used it
  would add that much per account index under B.
- **One thread.** leanSPHINCS keygen splits into 1,024 independent leaves and different keys are
  independent, so a wallet can use several cores. That shortens both layouts' wall time; B still
  does k times the work of A.
- **Not measured:** network calls (the same number of addresses in both layouts), WebAssembly,
  the phone's slower cores (Cortex-A715, A510), hardware wallets, signing, and nonce or key-index scanning (more nonces only add CREATE2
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
