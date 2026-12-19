# Pixel 8a (Tensor G3), Cortex-X3 core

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
([`scripts/android-bench.sh`](../../scripts/android-bench.sh)). Each chunk is one invocation:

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

Files: [`x3/console.log`](x3/console.log), [`x3/thermal.log`](x3/thermal.log), [`x3/criterion/`](x3/criterion/) (raw estimates and samples), [`x3/results.md`](x3/results.md) and [`x3/summary.json`](x3/summary.json) (`cargo run --release -p bench --bin report -- bench-results/android-pixel8a/x3`).

Phone against the M5 (one performance core): leanSPHINCS keygen 184.85 ms against 88.95 ms, **2.08×** slower; ML-DSA-65 keygen 260.96 µs against 107.57 µs, **2.43×** slower.

## Cost of each step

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

## Restore with the registry's 4 types

| Account indices | A: "default", median (95% CI) | B: label per type, median (95% CI) | B / A |
| ---: | ---: | ---: | ---: |
| 1 | 185.38 ms (185.14 ms – 186.75 ms) | 372.60 ms (372.56 ms – 374.49 ms) | 2.01× |
| 3 | 565.48 ms (562.62 ms – 569.40 ms) | 1.12 s (1.12 s – 1.13 s) | 1.99× |
| 5 | 940.83 ms (939.16 ms – 943.62 ms) | 1.88 s (1.87 s – 1.88 s) | 1.99× |

## Scaling with the number of leanSPHINCS account types (1 account index)

| leanSPHINCS types | A: "default", median (95% CI) | B: label per type, median (95% CI) | B / A |
| ---: | ---: | ---: | ---: |
| 1 | 187.25 ms (186.90 ms – 187.35 ms) | 186.61 ms (186.09 ms – 190.13 ms) | 1.00× |
| 2 | 186.77 ms (186.43 ms – 187.18 ms) | 377.01 ms (374.21 ms – 377.67 ms) | 2.02× |
| 3 | 186.52 ms (186.15 ms – 186.88 ms) | 562.29 ms (559.31 ms – 564.98 ms) | 3.01× |
| 4 | 186.98 ms (186.72 ms – 187.17 ms) | 756.05 ms (750.12 ms – 758.24 ms) | 4.04× |
| 5 | 186.83 ms (186.50 ms – 187.05 ms) | 934.51 ms (930.85 ms – 936.80 ms) | 5.00× |
