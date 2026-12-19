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
