//! Restore cost of two SLIP-0028 layouts for Ethereum post-quantum accounts.
//!
//! A ("default"): `m/"SLIP-0028"/"60"/account/"default"/scheme/"0"/"seed"`, one key per scheme.
//! B (per type):  `m/"SLIP-0028"/"60"/account/<type label>/scheme/"0"/"seed"`, one key per type.
//!
//! Everything runs on the calling thread: no rayon, no threads (criterion is built without its
//! default features, which would pull rayon in for its analysis). Each iteration gets fresh
//! inputs (another account index, seed or nonce) so nothing can be reused across iterations.
//!
//! `LEAN_AUTOMATED=1` also times leanSPHINCS keygen with the AUTOMATED profile (~20 s a key).

use std::hint::black_box;
use std::time::Duration;

use bench::{ACCOUNT_COUNTS, LAYOUT_A, LAYOUT_B, LEAN_TYPE_COUNTS, PHRASE, scaled_types};
use criterion::{BatchSize, BenchmarkId, Criterion, SamplingMode, criterion_group, criterion_main};
use eth_account_types::{AccountType, Layout, Root, Scheme, bip39_seed, owner_address, registry, restore};
use pq_crypto::Algorithm;
use pq_crypto::lean_sphincs::{self, Profile};
use slip21::{Node, Slip28Path};

/// A SLIP-0028 `Key(N)` that differs per `n`: a fresh keygen seed for each iteration.
fn key_seed(root: &Node, n: u32) -> [u8; 32] {
    let path = Slip28Path {
        coin: 60,
        account: n,
        script_type: "default",
        scheme: "bench",
        key_index: 0,
        input: "seed",
    };
    path.key_from_root(root)
}

fn fast_steps(c: &mut Criterion) {
    let seed = bip39_seed(PHRASE, "");
    let root = Node::master(&seed).child(Slip28Path::ROOT_LABEL);
    let mut group = c.benchmark_group("step");
    let mut n = 0u32;
    let mut next = move || {
        n = n.wrapping_add(1);
        n % (1 << 31)
    };

    group.bench_function("bip39_seed", |b| {
        b.iter_batched(|| next().to_string(), |passphrase| bip39_seed(black_box(PHRASE), &passphrase), BatchSize::SmallInput)
    });

    group.bench_function("slip21_root", |b| {
        b.iter_batched(
            || {
                let mut s = seed;
                s[..4].copy_from_slice(&next().to_be_bytes());
                s
            },
            |s| Node::master(black_box(&s)).child(Slip28Path::ROOT_LABEL),
            BatchSize::SmallInput,
        )
    });

    group.bench_function("slip21_key", |b| b.iter_batched(&mut next, |n| key_seed(black_box(&root), n), BatchSize::SmallInput));

    group.bench_function("ecdsa_owner", |b| {
        b.iter_batched(&mut next, |account| owner_address(black_box(&seed), account), BatchSize::SmallInput)
    });

    group.bench_function("mldsa65_keygen", |b| {
        b.iter_batched(
            || key_seed(&root, next()),
            |k| pq_crypto::public_key(Algorithm::MlDsa65, black_box(&k)).unwrap(),
            BatchSize::SmallInput,
        )
    });

    // The formulas, with a fresh nonce (Lean) or a fresh public key (ML-DSA) per iteration.
    let lean_key = lean_sphincs::keygen(&key_seed(&root, 0), Profile::Standard).to_vec();
    let mldsa_key = pq_crypto::public_key(Algorithm::MlDsa65, &key_seed(&root, 0)).unwrap();
    let owner = owner_address(&seed, 0);
    for account_type in registry() {
        let template = match account_type.scheme {
            Scheme::LeanSphincs => lean_key.clone(),
            Scheme::MlDsa65 => mldsa_key.clone(),
        };

        group.bench_function(format!("create2_{}", account_type.label), |b| {
            b.iter_batched(
                || {
                    let n = next();
                    let mut key = template.clone();
                    if account_type.scheme == Scheme::MlDsa65 {
                        key[..4].copy_from_slice(&n.to_be_bytes());
                    }
                    (key, n as u64)
                },
                |(key, nonce)| account_type.address(black_box(&key), Some(&owner), nonce),
                BatchSize::SmallInput,
            )
        });
    }

    group.finish();
}

fn slow_steps(c: &mut Criterion) {
    let root = Node::master(&bip39_seed(PHRASE, "")).child(Slip28Path::ROOT_LABEL);
    let mut n = 1_000_000u32;
    let mut group = c.benchmark_group("step_slow");
    group.sampling_mode(SamplingMode::Flat).sample_size(100).measurement_time(Duration::from_secs(60));

    group.bench_function("lean_sphincs_keygen", |b| {
        b.iter_batched(
            || {
                n += 1;
                key_seed(&root, n)
            },
            |k| lean_sphincs::keygen(black_box(&k), Profile::Standard),
            BatchSize::PerIteration,
        )
    });

    group.sample_size(50).measurement_time(Duration::from_secs(15));
    group.bench_function("ref_slh_dsa_sha2_128s_keygen", |b| {
        b.iter_batched(
            || {
                n += 1;
                let mut s = [0u8; 48];
                s[..32].copy_from_slice(&key_seed(&root, n));
                s
            },
            |s| pq_crypto::public_key(Algorithm::SlhDsaSha2_128s, black_box(&s)).unwrap(),
            BatchSize::PerIteration,
        )
    });

    if std::env::var("LEAN_AUTOMATED").is_ok_and(|v| v == "1") {
        group.sample_size(10).warm_up_time(Duration::from_secs(1)).measurement_time(Duration::from_secs(200));
        group.bench_function("ref_lean_sphincs_automated_keygen", |b| {
            b.iter_batched(
                || {
                    n += 1;
                    key_seed(&root, n)
                },
                |k| lean_sphincs::keygen(black_box(&k), Profile::Automated),
                BatchSize::PerIteration,
            )
        });
    }

    group.finish();
}

/// One restore from the phrase: BIP-39 seed, `m/"SLIP-0028"`, then `count` account indices
/// starting at `first`, one address per account type at deployment nonce 0.
fn restore_from_phrase(types: &[AccountType], first: u32, count: u32, layout: Layout) -> Vec<[u8; 20]> {
    let root = Root::new(&bip39_seed(PHRASE, ""));

    (first..first + count)
        .flat_map(|account| restore(&root, account, types, layout).addresses)
        .map(|(_, address)| address)
        .collect()
}

fn bench_layouts(c: &mut Criterion, group_name: &str, scenarios: &[(u32, Vec<AccountType>, u32)], samples: usize) {
    let mut group = c.benchmark_group(group_name);
    group.sampling_mode(SamplingMode::Flat).sample_size(samples).measurement_time(Duration::from_secs(20));
    let mut first = 0u32;

    for (parameter, types, accounts) in scenarios {
        for (id, layout) in [(LAYOUT_A, Layout::Default), (LAYOUT_B, Layout::PerType)] {
            group.bench_with_input(BenchmarkId::new(id, parameter), types, |b, types| {
                b.iter_batched(
                    || {
                        first += accounts;
                        first
                    },
                    |first| restore_from_phrase(black_box(types), first, *accounts, layout),
                    BatchSize::PerIteration,
                )
            });
        }
    }

    group.finish();
}

fn restores(c: &mut Criterion) {
    let scenarios: Vec<(u32, Vec<AccountType>, u32)> = ACCOUNT_COUNTS.iter().map(|&n| (n, registry(), n)).collect();
    bench_layouts(c, "restore", &scenarios, 30);
}

fn scaling(c: &mut Criterion) {
    let scenarios: Vec<(u32, Vec<AccountType>, u32)> = LEAN_TYPE_COUNTS.map(|k| (k, scaled_types(k), 1)).collect();
    bench_layouts(c, "scaling", &scenarios, 20);
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(Duration::from_secs(3));
    targets = fast_steps, slow_steps, restores, scaling
}
criterion_main!(benches);
