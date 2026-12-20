//! Cost of Zcash Bonsai (ZPQ-B2SB-160) keys derived under SLIP-0028:
//! `m/"SLIP-0028"/"133"/account/<script type>/<scheme>/<change>/<index>/{"K"/"0","K"/"1","S"}`.
//!
//! Everything runs on the calling thread: zpq-blake2-160 is built without `std`, so a
//! high-volume key builds its 65,536 leaves on one core, as every other keygen in this repo.
//! Each iteration derives another address index, so nothing is reused across iterations.

use std::hint::black_box;
use std::time::Duration;

use bench::PHRASE;
use criterion::{BatchSize, Criterion, SamplingMode, criterion_group, criterion_main};
use eth_account_types::bip39_seed;
use slip21::{Node, Slip28Path};
use zcash_bonsai::{Mode, inputs, keygen, receiver, restore};

fn root() -> Node {
    Node::master(&bip39_seed(PHRASE, "")).child(Slip28Path::ROOT_LABEL)
}

fn fast_steps(c: &mut Criterion) {
    let root = root();
    let public_key = keygen(&inputs(&root, 0, Mode::Regular, 0, 0), Mode::Regular).public_key();
    let mut index = 0u32;
    let mut group = c.benchmark_group("zcash_step");

    group.bench_function("slip28_inputs", |b| {
        b.iter_batched(
            || {
                index += 1;
                index
            },
            |index| inputs(black_box(&root), 0, Mode::Regular, 0, index),
            BatchSize::SmallInput,
        )
    });

    group.bench_function("zip273_receiver", |b| {
        b.iter_batched(
            || {
                index += 1;
                let mut key = public_key;
                key[20..24].copy_from_slice(&index.to_be_bytes());
                key
            },
            |key| receiver(black_box(&key)),
            BatchSize::SmallInput,
        )
    });

    group.finish();
}

fn keygens(c: &mut Criterion) {
    let root = root();
    let mut index = 1_000_000u32;
    let mut group = c.benchmark_group("zcash_keygen");
    group.sampling_mode(SamplingMode::Flat);

    for (mode, samples, seconds) in [(Mode::Regular, 100, 20), (Mode::HighVolume, 10, 60)] {
        group.sample_size(samples).measurement_time(Duration::from_secs(seconds));
        group.bench_function(mode.scheme(), |b| {
            b.iter_batched(
                || {
                    index += 1;
                    inputs(&root, 0, mode, 0, index)
                },
                |inputs| keygen(black_box(&inputs), mode).public_key(),
                BatchSize::PerIteration,
            )
        });
    }

    group.finish();
}

/// A regular account restored from scratch: 20 unused addresses on each change, 40 keys.
/// With one used address at external index 0, the external scan goes one further: 41 keys.
fn restores(c: &mut Criterion) {
    let root = root();
    let mut account = 0u32;
    let mut group = c.benchmark_group("zcash_restore");
    group.sampling_mode(SamplingMode::Flat).sample_size(20).measurement_time(Duration::from_secs(60));

    group.bench_function("regular_empty_account", |b| {
        b.iter_batched(
            || {
                account += 1;
                account
            },
            |account| restore(black_box(&root), account, Mode::Regular, |_, _, _| false),
            BatchSize::PerIteration,
        )
    });

    group.bench_function("regular_one_used", |b| {
        b.iter_batched(
            || {
                account += 1;
                account
            },
            |account| restore(black_box(&root), account, Mode::Regular, |change, index, _| (change, index) == (0, 0)),
            BatchSize::PerIteration,
        )
    });

    group.finish();
}

criterion_group!(benches, fast_steps, keygens, restores);
criterion_main!(benches);
