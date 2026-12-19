//! Turns criterion's output into the Markdown tables of a device's results folder.
//!
//! - `report <criterion dir> <results dir>` copies the raw estimates and samples of a run
//!   (`target/criterion` after `cargo bench`, or what `scripts/android-bench.sh` pulled from a
//!   phone) to `<results dir>/criterion` and writes `results.md` and `summary.json` there.
//! - `report <results dir>` regenerates `results.md` and `summary.json` from the
//!   `<results dir>/criterion` already in the repo, e.g. `bench-results/apple-m5`.
//!
//! For each benchmark: the median of the per-iteration times with criterion's bootstrap 95%
//! confidence interval, and the 5th and 95th percentiles of the per-sample means.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use bench::{ACCOUNT_COUNTS, LAYOUT_A, LAYOUT_B, LEAN_TYPE_COUNTS, STEPS};
use serde_json::{Value, json};

struct Estimate {
    median: f64,
    ci_low: f64,
    ci_high: f64,
    p5: f64,
    p95: f64,
    samples: usize,
    iterations: u64,
}

fn main() {
    let args: Vec<PathBuf> = std::env::args().skip(1).map(PathBuf::from).collect();
    let (source, out) = match args.as_slice() {
        [out] => (None, out.clone()),
        [criterion, out] => (Some(criterion.clone()), out.clone()),
        _ => {
            eprintln!("usage: report [<criterion dir>] <results dir>");
            std::process::exit(2);
        }
    };

    // A run is copied into the results folder first; the tables are always made from the copy.
    let raw = out.join("criterion");
    if let Some(source) = source {
        if collect(&source).is_empty() {
            eprintln!("no criterion results in {}: run the benchmark first", source.display());
            std::process::exit(1);
        }
        // copy_raw empties `raw` first, so it must not be the source itself.
        if source.canonicalize().ok() != raw.canonicalize().ok() {
            copy_raw(&source, &raw);
        }
    }

    let estimates = collect(&raw);
    if estimates.is_empty() {
        eprintln!("no criterion results in {}", raw.display());
        std::process::exit(1);
    }

    let markdown = tables(&estimates);
    print!("{markdown}");

    fs::write(out.join("results.md"), &markdown).unwrap();
    fs::write(out.join("summary.json"), serde_json::to_string_pretty(&summary(&estimates)).unwrap() + "\n").unwrap();
    eprintln!("wrote {}", out.display());
}

/// Every benchmark under `dir`, keyed by its full id ("group/function[/parameter]").
fn collect(dir: &Path) -> BTreeMap<String, Estimate> {
    let mut found = BTreeMap::new();

    for benchmark in walk(dir).into_iter().filter(|p| p.ends_with("new/benchmark.json")) {
        let new = benchmark.parent().unwrap();
        let meta = read(&benchmark);
        let estimates = read(&new.join("estimates.json"));
        let sample = read(&new.join("sample.json"));

        let iters: Vec<f64> = sample["iters"].as_array().unwrap().iter().map(|v| v.as_f64().unwrap()).collect();
        let times: Vec<f64> = sample["times"].as_array().unwrap().iter().map(|v| v.as_f64().unwrap()).collect();
        let mut per_iteration: Vec<f64> = times.iter().zip(&iters).map(|(t, i)| t / i).collect();
        per_iteration.sort_by(f64::total_cmp);

        let median = &estimates["median"];
        found.insert(
            meta["full_id"].as_str().unwrap().to_string(),
            Estimate {
                median: median["point_estimate"].as_f64().unwrap(),
                ci_low: median["confidence_interval"]["lower_bound"].as_f64().unwrap(),
                ci_high: median["confidence_interval"]["upper_bound"].as_f64().unwrap(),
                p5: percentile(&per_iteration, 0.05),
                p95: percentile(&per_iteration, 0.95),
                samples: per_iteration.len(),
                iterations: iters.iter().sum::<f64>() as u64,
            },
        );
    }

    found
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    let position = q * (sorted.len() - 1) as f64;
    let (low, high) = (position.floor() as usize, position.ceil() as usize);
    sorted[low] + (sorted[high] - sorted[low]) * (position - low as f64)
}

fn tables(estimates: &BTreeMap<String, Estimate>) -> String {
    let mut md = String::new();

    // Steps.
    writeln!(md, "### Cost of each step\n").unwrap();
    writeln!(md, "| Step | Median | 95% CI of median | p5 – p95 | Samples × iterations per sample | Runs per restore |").unwrap();
    writeln!(md, "| --- | ---: | ---: | ---: | ---: | --- |").unwrap();
    for (id, what, when) in STEPS {
        let Some(e) = estimates.get(&format!("step/{id}")).or_else(|| estimates.get(&format!("step_slow/{id}"))) else {
            continue;
        };
        writeln!(
            md,
            "| {what} | {} | {} – {} | {} – {} | {} × {} | {when} |",
            fmt(e.median),
            fmt(e.ci_low),
            fmt(e.ci_high),
            fmt(e.p5),
            fmt(e.p95),
            e.samples,
            e.iterations / e.samples as u64
        )
        .unwrap();
    }

    // End-to-end restores, when they were run.
    if estimates.keys().any(|id| id.starts_with("restore/")) {
        writeln!(md, "\n### Restore with the registry's 4 types\n").unwrap();
        layout_table(&mut md, estimates, "restore", "Account indices", ACCOUNT_COUNTS.into_iter());
    }

    if estimates.keys().any(|id| id.starts_with("scaling/")) {
        writeln!(md, "\n### Scaling with the number of leanSPHINCS account types (1 account index)\n").unwrap();
        layout_table(&mut md, estimates, "scaling", "leanSPHINCS types", LEAN_TYPE_COUNTS);
    }

    md
}

fn layout_table(md: &mut String, estimates: &BTreeMap<String, Estimate>, group: &str, column: &str, parameters: impl Iterator<Item = u32>) {
    writeln!(md, "| {column} | A: \"default\", median (95% CI) | B: label per type, median (95% CI) | B / A |").unwrap();
    writeln!(md, "| ---: | ---: | ---: | ---: |").unwrap();

    for parameter in parameters {
        let a = estimates.get(&format!("{group}/{LAYOUT_A}/{parameter}"));
        let b = estimates.get(&format!("{group}/{LAYOUT_B}/{parameter}"));
        let (Some(a), Some(b)) = (a, b) else { continue };

        writeln!(
            md,
            "| {parameter} | {} ({} – {}) | {} ({} – {}) | {:.2}× |",
            fmt(a.median),
            fmt(a.ci_low),
            fmt(a.ci_high),
            fmt(b.median),
            fmt(b.ci_low),
            fmt(b.ci_high),
            b.median / a.median
        )
        .unwrap();
    }
}

fn summary(estimates: &BTreeMap<String, Estimate>) -> Value {
    let entries: serde_json::Map<String, Value> = estimates
        .iter()
        .map(|(id, e)| {
            let value = json!({
                "median_ns": e.median,
                "median_ci95_ns": [e.ci_low, e.ci_high],
                "p5_ns": e.p5,
                "p95_ns": e.p95,
                "samples": e.samples,
                "iterations": e.iterations,
            });
            (id.clone(), value)
        })
        .collect();

    json!({ "unit": "nanoseconds per iteration", "benchmarks": entries })
}

/// The `new/` estimates, samples and ids of every benchmark, without criterion's reports.
fn copy_raw(criterion: &Path, out: &Path) {
    let _ = fs::remove_dir_all(out);

    for file in walk(criterion) {
        let name = file.file_name().unwrap().to_str().unwrap();
        let wanted = file.parent().is_some_and(|p| p.ends_with("new"))
            && matches!(name, "benchmark.json" | "estimates.json" | "sample.json" | "tukey.json");
        if !wanted {
            continue;
        }

        let target = out.join(file.strip_prefix(criterion).unwrap());
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(&file, &target).unwrap();
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };

    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(walk(&path));
        } else {
            files.push(path);
        }
    }
    files
}

fn read(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))).unwrap()
}

fn fmt(ns: f64) -> String {
    if ns < 1_000.0 {
        format!("{ns:.0} ns")
    } else if ns < 1_000_000.0 {
        format!("{:.2} µs", ns / 1e3)
    } else if ns < 1_000_000_000.0 {
        format!("{:.2} ms", ns / 1e6)
    } else {
        format!("{:.2} s", ns / 1e9)
    }
}
