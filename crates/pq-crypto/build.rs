//! Compiles the vendored Falcon reference implementation (see falcon/VENDORED.md).

fn main() {
    const SOURCES: [&str; 10] = [
        "codec.c", "common.c", "falcon.c", "fft.c", "fpr.c", "keygen.c", "rng.c", "shake.c",
        "sign.c", "vrfy.c",
    ];

    // The public names of falcon.h, renamed so they cannot clash with another Falcon or
    // SHAKE in the app's link (PQClean, a second Falcon copy): the iOS static library
    // exports every global symbol. src/falcon.rs links to the renamed ones.
    const PUBLIC_NAMES: [&str; 18] = [
        "falcon_expand_privkey",
        "falcon_get_logn",
        "falcon_keygen_make",
        "falcon_make_public",
        "falcon_sign_dyn",
        "falcon_sign_dyn_finish",
        "falcon_sign_start",
        "falcon_sign_tree",
        "falcon_sign_tree_finish",
        "falcon_verify",
        "falcon_verify_finish",
        "falcon_verify_start",
        "shake256_extract",
        "shake256_flip",
        "shake256_init",
        "shake256_init_prng_from_seed",
        "shake256_init_prng_from_system",
        "shake256_inject",
    ];

    let mut build = cc::Build::new();
    for source in SOURCES {
        build.file(format!("falcon/{source}"));
    }
    for name in PUBLIC_NAMES {
        build.define(name, format!("chainkit_pq_{name}").as_str());
    }
    build
        .include("falcon")
        // The internal names: falcon_inner_* by default.
        .define("FALCON_PREFIX", "chainkit_pq_falcon_inner")
        .define("FALCON_FPEMU", "1")
        .define("FALCON_FPNATIVE", "0")
        .define("FALCON_RAND_GETENTROPY", "0")
        .define("FALCON_RAND_URANDOM", "0")
        .define("FALCON_RAND_WIN32", "0")
        .opt_level(3)
        .warnings(false);

    let target = std::env::var("TARGET").unwrap_or_default();
    if target.starts_with("wasm32") {
        build.include("falcon/wasm-include").flag("-ffreestanding");
    }
    build.compile("falcon");

    println!("cargo:rerun-if-changed=falcon");
    println!("cargo:rerun-if-changed=build.rs");
}
