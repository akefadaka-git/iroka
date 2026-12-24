use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::process::Command;

const INGA_SOURCE_COMMIT: &str = "80ac0530bbe44065c7ab6a18d745f8dbd7f61e49";
const D5_IMPLEMENTATION_BASE: &str = "80ac0530bbe44065c7ab6a18d745f8dbd7f61e49";
const CIRCUIT_MANIFEST_BLOB: &str = "git-blob-sha1:c4251e43a5575870b3114b7eed01dc14b5a83d82";

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("manifest directory");
    let source_paths = [
        "Cargo.toml",
        "build.rs",
        "src/lib.rs",
        "src/neurogenetic.rs",
        "src/inga_adapter.rs",
        "src/result_v2.rs",
        "circuits/inga-circuit-manifest.json",
    ];
    let rustc = Command::new(env::var("RUSTC").expect("rustc path"))
        .arg("-Vv")
        .output()
        .expect("query rustc version");
    if !rustc.status.success() {
        panic!("cannot establish rustc build identity");
    }
    let rustc_version = String::from_utf8(rustc.stdout).expect("rustc version is UTF-8");
    println!("cargo:rerun-if-env-changed=RUSTC");
    println!("cargo:rerun-if-env-changed=TARGET");
    println!("cargo:rerun-if-env-changed=PROFILE");
    let target = env::var("TARGET").expect("target triple");
    let profile = env::var("PROFILE").expect("build profile");
    let features = env::vars()
        .filter(|(key, _)| key.starts_with("CARGO_FEATURE_"))
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>();
    let mut features = features;
    features.sort();
    let canonical = format!(
        "schema=iroka.inga.build-manifest.v1\ninga_source_commit={INGA_SOURCE_COMMIT}\nd5_implementation_base={D5_IMPLEMENTATION_BASE}\ncircuit_manifest={CIRCUIT_MANIFEST_BLOB}\nrustc={}\ntarget={target}\nprofile={profile}\nfeatures={}\n",
        rustc_version.trim(),
        features.join(",")
    );
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    for relative_path in source_paths {
        let path = format!("{manifest_dir}/{relative_path}");
        let contents = fs::read(&path).unwrap_or_else(|_| {
            panic!("required source input for build identity is missing: {relative_path}")
        });
        hasher.update((relative_path.len() as u64).to_be_bytes());
        hasher.update(relative_path.as_bytes());
        hasher.update((contents.len() as u64).to_be_bytes());
        hasher.update(&contents);
        println!("cargo:rerun-if-changed={relative_path}");
    }
    let lock_path = format!("{manifest_dir}/../../Cargo.lock");
    let cargo_lock = fs::read(&lock_path).expect("read workspace Cargo.lock for build identity");
    hasher.update(b"workspace/Cargo.lock");
    hasher.update((cargo_lock.len() as u64).to_be_bytes());
    hasher.update(&cargo_lock);
    println!("cargo:rerun-if-changed=../../Cargo.lock");
    let digest = format!("sha256:{:x}", hasher.finalize());
    let circuit_manifest = fs::read(format!(
        "{manifest_dir}/circuits/inga-circuit-manifest.json"
    ))
    .expect("read pinned INGA circuit manifest");
    let circuit_digest = format!("sha256:{:x}", Sha256::digest(&circuit_manifest));
    println!("cargo:rustc-env=IROKA_INGA_BUILD_DIGEST={digest}");
    println!("cargo:rustc-env=IROKA_CIRCUIT_MANIFEST_DIGEST={circuit_digest}");
}
