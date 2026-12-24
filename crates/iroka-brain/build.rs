use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::process::Command;

const INGA_SOURCE_COMMIT: &str = "80ac0530bbe44065c7ab6a18d745f8dbd7f61e49";
const CIRCUIT_MANIFEST_BLOB: &str = "git-blob-sha1:c4251e43a5575870b3114b7eed01dc14b5a83d82";

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("manifest directory");
    let neurogenetic = fs::read(format!("{manifest_dir}/src/neurogenetic.rs"))
        .expect("read neurogenetic source for build identity");
    let cargo_lock = fs::read(format!("{manifest_dir}/../../Cargo.lock"))
        .expect("read workspace Cargo.lock for build identity");
    let rustc = Command::new(env::var("RUSTC").expect("rustc path"))
        .arg("-V")
        .output()
        .expect("query rustc version");
    if !rustc.status.success() {
        panic!("cannot establish rustc build identity");
    }
    let rustc_version = String::from_utf8(rustc.stdout).expect("rustc version is UTF-8");
    let target = env::var("TARGET").expect("target triple");
    let profile = env::var("PROFILE").expect("build profile");
    let features = env::vars()
        .filter(|(key, _)| key.starts_with("CARGO_FEATURE_"))
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>();
    let canonical = format!(
        "schema=iroka.inga.build-manifest.v1\nsource_commit={INGA_SOURCE_COMMIT}\ncircuit_manifest={CIRCUIT_MANIFEST_BLOB}\nrustc={}target={target}\nprofile={profile}\nfeatures={}\n",
        rustc_version.trim(),
        features.join(",")
    );
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    hasher.update((neurogenetic.len() as u64).to_be_bytes());
    hasher.update(&neurogenetic);
    hasher.update((cargo_lock.len() as u64).to_be_bytes());
    hasher.update(&cargo_lock);
    let digest = format!("sha256:{:x}", hasher.finalize());
    println!("cargo:rustc-env=IROKA_INGA_BUILD_DIGEST={digest}");
    println!("cargo:rerun-if-changed=src/neurogenetic.rs");
    println!("cargo:rerun-if-changed=../../Cargo.lock");
}
