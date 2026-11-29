//! Disposable recovery fixture only. No production root or activation path.
#[allow(dead_code)]
#[path = "g01-root-provision.rs"]
mod provision;

use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use rpassword::prompt_password;
use std::{
    error::Error,
    fs,
    io::{self, Write},
};
use zeroize::Zeroizing;

const MARKER: &str = "TEST_ONLY_DO_NOT_TRUST";
const PURPOSE: &str = "TEST_ONLY_DO_NOT_TRUST: disposable G01 portable-recovery validation fixture";
const PRIVATE: &str = "g01-test-fixture-private.dpapi";
const PUBLIC: &str = "g01-test-fixture-public.json";
const RECOVERY: &str = "g01-test-fixture-recovery.json";

fn manifest(seed: &[u8; 32]) -> provision::PublicManifest {
    let key = SigningKey::from_bytes(seed);
    let public = key.verifying_key().to_bytes();
    let (key_id, fingerprint) = provision::public_identity(&public);
    provision::PublicManifest {
        schema_version: 1,
        purpose: PURPOSE.into(),
        algorithm: "Ed25519".into(),
        key_id,
        public_key_encoding: "raw-32-byte-hex".into(),
        public_key_hex: provision::hex_lower(&public),
        fingerprint_algorithm: "SHA-256 over raw 32-byte public key".into(),
        fingerprint,
        private_key_protection: "TEST_ONLY_DO_NOT_TRUST; Windows DPAPI CurrentUser".into(),
        private_key_file: PRIVATE.into(),
        activation_status: MARKER.into(),
    }
}
fn validate(m: &provision::PublicManifest) -> Result<(), Box<dyn Error>> {
    if m.schema_version != 1
        || m.purpose != PURPOSE
        || m.activation_status != MARKER
        || m.private_key_file != PRIVATE
    {
        return Err("refusing manifest without exact TEST_ONLY_DO_NOT_TRUST marker".into());
    }
    Ok(())
}
fn generate(args: &[String]) -> Result<(), Box<dyn Error>> {
    let out = provision::output_directory(args)?;
    println!("DISPOSABLE TEST FIXTURE ONLY — NOT A PRODUCTION G01 ROOT.");
    print!("Type CREATE-IROKA-G01-TEST-FIXTURE to continue: ");
    io::stdout().flush()?;
    let mut confirm = String::new();
    io::stdin().read_line(&mut confirm)?;
    if confirm.trim() != "CREATE-IROKA-G01-TEST-FIXTURE" {
        return Err("confirmation mismatch; no fixture generated".into());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    let pass = Zeroizing::new(prompt_password(
        "Create fixture recovery passphrase (minimum 16 bytes): ",
    )?);
    if pass.len() < 16 {
        return Err("passphrase must contain at least 16 bytes".into());
    }
    let again = Zeroizing::new(prompt_password("Confirm fixture passphrase: ")?);
    if pass.as_str() != again.as_str() {
        return Err("passphrases did not match".into());
    }
    let envelope = provision::encrypt_recovery(&seed, pass.as_bytes())?;
    let check = Zeroizing::new(prompt_password(
        "Re-enter fixture passphrase to verify backup: ",
    )?);
    let recovered = provision::decrypt_recovery(&envelope, check.as_bytes())?;
    if *recovered != *seed {
        return Err("fixture recovery round-trip failed".into());
    }
    let protected = provision::dpapi_transform(&seed[..], true)?;
    let local = Zeroizing::new(provision::dpapi_transform(&protected, false)?);
    if local.as_slice() != seed.as_slice() {
        return Err("fixture DPAPI round-trip failed".into());
    }
    let public = manifest(&seed);
    provision::write_new_file(out.join(PRIVATE), &protected)?;
    provision::write_new_file(out.join(RECOVERY), &serde_json::to_vec_pretty(&envelope)?)?;
    provision::write_new_file(out.join(PUBLIC), &serde_json::to_vec_pretty(&public)?)?;
    println!(
        "Fixture created. Marker: {MARKER}; key ID: {}",
        public.key_id
    );
    println!(
        "Transfer only the two JSON files; keep passphrase separate. Never use as a trust root."
    );
    Ok(())
}
fn restore(args: &[String]) -> Result<(), Box<dyn Error>> {
    let out = provision::output_directory(args)?;
    let recovery = provision::argument_path(args, "--recovery-file")?;
    let public = provision::argument_path(args, "--manifest")?;
    let envelope: provision::RecoveryEnvelope = serde_json::from_slice(&fs::read(recovery)?)?;
    let public: provision::PublicManifest = serde_json::from_slice(&fs::read(public)?)?;
    validate(&public)?;
    let pass = Zeroizing::new(prompt_password("Fixture recovery passphrase: ")?);
    let seed = provision::decrypt_recovery(&envelope, pass.as_bytes())?;
    provision::verify_seed_identity(&seed, &public)?;
    let protected = provision::dpapi_transform(&seed[..], true)?;
    let local = Zeroizing::new(provision::dpapi_transform(&protected, false)?);
    if local.as_slice() != seed.as_slice() {
        return Err("restored fixture DPAPI round-trip failed".into());
    }
    provision::write_new_file(out.join(PRIVATE), &protected)?;
    provision::write_new_file(out.join(RECOVERY), &serde_json::to_vec_pretty(&envelope)?)?;
    provision::write_new_file(out.join(PUBLIC), &serde_json::to_vec_pretty(&public)?)?;
    println!(
        "TEST FIXTURE restore verified; key ID {}; marker {MARKER}.",
        public.key_id
    );
    Ok(())
}
fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--generate") => generate(&args),
        Some("--restore") => restore(&args),
        _ => Err("use --generate or --restore; no production mode exists".into()),
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("G01 TEST FIXTURE stopped: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixture_identity_is_rejected_by_production_restore_policy() {
        let seed = [0x71u8; 32];
        let m = manifest(&seed);
        validate(&m).unwrap();
        assert!(provision::verify_seed_matches_manifest(&seed, &m).is_err());
    }
    #[test]
    fn production_manifest_is_rejected_by_fixture_policy() {
        let seed = [0x72u8; 32];
        let key = SigningKey::from_bytes(&seed);
        let public = key.verifying_key().to_bytes();
        let (key_id, fingerprint) = provision::public_identity(&public);
        let m=provision::PublicManifest { schema_version:1,
            purpose:"G01 offline trust root; clock-authority manifest signing restricted by signed manifest policy".into(),
            algorithm:"Ed25519".into(),key_id,public_key_encoding:"raw-32-byte-hex".into(),
            public_key_hex:provision::hex_lower(&public),fingerprint_algorithm:"SHA-256".into(),fingerprint,
            private_key_protection:"production".into(),private_key_file:"g01-root-private.dpapi".into(),
            activation_status:"NOT_ACTIVATED".into() };
        assert!(validate(&m).is_err());
    }
    #[test]
    fn fixture_envelope_round_trip_matches_public_identity() {
        let seed = [0x73u8; 32];
        let env = provision::encrypt_recovery(&seed, b"fixture-passphrase-long-enough").unwrap();
        let recovered =
            provision::decrypt_recovery(&env, b"fixture-passphrase-long-enough").unwrap();
        assert_eq!(*recovered, seed);
        provision::verify_seed_identity(&recovered, &manifest(&seed)).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn fixture_dpapi_round_trip_uses_disposable_seed() {
        let seed = [0x74u8; 32];
        let protected = provision::dpapi_transform(&seed, true).unwrap();
        assert_ne!(protected, seed);
        assert_eq!(provision::dpapi_transform(&protected, false).unwrap(), seed);
    }
}
