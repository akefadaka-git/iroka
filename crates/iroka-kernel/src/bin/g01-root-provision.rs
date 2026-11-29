//! Owner-local G01 Ed25519 trust-root provisioning utility.
//!
//! This program is intentionally Windows-only. It creates a random Ed25519
//! signing key locally, protects the 32-byte seed with Windows DPAPI
//! (CurrentUser), verifies the protected blob by unprotecting it in-process,
//! and writes only the public identity plus the DPAPI-protected private blob.
//! It never prints or writes plaintext private-key material.

use std::error::Error;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

#[cfg(windows)]
use base64::engine::general_purpose::STANDARD;
#[cfg(windows)]
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

const PRIVATE_FILE: &str = "g01-root-private.dpapi";
const PUBLIC_FILE: &str = "g01-root-public.json";

#[derive(Serialize)]
struct PublicManifest {
    schema_version: u32,
    purpose: &'static str,
    algorithm: &'static str,
    key_id: String,
    public_key_encoding: &'static str,
    public_key_hex: String,
    fingerprint_algorithm: &'static str,
    fingerprint: String,
    private_key_protection: &'static str,
    private_key_file: &'static str,
    activation_status: &'static str,
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn public_identity(public_key: &[u8; 32]) -> (String, String) {
    let digest = Sha256::digest(public_key);
    let digest_hex = hex_lower(&digest);
    let key_id = format!("g01-root-{}", &digest_hex[..24]);
    let fingerprint = format!("SHA256:{}", digest_hex.to_ascii_uppercase());
    (key_id, fingerprint)
}

fn write_new_file(path: PathBuf, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(windows)]
fn dpapi_transform(input: &[u8], protect: bool) -> Result<Vec<u8>, Box<dyn Error>> {
    use std::process::{Command, Stdio};

    let operation = if protect { "Protect" } else { "Unprotect" };
    let script = format!(
        "$ErrorActionPreference='Stop'; try {{          $s=[Console]::OpenStandardInput(); $m=New-Object System.IO.MemoryStream;          $s.CopyTo($m); $b=$m.ToArray(); Add-Type -AssemblyName System.Security;          $r=[Security.Cryptography.ProtectedData]::{operation}($b,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser);          [Console]::OpenStandardOutput().Write($r,0,$r.Length); exit 0          }} catch {{ [Console]::Error.WriteLine('DPAPI operation failed.'); exit 1 }}",
    );
    let utf16le: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = STANDARD.encode(utf16le);
    let mut child = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &encoded,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    {
        let mut stdin = child.stdin.take().ok_or("PowerShell stdin unavailable")?;
        stdin.write_all(input)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() || output.stdout.is_empty() {
        return Err("Windows DPAPI operation failed; no key file was written".into());
    }
    Ok(output.stdout)
}

#[cfg(not(windows))]
fn dpapi_transform(_input: &[u8], _protect: bool) -> Result<Vec<u8>, Box<dyn Error>> {
    Err("G01 root provisioning is supported only on Windows".into())
}

fn output_directory() -> Result<PathBuf, Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let mut output = None;
    while let Some(arg) = args.next() {
        if arg == "--output-dir" {
            if output.is_some() {
                return Err("--output-dir may be supplied only once".into());
            }
            output = Some(PathBuf::from(
                args.next().ok_or("--output-dir requires a path")?,
            ));
        } else {
            return Err("usage: g01-root-provision.exe --output-dir <protected-directory>".into());
        }
    }
    let path = output.ok_or("usage: g01-root-provision.exe --output-dir <protected-directory>")?;
    if !path.is_dir() {
        return Err("output directory must already exist and be access-controlled".into());
    }
    if path.join(PRIVATE_FILE).exists() || path.join(PUBLIC_FILE).exists() {
        return Err("refusing to overwrite an existing G01 root artifact".into());
    }
    Ok(path)
}

fn run() -> Result<(), Box<dyn Error>> {
    let output_dir = output_directory()?;
    println!("IROKA G01 offline trust-root provisioning");
    println!("A new Ed25519 root will be generated on this Windows computer.");
    println!("The private seed will be DPAPI-protected for this Windows user.");
    println!("No private key material will be displayed or uploaded.");
    println!("This root is NOT activated or trusted by any IROKA deployment.");
    print!("Type CREATE-IROKA-G01-ROOT to continue: ");
    std::io::stdout().flush()?;
    let mut confirmation = String::new();
    std::io::stdin().read_line(&mut confirmation)?;
    if confirmation.trim() != "CREATE-IROKA-G01-ROOT" {
        return Err("confirmation did not match; no key was generated".into());
    }

    let signing_key = SigningKey::generate(&mut OsRng);
    let public_key = signing_key.verifying_key().to_bytes();
    let mut private_seed = signing_key.to_bytes();
    let protected = match dpapi_transform(&private_seed, true) {
        Ok(value) => value,
        Err(error) => {
            private_seed.zeroize();
            return Err(error);
        }
    };
    let mut recovered = match dpapi_transform(&protected, false) {
        Ok(value) => value,
        Err(error) => {
            private_seed.zeroize();
            return Err(error);
        }
    };
    let round_trip_valid = recovered.as_slice() == private_seed.as_slice();
    recovered.zeroize();
    if !round_trip_valid {
        private_seed.zeroize();
        return Err("DPAPI round-trip verification failed; refusing to write key files".into());
    }

    let (key_id, fingerprint) = public_identity(&public_key);
    let manifest = PublicManifest {
        schema_version: 1,
        purpose: "G01 offline trust root; clock-authority manifest signing remains restricted by the signed manifest policy",
        algorithm: "Ed25519",
        key_id: key_id.clone(),
        public_key_encoding: "raw-32-byte-hex",
        public_key_hex: hex_lower(&public_key),
        fingerprint_algorithm: "SHA-256 over the raw 32-byte public key",
        fingerprint,
        private_key_protection: "Windows DPAPI CurrentUser; bound to this Windows user profile and device",
        private_key_file: PRIVATE_FILE,
        activation_status: "NOT_ACTIVATED",
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    private_seed.zeroize();

    write_new_file(output_dir.join(PRIVATE_FILE), &protected)?;
    write_new_file(output_dir.join(PUBLIC_FILE), &manifest_bytes)?;

    println!("Provisioning files created successfully.");
    println!("Key ID: {key_id}");
    println!(
        "Public identity: {}",
        output_dir.join(PUBLIC_FILE).display()
    );
    println!(
        "Encrypted private material: {}",
        output_dir.join(PRIVATE_FILE).display()
    );
    println!("Fingerprint is recorded in the public identity file.");
    println!("Keep this Windows user profile and its DPAPI recovery capability protected.");
    println!("Do not upload either file to GitHub. Do not treat this key as active until G01 verification and Owner ceremony are complete.");
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("G01 provisioning stopped: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_id_and_fingerprint_are_deterministic() {
        let public = [0x2au8; 32];
        let (id, fingerprint) = public_identity(&public);
        assert_eq!(id.len(), "g01-root-".len() + 24);
        assert!(id.starts_with("g01-root-"));
        assert!(fingerprint.starts_with("SHA256:"));
        assert_eq!(fingerprint.len(), "SHA256:".len() + 64);
    }

    #[cfg(windows)]
    #[test]
    fn current_user_dpapi_round_trip_preserves_only_the_test_seed() {
        let seed = [0x5au8; 32];
        let protected = dpapi_transform(&seed, true).expect("DPAPI protect");
        assert_ne!(protected, seed);
        let recovered = dpapi_transform(&protected, false).expect("DPAPI unprotect");
        assert_eq!(recovered, seed);
    }
}
