//! Owner-local G01 Ed25519 root generation and portable encrypted recovery.
//! Private seed bytes are never printed or written in plaintext.

use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::PathBuf,
};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use rpassword::prompt_password;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const PRIVATE_FILE: &str = "g01-root-private.dpapi";
const PUBLIC_FILE: &str = "g01-root-public.json";
const RECOVERY_FILE: &str = "g01-root-recovery.json";
const ARGON_MEMORY_KIB: u32 = 65_536;
const ARGON_ITERATIONS: u32 = 3;
const ARGON_LANES: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct PublicManifest {
    pub(crate) schema_version: u32,
    pub(crate) purpose: String,
    pub(crate) algorithm: String,
    pub(crate) key_id: String,
    pub(crate) public_key_encoding: String,
    pub(crate) public_key_hex: String,
    pub(crate) fingerprint_algorithm: String,
    pub(crate) fingerprint: String,
    pub(crate) private_key_protection: String,
    pub(crate) private_key_file: String,
    pub(crate) activation_status: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct RecoveryEnvelope {
    pub(crate) schema_version: u32,
    pub(crate) cipher: String,
    pub(crate) kdf: String,
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
    pub(crate) lanes: u32,
    pub(crate) salt_base64: String,
    pub(crate) nonce_base64: String,
    pub(crate) ciphertext_base64: String,
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(input: &str) -> Result<[u8; 32], Box<dyn Error>> {
    if input.len() != 64 {
        return Err("manifest public key must be 64 hexadecimal characters".into());
    }
    let mut output = [0u8; 32];
    for (index, pair) in input.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(pair)?;
        output[index] = u8::from_str_radix(pair, 16)?;
    }
    Ok(output)
}

pub(crate) fn public_identity(public_key: &[u8; 32]) -> (String, String) {
    let digest = Sha256::digest(public_key);
    let digest_hex = hex_lower(&digest);
    (
        format!("g01-root-{}", &digest_hex[..24]),
        format!("SHA256:{}", digest_hex.to_ascii_uppercase()),
    )
}

pub(crate) fn verify_seed_identity(
    seed: &[u8; 32],
    manifest: &PublicManifest,
) -> Result<(), Box<dyn Error>> {
    if manifest.schema_version != 1 || manifest.algorithm != "Ed25519" {
        return Err("unsupported public manifest schema or algorithm".into());
    }
    let expected_public = decode_hex_32(&manifest.public_key_hex)?;
    let signing_key = SigningKey::from_bytes(seed);
    let actual_public = signing_key.verifying_key().to_bytes();
    if actual_public != expected_public {
        return Err("recovered key does not match the public manifest".into());
    }
    let (key_id, fingerprint) = public_identity(&actual_public);
    if key_id != manifest.key_id || fingerprint != manifest.fingerprint {
        return Err("public manifest key ID or fingerprint mismatch".into());
    }
    Ok(())
}

pub(crate) fn verify_seed_matches_manifest(
    seed: &[u8; 32],
    manifest: &PublicManifest,
) -> Result<(), Box<dyn Error>> {
    if manifest.purpose != "G01 offline trust root; clock-authority manifest signing restricted by signed manifest policy"
        || manifest.activation_status != "NOT_ACTIVATED"
        || manifest.private_key_file != PRIVATE_FILE
    {
        return Err("manifest is not a production G01 NOT_ACTIVATED manifest".into());
    }
    verify_seed_identity(seed, manifest)
}

pub(crate) fn derive_recovery_key(
    passphrase: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Box<dyn Error>> {
    let params = Params::new(ARGON_MEMORY_KIB, ARGON_ITERATIONS, ARGON_LANES, Some(32))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Argon2id parameters"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "Argon2id key derivation failed")
        })?;
    Ok(key)
}

pub(crate) fn encrypt_recovery(
    seed: &[u8; 32],
    passphrase: &[u8],
) -> Result<RecoveryEnvelope, Box<dyn Error>> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = derive_recovery_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), seed.as_slice())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "recovery encryption failed"))?;
    Ok(RecoveryEnvelope {
        schema_version: 1,
        cipher: "ChaCha20-Poly1305".into(),
        kdf: "Argon2id-v19".into(),
        memory_kib: ARGON_MEMORY_KIB,
        iterations: ARGON_ITERATIONS,
        lanes: ARGON_LANES,
        salt_base64: STANDARD.encode(salt),
        nonce_base64: STANDARD.encode(nonce),
        ciphertext_base64: STANDARD.encode(ciphertext),
    })
}

pub(crate) fn decrypt_recovery(
    envelope: &RecoveryEnvelope,
    passphrase: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Box<dyn Error>> {
    if envelope.schema_version != 1
        || envelope.cipher != "ChaCha20-Poly1305"
        || envelope.kdf != "Argon2id-v19"
        || envelope.memory_kib != ARGON_MEMORY_KIB
        || envelope.iterations != ARGON_ITERATIONS
        || envelope.lanes != ARGON_LANES
    {
        return Err("unsupported recovery envelope or KDF parameters".into());
    }
    let salt = STANDARD.decode(&envelope.salt_base64)?;
    let nonce = STANDARD.decode(&envelope.nonce_base64)?;
    let ciphertext = STANDARD.decode(&envelope.ciphertext_base64)?;
    if salt.len() != 16 || nonce.len() != 12 || ciphertext.len() != 48 {
        return Err("invalid recovery envelope field lengths".into());
    }
    let key = derive_recovery_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "recovery authentication failed")
            })?,
    );
    if plaintext.len() != 32 {
        return Err("recovered private seed has an invalid length".into());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&plaintext);
    Ok(seed)
}

pub(crate) fn write_new_file(path: PathBuf, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn dpapi_transform(input: &[u8], protect: bool) -> Result<Vec<u8>, Box<dyn Error>> {
    use std::process::{Command, Stdio};

    let operation = if protect { "Protect" } else { "Unprotect" };
    let script = format!(
        "$ErrorActionPreference='Stop'; try {{ $s=[Console]::OpenStandardInput(); $m=New-Object System.IO.MemoryStream; $s.CopyTo($m); $b=$m.ToArray(); Add-Type -AssemblyName System.Security; $r=[Security.Cryptography.ProtectedData]::{operation}($b,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser); [Console]::OpenStandardOutput().Write($r,0,$r.Length); exit 0 }} catch {{ [Console]::Error.WriteLine('DPAPI operation failed.'); exit 1 }}",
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
        return Err("Windows DPAPI operation failed".into());
    }
    Ok(output.stdout)
}

#[cfg(not(windows))]
pub(crate) fn dpapi_transform(_input: &[u8], _protect: bool) -> Result<Vec<u8>, Box<dyn Error>> {
    Err("G01 root provisioning and restore are supported only on Windows".into())
}

pub(crate) fn output_directory(args: &[String]) -> Result<PathBuf, Box<dyn Error>> {
    let mut output = None;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--output-dir" {
            if output.is_some() || index + 1 >= args.len() {
                return Err("invalid or repeated --output-dir".into());
            }
            output = Some(PathBuf::from(&args[index + 1]));
            index += 2;
        } else {
            index += 1;
        }
    }
    let path = output.ok_or("--output-dir is required")?;
    if !path.is_dir() {
        return Err("output directory must already exist and be access-controlled".into());
    }
    if fs::read_dir(&path)?.next().is_some() {
        return Err("output directory must be empty; refusing overwrite".into());
    }
    Ok(path)
}

pub(crate) fn argument_path(args: &[String], flag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let position = args
        .iter()
        .position(|argument| argument == flag)
        .ok_or(format!("{flag} is required"))?;
    let value = args
        .get(position + 1)
        .ok_or(format!("{flag} requires a path"))?;
    Ok(PathBuf::from(value))
}

fn generation_mode(args: &[String]) -> Result<(), Box<dyn Error>> {
    let output = output_directory(args)?;
    println!("IROKA G01 offline trust-root generation.");
    println!("The new root will remain NOT_ACTIVATED.");
    print!("Type CREATE-IROKA-G01-ROOT to continue: ");
    io::stdout().flush()?;
    let mut confirmation = String::new();
    io::stdin().read_line(&mut confirmation)?;
    if confirmation.trim() != "CREATE-IROKA-G01-ROOT" {
        return Err("confirmation mismatch; no key generated".into());
    }

    let signing_key = SigningKey::generate(&mut OsRng);
    let public_key = signing_key.verifying_key().to_bytes();
    let seed = Zeroizing::new(signing_key.to_bytes());
    let passphrase = Zeroizing::new(prompt_password(
        "Create portable recovery passphrase (minimum 16 bytes): ",
    )?);
    if passphrase.len() < 16 {
        return Err("recovery passphrase must contain at least 16 bytes".into());
    }
    let confirmation_passphrase =
        Zeroizing::new(prompt_password("Confirm portable recovery passphrase: ")?);
    if passphrase.as_str() != confirmation_passphrase.as_str() {
        return Err("recovery passphrases did not match".into());
    }

    let envelope = encrypt_recovery(&seed, passphrase.as_bytes())?;
    let verification_passphrase = Zeroizing::new(prompt_password(
        "Re-enter recovery passphrase to verify the encrypted backup: ",
    )?);
    let recovered = decrypt_recovery(&envelope, verification_passphrase.as_bytes())?;
    if *recovered != *seed {
        return Err("portable recovery round-trip failed".into());
    }

    let protected = dpapi_transform(&seed[..], true)?;
    let local_check = Zeroizing::new(dpapi_transform(&protected, false)?);
    if local_check.as_slice() != seed.as_slice() {
        return Err("DPAPI CurrentUser round-trip failed".into());
    }

    let (key_id, fingerprint) = public_identity(&public_key);
    let manifest = PublicManifest {
        schema_version: 1,
        purpose: "G01 offline trust root; clock-authority manifest signing restricted by signed manifest policy".into(),
        algorithm: "Ed25519".into(),
        key_id: key_id.clone(),
        public_key_encoding: "raw-32-byte-hex".into(),
        public_key_hex: hex_lower(&public_key),
        fingerprint_algorithm: "SHA-256 over raw 32-byte public key".into(),
        fingerprint,
        private_key_protection: "Windows DPAPI CurrentUser local copy; portable recovery uses Argon2id and ChaCha20-Poly1305".into(),
        private_key_file: PRIVATE_FILE.into(),
        activation_status: "NOT_ACTIVATED".into(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let recovery_bytes = serde_json::to_vec_pretty(&envelope)?;
    write_new_file(output.join(PRIVATE_FILE), &protected)?;
    write_new_file(output.join(RECOVERY_FILE), &recovery_bytes)?;
    write_new_file(output.join(PUBLIC_FILE), &manifest_bytes)?;

    println!("G01 local and portable recovery files were created.");
    println!("Key ID: {key_id}");
    println!("Public manifest: {}", output.join(PUBLIC_FILE).display());
    println!("Keep the encrypted recovery file and its passphrase in separate custody locations.");
    println!("Never upload the private DPAPI file, recovery envelope or passphrase.");
    println!("This operation does not activate or deploy the root.");
    Ok(())
}

fn restore_mode(args: &[String]) -> Result<(), Box<dyn Error>> {
    let output = output_directory(args)?;
    let recovery_path = argument_path(args, "--recovery-file")?;
    let manifest_path = argument_path(args, "--manifest")?;
    let recovery_bytes = fs::read(&recovery_path)?;
    let envelope: RecoveryEnvelope = serde_json::from_slice(&recovery_bytes)?;
    let manifest: PublicManifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let passphrase = Zeroizing::new(prompt_password("Portable recovery passphrase: ")?);
    let seed = decrypt_recovery(&envelope, passphrase.as_bytes())?;
    verify_seed_matches_manifest(&seed, &manifest)?;

    let protected = dpapi_transform(&seed[..], true)?;
    let local_check = Zeroizing::new(dpapi_transform(&protected, false)?);
    if local_check.as_slice() != seed.as_slice() {
        return Err("restored DPAPI CurrentUser round-trip failed".into());
    }
    write_new_file(output.join(PRIVATE_FILE), &protected)?;
    write_new_file(output.join(RECOVERY_FILE), &recovery_bytes)?;
    write_new_file(
        output.join(PUBLIC_FILE),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    println!("Portable recovery verified against the public manifest.");
    println!("Restored local DPAPI copy for key ID {}.", manifest.key_id);
    println!("Activation status remains NOT_ACTIVATED; no deployment was changed.");
    Ok(())
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|argument| argument == "--restore") {
        restore_mode(&args)
    } else {
        generation_mode(&args)
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("G01 operation stopped: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PASSPHRASE: &[u8] = b"test-only-passphrase-with-adequate-length";

    fn test_manifest(seed: &[u8; 32]) -> PublicManifest {
        let signing_key = SigningKey::from_bytes(seed);
        let public_key = signing_key.verifying_key().to_bytes();
        let (key_id, fingerprint) = public_identity(&public_key);
        PublicManifest {
            schema_version: 1,
            purpose: "G01 offline trust root; clock-authority manifest signing restricted by signed manifest policy".into(),
            algorithm: "Ed25519".into(),
            key_id,
            public_key_encoding: "raw-32-byte-hex".into(),
            public_key_hex: hex_lower(&public_key),
            fingerprint_algorithm: "SHA-256".into(),
            fingerprint,
            private_key_protection: "test-only".into(),
            private_key_file: PRIVATE_FILE.into(),
            activation_status: "NOT_ACTIVATED".into(),
        }
    }

    #[test]
    fn portable_recovery_round_trip_and_public_identity_match() {
        let seed = [0x5au8; 32];
        let envelope = encrypt_recovery(&seed, TEST_PASSPHRASE).unwrap();
        let recovered = decrypt_recovery(&envelope, TEST_PASSPHRASE).unwrap();
        assert_eq!(*recovered, seed);
        verify_seed_matches_manifest(&recovered, &test_manifest(&seed)).unwrap();
    }

    #[test]
    fn wrong_passphrase_is_rejected() {
        let seed = [0x33u8; 32];
        let envelope = encrypt_recovery(&seed, TEST_PASSPHRASE).unwrap();
        assert!(decrypt_recovery(&envelope, b"incorrect-test-passphrase").is_err());
    }

    #[test]
    fn ciphertext_tampering_is_rejected() {
        let seed = [0x44u8; 32];
        let mut envelope = encrypt_recovery(&seed, TEST_PASSPHRASE).unwrap();
        let mut ciphertext = STANDARD.decode(&envelope.ciphertext_base64).unwrap();
        ciphertext[0] ^= 0x80;
        envelope.ciphertext_base64 = STANDARD.encode(ciphertext);
        assert!(decrypt_recovery(&envelope, TEST_PASSPHRASE).is_err());
    }

    #[test]
    fn public_key_manifest_mismatch_is_rejected() {
        let seed = [0x55u8; 32];
        let other_seed = [0x56u8; 32];
        let mut manifest = test_manifest(&other_seed);
        assert!(verify_seed_matches_manifest(&seed, &manifest).is_err());
        manifest = test_manifest(&seed);
        manifest.fingerprint.push('0');
        assert!(verify_seed_matches_manifest(&seed, &manifest).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn current_user_dpapi_round_trip_uses_test_seed_only() {
        let seed = [0x5au8; 32];
        let protected = dpapi_transform(&seed, true).unwrap();
        assert_ne!(protected, seed);
        let restored = dpapi_transform(&protected, false).unwrap();
        assert_eq!(restored, seed);
    }
}
