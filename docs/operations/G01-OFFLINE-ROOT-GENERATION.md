# G01 Offline Trust-Root Generation — Owner Procedure

**Status:** Implementation candidate. This procedure creates a local key pair; it does not activate a trust root or provision any production deployment.

## Security boundary

- Generation occurs on the Owner's Windows computer, not on GitHub Actions.
- The Ed25519 private seed is generated with the operating-system cryptographic random source through `rand_core::OsRng`.
- The 32-byte private seed is protected by Windows DPAPI using `CurrentUser`. The protected blob is bound to the same Windows user profile and device.
- The program verifies a DPAPI protect/unprotect round trip before writing either output file.
- Plaintext private-key bytes are never printed, committed, uploaded, or written to disk.
- The public manifest contains the raw 32-byte public key, stable key ID and SHA-256 fingerprint.
- The key is marked `NOT_ACTIVATED`; no deployment trust set is changed.

## Important DPAPI limitation

This first implementation is intentionally tied to the same Windows user profile and device. The encrypted private blob is not a portable backup and must not be assumed recoverable on another computer or after loss of the Windows DPAPI profile. Do not activate the root in production until a separately approved recovery/backup procedure has been established and tested. Do not copy the DPAPI blob to GitHub, cloud storage, or an unencrypted USB.

## Build and verify before generation

The Windows CI job builds the executable and runs a DPAPI round-trip test with a fixed test-only seed. It does not generate a production key. Download the workflow artifact named `g01-root-provision-windows` only after its exact-SHA Windows build/test job passes. Verify the artifact checksum file before use.

## Owner execution

1. Download the Windows artifact while online. Verify `checksums.txt` with `Get-FileHash -Algorithm SHA256`.
2. Confirm the artifact commit SHA and successful Windows test job from GitHub Actions.
3. Disconnect the computer from the network before generating the root.
4. Extract the executable and PowerShell launcher into one local folder.
5. Open Windows PowerShell as the normal Owner account (not Administrator).
6. Run:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\provision-g01-root.ps1
   ```
7. Type the exact confirmation phrase when prompted. Do not send either output file to ChatGPT or GitHub.
8. Keep the Windows user profile protected. Do not delete/reset the Windows account or DPAPI profile.

## Expected local outputs

- `g01-root-public.json`: public key, key ID and fingerprint. This file is safe to disclose through the approved Owner-controlled provisioning channel after independent fingerprint verification.
- `g01-root-private.dpapi`: encrypted private material. Keep it local and confidential; it is bound to the generating Windows user profile/device.

## Not authorized by generation

Generation alone does not:
- establish an independent recovery key or backup;
- add the key to `TrustRootSet`;
- authorize trust-bundle installation;
- authorize clock-authority signing;
- change G05 or G08 runtime behavior;
- activate production trust, merge a PR, or deploy.

The next engineering step after the local key is generated is to validate the public key against the existing Rust `TrustRoot` representation, complete the recovery/backup design, and implement the Owner-authorized, clock-only signed-manifest provisioning path.
