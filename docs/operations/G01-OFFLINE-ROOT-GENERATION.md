# G01 Offline Trust-Root Generation and Portable Recovery

**Status:** Implementation candidate until exact-SHA Linux and Windows CI succeeds. Generation and restore create Owner-local custody copies only. Neither operation activates a root or changes a deployment.

## Cryptographic construction

- Signing identity: Ed25519, generated using the operating-system cryptographic RNG.
- Portable key derivation: Argon2id v1.3, 64 MiB memory, 3 iterations, 1 lane, 32-byte output.
- Portable authenticated encryption: ChaCha20-Poly1305 with a 256-bit key, 96-bit nonce and 128-bit authentication tag.
- Every envelope receives a fresh 128-bit random salt and 96-bit random nonce.
- Envelope schema and KDF parameters are explicit and strictly validated. Unsupported parameters fail closed.
- Recovery passphrases are entered interactively with hidden terminal input. They are not accepted on the command line or stored in environment variables.
- Derived keys, plaintext seed buffers and passphrase buffers use zeroizing wrappers.
- Local convenience copy: Windows DPAPI CurrentUser, bound to that Windows user profile/device.
- The recovery envelope is portable across Windows accounts/devices because it is encrypted independently of DPAPI.

## Generate the root

1. Download the Windows provisioner artifact from the successful exact-SHA Actions run.
2. Verify the executable and launcher against the artifact checksums.txt file.
3. Run PowerShell as the intended Owner Windows account, not elevated as another identity.
4. Run provision-g01-root.ps1 and type CREATE-IROKA-G01-ROOT.
5. Enter a unique passphrase of at least 16 bytes twice; re-enter it when prompted to verify that the encrypted recovery envelope can be decrypted.
6. The utility verifies DPAPI protect/unprotect before writing any key files.
7. Output files:
   - g01-root-private.dpapi: local DPAPI CurrentUser protected seed.
   - g01-root-recovery.json: portable Argon2id + ChaCha20-Poly1305 encrypted recovery envelope.
   - g01-root-public.json: public key, key ID, fingerprint and NOT_ACTIVATED status.
8. Store at least two independent copies of the encrypted recovery envelope. Keep its passphrase separately under Owner-controlled custody. Never upload private files or the passphrase to GitHub or ChatGPT.

## Restore on another Windows device or account

1. Obtain the encrypted recovery envelope and public manifest through Owner-controlled custody channels.
2. Download the Windows provisioner artifact from the successful exact-SHA Actions run and verify checksums.txt.
3. Run PowerShell as the intended destination Windows account.
4. Create/use a new empty protected directory inside that account's profile.
5. Run provision-g01-root.ps1 with -Restore, -RecoveryFile, -Manifest and -OutputDirectory parameters.
6. Enter the recovery passphrase at the hidden prompt.
7. The utility authenticates and decrypts the envelope, derives the Ed25519 public key, checks the key and fingerprint against the public manifest, and creates a fresh DPAPI CurrentUser local copy.
8. Wrong passphrase, ciphertext tampering, unsupported envelope parameters, malformed public key, key mismatch or fingerprint mismatch fail closed.

## Security and operational boundaries

- Never store the recovery passphrase beside the encrypted recovery envelope.
- Do not email or message the passphrase together with the recovery file.
- Generation and restore do not activate the root, pin its public key, add it to a TrustRootSet, authorize clock-only signing, install trust bundles, or alter G05/G08.
- NOT_ACTIVATED remains the manifest state after both operations.
- Production activation remains a separate Owner-controlled ceremony after independent public-identity verification and the signed clock-only manifest policy are ready.
- A partially written output directory after an interrupted operation must be inspected and handled manually; the utility refuses to overwrite any existing files.


## Safe physical validation with disposable fixtures (no production root)

**Never run the production provisioner's default generation mode for a recovery test.** It creates a real G01 signing identity even though it remains NOT_ACTIVATED.

Use only the separate `g01-recovery-fixture.exe` and `provision-g01-recovery-fixture.ps1`. This utility has no production mode and requires the exact `TEST_ONLY_DO_NOT_TRUST` marker and separate `g01-test-fixture-*` filenames. Production restore rejects fixture manifests; fixture restore rejects production manifests.

1. On Windows device A, extract the validation artifact and verify all files against `checksums.txt`.
2. Run the fixture launcher. Confirm only with `CREATE-IROKA-G01-TEST-FIXTURE`; enter a unique passphrase at the hidden prompts.
3. Transfer only `g01-test-fixture-recovery.json` and `g01-test-fixture-public.json` to Windows device B. Keep the passphrase separate. Never transfer the DPAPI file.
4. On device B, run the same fixture launcher with `-Restore -RecoveryFile <path> -Manifest <path>`, then enter the passphrase.
5. Compare key ID and public manifest. Each device must create its own DPAPI CurrentUser copy.
6. Record device/user identities, checksums and observed results, then remove disposable fixture files using appropriate media-sanitization procedures.

Android may store the encrypted JSON as a transfer medium, but cannot execute this Windows DPAPI restore utility. A genuine separate-device restore requires a second Windows device; a second user profile on one PC is supplementary only. This is not production custody evidence and does not create, activate, pin, register or deploy a production trust root.
