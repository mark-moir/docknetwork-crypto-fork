# Focaccia Components

This directory contains the **composable committed components (CCC)** — the building blocks of focaccia's zero-knowledge proof graphs. Each component implements a cryptographic primitive with its own `common_setup`, `commit`, `prove`, and `verify` phases.

---

## BBS+ Selective Disclosure with DockNetwork Crypto Proof System (`bbs_sd_dncps`)

**Purpose:** Prove knowledge of a valid BBS+ signature on a credential while selectively disclosing a subset of the signed attributes, and additionally prove that the undisclosed attributes are committed to via Pedersen commitments.

**Mechanisms:**
- **BBS+ signatures** on BLS12-381 — signature scheme supporting selective disclosure of signed messages
- **Pedersen commitments** on BLS12-381 G1 — specified attributes are committed to using a Pedersen commitment with a random blinding factor to enable proving equality with values committed to by other components
- **Proof of knowledge (Pok) of BBS+ signature** — a zero-knowledge proof that the prover holds a valid BBS+ signature over all messages (disclosed and undisclosed), verified against a BLS12-381 G2 public key
- **Witness equality constraints** — the proof system links each Pedersen commitment to the corresponding hidden message in the BBS+ signature via meta-statements, ensuring the committed values match the signed values

---

## Proof of Knowledge of ECDSA Signature Verifies Against Committed Public Key (`pok_ecdsa_sig_verifies_against_committed_pk`)

**Purpose:** Prove knowledge of an ECDSA signature on a known challenge that verifies against a public key whose x and y coordinates are each hidden behind separate Pedersen commitments.  Used in examples such as device binding — binding a device's ECDSA public key to attributes inside a BBS+ signed credential without revealing the key — see `device_binding_and_bbs_sd_dncps_happy_path` and `bbs_sd_dncps_value_with_device_binding_and_range_check_happy_path` in `tests/graph_based_examples.rs`.

**Mechanisms:**
- **ECDSA signature verification** on the secp256r1 curve — the prover demonstrates knowledge of a valid ECDSA signature over a known message challenge
- **Point commitments** — the public key's x and y affine coordinates are each committed to separately using Tom256 Pedersen commitments
- **Proof of knowledge of ECDSA signature with committed public key (PoK-Ecdsa-Sig-Committed-Public-Key)** — a protocol from `equality_across_groups` that proves the committed public key matches the signature verification equation
- **Cross-curve Pedersen commitments** — uses both secp256r1 and Tom256 curve commitment keys, with Bulletproofs++ setup parameters for range proofs

---

## Range Check via Bulletproofs++ (`range_check_bpp`)

**Purpose:** Prove that a committed value lies within a specified numeric range `[min, max)` without revealing the value.  See `range_check_bpp_happy_path` and `range_check_bpp_out_of_range_fails` in `tests/range_check_bpp.rs`.

**Mechanisms:**
- **Pedersen commitment** on BLS12-381 G1 — the value to be range-checked is hidden behind a Pedersen commitment
- **Bulletproofs++ arbitrary-range proofs** — efficient zero-knowledge range proofs that prove the committed value is within the specified range
- **Commitment verification** — the verifier derives the commitment from the range proof and checks it against the supplied commitment

---

## Verifiable Encryption (`verifiable_encryption`)

**Purpose:** Encrypt a message using ElGamal encryption and produce a zero-knowledge proof that the ciphertext is valid (correctly encrypted for a given public key). Optionally supports decryption verification, enabling a Governance Body to verify that a decrypted value provided by an Authority that decrypted it is the originally verifiably encrypted value, without requiring the Authority's secret key.

**Mechanisms:**
- **ElGamal encryption** on BLS12-381 G1 — the message is encrypted as `(c1 = G^blinder, c2 = G^message · P^blinder)` where P is the encryption key
- **Schnorr blinder proofs** — a Schnorr protocol instantiated as a Fiat-Shamir zero-knowledge proof that the prover knows the ElGamal blinding factor `blinder` (where `c1 = G^blinder`). The prover generates ephemeral Schnorr randomness `r`, commits to `r1 = G^r`, and produces a response `blinder_proof = r + challenge · blinder` that lets the verifier check consistency between `c1` and `r1` without learning `blinder`. AC2C computes `r1 = G^r` directly in `commit()` (lines 60–66, `VerifiableEncryptionBuilder`); focaccia defers to `prove()` and reconstructs the same value as `r1 = blinder_proof · G - challenge_intermediate · c1` (lines 363–369), using only the transmitted response `blinder_proof`, the public commitment `c1`, and the challenge `challenge_intermediate`.
- **Schnorr message proofs** — a proof response that allows the verifier to check `c2` without learning the message
- **Byte-level ElGamal ciphertext commitments** — the 32-byte message is re-encrypted at the byte level, with 32 independent Schnorr proofs (one per byte)
- **Bulletproof range proofs** — proves each byte of the message is in `[0, 255]` using a single compact Bulletproof proof over 32 values
- **Positional sum verification** — the verifier checks that the positional sum of the byte-level `c2` commitments reconstructs the main ElGamal `c2` component

**AC2C provenance:** This component is based on the verifiable encryption implementation from [anoncreds-v2-rs](https://github.com/anoncreds/anoncreds-v2-rs) (AC2C), specifically
on a public fork that supports verification of correct decryption; see branch `enable-verifying-decryption`, commit `d8e29676da2ff4dc8152e1da5b2245f7a458f9eb` of https://github.com/mark-moir/anoncreds-v2-rs/.
All AC2C references below target that commit.

**Why not use AC2C's code directly?** AC2C couples commitment and proof generation within
tightly-coupled builder objects. Focaccia requires the ability to **separate commitment from proving**
— the commitment phase must be callable independently to produce handles that can be connected via
equality edges, and the proof phase must be callable later with the full proof graph context.
Focaccia restructures the AC2C logic into its component-based CCC model to support this.

The following table provides a guide for comparing focaccia's implementation to the AC2C implementation on which it is based.  AC2C spreads verifiable encryption across four files; focaccia consolidates everything into a single
component file (`verifiable_encryption.rs`).

## Focaccia-to-AC2C Function Mapping

| Focaccia function | Description | AC2C equivalent or related |
|---|---|---|
| `VerifiableEncryptionCommonSetup` / `common_setup()` | Establishes encryption parameters — message generator, encryption key, statement IDs, claim index, and decryption flag | `VerifiableEncryptionStatement` (`src/statement/verifiable_encryption.rs`) |
| `VerifiableEncryption::commit()` | Computes the ElGamal ciphertext `(c1 = G^blinder, c2 = G^message · P^blinder)`. Ephemeral Schnorr values (`r = Scalar::random()`, `r1 = G^r`, `r2 = G^blinder · P^r`) and byte-level ephemeral data (`byte_blinders`, `blinder_blinders`, `byte_ciphertext`) are **deferred to prove()** — they are not commitment data and do not need to be computed at this phase. | `VerifiableEncryptionBuilder::commit()` computes the ElGamal ciphertext **and** generates ephemeral Schnorr values (`r`, `r1`, `r2`) and byte-level ephemeral data (`message_bytes`, `byte_blinders`, `blinder_blinders`, `byte_ciphertext`), all stored in the builder for later use by `gen_proof()`. `VerifiableEncryptionDecryptableBuilder::commit()` generates the byte-level ephemeral data. |
| `VerifiableEncryption::prove()` | Generates ephemeral Schnorr values (`r`, `r1 = G^r`, `r2 = G^blinder · P^r`) that AC2C computes in `commit()`, then uses them to build the two-phase challenge transcript. Generates Schnorr proofs for the blinding factor and message, builds byte-level Schnorr proofs with Bulletproof range proofs for each byte. The verifier reconstructs `r1`/`r2` identically from `(challenge_intermediate, blinder_proof, message_proof, c1, c2)` — the standard Schnorr pattern where the prover and verifier derive the same ephemeral values without the prover storing them. | `VerifiableEncryptionBuilder::gen_proof()` reads `r`, `r1`, `r2` from the builder (computed in `commit()`), uses them to build the challenge transcript. `VerifiableEncryptionDecryptableBuilder::gen_proof()` reads byte-level ephemeral data computed in `commit()`. |
| `VerifiableEncryption::verify()` | Checks commitment matches proof (c1, c2). Rebuilds transcript from statement_id, c1, c2, and byte proof data, then derives `challenge_intermediate` and compares it against the prover's stored value (Phase 1). Reconstructs r1/r2 from `(challenge_intermediate, blinder_proof, message_proof, c1, c2)`, appends to transcript, and derives `challenge_final` (Phase 2). The r1/r2 reconstruction *is* the Schnorr verification — if the prover's responses are valid, the reconstructed r1/r2 match what the prover committed to. Verifies Bulletproof range proof and checks that the positional sum of byte-level c2 commitments reconstructs the main c2. | `VerifiableEncryptionVerifier::add_challenge_contribution()` reconstructs r1/r2 from Schnorr responses and appends to transcript (challenge derivation). `VerifiableEncryptionVerifier::verify()` verifies Bulletproof range proof and positional sum. Focaccia combines challenge derivation (AC2C's `add_challenge_contribution`) and proof verification (AC2C's `verify`) into a single function, and additionally stores `challenge_intermediate` in the proof for debugging. |
| `VerifiableEncryptionProofWrapper::decrypt()` | Recovers `G^message` from the ElGamal ciphertext commitments via `c2 - c1 · key` | `VerifiableEncryptionProof::decrypt()` (`src/presentation/verifiable_encryption.rs`) |
| `VerifiableEncryptionProofWrapper::decrypt_scalar()` | Recovers the message scalar from `G^message` (the group element produced by `decrypt()`) by brute-forcing each of the 32 bytes — tries all 256 values per byte position in parallel, reconstructs the scalar, and validates by checking `G^recovered_scalar == c2 - c1 · key` | `VerifiableEncryptionProof::decrypt_scalar()` (`src/presentation/verifiable_encryption.rs`) |
| `VerifiableEncryptionProofWrapper::decrypt_and_create_governance_proof()` | Decrypts the message and generates a Chaum-Pedersen proof that a Governance Body can verify without the Authority's secret key | `VerifiableEncryptionProof::create_governance_verification_proof()` (`src/presentation/verifiable_encryption.rs`) |
| `verify_governance_proof()` | Verifies the Chaum-Pedersen proof by checking two equations: `g^s = a · pk^c` and `c1^s = b · (c2/M)^c` | `verify_governance_proof()` (`src/verifier/verifiable_encryption.rs`) |

### Supporting types

| Focaccia type | Description | AC2C equivalent |
|---|---|---|
| `ChaumPedersenProof` | Holds the Chaum-Pedersen proof values `(a, b, s)` for governance verification | `ChaumPedersenProof` (`src/presentation/verifiable_encryption.rs`) |
| `GovernanceProofResult` | Wrapper for governance proof output — decrypted scalar and Chaum-Pedersen proof | `GovernanceVerificationProof` (`src/presentation/verifiable_encryption.rs`) |
| `VerifiableEncryptionProofWrapper` | Serde-compatible wrapper around the raw proof, providing decryption and governance APIs | `VerifiableEncryptionProof` (`src/presentation/verifiable_encryption.rs`) |

### Key structural differences

- **Type system:** AC2C uses raw `blstrs_plus` types throughout. Focaccia wraps everything in
  serde-compatible types (`WrapVeG1`, `WrapVeScalar`, etc.) with conversion methods.
- **r1/r2 handling (deferred ephemeral computation):** AC2C's `commit()` generates ephemeral
  Schnorr values (`r = Scalar::random()`, `r1 = G^r`, `r2 = G^b · P^r`) and byte-level
  ephemeral data (`message_bytes`, `byte_blinders`, `blinder_blinders`, `byte_ciphertext`)
  and stores them in builder structs for `gen_proof()` to read later. Focaccia defers all of
  this work to `prove()`, generating the same values fresh at proof time.
  **This is a structural difference, not a protocol difference.** The ephemeral values are not
  commitment data — they do not appear in the public commitment and the verifier does not read
  them from any public structure. The verifier reconstructs `r1`/`r2` identically from
  `(challenge_intermediate, blinder_proof, message_proof, c1, c2)` in both implementations —
  this is the standard Schnorr pattern where prover and verifier derive the same ephemeral
  values without the prover storing or transmitting them. Focaccia's `commit()` does not need
  to compute these values; doing so would be a stylistic choice, not a protocol requirement.
  AC2C computes them in `commit()` because its builder pattern groups all randomness generation
  into a single phase. Focaccia's CCC model separates commitment (producing public handles)
  from proving (needing full proof graph context), so it naturally defers ephemeral generation
  to `prove()`. The byte-level ephemeral data (`byte_blinders`, `blinder_blinders`,
  `byte_ciphertext`) follows the same pattern: AC2C generates it in `commit()` via
  `VerifiableEncryptionDecryptableBuilder::commit()`, focaccia generates it in `prove()`.
- **Message proof:** AC2C does not include a Schnorr proof for `c2` (the message component). In
  AC2C's protocol, the encrypted message originates from a signed credential attribute — the
  prover cannot change it without invalidating the BBS+ signature that binds the attribute. So
  even though the VE proof alone does not prove knowledge of the message, the prover cannot
  tamper with `c2` in practice because any substitution would break the signature verification
  that AC2C runs separately. Focaccia's CCC model does not embed VE inside a signed-credential
  flow; the proof can appear standalone, where no external signature constrains the message.
  Focaccia includes a `message_proof` Schnorr proof that proves knowledge of both the blinding
  factor and the message, closing this gap for standalone use.
- **Governance API:** AC2C's governance functions take a full `Presentation<S>` and extract the
  VE proof from it. Focaccia's versions take `VerifiableEncryptionProofWrapper` directly, since
  the CCC model handles graph traversal at a higher level.

