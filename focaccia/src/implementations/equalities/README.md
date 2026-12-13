# Focaccia Equalities

This directory contains the **equality proofs (edges)** that connect two components in focaccia's zero-knowledge proof graph. Each equality proves that two commitments from different (or the same) components hide the same underlying value, enabling a verifiable link between otherwise independent cryptographic primitives.

All equalities follow a Schnorr-style Sigma protocol pattern: the prover generates ephemeral commitments (`t1`, `t2`) using fresh randomness, the verifier derives a challenge via Fiat-Shamir on all public values, and the prover responds with linear combinations of randomness and secrets that the verifier checks against the public commitments.

---

## Equal Committed Values BLS-to-BLS (`equal_committed_values_bls_bls`)

**Purpose:** Prove that two BLS12-381 Pedersen-style commitments hide the same underlying value.

**Used by:**
- BBS+ ↔ BBS+ (linking undisclosed attributes between two selective disclosure proofs)
- BBS+ ↔ Range Check (linking a BBS+ undisclosed attribute to a Bulletproofs++ range-checked value)

**Tests:** `bbs_sd_dncps_value_with_device_binding_and_range_check_happy_path` in `tests/graph_based_examples.rs` (full BBS+ ↔ Range Check pipeline using this equality).

**Mechanisms:**
- **Schnorr-style equality proof** — the prover commits to the shared value and each commitment's randomness using ephemeral values `t1 = g1^rv · h1^r1` and `t2 = g2^rv · h2^r2`, then responds with `respv = rv + c·value`, `resp1 = r1 + c·open1`, `resp2 = r2 + c·open2`
- **Fiat-Shamir challenge** — a single scalar challenge derived from a Merlin transcript containing both commitment keys, both commitments, and both ephemeral values
- **Verification** — the verifier checks `g^respv · h^resp = t · comm^c` for each side independently; matching `respv` across both checks proves the same value underlies both commitments
- **Generic trait bounds** — the implementation is generic over any two components that implement `ExtractCommitment<BlsG1Affine>` and `ExtractCommitmentKey`, making it reusable across component pairs

---

## Equal Committed Values arkworks-to-blstrs_plus (`equal_committed_values_ark_blstrs_plus`)

**Purpose:** Prove equality between two Pedersen commitments of the form `c = G^value · P^blinder` where the second generator `P` may differ between commitments — specifically bridging arkworks and blstrs_plus library types (e.g., the BBS+ Pedersen key's `h` generator vs. the Verifiable Encryption ElGamal encryption key `P`).

**Used by:**
- BBS+ ↔ Verifiable Encryption (linking a BBS+ undisclosed attribute to the Verifiable Encryption ElGamal `c2` component, which is Pedersen with `P = encryption_key`)

**Tests:** `test_bbs_sd_dncps_with_matching_encrypted_attribute` in `tests/ve_integration_tests.rs` (full BBS+ ↔ Verifiable Encryption pipeline with cross-library type bridging equality edge).

**Mechanisms:**
- **Cross-library type bridging** — BBS+ uses arkworks `BlsG1Affine`/`BlsFr` types while Verifiable Encryption uses blstrs_plus `G1Projective`/`Scalar` types; conversion functions handle serialization/deserialization between the two cryptographic libraries
- **Same Schnorr template** — ephemeral commitments `t1 = bbs_message_gen^r · bbs_second_gen^r2_bbs` and `t2 = ve_message_gen^r · encryption_key^r2_ve`, with shared challenge and response scalars
- **Scalar field gap safety net** — the BLS12-381 scalar field has order `q ≈ 2^255`, leaving a gap between `2^252` and `q` where values are mathematically valid field elements but would leak information about the secret when used in Schnorr responses; the prover checks that all response scalars are strictly less than `2^252` (i.e., bit 252 is zero in little-endian representation), and retries with fresh randomness if any response falls in the gap

---

## Equal Committed Values Tom256-to-BLS12-381 (`equal_committed_values_tom256_bls12381`)

**Purpose:** Prove that a Tom256 (secp256r1-family) Pedersen commitment and a BLS12-381 Pedersen commitment hide the same underlying value — a cross-curve equality proof.

**Used by:**
- ECDSA Signature Verifies Against Committed PK ↔ BBS+ (linking the committed x-coordinate of an ECDSA public key to a BBS+ signed attribute, similarly for y-coordinate)

**Tests:** `test_device_binding_with_proof_system` in `tests/device_binding_with_proof_system.rs` (dedicated test for ECDSA ↔ BBS+ cross-curve equality).

**Mechanisms:**
- **Cross-curve equality protocol** — uses the `equality_across_groups` crate's `ProofLargeWitness` type, which implements a specialized protocol for proving equality of committed values across two different elliptic curve groups with incompatible scalar fields
- **Chunked witness decomposition** — the witness is split into `NUM_CHUNKS` chunks of `WITNESS_BIT_SIZE` bits each, enabling efficient proof generation across curves with different scalar field sizes
- **Bulletproofs++ setup integration** — incorporates `BppSetupParams<Tom256Affine>` and `base_for_bpp_proofs` from the ECDSA component's setup, linking the equality proof to the Bulletproofs++ CRS
- **Helper functions** — `prove_key_component_equals_attribute` and `verify_key_component_equals_attribute` provide a convenience API for proving that a specific ECDSA public key coordinate equals a specific BBS+ signed attribute, using `HashMap`-based value/commitment lookups
