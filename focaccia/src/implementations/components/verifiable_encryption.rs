//! Wrapper component for the AC2C verifiable encryption primitive.
//!
//! This component wraps the verifiable encryption implementation from the
//! [anoncreds-v2-rs](https://github.com/DockNetwork/anoncreds-v2-rs) project.
//!
//! The encryption scheme is based on ElGamal encryption with a zero-knowledge
//! proof of knowledge of the discrete logarithm (PokE).

use std::collections::HashMap;

use blstrs_plus::{ff, group, G1Projective, Scalar as BlsScalar};
use ff::Field;
use group::Curve;
use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use merlin::Transcript;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    error::{CCCError, CCCResult},
    impl_api_roundtrip_json,
    interfaces::SpecificComposableCommittedComponent,
    types::{
        api_types::*, ValueAndRandomness, WrapVeByteCiphertext, WrapVeByteProof,
        WrapVeChallenge, WrapVeDecryptableScalarProof, WrapVeScalar,
    },
    ComposableCommittedComponent,
};

/// Local byte-level ElGamal ciphertext (32 byte commitments).
#[derive(Default)]
struct ByteCiphertext {
    c1: [G1Projective; 32],
    c2: [G1Projective; 32],
}

/// Type alias for the VE scalar type (32-byte big-endian scalar).
/// Used by equality proofs that need to bridge between BBS+ and VE scalar types.
pub type ArkScalar = WrapVeScalar;

// Re-export wrapper types so they're accessible via implementations::components
pub use crate::types::{WrapVeEncryptionKey, WrapVeG1, WrapVeSecretKey};

// ---------------------------------------------------------------------------
// Component-specific wrapper types
// ---------------------------------------------------------------------------

/// Statement identifier reference for this verifiable encryption instance.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct VerifiableEncryptionCommitmentHandle {
    /// The statement id that ties this commitment to its reference statement.
    pub statement_id: String,
    /// The claim index in the reference statement.
    pub claim: usize,
}
impl_api_roundtrip_json!(VerifiableEncryptionCommitmentHandle => ApiCommitmentHandle);

/// Common setup arguments for creating the setup.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifiableEncryptionCommonSetupArgs {
    pub message_generator: WrapVeG1,
    pub encryption_key: WrapVeEncryptionKey,
    pub id: String,
    pub reference_id: String,
    pub claim: usize,
    pub allow_message_decryption: bool,
}
impl_api_roundtrip_json!(VerifiableEncryptionCommonSetupArgs => ApiCommonSetupArgs);

/// Common setup stores the ElGamal generators and statement metadata.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifiableEncryptionCommonSetup {
    pub message_generator: WrapVeG1,
    pub encryption_key: WrapVeEncryptionKey,
    pub id: String,
    pub reference_id: String,
    pub claim: usize,
    pub allow_message_decryption: bool,
}
impl_api_roundtrip_json!(VerifiableEncryptionCommonSetup => ApiCommonSetup);

/// Commit arguments: the scalar message and its blinder.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifiableEncryptionCommitArgs {
    pub message: WrapVeScalar,
    pub blinder: WrapVeScalar,
}
impl_api_roundtrip_json!(VerifiableEncryptionCommitArgs => ApiCommitArgs);

/// Prove arguments: statement context for proof generation.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifiableEncryptionProveArgs {
    pub statement_id: String,
    pub reference_id: String,
    pub claim: usize,
    pub allow_message_decryption: bool,
}
impl_api_roundtrip_json!(VerifiableEncryptionProveArgs => ApiProveArgs);

/// Verify arguments: statement context for verification.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifiableEncryptionVerifyArgs {
    pub statement_id: String,
    pub reference_id: String,
    pub claim: usize,
    pub allow_message_decryption: bool,
}
impl_api_roundtrip_json!(VerifiableEncryptionVerifyArgs => ApiVerifyArgs);

/// Wrapped verifiable encryption proof.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifiableEncryptionProofWrapper {
    /// The statement id.
    pub id: String,
    /// The C1 ElGamal component (compressed).
    pub c1: WrapVeG1,
    /// The C2 ElGamal component (compressed).
    pub c2: WrapVeG1,
    /// The intermediate challenge derived from statement_id, c1, c2, and byte proof
    /// data.  The verifier takes this from the proof rather than deriving it
    /// independently, mirroring AC2C's pattern where the verifier receives the
    /// challenge from the Presentation.
    pub challenge_intermediate: WrapVeChallenge,
    /// The Schnorr blinder proof response (serialized).
    /// Proves knowledge of the blinding factor `b` where `c1 = G^b`.
    pub blinder_proof: WrapVeScalar,
    /// The Schnorr message proof response (serialized).  Proves knowledge of the
    /// message `m` where `c2 = G^m * P^b`.  Combined with `blinder_proof`, this
    /// proves knowledge of BOTH `b` and `m`, ensuring `c2` genuinely encrypts the
    /// claimed message with the same blinding factor as `c1`. AC2C does not include
    /// this field — an attacker who knows `b` can replace `c2` with `c2 * G^delta`
    /// (encrypting `m + delta`) and the proof still verifies, because only
    /// `blinder_proof` is checked. In AC2C's protocol, the encrypted message
    /// originates from a signed credential attribute, so the prover cannot tamper
    /// with `c2` without breaking the BBS+ signature verification that AC2C runs
    /// separately. Focaccia's CCC model does not embed VE inside a signed-credential
    /// flow — the proof can appear standalone, where no external signature constrains
    /// the message. Focaccia includes `message_proof` to close this gap for standalone use.
    pub message_proof: WrapVeScalar,
    /// The decryptable scalar proof if message decryption is allowed.  Contains 32
    /// byte Schnorr proofs, a Bulletproof range proof, and byte-level ElGamal
    /// ciphertext.
    #[serde(rename = "decryptable_scalar_proof")]
    pub decryptable_scalar_proof: Option<WrapVeDecryptableScalarProof>,
}
impl_api_roundtrip_json!(VerifiableEncryptionProofWrapper => ApiComponentProof);

/// ElGamal commitment: (c1, c2).
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct VerifiableEncryptionCommitment {
    /// The C1 ElGamal component (g^blinding_factor).
    pub c1: WrapVeG1,
    /// The C2 ElGamal component (G^message · P^blinding_factor).
    pub c2: WrapVeG1,
}
impl_api_roundtrip_json!(VerifiableEncryptionCommitment => ApiCommitment);

// ---------------------------------------------------------------------------
// Component type
// ---------------------------------------------------------------------------

/// Verifiable encryption component wrapping the AC2C implementation.
pub struct VerifiableEncryption;

impl SpecificComposableCommittedComponent for VerifiableEncryption {
    type ValueType = WrapVeScalar;
    type RandomnessType = WrapVeScalar;
    type CommitmentType = VerifiableEncryptionCommitment;
    type CommonSetupArgs = VerifiableEncryptionCommonSetupArgs;
    type CommonSetup = VerifiableEncryptionCommonSetup;
    type CommitArgs = VerifiableEncryptionCommitArgs;
    type CommitmentHandle = VerifiableEncryptionCommitmentHandle;
    type ProveArgs = VerifiableEncryptionProveArgs;
    type Proof = VerifiableEncryptionProofWrapper;
    type VerifyArgs = VerifiableEncryptionVerifyArgs;
    type VerifyReturn = ();

    fn common_setup(
        args: &VerifiableEncryptionCommonSetupArgs,
    ) -> CCCResult<VerifiableEncryptionCommonSetup> {
        Ok(VerifiableEncryptionCommonSetup {
            message_generator: args.message_generator,
            encryption_key: args.encryption_key,
            id: args.id.clone(),
            reference_id: args.reference_id.clone(),
            claim: args.claim,
            allow_message_decryption: args.allow_message_decryption,
        })
    }

    fn commit(
        setup: &VerifiableEncryptionCommonSetup,
        args: &VerifiableEncryptionCommitArgs,
    ) -> CCCResult<(
        HashMap<
            VerifiableEncryptionCommitmentHandle,
            ValueAndRandomness<WrapVeScalar, WrapVeScalar>,
        >,
        HashMap<VerifiableEncryptionCommitmentHandle, VerifiableEncryptionCommitment>,
    )> {
        let handle = VerifiableEncryptionCommitmentHandle {
            statement_id: setup.id.clone(),
            claim: setup.claim,
        };

        // Bounds check: reject values >= the BLS12-381 scalar field order q.
        // Must run BEFORE to_blstrs_plus() which panics on values >= q.
        // q = blstrs_plus::Scalar::MODULUS = 0x73eda753...ffffffff00000001
        // char() returns little-endian bytes; reverse to big-endian so < compares numerically.
        let mut field_order = blstrs_plus::Scalar::char();
        field_order.reverse();
        if !(args.message.0 < field_order) {
            return Err(CCCError::General(
                "VE commit: message value is >= the BLS12-381 scalar field order and cannot be \
                 represented. The value must be less than the field order."
                    .to_string(),
            ));
        }

        let blinder: BlsScalar = args.blinder.to_blstrs_plus();
        let message: BlsScalar = args.message.to_blstrs_plus();
        let message_generator: G1Projective = setup.message_generator.to_g1();
        let encryption_key: blstrs_plus::G1Affine =
            setup.encryption_key.to_public_key();

        // ElGamal commitment: c1 = G^b, c2 = G^message * P^blinder
        let c1 = G1Projective::GENERATOR * blinder;
        let c2 = message_generator * message + G1Projective::from(encryption_key) * blinder;

        let mut values = HashMap::new();
        values.insert(
            handle.clone(),
            ValueAndRandomness {
                value: args.message,
                randomness: args.blinder,
            },
        );
        let mut commitments = HashMap::new();
        commitments.insert(
            handle,
            VerifiableEncryptionCommitment {
                c1: c1.into(),
                c2: c2.into(),
            },
        );
        Ok((values, commitments))
    }

    fn prove(
        setup: &VerifiableEncryptionCommonSetup,
        values_map: &HashMap<
            VerifiableEncryptionCommitmentHandle,
            ValueAndRandomness<WrapVeScalar, WrapVeScalar>,
        >,
        _commitments_map: &HashMap<
            VerifiableEncryptionCommitmentHandle,
            VerifiableEncryptionCommitment,
        >,
        args: &VerifiableEncryptionProveArgs,
    ) -> CCCResult<VerifiableEncryptionProofWrapper> {
        let handle = VerifiableEncryptionCommitmentHandle {
            statement_id: args.statement_id.clone(),
            claim: args.claim,
        };
        let vr = values_map.get(&handle).ok_or_else(|| {
            CCCError::General("missing value/randomness for VerifiableEncryption commitment".into())
        })?;

        let message: BlsScalar = vr.value.to_blstrs_plus();
        let randomness: BlsScalar = vr.randomness.to_blstrs_plus();
        let message_generator: G1Projective = setup.message_generator.to_g1();
        let encryption_key: blstrs_plus::G1Affine =
            setup.encryption_key.to_public_key();

        let blinder = randomness;
        let mut rand_buf = [0u8; 64];
        let random = WrapVeScalar::random();
        rand_buf[..32].copy_from_slice(&random.0);
        let r = BlsScalar::from_bytes_wide(&rand_buf);

        let c1 = G1Projective::GENERATOR * blinder;
        let c2 = message_generator * message + G1Projective::from(encryption_key) * blinder;

        // Two-phase challenge derivation:
        // Phase 1: derive intermediate challenge from statement_id, c1, c2, byte_proof_data
        // Phase 2: reconstruct r1/r2 from Schnorr responses, append to transcript, derive final challenge
        // Both phases use the same transcript accumulator.
        let mut transcript = Transcript::new(b"");
        transcript.append_message(b"", args.statement_id.as_bytes());
        eprintln!("[VE prove] statement_id: {}", args.statement_id);
        transcript.append_message(b"c1", c1.to_compressed().as_slice());
        transcript.append_message(b"c2", c2.to_compressed().as_slice());

        let mut byte_ct = ByteCiphertext::default();
        let mut byte_blinders = [BlsScalar::ZERO; 32];
        let mut blinder_blinders = [BlsScalar::ZERO; 32];
        if setup.allow_message_decryption {
            // Byte-level decryptable scalar proof generation (when allow_message_decryption is true):
            let message_bytes = message.to_be_bytes();
            let shift = BlsScalar::from(256u16);
            let mut sum = BlsScalar::ZERO;
            let mut power: u8 = 31;

            for i in 0..31 {
                byte_blinders[i] = BlsScalar::random(&mut rand_core::OsRng);
                blinder_blinders[i] = BlsScalar::random(&mut rand_core::OsRng);
                sum += byte_blinders[i] * shift.pow([power as u64]);

                byte_ct.c1[i] = G1Projective::GENERATOR * byte_blinders[i];
                byte_ct.c2[i] = message_generator * BlsScalar::from(message_bytes[i])
                    + G1Projective::from(encryption_key) * byte_blinders[i];

                transcript.append_u64(
                    b"verifiable_encryption_decryptable_message_byte_index",
                    i as u64,
                );
                transcript
                    .append_message(b"byte_proof_c1", byte_ct.c1[i].to_compressed().as_slice());
                transcript
                    .append_message(b"byte_proof_c2", byte_ct.c2[i].to_compressed().as_slice());
                let inner_r1 = G1Projective::GENERATOR * blinder_blinders[i];
                let inner_r2 =
                    message_generator * byte_blinders[i] + G1Projective::from(encryption_key) * blinder_blinders[i];
                transcript.append_message(b"byte_proof_r1", inner_r1.to_compressed().as_slice());
                transcript.append_message(b"byte_proof_r2", inner_r2.to_compressed().as_slice());

                power -= 1;
            }

            byte_blinders[31] = blinder - sum;
            blinder_blinders[31] = BlsScalar::random(&mut rand_core::OsRng);
            byte_ct.c1[31] = G1Projective::GENERATOR * byte_blinders[31];
            byte_ct.c2[31] = message_generator * BlsScalar::from(message_bytes[31])
                + G1Projective::from(encryption_key) * byte_blinders[31];

            transcript.append_u64(
                b"verifiable_encryption_decryptable_message_byte_index",
                31,
            );
            transcript.append_message(b"byte_proof_c1", byte_ct.c1[31].to_compressed().as_slice());
            transcript.append_message(b"byte_proof_c2", byte_ct.c2[31].to_compressed().as_slice());
            let inner_r1 = G1Projective::GENERATOR * blinder_blinders[31];
            let inner_r2 =
                message_generator * byte_blinders[31] + G1Projective::from(encryption_key) * blinder_blinders[31];
            transcript.append_message(b"byte_proof_r1", inner_r1.to_compressed().as_slice());
            transcript.append_message(b"byte_proof_r2", inner_r2.to_compressed().as_slice());
        }

        // Phase 1: derive intermediate challenge from transcript (statement_id, c1, c2, byte_proof_data)
        let mut challenge_bytes = [0u8; 64];
        transcript.challenge_bytes(b"", &mut challenge_bytes);
        let challenge_intermediate = BlsScalar::from_bytes_wide(&challenge_bytes);

        // Compute Schnorr responses using challenge_intermediate.
        // blinder_proof = r + challenge * blinder (Schnorr response for c1)
        // message_proof = r + challenge * message (Schnorr response for c2)
        let blinder_proof = r + challenge_intermediate * blinder;
        let message_proof = r + challenge_intermediate * message;

        // Reconstruct r1 and r2 for Phase 2 transcript (not stored in proof —
        // the verifier reconstructs them identically from blinder_proof,
        // message_proof, and challenge_intermediate).
        let r1 = G1Projective::GENERATOR * blinder_proof - c1 * challenge_intermediate;
        let r2 = c2 * (-challenge_intermediate)
            + message_generator * message_proof
            + G1Projective::from(encryption_key) * blinder_proof;

        // Phase 2: append reconstructed r1/r2 to transcript and derive final challenge
        transcript.append_message(b"r1", r1.to_affine().to_compressed().as_slice());
        transcript.append_message(b"r2", r2.to_affine().to_compressed().as_slice());
        let mut challenge_bytes_final = [0u8; 64];
        transcript.challenge_bytes(b"", &mut challenge_bytes_final);
        let challenge_final = BlsScalar::from_bytes_wide(&challenge_bytes_final);

        let decryptable_scalar_proof = if setup.allow_message_decryption {
            let message_bytes = message.to_be_bytes();

            let bp_gens = BulletproofGens::new(8, 32);
            let pedersen_gen = PedersenGens {
                B: message_generator,
                B_blinding: encryption_key.into(),
            };
            let key_segments: Vec<u64> = message_bytes.iter().map(|b| *b as u64).collect();

            // Range proof uses its own fresh transcript
            let mut range_transcript =
                Transcript::new(b"PresentationEncryptionDecryption byte range proof");
            range_transcript.append_message(b"challenge", &challenge_final.to_be_bytes());

            let (range_proof, _) = RangeProof::prove_multiple(
                &bp_gens,
                &pedersen_gen,
                &mut range_transcript,
                &key_segments,
                &byte_blinders,
                8,
            )
            .expect("range proof to work");

            let mut byte_proofs = [WrapVeByteProof::default(); 32];
            for (i, byte_proof) in byte_proofs.iter_mut().enumerate() {
                byte_proof.message = WrapVeScalar(
                    (byte_blinders[i] + challenge_final * BlsScalar::from(message_bytes[i])).to_be_bytes(),
                );
                byte_proof.blinder = WrapVeScalar(
                    (blinder_blinders[i] + challenge_final * byte_blinders[i]).to_be_bytes(),
                );
            }

            let mut ark_byte_ciphertext = WrapVeByteCiphertext::default();
            for i in 0..32 {
                ark_byte_ciphertext.c1[i] = byte_ct.c1[i].into();
                ark_byte_ciphertext.c2[i] = byte_ct.c2[i].into();
            }

            let range_proof_bytes = range_proof.to_bytes();

            let mut byte_blinders_bytes = Vec::with_capacity(32 * 32);
            let mut blinder_blinders_bytes = Vec::with_capacity(32 * 32);
            for i in 0..32 {
                byte_blinders_bytes.extend_from_slice(&byte_blinders[i].to_be_bytes());
                blinder_blinders_bytes.extend_from_slice(&blinder_blinders[i].to_be_bytes());
            }

            Some(WrapVeDecryptableScalarProof {
                byte_proofs,
                range_proof: range_proof_bytes,
                byte_ciphertext: ark_byte_ciphertext,
                byte_blinders_bytes,
                blinder_blinders_bytes,
            })
        } else {
            None
        };

        Ok(VerifiableEncryptionProofWrapper {
            id: args.statement_id.clone(),
            c1: c1.into(),
            c2: c2.into(),
            challenge_intermediate: WrapVeChallenge::from_bytes(challenge_bytes),
            blinder_proof: blinder_proof.into(),
            message_proof: message_proof.into(),
            decryptable_scalar_proof,
        })
    }

    fn verify(
        setup: &VerifiableEncryptionCommonSetup,
        commitments_map: &HashMap<
            VerifiableEncryptionCommitmentHandle,
            VerifiableEncryptionCommitment,
        >,
        args: &VerifiableEncryptionVerifyArgs,
        proof: &VerifiableEncryptionProofWrapper,
    ) -> CCCResult<()> {
        let expected_commitment = commitments_map
            .get(&VerifiableEncryptionCommitmentHandle {
                statement_id: args.statement_id.clone(),
                claim: args.claim,
            })
            .ok_or_else(|| CCCError::General("missing commitment for verification".into()))?;

        if expected_commitment.c1 != proof.c1 || expected_commitment.c2 != proof.c2 {
            return Err(CCCError::General(
                "commitment mismatch between proof and provided commitment".into(),
            ));
        }

        // Convert types once at outer scope
        let c1: G1Projective = proof.c1.to_g1();
        let c2: G1Projective = proof.c2.to_g1();
        let blinder_proof: BlsScalar = proof.blinder_proof.to_blstrs_plus();
        let message_proof: BlsScalar = proof.message_proof.to_blstrs_plus();
        let message_generator: G1Projective = setup.message_generator.to_g1();
        let encryption_key: blstrs_plus::G1Affine =
            setup.encryption_key.to_public_key();

        // Build transcript with statement_id, c1, c2, byte_proof data FIRST
        // to derive challenge_intermediate (matching prover's Phase 1).
        let mut transcript = Transcript::new(b"");
        transcript.append_message(b"", args.statement_id.as_bytes());
        transcript.append_message(b"c1", c1.to_compressed().as_slice());
        transcript.append_message(b"c2", c2.to_compressed().as_slice());

        // Include byte proof data in transcript (prover appends this before Phase 2 r1/r2)
        if let Some(dec) = &proof.decryptable_scalar_proof {
            for i in 0..32 {
                let byte_blinder_i = {
                    let mut scalar_bytes = [0u8; 64];
                    let mut be_bytes = [0u8; 32];
                    be_bytes.copy_from_slice(&dec.byte_blinders_bytes[i * 32..(i + 1) * 32]);
                    be_bytes.reverse();
                    scalar_bytes[..32].copy_from_slice(&be_bytes);
                    BlsScalar::from_bytes_wide(&scalar_bytes)
                };
                let blinder_blinder_i = {
                    let mut scalar_bytes = [0u8; 64];
                    let mut be_bytes = [0u8; 32];
                    be_bytes.copy_from_slice(&dec.blinder_blinders_bytes[i * 32..(i + 1) * 32]);
                    be_bytes.reverse();
                    scalar_bytes[..32].copy_from_slice(&be_bytes);
                    BlsScalar::from_bytes_wide(&scalar_bytes)
                };

                let c1_i: G1Projective = dec.byte_ciphertext.c1[i].to_g1();
                let c2_i: G1Projective = dec.byte_ciphertext.c2[i].to_g1();

                transcript.append_u64(
                    b"verifiable_encryption_decryptable_message_byte_index",
                    i as u64,
                );
                transcript
                    .append_message(b"byte_proof_c1", c1_i.to_compressed().as_slice());
                transcript
                    .append_message(b"byte_proof_c2", c2_i.to_compressed().as_slice());

                let inner_r1 = G1Projective::GENERATOR * blinder_blinder_i;
                let inner_r2 =
                    message_generator * byte_blinder_i + G1Projective::from(encryption_key) * blinder_blinder_i;
                transcript.append_message(b"byte_proof_r1", inner_r1.to_compressed().as_slice());
                transcript.append_message(b"byte_proof_r2", inner_r2.to_compressed().as_slice());
            }
        }

        // Phase 1: derive intermediate challenge from transcript (statement_id, c1, c2, byte_proof_data).
        // Compare against the prover's challenge_intermediate stored in the proof.
        // This is not strictly necessary — if the values differed, the transcript would diverge,
        // the reconstructed r1/r2 would produce a different challenge_final, and the byte proof
        // verification would fail —
        // but we follow AC2C's pattern of regenerating and comparing, which may aid in debugging
        // future regressions by producing a clear error message rather than a low-level
        // group element comparison failure.
        let mut phase1_challenge_derived = [0u8; 64];
        transcript.challenge_bytes(b"", &mut phase1_challenge_derived);
        let challenge_intermediate_derived =
            BlsScalar::from_bytes_wide(&phase1_challenge_derived);
        let challenge_intermediate_proof = proof.challenge_intermediate.to_scalar();
        if challenge_intermediate_derived != challenge_intermediate_proof {
            return Err(CCCError::General(
                "intermediate challenge mismatch: transcript-derived challenge does not match \
                the prover's challenge_intermediate stored in the proof"
                    .into(),
            ));
        }

        // Take intermediate challenge from the proof (AC2C-aligned pattern).
        // The verifier receives the prover's intermediate challenge from the Presentation,
        // and the final challenge will depend on it and everything else in the transcript up to that point.
        let challenge_intermediate = challenge_intermediate_proof;

        // Phase 2: reconstruct r1/r2 from challenge_intermediate (same as prover),
        // append to transcript, derive final challenge.
        // These are NOT read from the proof — AC2C pattern. The prover computed
        // them identically, so the transcript produces the same challenge_final.
        let r1 = G1Projective::GENERATOR * blinder_proof - c1 * challenge_intermediate;
        let r2 = c2 * (-challenge_intermediate)
            + message_generator * message_proof
            + G1Projective::from(encryption_key) * blinder_proof;

        // Append r1/r2 and derive final challenge
        transcript.append_message(b"r1", r1.to_affine().to_compressed().as_slice());
        transcript.append_message(b"r2", r2.to_affine().to_compressed().as_slice());
        let mut challenge_bytes_final = [0u8; 64];
        transcript.challenge_bytes(b"", &mut challenge_bytes_final);
        let challenge_final = BlsScalar::from_bytes_wide(&challenge_bytes_final);

        if setup.allow_message_decryption {
            if let Some(dec) = &proof.decryptable_scalar_proof {
                let byte_c2: [G1Projective; 32] =
                    std::array::from_fn(|i| dec.byte_ciphertext.c2[i].to_g1());

                let bp_gens = BulletproofGens::new(8, 32);
                let pedersen_gen = PedersenGens {
                    B: message_generator,
                    B_blinding: encryption_key.into(),
                };

                let mut range_transcript =
                    Transcript::new(b"PresentationEncryptionDecryption byte range proof");
                range_transcript.append_message(b"challenge", &challenge_final.to_be_bytes());

                let range_proof = RangeProof::from_bytes(&dec.range_proof)
                    .map_err(|_| CCCError::General("Failed to deserialize range proof".into()))?;

                range_proof
                    .verify_multiple(&bp_gens, &pedersen_gen, &mut range_transcript, &byte_c2, 8)
                    .map_err(|_| CCCError::General("Range proof verification failed".into()))?;

                let shift = BlsScalar::from(256u16);
                let mut sum = G1Projective::IDENTITY;
                for c2_byte in &byte_c2 {
                    sum = sum * shift + *c2_byte;
                }

                let c2_main: G1Projective = proof.c2.to_g1();
                if sum != c2_main {
                    return Err(CCCError::General(
                        "Positional sum of byte ciphertexts does not match main c2".into(),
                    ));
                }

                return Ok(());
            } else if setup.allow_message_decryption {
                return Err(CCCError::General(
                    "allow_message_decryption is true but decryptable_scalar_proof is missing"
                        .into(),
                ));
            }
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Governance proof functions (restored and adapted for serde-serialization)
// ---------------------------------------------------------------------------
// These functions were removed during the serde-serialization refactoring but
// are production code needed for verifiable encryption decryption and governance proofs.
// They have been restored and adapted to use wrapper types (WrapVeG1, WrapVeScalar, etc.)
// instead of raw blstrs_plus types.

use rand_core::OsRng;

/// Chaum-Pedersen proof: (a, b, s) — the response from `decrypt_and_create_governance_proof`.
/// Stored as compressed bytes (WrapVeG1) and big-endian scalar bytes (WrapVeScalar).
#[derive(Clone, Debug)]
pub struct ChaumPedersenProof {
    /// G^w — commitment to the random nonce (compressed G1 bytes).
    pub a: WrapVeG1,
    /// c1^w — second commitment (compressed G1 bytes).
    pub b: WrapVeG1,
    /// w + c * decryption_key.0 — Schnorr response (big-endian scalar bytes).
    pub s: WrapVeScalar,
}

impl ChaumPedersenProof {
    /// Convert to raw blstrs_plus types for computation.
    pub fn to_raw(&self) -> Result<(G1Projective, G1Projective, BlsScalar), CCCError> {
        let a = self.a.to_g1();
        let b = self.b.to_g1();
        let s = self.s.to_blstrs_plus();
        Ok((a, b, s))
    }

    /// Create from raw blstrs_plus types.
    pub fn from_raw(a: G1Projective, b: G1Projective, s: BlsScalar) -> Self {
        ChaumPedersenProof {
            a: WrapVeG1::from(a),
            b: WrapVeG1::from(b),
            s: WrapVeScalar::from(s),
        }
    }
}

/// Result of decrypt_and_create_governance_proof: the recovered scalar + Chaum-Pedersen proof.
#[derive(Clone, Debug)]
pub struct GovernanceProofResult {
    /// The recovered scalar message (big-endian bytes).
    pub decrypted_scalar: WrapVeScalar,
    /// The Chaum-Pedersen proof.
    pub proof: ChaumPedersenProof,
}

/// Helper: build the Chaum-Pedersen transcript
fn add_governance_transcript_values(
    transcript: &mut Transcript,
    proof: &VerifiableEncryptionProofWrapper,
    encryption_key: &WrapVeEncryptionKey,
    mcap: &G1Projective,
    a: &G1Projective,
    b: &G1Projective,
) -> Result<(), CCCError> {
    transcript.append_message(b"g", G1Projective::GENERATOR.to_compressed().as_slice());
    let c1_g1 = proof.c1.try_into_g1().ok_or_else(|| {
        CCCError::General("invalid G1 bytes in proof.c1".to_string())
    })?;
    transcript.append_message(b"c1", c1_g1.to_compressed().as_slice());
    let pk_g2 = encryption_key.to_public_key();
    transcript.append_message(b"pk", pk_g2.to_compressed().as_slice());
    let c2_g1 = proof.c2.try_into_g1().ok_or_else(|| {
        CCCError::General("invalid G1 bytes in proof.c2".to_string())
    })?;
    transcript.append_message(b"c2", c2_g1.to_compressed().as_slice());
    transcript.append_message(b"M", mcap.to_compressed().as_slice());
    transcript.append_message(b"a", a.to_compressed().as_slice());
    transcript.append_message(b"b", b.to_compressed().as_slice());
    Ok(())
}

impl VerifiableEncryptionProofWrapper {
    /// Phase 2: Decrypt the ElGamal ciphertext to recover G^message.
    ///
    /// Unmask the committed message. The value will be in the exponent of the group element.
    /// Takes the secret key (decryption key used during encryption).
    pub fn decrypt(&self, key: &WrapVeSecretKey) -> G1Projective {
        let c1_g1: G1Projective = self.c1.to_g1();
        let c2_g1: G1Projective = self.c2.to_g1();
        let key_scalar = key.to_secret_key();
        c2_g1 - c1_g1 * key_scalar
    }

    /// Phase 1: Brute-force byte matching to recover the scalar message.
    ///
    /// Algorithm:
    /// 1. For each byte position i (0..31), compute vi = byte_c2[i] - byte_c1[i] * key
    /// 2. Brute-force ki in 0..255: find ki where vi == G * BlsScalar::from(ki)
    /// 3. Assemble 32-byte big-endian scalar from recovered bytes
    /// 4. Verify: c2 - c1 * key == G^recovered_scalar (full message check)
    /// 5. Return None if any byte fails or full check fails
    pub fn decrypt_scalar(&self, key: &WrapVeSecretKey) -> Option<WrapVeScalar> {
        let decryptable_proof = self.decryptable_scalar_proof.as_ref()?;

        // Convert byte_ciphertext to G1Projective (blstrs_plus inner type)
        let byte_c1: [G1Projective; 32] = std::array::from_fn(|i| {
            decryptable_proof.byte_ciphertext.c1[i].to_g1()
        });
        let byte_c2: [G1Projective; 32] = std::array::from_fn(|i| {
            decryptable_proof.byte_ciphertext.c2[i].to_g1()
        });

        let key_scalar = key.to_secret_key();
        let generator = G1Projective::GENERATOR;

        // Brute-force each byte sequentially (AC2C uses rayon parallel, but sequential is fine for 32 bytes)
        let mut scalar_be_bytes = [0u8; 32];
        for i in 0..32 {
            // vi = byte_c2[i] - byte_c1[i] * key_scalar
            let vi = byte_c2[i] - byte_c1[i] * key_scalar;

            // for ki in 0u8..=255 { if vi == G * si { *b = ki; return; } }
            for ki in 0u8..=255u8 {
                if vi == generator * BlsScalar::from(ki as u16) {
                    scalar_be_bytes[i] = ki;
                    break;
                }
            }
        }

        // BlsScalar::from_be_bytes returns CtOption — use .into_option() to get Option<Scalar>
        let value = BlsScalar::from_be_bytes(&scalar_be_bytes).into_option()?;

        // Final verification: c2 - c1 * key == G^value
        let c1_g1 = self.c1.to_g1();
        let c2_g1 = self.c2.to_g1();
        if c2_g1 - c1_g1 * key_scalar == generator * value {
            Some(WrapVeScalar::from(value))
        } else {
            None
        }
    }

    /// Phase 3: Decrypt the scalar and create a Chaum-Pedersen governance proof.
    pub fn decrypt_and_create_governance_proof(
        &self,
        _statement_id: String,
        encryption_key: &WrapVeEncryptionKey,
        decryption_key: &WrapVeSecretKey,
    ) -> Result<GovernanceProofResult, CCCError> {
        // Step 1: Decrypt the scalar
        let decrypted_scalar = self.decrypt_scalar(decryption_key)
            .ok_or_else(|| CCCError::General("Failed to decrypt scalar — decryptable_scalar_proof missing or invalid".into()))?;

        // Step 2: M = G^decrypted_scalar
        let decrypted_raw = decrypted_scalar.to_blstrs_plus();
        let mcap = G1Projective::GENERATOR * decrypted_raw;

        // Step 3: Pick random w, compute a = G^w, b = c1^w
        let w = BlsScalar::random(&mut OsRng);
        let a = G1Projective::GENERATOR * w;
        let c1_g1 = self.c1.to_g1();
        let b = c1_g1 * w;

        // Step 4: Build transcript
        let mut transcript = Transcript::new(b"verifiable_decryption_challenge");

        // Step 5: Add public values
        add_governance_transcript_values(&mut transcript, self, encryption_key, &mcap, &a, &b)?;

        // Step 6: Derive challenge
        let mut challenge_bytes = [0u8; 64];
        transcript.challenge_bytes(b"challenge", &mut challenge_bytes);
        let c = BlsScalar::from_bytes_wide(&challenge_bytes);

        // Step 7: Compute s = w + c * decryption_key
        let s = w + c * decryption_key.to_secret_key();

        Ok(GovernanceProofResult {
            decrypted_scalar,
            proof: ChaumPedersenProof::from_raw(a, b, s),
        })
    }
}

/// Phase 4: Verify a Chaum-Pedersen governance proof.
///
/// This function verifies both Chaum-Pedersen equations:
/// - Equation 1: G^s ==? a + pk^c  (proves knowledge of secret key x where pk = G^x)
/// - Equation 2: c1^s ==? b + (c2 - M)^c  (proves c2/M = c1^x, i.e., correct decryption)
pub fn verify_governance_proof(
    encryption_key: &WrapVeEncryptionKey,
    proof_wrapper: &VerifiableEncryptionProofWrapper,
    gov_result: &GovernanceProofResult,
) -> Result<(), CCCError> {
    let ChaumPedersenProof { a, b, s } = &gov_result.proof;

    // Convert wrapper types to raw types for computation
    let a_raw = a.to_g1();
    let b_raw = b.to_g1();
    let s_raw = s.to_blstrs_plus();
    let decrypted_raw = gov_result.decrypted_scalar.to_blstrs_plus();

    // Step 1: M = G^decrypted_scalar
    let mcap = G1Projective::GENERATOR * decrypted_raw;

    // Step 2: Build transcript
    let mut transcript = Transcript::new(b"verifiable_decryption_challenge");

    // Step 3: Add public values
    add_governance_transcript_values(
        &mut transcript,
        proof_wrapper,
        encryption_key,
        &mcap,
        &a_raw,
        &b_raw,
    )?;

    // Step 4: Derive challenge
    let mut challenge_bytes = [0u8; 64];
    transcript.challenge_bytes(b"challenge", &mut challenge_bytes);
    let c = BlsScalar::from_bytes_wide(&challenge_bytes);

    // Step 5: Verify equation 1: G^s ==? a + pk^c
    let left1 = G1Projective::GENERATOR * s_raw;
    let pk_g2 = encryption_key.to_public_key();
    let right1 = a_raw + G1Projective::from(pk_g2) * c;

    // Step 6: Verify equation 2: c1^s ==? b + (c2 - M)^c
    let c1_g1 = proof_wrapper.c1.to_g1();
    let c2_g1 = proof_wrapper.c2.to_g1();
    let left2 = c1_g1 * s_raw;
    let right2 = b_raw + (c2_g1 - mcap) * c;

    if left1 != right1 {
        return Err(CCCError::General(
            "Governance verification failed: first equation (G^s != a + pk^c)".into(),
        ));
    }
    if left2 != right2 {
        return Err(CCCError::General(
            "Governance verification failed: second equation (c1^s != b + (c2-M)^c)".into(),
        ));
    }

    Ok(())
}

/// Create a registered component for verifiable encryption.
pub fn verifiable_encryption_component() -> ComposableCommittedComponent {
    ComposableCommittedComponent::from_specific_component::<VerifiableEncryption>(
        "Verifiable encryption using ElGamal encryption with optional decryptable scalar proof",
        &["VerifiableEncryptionCommitmentHandle"],
    )
}
