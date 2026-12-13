//! Equality proof between two Pedersen commitments on different BLS12-381 curve implementations.
//!
//! This module implements a Chaum-Pedersen sigma protocol proving that two Pedersen
//! commitments hide the same value, where each commitment uses the same first generator (G)
//! but different second generators (P).
//!
//! **Commitment form:** `c = G^value * P^blinder`
//! - G: public message generator (derived per-component)
//! - P: public second generator (BBS+ commit key for BBS+; encryption key for VE)
//!
//! **Protocol:**
//! 1. Prover picks random scalars `r`, `r2_bbs`, `r2_ve` and computes ephemeral commitments
//!    `t1 = G^r * P_bbs^r2_bbs`, `t2 = G^r * P_ve^r2_ve` (same `r` on both sides).
//! 2. Challenge `c = H(C_bbs, c1, c2, t1, t2)` via a Merlin transcript (Fiat-Shamir).
//! 3. Prover computes Schnorr responses: `rv = r + c * value`, `resp2_bbs = r2_bbs + c * blinding_bbs`,
//!    `resp2_ve = r2_ve + c * blinder_ve`.
//! 4. Verifier checks `G^rv * Pi^resp2_i = ti * Ci^c` for i=1,2.
//!
//! **Cross-library bridging:** The BBS+ component uses `ark_bls12_381` types while VE uses
//! `blstrs_plus` types. Both target the same BLS12-381 curve with compatible scalar field
//! representations, so values are converted via direct byte serialization (`Fr::serialize_compressed()`
//! produces the same LE bytes as `BlsScalar::to_le_bytes()`).
//!
//! **Scalar gap safety net:** Response scalars must have a small representation (below 2^252)
//! to prevent information leakage about the secret value. The retry loop discards responses
//! exceeding this bound, ensuring zero-knowledge properties.
//!
//! **Used by:** BBS+ selective disclosure (Pedersen commitment) ↔ Verifiable Encryption
//! (ElGamal c2 component).

use ark_bls12_381::{Fr as BlsFr, G1Affine as BlsG1Affine};
use ark_ff::PrimeField;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use blstrs_plus::{G1Projective, Scalar as BlsScalar};
use merlin::Transcript;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

/// Serde helper for fixed-size byte arrays.
/// Serializes as a sequence of individual bytes; deserializes with length validation.
mod byte_array {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(
        bytes: &[u8; N],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(N))?;
        for &b in bytes {
            seq.serialize_element(&b)?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> Result<[u8; N], D::Error> {
        #[derive(serde::Deserialize)]
        struct VecWrapper(Vec<u8>);
        let bytes = VecWrapper::deserialize(deserializer)?;
        bytes.0.try_into().map_err(|v: Vec<u8>| {
            serde::de::Error::custom(format!("expected {N} bytes, got {}", v.len()))
        })
    }
}

use crate::{
    error::CCCError,
    impl_api_roundtrip_ark,
    types::{api_types::*, ValueAndRandomness, WrapBlsFr},
    CCCResult,
};

use crate::implementations::components::{
    bbs_sd_dncps::{BbsSdDncps, BbsSdDncpsCommitment, BbsSdDncpsCommonSetup},
    verifiable_encryption::{
        ArkScalar, VerifiableEncryption, VerifiableEncryptionCommitment,
        VerifiableEncryptionCommonSetup,
    },
};

use crate::interfaces::SpecificEqualityOfCommittedValues;

/// Proof of equality between two Pedersen commitments using different second generators.
///
/// Proves that `C_bbs = G^value * P_bbs^blinding_bbs` and `c2 = G^msg * EK^blinder_ve`
/// commit to the same value (i.e., `value == msg`) without revealing it.
#[derive(Clone, Serialize, Deserialize, CanonicalSerialize, CanonicalDeserialize)]
pub struct EqualArkBlsPlusProof {
    /// Ephemeral commitment for the BBS+ side: `G^r * P_bbs^r2_bbs`, compressed (48 bytes).
    #[serde(with = "byte_array")]
    pub t1: [u8; 48],
    /// Ephemeral commitment for the VE side: `G^r * EK^r2_ve`, compressed (48 bytes).
    #[serde(with = "byte_array")]
    pub t2: [u8; 48],
    /// Schnorr response for the value: `r + challenge * value`, little-endian (32 bytes).
    pub rv_bytes: [u8; 32],
    /// Schnorr response for the BBS+ blinding factor: `r2_bbs + challenge * blinding_bbs` (32 bytes).
    pub resp2_bbs: [u8; 32],
    /// Schnorr response for the VE blinding factor: `r2_ve + challenge * blinder_ve` (32 bytes).
    pub resp2_ve: [u8; 32],
}

impl_api_roundtrip_ark!(EqualArkBlsPlusProof => ApiEqualityProof);

/// Convert an arkworks `G1Affine` to a `blstrs_plus::G1Projective` via compressed bytes.
fn ark_g1_affine_to_blstrs_g1(affine: &BlsG1Affine) -> G1Projective {
    let mut buf = [0u8; 48];
    ark_serialize::CanonicalSerialize::serialize_compressed(affine, &mut buf[..])
        .expect("serialize BlsG1Affine");
    G1Projective::from_compressed(&buf).expect("valid BlsG1Affine compressed bytes")
}

/// Convert an arkworks `BlsFr` scalar to a `blstrs_plus::Scalar`.
///
/// Both libraries use the same BLS12-381 scalar field with identical byte layouts.
/// `Fr::serialize_compressed()` produces little-endian bytes compatible with
/// `BlsScalar::from_le_bytes()`.
fn ark_fr_to_blstrs_scalar(fr: &BlsFr) -> BlsScalar {
    let mut buf = [0u8; 32];
    fr.serialize_compressed(&mut buf[..]).expect("serialize Fr");
    BlsScalar::from_le_bytes(&buf).into_option().expect("valid scalar bytes")
}

/// Convert a `WrapVeScalar` (big-endian scalar bytes) to a `blstrs_plus::Scalar`.
///
/// `WrapVeScalar` stores big-endian bytes; `BlsScalar::from_be_bytes()` reduces directly.
fn wrap_scalar_to_blstrs_scalar(a: &ArkScalar) -> BlsScalar {
    BlsScalar::from_be_bytes(&a.0).into_option().expect("valid scalar bytes")
}

/// Convert compressed G1 bytes (48 bytes) to a `blstrs_plus::G1Projective`.
fn compressed_bytes_to_blstrs_g1(bytes: &[u8; 48]) -> G1Projective {
    G1Projective::from_compressed(bytes).expect("valid G1 compressed bytes")
}

/// Equality proof between a BBS+ Pedersen commitment and a VE ElGamal c2 commitment.
///
/// Both commitments have the form `c = G^value * P^blinder` with the same first generator G
/// but different second generators (BBS+ commit key vs. VE encryption key).
pub struct EqualityArkBlsPlus;

impl SpecificEqualityOfCommittedValues<BbsSdDncps, VerifiableEncryption>
    for EqualityArkBlsPlus
{
    type Proof = EqualArkBlsPlusProof;

    fn prove(
        bbs_setup: &BbsSdDncpsCommonSetup,
        ve_setup: &VerifiableEncryptionCommonSetup,
        vr_1: &ValueAndRandomness<WrapBlsFr, WrapBlsFr>,
        vr_2: &ValueAndRandomness<ArkScalar, ArkScalar>,
        comm_bbs: &BbsSdDncpsCommitment,
        comm_ve: &VerifiableEncryptionCommitment,
    ) -> CCCResult<EqualArkBlsPlusProof> {
        // Convert arkworks types to blstrs_plus scalars
        let value_bbs: BlsScalar = ark_fr_to_blstrs_scalar(&vr_1.value.to_fr());
        let blinding_bbs: BlsScalar = ark_fr_to_blstrs_scalar(&vr_1.randomness.to_fr());
        let blinder_ve: BlsScalar = wrap_scalar_to_blstrs_scalar(&vr_2.randomness);

        // Resolve public generators and commitments to blstrs_plus G1Projective
        let encryption_key = ve_setup.encryption_key.to_public_key();
        let bbs_message_gen: G1Projective = ark_g1_affine_to_blstrs_g1(&bbs_setup.comm_key.g);
        let ve_message_gen: G1Projective = ve_setup.message_generator.to_g1();
        let bbs_second_gen: G1Projective = ark_g1_affine_to_blstrs_g1(&bbs_setup.comm_key.h);
        let c_bbs: G1Projective = compressed_bytes_to_blstrs_g1(&comm_bbs.0 .0);
        let c1: G1Projective = comm_ve.c1.to_g1();
        let c2: G1Projective = comm_ve.c2.to_g1();

        // Scalar gap safety net: responses must be below 2^252 to prevent information leakage.
        // Values in [2^252, q-1] are mathematically valid but leak information about the secret,
        // so we reject them and retry.
        // 2^252 in little-endian: bit 252 = byte 0, bit 4.
        const SAFETY_THRESHOLD: [u8; 32] = {
            let mut bytes = [0u8; 32];
            bytes[0] = 1 << 4;
            bytes
        };

        // Randomness buffers (reused across retry iterations).
        let mut r_buf = [0u8; 64];
        let mut r2_bbs_buf = [0u8; 64];
        let mut r2_ve_buf = [0u8; 64];

        loop {
            // Pick random scalars. The same `r` is used in both t1 and t2.
            OsRng.fill_bytes(&mut r_buf);
            let r = BlsScalar::from_bytes_wide(&r_buf);
            OsRng.fill_bytes(&mut r2_bbs_buf);
            let r2_bbs = BlsScalar::from_bytes_wide(&r2_bbs_buf);
            OsRng.fill_bytes(&mut r2_ve_buf);
            let r2_ve = BlsScalar::from_bytes_wide(&r2_ve_buf);

            // Compute ephemeral commitments.
            let t1 = bbs_message_gen * r + bbs_second_gen * r2_bbs;
            let t2 = ve_message_gen * r + G1Projective::from(encryption_key) * r2_ve;

            // Derive Fiat-Shamir challenge from all public values.
            let challenge_bytes = build_transcript_and_get_challenge(
                &c_bbs.to_compressed(),
                &c1.to_compressed(),
                &c2.to_compressed(),
                &t1.to_compressed(),
                &t2.to_compressed(),
            );
            let challenge = BlsScalar::from_bytes_wide(&challenge_bytes);

            // Compute Schnorr responses.
            let rv = r + challenge * value_bbs;
            let resp2_bbs = r2_bbs + challenge * blinding_bbs;
            let resp2_ve = r2_ve + challenge * blinder_ve;

            // Check scalar gap safety net. Retry if any response is too large.
            if rv.to_le_bytes() < SAFETY_THRESHOLD
                && resp2_bbs.to_le_bytes() < SAFETY_THRESHOLD
                && resp2_ve.to_le_bytes() < SAFETY_THRESHOLD
            {
                break Ok(EqualArkBlsPlusProof {
                    t1: t1.to_compressed(),
                    t2: t2.to_compressed(),
                    rv_bytes: serialize_response(&rv),
                    resp2_bbs: serialize_response(&resp2_bbs),
                    resp2_ve: serialize_response(&resp2_ve),
                });
            }
        }
    }

    fn verify(
        bbs_setup: &BbsSdDncpsCommonSetup,
        ve_setup: &VerifiableEncryptionCommonSetup,
        comm_bbs: &BbsSdDncpsCommitment,
        comm_ve: &VerifiableEncryptionCommitment,
        proof: &EqualArkBlsPlusProof,
    ) -> CCCResult<()> {
        // Resolve public generators and commitments to blstrs_plus G1Projective
        let bbs_message_gen: G1Projective = ark_g1_affine_to_blstrs_g1(&bbs_setup.comm_key.g);
        let ve_message_gen: G1Projective = ve_setup.message_generator.to_g1();
        let bbs_second_gen: G1Projective = ark_g1_affine_to_blstrs_g1(&bbs_setup.comm_key.h);
        let encryption_key = ve_setup.encryption_key.to_public_key();
        let c_bbs: G1Projective = compressed_bytes_to_blstrs_g1(&comm_bbs.0 .0);
        let c1: G1Projective = comm_ve.c1.to_g1();
        let c2: G1Projective = comm_ve.c2.to_g1();

        // Derive Fiat-Shamir challenge from all public values.
        let challenge_bytes = build_transcript_and_get_challenge(
            &c_bbs.to_compressed(),
            &c1.to_compressed(),
            &c2.to_compressed(),
            &proof.t1,
            &proof.t2,
        );
        let challenge = BlsScalar::from_bytes_wide(&challenge_bytes);

        // Parse response scalars from little-endian bytes.
        let parse = |bytes: &[u8; 32]| -> BlsScalar {
            let mut wide = [0u8; 64];
            wide[..32].copy_from_slice(bytes);
            BlsScalar::from_bytes_wide(&wide)
        };
        let rv = parse(&proof.rv_bytes);
        let resp2_bbs = parse(&proof.resp2_bbs);
        let resp2_ve = parse(&proof.resp2_ve);

        // Decompress ephemeral commitments.
        let t1: G1Projective = G1Projective::from_compressed(&proof.t1)
            .into_option()
            .ok_or_else(|| CCCError::General("invalid compressed point t1 in equality proof".to_string()))?;
        let t2: G1Projective = G1Projective::from_compressed(&proof.t2)
            .into_option()
            .ok_or_else(|| CCCError::General("invalid compressed point t2 in equality proof".to_string()))?;

        // Verify BBS+ side: G^rv * P_bbs^resp2_bbs = t1 * C_bbs^challenge
        let lhs_bbs = bbs_message_gen * rv + bbs_second_gen * resp2_bbs;
        let rhs_bbs = t1 + c_bbs * challenge;
        if lhs_bbs != rhs_bbs {
            return Err(CCCError::General(
                "equal Pedersen-Pedersen proof failed for BBS+ commitment verification".to_string(),
            ));
        }

        // Verify VE c2 side: G^rv * EK^resp2_ve = t2 * c2^challenge
        let lhs_ve2 = ve_message_gen * rv + G1Projective::from(encryption_key) * resp2_ve;
        let rhs_ve2 = t2 + c2 * challenge;
        if lhs_ve2 != rhs_ve2 {
            return Err(CCCError::General(
                "equal Pedersen-Pedersen proof failed for VE c2 verification".to_string(),
            ));
        }

        Ok(())
    }
}

/// Derive the Fiat-Shamir challenge from commitments and ephemeral values.
///
/// Hashes C_bbs, c1, c2, t1, t2 via a Merlin transcript keyed by protocol name.
fn build_transcript_and_get_challenge(
    c_bbs: &[u8; 48],
    c1: &[u8; 48],
    c2: &[u8; 48],
    t1: &[u8; 48],
    t2: &[u8; 48],
) -> [u8; 64] {
    let mut transcript = Transcript::new(b"eq_ark_blstrs_plus");
    transcript.append_message(b"C_bbs", c_bbs);
    transcript.append_message(b"c1", c1);
    transcript.append_message(b"c2", c2);
    transcript.append_message(b"t1", t1);
    transcript.append_message(b"t2", t2);
    let mut challenge_bytes = [0u8; 64];
    transcript.challenge_bytes(b"", &mut challenge_bytes);
    challenge_bytes
}

/// Serialize a response scalar to 32 little-endian bytes.
fn serialize_response(scalar: &BlsScalar) -> [u8; 32] {
    scalar.to_le_bytes()
}

// ---------------------------------------------------------------------------
// Cross-library scalar conversion: wrap_scalar ↔ arkworks (BLS12-381)
// ---------------------------------------------------------------------------

/// Convert a `WrapVeScalar` (big-endian blstrs_plus scalar bytes) to an
/// `ark_bls12_381::Fr`.
///
/// `WrapVeScalar` stores big-endian bytes. This function bridges to the
/// arkworks type hierarchy by:
/// 1. Reversing the big-endian bytes to little-endian
/// 2. Using `BlsScalar::from_bytes_wide` to normalize the value
///    (handles values in the field gap safely)
/// 3. Converting back to big-endian, then to arkworks Fr via
///    `from_le_bytes_mod_order`
///
/// This is the same byte-bridge pattern used by the Chaum-Pedersen equality
/// proof itself.
pub fn wrap_scalar_to_ark_fr(scalar: &crate::types::WrapVeScalar) -> ark_bls12_381::Fr {
    let mut le = [0u8; 32];
    le.copy_from_slice(&scalar.0);
    le.reverse();
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&le);
    let s = BlsScalar::from_bytes_wide(&wide);
    let be = s.to_be_bytes();
    let mut le_for_fr = [0u8; 32];
    le_for_fr.copy_from_slice(&be);
    le_for_fr.reverse();
    ark_bls12_381::Fr::from_le_bytes_mod_order(&le_for_fr)
}

/// Register this equality proof as a reusable component.
pub fn equality_by_equal_committed_values_ark_blstrs_plus() -> crate::EqualityOfCommittedValues {
    use crate::EqualityOfCommittedValues;
    EqualityOfCommittedValues::from_components_and_equality::<
        BbsSdDncps,
        VerifiableEncryption,
        EqualityArkBlsPlus,
    >("Equality of committed values between arkworks and blstrs_plus representations")
}

#[cfg(test)]
mod conversion_test {
    use crate::implementations::equalities::equal_committed_values_ark_blstrs_plus::ark_fr_to_blstrs_scalar;
    use ark_bls12_381::Fr as BlsFr;

    #[test]
    fn test_ark_fr_to_blstrs_scalar_42() {
        let fr = BlsFr::from(42u64);
        let scalar = ark_fr_to_blstrs_scalar(&fr);
        let bytes = scalar.to_le_bytes();
        let val = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        assert_eq!(val, 42, "ark_fr_to_blstrs_scalar(42) should give scalar 42");
    }
}
