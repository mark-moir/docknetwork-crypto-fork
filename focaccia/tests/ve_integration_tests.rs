/// Integration test for the verifiable encryption component.
///
/// This test exercises the full CCC graph lifecycle (setup → commit → prove → verify)
/// for the `VerifiableEncryption` component, which wraps the AC2C ElGamal-based
/// verifiable encryption primitive.

#[path = "test_support.rs"]
mod test_support;

use std::collections::HashMap;

use blstrs_plus::{G1Projective, Scalar as BlsScalar};
use blstrs_plus::group::Curve;
use focaccia::{
    implementations::components::verifiable_encryption::{
        GovernanceProofResult, VerifiableEncryption, VerifiableEncryptionCommitArgs,
        VerifiableEncryptionCommonSetup, VerifiableEncryptionCommonSetupArgs,
        VerifiableEncryptionCommitment, VerifiableEncryptionCommitmentHandle,
        VerifiableEncryptionProveArgs, VerifiableEncryptionVerifyArgs,
        VerifiableEncryptionProofWrapper, verify_governance_proof, WrapVeG1, WrapVeEncryptionKey,
        WrapVeSecretKey,
    },
    types::WrapVeScalar,
    CCCError, CCCGraph, CCCGraphApi, RegisteredComponent, SpecificComposableCommittedComponent,
    types::api_types::{FromApi, ToApi},
};

use test_support::{
    add_bbs_ve_equality, random_ark_scalar, random_scalar, run_bbs_ve_pipeline, scalar_to_string, setup_bbs_ve,
};

// ---------------------------------------------------------------------------
// Tamper detection test infrastructure
// ---------------------------------------------------------------------------

/// Shared context for tamper tests. Each tamper case clones what it needs.
struct TamperContext {
    setup: VerifiableEncryptionCommonSetup,
    encryption_key_g1: G1Projective,
    encryption_key: WrapVeEncryptionKey,
    proof_wrapper: VerifiableEncryptionProofWrapper,
    commitments_map: HashMap<VerifiableEncryptionCommitmentHandle, VerifiableEncryptionCommitment>,
    verify_args: VerifiableEncryptionVerifyArgs,
    gov_result: GovernanceProofResult,
    recovered_scalar: WrapVeScalar,
}

/// A single tamper test case.
struct TamperCase {
    /// Descriptive name (e.g. "encryption_key").
    name: &'static str,
    /// Why this field matters (appears in failure output).
    why: &'static str,
    /// Run the tamper: clone context, tamper, call verify, return result.
    run: fn(&TamperContext) -> Result<(), CCCError>,
}

/// Run all tamper cases against the shared context.
/// Each case is isolated: the closure clones and tampers independently.
fn run_tamper_tests(ctx: &TamperContext) {
    let cases = [
        // ── Governance proof tamper (verify_governance_proof) ──────────────

        TamperCase {
            name: "encryption_key",
            why: "Tamper the encryption key by multiplying by 2. The proof was \
                  created with the original key, so pk = G^x in the transcript \
                  doesn't match the tampered key (2*G^x) → equation 1 (G^s == a + pk^c) fails.",
            run: |ctx| {
                let tampered_key = WrapVeEncryptionKey::from(
                    &(ctx.encryption_key_g1 * BlsScalar::from(2u16)).to_affine(),
                );
                verify_governance_proof(&tampered_key, &ctx.proof_wrapper, &ctx.gov_result)
            },
        },
        TamperCase {
            name: "proof_wrapper.c1",
            why: "Tamper 1 byte of the compressed c1 ciphertext. c1 is in the \
                  transcript and used in equation 2 (c1^s) → verification fails.",
            run: |ctx| {
                let mut tampered = ctx.proof_wrapper.clone();
                let mut bytes = tampered.c1.0;
                bytes[20] ^= 0x80; // flip MSB of 20th byte
                tampered.c1 = WrapVeG1(bytes);
                verify_governance_proof(&ctx.encryption_key, &tampered, &ctx.gov_result)
            },
        },
        TamperCase {
            name: "proof_wrapper.c2",
            why: "Tamper 1 byte of the compressed c2 ciphertext. c2 is in the \
                  transcript and used in equation 2 (c2 - M) → verification fails.",
            run: |ctx| {
                let mut tampered = ctx.proof_wrapper.clone();
                let mut bytes = tampered.c2.0;
                bytes[20] ^= 0x80; // flip MSB of 20th byte
                tampered.c2 = WrapVeG1(bytes);
                verify_governance_proof(&ctx.encryption_key, &tampered, &ctx.gov_result)
            },
        },
        TamperCase {
            name: "recovered_scalar",
            why: "Tamper the recovered scalar by adding 1, then create a new \
                  gov_result. The tampered decrypted_scalar changes M = G^decrypted_scalar \
                  in the transcript, changing the challenge and breaking equation 2.",
            run: |ctx| {
                let tampered_scalar = WrapVeScalar::from(
                    &(ctx.recovered_scalar.to_blstrs_plus() + BlsScalar::ONE),
                );
                let tampered_result = GovernanceProofResult {
                    decrypted_scalar: tampered_scalar,
                    proof: ctx.gov_result.proof.clone(),
                };
                verify_governance_proof(&ctx.encryption_key, &ctx.proof_wrapper, &tampered_result)
            },
        },
        TamperCase {
            name: "gov_result.decrypted_scalar",
            why: "Tamper the decrypted_scalar inside the governance proof result \
                  (add 1). This changes M = G^decrypted_scalar in the transcript, \
                  changing the challenge and breaking equation 2.",
            run: |ctx| {
                let tampered_scalar = WrapVeScalar::from(
                    &(ctx.gov_result.decrypted_scalar.to_blstrs_plus() + BlsScalar::ONE),
                );
                let tampered_result = GovernanceProofResult {
                    decrypted_scalar: tampered_scalar,
                    proof: ctx.gov_result.proof.clone(),
                };
                verify_governance_proof(&ctx.encryption_key, &ctx.proof_wrapper, &tampered_result)
            },
        },
        TamperCase {
            name: "gov_result.proof.a",
            why: "Tamper the Chaum-Pedersen commitment a = G^w by multiplying by 2. \
                  Equation 1 (G^s == a + pk^c) fails because a changed to 2*G^w.",
            run: |ctx| {
                let mut tampered = ctx.gov_result.clone();
                tampered.proof.a = WrapVeG1::from(
                    &(ctx.gov_result.proof.a.to_g1() * BlsScalar::from(2u16)),
                );
                verify_governance_proof(&ctx.encryption_key, &ctx.proof_wrapper, &tampered)
            },
        },
        TamperCase {
            name: "gov_result.proof.b",
            why: "Tamper the Chaum-Pedersen commitment b = c1^w by multiplying by 2. \
                  Equation 2 (c1^s == b + (c2 - M)^c) fails because b changed to 2*c1^w.",
            run: |ctx| {
                let mut tampered = ctx.gov_result.clone();
                tampered.proof.b = WrapVeG1::from(
                    &(ctx.gov_result.proof.b.to_g1() * BlsScalar::from(2u16)),
                );
                verify_governance_proof(&ctx.encryption_key, &ctx.proof_wrapper, &tampered)
            },
        },
        TamperCase {
            name: "gov_result.proof.s",
            why: "Tamper the Chaum-Pedersen response s by adding 1. \
                  Equation 1 (G^s == a + pk^c) fails directly.",
            run: |ctx| {
                let mut tampered = ctx.gov_result.clone();
                tampered.proof.s = WrapVeScalar::from(
                    &(ctx.gov_result.proof.s.to_blstrs_plus() + BlsScalar::ONE),
                );
                verify_governance_proof(&ctx.encryption_key, &ctx.proof_wrapper, &tampered)
            },
        },

        // ── VE verify tamper (VerifiableEncryption::verify) ────────────────

        TamperCase {
            name: "proof_wrapper.blinder_proof",
            why: "Tamper 1 byte of the blinder Schnorr proof response. The main \
                  VE verify() checks: G^blinder_proof ==? r1 + c1 * challenge. \
                  Tampering blinder_proof breaks this equation → verify fails. \
                  This calls VerifiableEncryption::verify() directly because \
                  blinder_proof is checked by the VE verify path, not by \
                  the governance verification.",
            run: |ctx| {
                let mut tampered = ctx.proof_wrapper.clone();
                let mut bytes = tampered.blinder_proof.0;
                bytes[15] ^= 0xff; // flip bits of 15th byte
                tampered.blinder_proof = WrapVeScalar(bytes);
                VerifiableEncryption::verify(
                    &ctx.setup,
                    &ctx.commitments_map,
                    &ctx.verify_args,
                    &tampered,
                )
            },
        },
        TamperCase {
            name: "proof_wrapper.message_proof",
            why: "AC2C pattern: message_proof is used to reconstruct r2 for \
                  Fiat-Shamir binding. Tampering with message_proof changes \
                  r2_reconstructed → changes challenge_final → byte proof \
                  verification fails (byte proof Schnorr responses were computed \
                  with the original challenge_final, not the tampered one).",
            run: |ctx| {
                let mut tampered = ctx.proof_wrapper.clone();
                let mut bytes = tampered.message_proof.0;
                bytes[15] ^= 0xff; // flip bits of 15th byte
                tampered.message_proof = WrapVeScalar(bytes);
                VerifiableEncryption::verify(
                    &ctx.setup,
                    &ctx.commitments_map,
                    &ctx.verify_args,
                    &tampered,
                )
            },
        },
    ];

    for case in &cases {
        let result = (case.run)(ctx);
        match result {
            Ok(_) => panic!(
                "tamper test '{}' FAILED: expected verification error but got Ok — {}",
                case.name, case.why
            ),
            Err(_) => {} // Expected: tampering should cause verification to fail
        }
    }
}

/// Test the verifiable encryption component in isolation.
///
/// This is a minimal test that exercises the full lifecycle:
/// setup → commit → prove → verify for a single VE component.
#[test]
fn test_verifiable_encryption_isolated() {
    // Generate encryption key (G2 point from blstrs_plus)
    let encryption_key_scalar = random_scalar();
    let encryption_key_g1 = G1Projective::GENERATOR * encryption_key_scalar;
    let encryption_key = WrapVeEncryptionKey::from(&encryption_key_g1.to_affine());

    // Message generator (G1 point = standard generator from blstrs_plus)
    let message_generator = WrapVeG1::from(G1Projective::GENERATOR);

    // Setup
    let setup_args = VerifiableEncryptionCommonSetupArgs {
        message_generator: message_generator.clone(),
        encryption_key: encryption_key.clone(),
        id: "isolated-ve".to_string(),
        reference_id: "ref-1".to_string(),
        claim: 0,
        allow_message_decryption: false,
    };

    let setup = VerifiableEncryption::common_setup(&setup_args)
        .expect("common_setup should succeed");

    // Commit
    let message = random_ark_scalar();
    let blinder = random_ark_scalar();
    let commit_args = VerifiableEncryptionCommitArgs {
        message: message.clone(),
        blinder: blinder.clone(),
    };

    let (values_map, commitments_map) = VerifiableEncryption::commit(
        &setup,
        &commit_args,
    )
    .expect("commit should succeed");

    // Prove
    let prove_args = VerifiableEncryptionProveArgs {
        statement_id: "isolated-ve".to_string(),
        reference_id: "ref-1".to_string(),
        claim: 0,
        allow_message_decryption: false,
    };

    let proof = VerifiableEncryption::prove(
        &setup,
        &values_map,
        &commitments_map,
        &prove_args,
    )
    .expect("prove should succeed");

    // Verify
    let verify_args = VerifiableEncryptionVerifyArgs {
        statement_id: "isolated-ve".to_string(),
        reference_id: "ref-1".to_string(),
        claim: 0,
        allow_message_decryption: false,
    };

    let result = VerifiableEncryption::verify(
        &setup,
        &commitments_map,
        &verify_args,
        &proof,
    );

    assert!(result.is_ok(), "verify should succeed for isolated VE");

    // Also verify via the CCCGraph API (single component)
    let mut graph = CCCGraph::from_map(std::collections::HashMap::new());
    let _label = graph
        .add_component(
            RegisteredComponent::VERIFIABLE_ENCRYPTION,
            "isolated_test",
        )
        .expect("add_component should succeed");

    // Get the component ID
    let component_id = graph
        .get_unique_component_id_by_type(RegisteredComponent::VERIFIABLE_ENCRYPTION)
        .expect("graph should contain VERIFIABLE_ENCRYPTION");

    // Build setup map (API args → API setups via trait method)
    let mut setup_map = HashMap::new();
    setup_map.insert(
        component_id.clone(),
        setup_args.to_api().expect("to_api should succeed"),
    );

    let setups = <_ as CCCGraphApi>::setup(&graph, &setup_map)
        .expect("setup should succeed");

    // Build commit map
    let mut commit_map = HashMap::new();
    let commit_args = VerifiableEncryptionCommitArgs {
        message: random_ark_scalar(),
        blinder: random_ark_scalar(),
    };
    commit_map.insert(
        component_id.clone(),
        commit_args.to_api().expect("to_api should succeed"),
    );

    let commit_result = <_ as CCCGraphApi>::commit(&graph, &setups, &commit_map)
        .expect("commit should succeed");

    // Build prove map
    let mut prove_map = HashMap::new();
    let prove_args = VerifiableEncryptionProveArgs {
        statement_id: "isolated-ve".to_string(),
        reference_id: "ref-1".to_string(),
        claim: 0,
        allow_message_decryption: false,
    };
    prove_map.insert(
        component_id.clone(),
        prove_args.to_api().expect("to_api should succeed"),
    );

    let prove_result = <_ as CCCGraphApi>::prove(&graph, &setups, &commit_result.0, &commit_result.1, &prove_map)
        .expect("prove should succeed");

    // Build verify map
    let mut verify_map = HashMap::new();
    let verify_args = VerifiableEncryptionVerifyArgs {
        statement_id: "isolated-ve".to_string(),
        reference_id: "ref-1".to_string(),
        claim: 0,
        allow_message_decryption: false,
    };
    verify_map.insert(
        component_id,
        verify_args.to_api().expect("to_api should succeed"),
    );

    let verify_result = <_ as CCCGraphApi>::verify(&graph, &setups, &commit_result.1, &verify_map, &prove_result);

    assert!(verify_result.is_ok(), "verify via CCCGraph should succeed");
}

/// Test that the verifiable encryption component correctly rejects
/// a proof with mismatched commitments.
#[test]
fn test_verifiable_encryption_rejects_mismatched_commitment() {
    // Generate encryption key
    let encryption_key_scalar = random_scalar();
    let encryption_key_g1 = G1Projective::GENERATOR * encryption_key_scalar;
    let encryption_key = WrapVeEncryptionKey::from(&encryption_key_g1.to_affine());

    let message_generator = WrapVeG1::from(G1Projective::GENERATOR);

    let setup_args = VerifiableEncryptionCommonSetupArgs {
        message_generator: message_generator.clone(),
        encryption_key: encryption_key.clone(),
        id: "mismatch-test".to_string(),
        reference_id: "ref-2".to_string(),
        claim: 0,
        allow_message_decryption: false,
    };

    let setup = VerifiableEncryption::common_setup(&setup_args)
        .expect("common_setup should succeed");

    // Commit with one message
    let message = random_ark_scalar();
    let blinder = random_ark_scalar();
    let commit_args = VerifiableEncryptionCommitArgs {
        message,
        blinder: blinder.clone(),
    };

    let (values_map, commitments_map) = VerifiableEncryption::commit(
        &setup,
        &commit_args,
    )
    .expect("commit should succeed");

    // Create a proof with a DIFFERENT blinder (mismatch)
    let wrong_blinder = random_ark_scalar();
    let wrong_commit_args = VerifiableEncryptionCommitArgs {
        message: random_ark_scalar(), // also wrong message
        blinder: wrong_blinder,
    };

    // Build a wrong commitments map
    let (_wrong_values_map, wrong_commitments_map) = VerifiableEncryption::commit(
        &setup,
        &wrong_commit_args,
    )
    .expect("wrong commit should also succeed");

    let prove_args = VerifiableEncryptionProveArgs {
        statement_id: "mismatch-test".to_string(),
        reference_id: "ref-2".to_string(),
        claim: 0,
        allow_message_decryption: false,
    };

    let proof = VerifiableEncryption::prove(
        &setup,
        &values_map,
        &commitments_map,
        &prove_args,
    )
    .expect("prove should succeed");

    let verify_args = VerifiableEncryptionVerifyArgs {
        statement_id: "mismatch-test".to_string(),
        reference_id: "ref-2".to_string(),
        claim: 0,
        allow_message_decryption: false,
    };

    // Verification should fail because the proof was generated for
    // commitments_map, not wrong_commitments_map
    let result = VerifiableEncryption::verify(
        &setup,
        &wrong_commitments_map,
        &verify_args,
        &proof,
    );

    assert!(result.is_err(), "verify should fail for mismatched commitments");
}

/// Complementary test: the encrypted value **matches** the BBS+ signed attribute
/// at index 0.
///
/// This test verifies that:
/// 1. An equality edge is added between BBS+ and VE components.
/// 2. The VE encrypted message equals the BBS+ signed attribute at index 0.
/// 3. Verification **succeeds** because the equality proof passes.
/// 4. Decryption recovers the original scalar message.
/// 5. A Chaum-Pedersen governance proof verifies the decryption.
///
/// This is a **positive** test (verification succeeds) that confirms the
/// equality edge works correctly when the values match. Paired with
/// `test_bbs_sd_dncps_with_mismatched_encrypted_attribute` (which expects
/// failure for mismatched values), this provides full coverage of the
/// equality bridge behavior.
#[test]
fn test_bbs_sd_dncps_with_matching_encrypted_attribute() {
    use test_support::string_to_scalar;

    // ---------------------------------------------------------------
    // 1. Define the human-readable string to encrypt and prove equality with.
    // ---------------------------------------------------------------
    const ENCRYPTED_STRING: &str = "BBS+ with VE";
    let ve_message = string_to_scalar(ENCRYPTED_STRING);

    // ---------------------------------------------------------------
    // 2. Convert VE message to ark Fr for BBS+ message[0].
    //    This ensures the equality proof sees matching values.
    // ---------------------------------------------------------------
    let bbs_message_0: ark_bls12_381::Fr =
        focaccia::implementations::equalities::equal_committed_values_ark_blstrs_plus::wrap_scalar_to_ark_fr(&ve_message);

    // ---------------------------------------------------------------
    // 3. Shared setup: BBS+ keys/signatures + VE keys
    //    Use ve_message to derive BBS+ message[0] for equality proof.
    // ---------------------------------------------------------------
    let (bbs_message_count, bbs_setup_args, sig_bls, bls_pk, wrap_messages, _messages, encryption_key, decryption_key, _, ve_setup_args) =
        setup_bbs_ve("test_matching", "test-reference", true, Some(bbs_message_0));

    // ---------------------------------------------------------------
    // 4. Create graph manually and add equality edge
    // ---------------------------------------------------------------
    let (mut graph, bbs_component_id, ve_component_id) = test_support::create_graph_manually_with_id("test_matching");

    // Add equality edge: encrypted value must equal BBS+ signed attribute at index 0.
    let _equality_label = add_bbs_ve_equality(
        &mut graph,
        &bbs_component_id,
        &ve_component_id,
        &ve_setup_args.id,
        "matching",
    );

    // ---------------------------------------------------------------
    // 5. Run the full pipeline: setup → commit → prove → verify
    // ---------------------------------------------------------------
    let (_setups, _commit_openings, _commit_output, prove_result, result) = run_bbs_ve_pipeline(
        graph,
        bbs_message_count,
        bbs_setup_args,
        sig_bls,
        bls_pk,
        wrap_messages,
        ve_setup_args,
        ve_message,
        true,
    );

    // Verification should SUCCEED because the equality edge requires the
    // encrypted value to match the BBS+ signed attribute (index 0), and
    // the test uses that exact value converted from arkworks Fr to ArkScalar.
    if let Err(e) = &result {
        eprintln!("Verification error: {:?}", e);
    }
    assert!(result.is_ok(), "verify should succeed for matching encrypted attribute with equality edge");

    // ---------------------------------------------------------------
    // 6. Extract VE proof from graph result and decrypt
    // ---------------------------------------------------------------
    // Extract the ApiComponentProof for the VE component from the graph prove result
    let ve_api_proof = prove_result
        .components
        .get(&ve_component_id)
        .expect("VE component proof should exist in AllApiProofs.components");

    // Convert ApiComponentProof → VerifiableEncryptionProofWrapper via JSON round-trip
    let ve_proof_wrapper =
        VerifiableEncryptionProofWrapper::from_api(ve_api_proof.clone())
            .expect("ApiComponentProof should convert to VerifiableEncryptionProofWrapper");

    // Verify API proof serializes identically round-trip
    let ve_api_proof_roundtrip = ve_proof_wrapper.clone().to_api()
        .expect("to_api round-trip should succeed");
    assert_eq!(
        *ve_api_proof, ve_api_proof_roundtrip,
        "API proof should be identical after round-trip serialization"
    );

    // Assert that decryption data is present (enabled by allow_message_decryption: true)
    assert!(
        ve_proof_wrapper.decryptable_scalar_proof.is_some(),
        "decryptable_scalar_proof should be Some when allow_message_decryption is true"
    );

    // Decrypt the scalar message
    let recovered_scalar = ve_proof_wrapper
        .decrypt_scalar(&decryption_key)
        .expect("decrypt_scalar should succeed with valid decryptable_scalar_proof");

    // ---------------------------------------------------------------
    // 7. Confirm decrypted value matches the original human-readable string
    // ---------------------------------------------------------------
    // The VE message was encoded from ENCRYPTED_STRING, so decode the recovered scalar.
    let recovered_str = scalar_to_string(&recovered_scalar)
        .expect("recovered scalar should decode to the original string");
    assert_eq!(
        recovered_str, ENCRYPTED_STRING,
        "decrypted scalar must match the original human-readable string '{ENCRYPTED_STRING}'"
    );

    // ---------------------------------------------------------------
    // 8. Create and verify a Chaum-Pedersen governance proof
    // ---------------------------------------------------------------
    let gov_result = ve_proof_wrapper
        .decrypt_and_create_governance_proof(
            "test_matching".to_string(),
            &encryption_key,
            &decryption_key,
        )
        .expect("decrypt_and_create_governance_proof should succeed");

    verify_governance_proof(
        &encryption_key,
        &ve_proof_wrapper,
        &gov_result,
    )
    .expect("governance proof should verify — confirms correct decryption without revealing the secret key");

    // Confirm that the scalar recovered during governance proof creation
    // represents the same human-readable string as recovered_str.
    let gov_decoded = scalar_to_string(&gov_result.decrypted_scalar)
        .expect("governance proof decrypted_scalar should decode to the original string");
    assert_eq!(
        gov_decoded, recovered_str,
        "governance proof decrypted_scalar must match recovered_str"
    );
}

/// Test that verifiable encryption with `allow_message_decryption: true`
/// can recover the original scalar message using focaccia's own implementation.
///
/// This test uses focaccia functions exclusively — no AC2C types or merlin transcripts.
/// It:
/// 1. Generates VE keys with `allow_message_decryption: true`
/// 2. Calls `VerifiableEncryption::prove` directly to get `VerifiableEncryptionProofWrapper`
/// 3. Uses focaccia `decrypt_scalar` to recover the scalar message
/// 4. Uses focaccia `decrypt_and_create_governance_proof` to create a Chaum-Pedersen proof
/// 5. Uses focaccia `verify_governance_proof` to verify the proof
/// 6. Tests tamper detection by modifying governance proof fields
#[test]
fn test_verifiable_encryption_decrypt_scalar() {
    use test_support::string_to_scalar;

    // ---------------------------------------------------------------
    // 1. Generate VE keys with allow_message_decryption: true
    // ---------------------------------------------------------------
    let encryption_key_scalar = random_scalar();
    let encryption_key_g1 = G1Projective::GENERATOR * encryption_key_scalar;
    let encryption_key = WrapVeEncryptionKey::from(&encryption_key_g1.to_affine());

    // Use WrapVeSecretKey for decryption
    let decryption_key = WrapVeSecretKey::from(&encryption_key_scalar);

    let message_generator = WrapVeG1::from(G1Projective::GENERATOR);

    let setup_args = VerifiableEncryptionCommonSetupArgs {
        message_generator: message_generator.clone(),
        encryption_key: encryption_key.clone(),
        id: "decrypt-test".to_string(),
        reference_id: "ref-decrypt".to_string(),
        claim: 0,
        allow_message_decryption: true,  // Enable decryption
    };

    let setup = VerifiableEncryption::common_setup(&setup_args)
        .expect("common_setup should succeed");

    // ---------------------------------------------------------------
    // 2. Commit phase
    // ---------------------------------------------------------------
    const ENCRYPTED_STRING: &str = "Hello, Verifiable Encryption!";
    let ve_message = string_to_scalar(ENCRYPTED_STRING);
    let ve_blinder = random_ark_scalar();
    let commit_args = VerifiableEncryptionCommitArgs {
        message: ve_message.clone(),
        blinder: ve_blinder.clone(),
    };

    let (values_map, commitments_map) = VerifiableEncryption::commit(
        &setup,
        &commit_args,
    )
    .expect("commit should succeed");

    // ---------------------------------------------------------------
    // 3. Prove phase — call directly to access decryptable_scalar_proof
    // ---------------------------------------------------------------
    let prove_args = VerifiableEncryptionProveArgs {
        statement_id: "decrypt-test".to_string(),
        reference_id: "ref-decrypt".to_string(),
        claim: 0,
        allow_message_decryption: true,
    };

    let proof_wrapper = VerifiableEncryption::prove(
        &setup,
        &values_map,
        &commitments_map,
        &prove_args,
    )
    .expect("prove should succeed");

    // Verify we got a decryptable_scalar_proof
    assert!(
        proof_wrapper.decryptable_scalar_proof.is_some(),
        "decryptable_scalar_proof should be Some when allow_message_decryption is true"
    );

    // ---------------------------------------------------------------
    // 4. Decrypt and assert using focaccia's own functions
    // ---------------------------------------------------------------
    // Use focaccia decrypt_scalar (no AC2C types needed)
    let recovered_scalar = proof_wrapper
        .decrypt_scalar(&decryption_key)
        .expect("decrypt_scalar should succeed with valid decryptable_scalar_proof");

    // Verify G^recovered_scalar equals c2 - c1 * key (ElGamal unmasking)
    // Use focaccia decrypt (no AC2C types needed)
    let decrypted_point = proof_wrapper.decrypt(&decryption_key);
    let expected_point = G1Projective::GENERATOR * recovered_scalar.to_blstrs_plus();
    assert_eq!(
        decrypted_point, expected_point,
        "decrypt should recover G^message"
    );

    // Compare the recovered scalar with the original human-readable string.
    // The VE message was encoded from ENCRYPTED_STRING, so decode the recovered scalar.
    let recovered_str = scalar_to_string(&recovered_scalar)
        .expect("recovered scalar should decode to the original string");
    assert_eq!(
        recovered_str, ENCRYPTED_STRING,
        "decrypted scalar must match the original human-readable string '{ENCRYPTED_STRING}'"
    );

    // ---------------------------------------------------------------
    // 5. Governance verification — Chaum-Pedersen proof
    // ---------------------------------------------------------------
    // Create a governance proof using focaccia's own implementation (no AC2C).
    // This demonstrates correct decryption without revealing the secret key.

    // Use focaccia decrypt_and_create_governance_proof (no AC2C types or merlin)
    let gov_result = proof_wrapper
        .decrypt_and_create_governance_proof(
            "decrypt-test".to_string(),
            &encryption_key,
            &decryption_key,
        )
        .expect("decrypt_and_create_governance_proof should succeed");

    // Verify the governance proof using focaccia's own verify_governance_proof.
    // This handles transcript construction and Chaum-Pedersen equation checks.
    verify_governance_proof(
        &encryption_key,
        &proof_wrapper,
        &gov_result,
    ).expect("governance proof should verify");

    // Confirm that the scalar recovered during governance proof creation
    // represents the same human-readable string as recovered_str.
    let gov_decoded = scalar_to_string(&gov_result.decrypted_scalar)
        .expect("governance proof decrypted_scalar should decode to the original string");
    assert_eq!(gov_decoded, recovered_str, "governance proof decrypted_scalar must match recovered_str");

    // Needed for VE verify tamper cases.
    let verify_args = VerifiableEncryptionVerifyArgs {
        statement_id: "decrypt-test".to_string(),
        reference_id: "ref-decrypt".to_string(),
        claim: 0,
        allow_message_decryption: true,
    };

    // Direct verify before tamper tests
    let verify_before_tamper = VerifiableEncryption::verify(
        &setup,
        &commitments_map,
        &verify_args,
        &proof_wrapper,
    );
    if verify_before_tamper.is_err() {
        eprintln!("[DEBUG] verify_before_tamper failed: {:?}", verify_before_tamper);
    }
    assert!(verify_before_tamper.is_ok(), "verify before tamper should succeed: {:?}", verify_before_tamper);

    // ---------------------------------------------------------------
    // 6. Tamper detection — verify that tampering any data object
    //    at any stage causes verification failure.
    //    10 cases across governance proof, VE proof, and decrypted scalar.
    // ---------------------------------------------------------------
    run_tamper_tests(&TamperContext {
        setup,
        encryption_key_g1,
        encryption_key,
        proof_wrapper,
        commitments_map,
        verify_args,
        gov_result,
        recovered_scalar,
    });
}

/// Test that VE commit rejects 32-byte values >= the BLS12-381 scalar field order q.
///
/// WrapVeScalar stores big-endian bytes. Converting to blstrs_plus::Scalar via
/// `from_be_bytes` returns None for any 32-byte value >= q. The commit function
/// checks this via big-endian byte comparison against
/// `blstrs_plus::Scalar::char()` (the modulus from `ff::PrimeField`) before
/// conversion to provide a clear error instead of panicking.
///
/// q = blstrs_plus::Scalar::MODULUS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
///
/// This test verifies:
/// 1. A valid message (< q) passes commit
/// 2. A value >= q fails commit with a clear error
#[test]
fn test_verifiable_encryption_bounds_check() {
    // Create encryption key
    let encryption_key_scalar = random_scalar();
    let encryption_key_g1 = G1Projective::GENERATOR * encryption_key_scalar;
    let encryption_key = WrapVeEncryptionKey::from(&encryption_key_g1.to_affine());

    let message_generator = WrapVeG1::from(G1Projective::GENERATOR);

    let setup_args = VerifiableEncryptionCommonSetupArgs {
        message_generator: message_generator.clone(),
        encryption_key: encryption_key.clone(),
        id: "bounds-test".to_string(),
        reference_id: "ref-bounds".to_string(),
        claim: 0,
        allow_message_decryption: true,
    };

    let setup = VerifiableEncryption::common_setup(&setup_args)
        .expect("common_setup should succeed");

    // ---------------------------------------------------------------
    // Test 1: Valid message (< q) — should pass
    // ---------------------------------------------------------------
    // Use [0x00; 32] = 0, clearly less than q = blstrs_plus::Scalar::char().
    let valid_bytes: [u8; 32] = [0x00; 32];
    let valid_blinder = WrapVeScalar::from(&random_scalar());

    let commit_result = VerifiableEncryption::commit(
        &setup,
        &VerifiableEncryptionCommitArgs {
            message: WrapVeScalar(valid_bytes),
            blinder: valid_blinder,
        },
    );

    assert!(commit_result.is_ok(), "commit should succeed for valid message < q");
    eprintln!("[bounds] Valid message (< q): commit passed ✓");

    // ---------------------------------------------------------------
    // Test 2: Value >= q — should fail
    // ---------------------------------------------------------------
    // Construct a 32-byte value >= q = blstrs_plus::Scalar::char()
    // = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
    // This value (0xFF..FF10) > q because byte 0 = 0xFF > 0x73.
    let mut gap_bytes = [0xFFu8; 32];
    gap_bytes[31] = 0x10; // byte 31 (least significant) set to 0x10; value = 0xFF..FF10
    eprintln!("[bounds] Gap value (first 8 bytes): {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x}",
        gap_bytes[0], gap_bytes[1], gap_bytes[2], gap_bytes[3],
        gap_bytes[4], gap_bytes[5], gap_bytes[6], gap_bytes[7]);

    let gap_message = WrapVeScalar(gap_bytes);
    let gap_blinder = WrapVeScalar::from(&random_scalar());

    let gap_result = VerifiableEncryption::commit(
        &setup,
        &VerifiableEncryptionCommitArgs {
            message: gap_message,
            blinder: gap_blinder,
        },
    );

    match gap_result {
        Ok(_) => panic!("commit should fail for a value >= the scalar field order"),
        Err(CCCError::General(msg)) => {
            assert!(
                msg.contains("field order"),
                "error message should mention 'field order', got: {msg}"
            );
            eprintln!("[bounds] Value >= field order: commit failed with clear error ✓");
            eprintln!("[bounds] Error: {msg}");
        }
        Err(other) => panic!("expected CCCError::General, got: {other:?}"),
    }
}
