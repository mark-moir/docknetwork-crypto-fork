//! Tests for equality between arkworks and blstrs_plus representations using BBS+ SD and Verifiable Encryption.

#[path = "test_support.rs"]
mod test_support;

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use ark_bls12_381::{Bls12_381, Fr as BlsFr};
    use ark_serialize::CanonicalSerialize;
    use bbs_plus::prelude::{KeypairG2, PublicKeyG2};
    use blstrs_plus::{G1Projective, Scalar as BlsScalar};
    use blstrs_plus::ff::Field;
    use focaccia::{
        FromApi,
        api::SetupCCCGraph,
        bbs_sd_dncps::{
            bbs_sd_dncps_common_setup, BbsSdDncpsCommitArgs, BbsSdDncpsCommonSetupArgs,
            BbsSdDncpsProveArgs, BbsSdDncpsVerifyArgs, BbsSdDncpsCommitmentHandle,
        },
        example_graphs::bbs_sd_dncps_plus_verifiable_encryption::{
            BbsSdDncpsPlusVerifiableEncryption, BbsSdDncpsPlusVerifiableEncryptionSetupArgs,
        },
        implementations::{
            components::{
                verifiable_encryption::{
                    VerifiableEncryptionCommitArgs, VerifiableEncryptionCommonSetupArgs,
                    VerifiableEncryptionProveArgs, VerifiableEncryptionVerifyArgs,
                    VerifiableEncryptionCommitmentHandle,
                },
            },
            registry::RegisteredComponent,
            equalities::equal_committed_values_ark_blstrs_plus::EqualArkBlsPlusProof,
        },
        types::{
            api_types::{
                AllApiCommitArgs, AllApiCommitmentOpenings, AllApiCommitments, AllApiCommonSetups,
                AllApiProveArgs, AllApiVerifyArgs, ApiEqualityProof, ApiProveArgs, ApiVerifyArgs,
                ComponentId, ToApi,
            },
            WrapBlsFr, WrapVeEncryptionKey, WrapVeG1, WrapVeScalar,
        },
        utils::test_support::seed_from_str,
        CCCGraph, CCCGraphApi, CCCResult, RegisteredEquality,
    };
    use rand_core::OsRng;

    use super::test_support::{
        create_graph_manually_with_id, run_bbs_ve_pipeline, setup_bbs_ve,
    };

    const MSG_COUNT: u32 = 3;
    const EQUAL_IDX: usize = 0;

    /// Shared test state for Pedersen-Pedersen equality tests.
    struct TestHarness {
        graph: CCCGraph,
        bbs_id: ComponentId,
        ve_id: ComponentId,
        setups: AllApiCommonSetups,
        commit_args: AllApiCommitArgs,
        #[allow(dead_code)]
        bls_keypair: KeypairG2<Bls12_381>,
        bls_public_key: PublicKeyG2<Bls12_381>,
        #[allow(dead_code)]
        messages: Vec<BlsFr>,
        messages_wrapped: Vec<WrapBlsFr>,
        sig: bbs_plus::signature::SignatureG1<Bls12_381>,
    }

    /// Build the common test harness. Uses the fixed shared value `42` for both
    /// BBS+ SD (as `BlsFr::from(42)`) and VE (as `WrapVeScalar::from_blstrs_plus(&BlsScalar::from(42u16))`).
    /// The `u16` variant is used because `BlsScalar::from(42u16)` is the canonical
    /// small-constant scalar — it avoids any field-reduction ambiguity and is
    /// easily verified by hand.
    fn build_harness(graph_id: &str) -> (TestHarness, AllApiCommitmentOpenings, AllApiCommitments) {
        let graph = BbsSdDncpsPlusVerifiableEncryption::setup(
            BbsSdDncpsPlusVerifiableEncryptionSetupArgs {
                equal_idx: EQUAL_IDX,
            },
            graph_id,
        )
        .unwrap();

        let bbs_id = graph
            .get_unique_component_id_by_type(RegisteredComponent::BBS_SD_DNCPS)
            .unwrap();
        let ve_id = graph
            .get_unique_component_id_by_type(RegisteredComponent::VERIFIABLE_ENCRYPTION)
            .unwrap();

        // Common setup args for both components
        let bbs_setup_args = BbsSdDncpsCommonSetupArgs {
            message_count: MSG_COUNT,
            seed: seed_from_str("bbs_seed".to_string()),
        };
        let bbs_setup_args_api = bbs_setup_args.clone().to_api().unwrap();

        let msg_gen = WrapVeG1::from(G1Projective::GENERATOR);
        let enc_key_pk = G1Projective::GENERATOR * BlsScalar::random(&mut OsRng);
        let enc_key_bytes: [u8; 48] = enc_key_pk.to_compressed();
        let enc_key = WrapVeEncryptionKey(enc_key_bytes);

        let ve_setup_args = VerifiableEncryptionCommonSetupArgs {
            message_generator: msg_gen,
            encryption_key: enc_key,
            id: graph_id.to_string(),
            reference_id: "ref".to_string(),
            claim: 0,
            allow_message_decryption: false,
        };
        let ve_setup_args_api = ve_setup_args.clone().to_api().unwrap();

        let mut setup_args_map = HashMap::new();
        setup_args_map.insert(bbs_id.clone(), bbs_setup_args_api);
        setup_args_map.insert(ve_id.clone(), ve_setup_args_api);

        let setups = graph.setup_common(&setup_args_map).unwrap();

        // Get the actual BBS+ setup for keypair generation
        let bbs_setup_inner = bbs_sd_dncps_common_setup(&bbs_setup_args);

        let mut rng = OsRng;
        let bls_keypair =
            KeypairG2::<Bls12_381>::generate_using_rng(&mut rng, &bbs_setup_inner.bls_sig_params);
        let bls_public_key = bls_keypair.public_key.clone();

        // Shared value 42 for the equality edge; other messages are 1 and 2.
        let shared_value = BlsFr::from(42u64);
        let messages: Vec<BlsFr> = vec![shared_value, BlsFr::from(1u64), BlsFr::from(2u64)];
        let sig = bbs_plus::signature::SignatureG1::<Bls12_381>::new(
            &mut rng,
            &messages,
            &bls_keypair.secret_key,
            &bbs_setup_inner.bls_sig_params,
        )
        .unwrap();

        let messages_wrapped: Vec<WrapBlsFr> = messages
            .iter()
            .map(|m| WrapBlsFr::from_fr(m))
            .collect();

        // Build commit args
        let bbs_commit = BbsSdDncpsCommitArgs {
            messages: messages_wrapped.clone(),
            idxs_to_commit: vec![EQUAL_IDX],
        }
        .to_api()
        .unwrap();

        // Use the same shared value (42) for the VE commitment so the equality holds.
        let shared_scalar = WrapVeScalar::from_blstrs_plus(&BlsScalar::from(42u16));
        let blinder = WrapVeScalar::from_blstrs_plus(&BlsScalar::random(&mut OsRng));
        let ve_commit = VerifiableEncryptionCommitArgs {
            message: shared_scalar,
            blinder,
        }
        .to_api()
        .unwrap();

        let mut commit_args: AllApiCommitArgs = HashMap::new();
        commit_args.insert(bbs_id.clone(), bbs_commit);
        commit_args.insert(ve_id.clone(), ve_commit);

        let (commits_for_prover, commits_for_verifier) =
            graph.commit(&setups, &commit_args).unwrap();

        let harness = TestHarness {
            graph,
            bbs_id,
            ve_id,
            setups,
            commit_args,
            bls_keypair,
            bls_public_key,
            messages,
            messages_wrapped,
            sig,
        };

        (harness, commits_for_prover, commits_for_verifier)
    }

    /// Build prove and verify args from a TestHarness.
    fn build_prove_verify_args(
        harness: &TestHarness,
        graph_id: &str,
    ) -> (
        ApiProveArgs,
        ApiProveArgs,
        ApiVerifyArgs,
        ApiVerifyArgs,
    ) {
        let bbs_prove = BbsSdDncpsProveArgs {
            sig_bls: harness.sig.clone(),
            messages: harness.messages_wrapped.clone(),
            disclosed_messages: std::collections::BTreeMap::new(),
            context: None,
            nonce: None,
        }
        .to_api()
        .unwrap();

        let ve_prove = VerifiableEncryptionProveArgs {
            statement_id: graph_id.to_string(),
            reference_id: "ref".to_string(),
            claim: 0,
            allow_message_decryption: false,
        }
        .to_api()
        .unwrap();

        let bbs_verify = BbsSdDncpsVerifyArgs {
            bls_public_key: harness.bls_public_key.clone(),
            disclosed_messages: std::collections::BTreeMap::new(),
            context: None,
            nonce: None,
        }
        .to_api()
        .unwrap();

        let ve_verify = VerifiableEncryptionVerifyArgs {
            statement_id: graph_id.to_string(),
            reference_id: "ref".to_string(),
            claim: 0,
            allow_message_decryption: false,
        }
        .to_api()
        .unwrap();

        (bbs_prove, ve_prove, bbs_verify, ve_verify)
    }

    #[test]
    fn ark_blstrs_plus_equality_happy_path() -> CCCResult<()> {
        let (harness, commits_for_prover, commits_for_verifier) = build_harness("ve_eq_test");

        let (bbs_prove, ve_prove, bbs_verify, ve_verify) =
            build_prove_verify_args(&harness, "ve_eq_test");

        let mut prove_args: AllApiProveArgs = HashMap::new();
        prove_args.insert(harness.bbs_id.clone(), bbs_prove);
        prove_args.insert(harness.ve_id.clone(), ve_prove);

        let proofs = harness.graph.prove(
            &harness.setups,
            &commits_for_prover,
            &commits_for_verifier,
            &prove_args,
        )?;

        // Verify should succeed
        let mut verify_args: AllApiVerifyArgs = HashMap::new();
        verify_args.insert(harness.bbs_id.clone(), bbs_verify);
        verify_args.insert(harness.ve_id.clone(), ve_verify);

        harness.graph.verify(
            &harness.setups,
            &commits_for_verifier,
            &verify_args,
            &proofs,
        )?;

        Ok(())
    }

    #[test]
    fn ark_blstrs_plus_equality_different_values_fails() {
        let (harness, _commits_for_prover, _commits_for_verifier) =
            build_harness("ve_eq_test_diff");

        let (bbs_prove, ve_prove, bbs_verify, ve_verify) =
            build_prove_verify_args(&harness, "ve_eq_test_diff");

        // Override the VE commitment with a different value (99 instead of 42).
        let different_value_ve = BlsScalar::from(99u16);
        let ve_commit = VerifiableEncryptionCommitArgs {
            message: WrapVeScalar::from_blstrs_plus(&different_value_ve),
            blinder: WrapVeScalar::from_blstrs_plus(&BlsScalar::random(&mut OsRng)),
        }
        .to_api()
        .unwrap();

        let mut commit_args: AllApiCommitArgs = harness.commit_args.clone();
        commit_args.insert(harness.ve_id.clone(), ve_commit);

        let (new_openings, commits_for_verifier) =
            harness.graph.commit(&harness.setups, &commit_args).unwrap();

        let mut prove_args: AllApiProveArgs = HashMap::new();
        prove_args.insert(harness.bbs_id.clone(), bbs_prove);
        prove_args.insert(harness.ve_id.clone(), ve_prove);

        let proofs = harness
            .graph
            .prove(
                &harness.setups,
                &new_openings,
                &commits_for_verifier,
                &prove_args,
            )
            .unwrap();

        // Verify should fail because values differ
        let mut verify_args: AllApiVerifyArgs = HashMap::new();
        verify_args.insert(harness.bbs_id.clone(), bbs_verify);
        verify_args.insert(harness.ve_id.clone(), ve_verify);

        let result = harness.graph.verify(
            &harness.setups,
            &commits_for_verifier,
            &verify_args,
            &proofs,
        );
        assert!(result.is_err());
    }

    #[test]
    fn ark_blstrs_plus_equality_serialization_roundtrip() -> CCCResult<()> {
        let (harness, commits_for_prover, commits_for_verifier) = build_harness("ve_eq_test_ser");

        let (bbs_prove, ve_prove, bbs_verify, ve_verify) =
            build_prove_verify_args(&harness, "ve_eq_test_ser");

        let mut prove_args: AllApiProveArgs = HashMap::new();
        prove_args.insert(harness.bbs_id.clone(), bbs_prove);
        prove_args.insert(harness.ve_id.clone(), ve_prove);

        let proofs = harness.graph.prove(
            &harness.setups,
            &commits_for_prover,
            &commits_for_verifier,
            &prove_args,
        )?;

        // Serialize and deserialize the equality proof
        let equality_json = serde_json::to_string(&proofs.equalities)?;
        let deserialized_equalities: std::collections::HashMap<
            String,
            ApiEqualityProof,
        > = serde_json::from_str(&equality_json)?;

        // Verify with deserialized equality
        let mut modified_proofs = proofs.clone();
        modified_proofs.equalities = deserialized_equalities;

        let mut verify_args: AllApiVerifyArgs = HashMap::new();
        verify_args.insert(harness.bbs_id.clone(), bbs_verify);
        verify_args.insert(harness.ve_id.clone(), ve_verify);

        harness.graph.verify(
            &harness.setups,
            &commits_for_verifier,
            &verify_args,
            &modified_proofs,
        )?;

        Ok(())
    }

    // ---------------------------------------------------------------------------
    // Equality edge tamper detection tests
    // ---------------------------------------------------------------------------

    /// Test that tampering any individual field of `EqualArkBlsPlusProof`
    /// causes the graph-level verify to fail.
    #[test]
    fn ark_blstrs_plus_equality_proof_tamper_detection() {
        use std::collections::BTreeMap;

        // ------------------------------------------------------------------
        // 1. Shared setup
        // ------------------------------------------------------------------
        let (bbs_message_count, bbs_setup_args, sig_bls, bls_pk, wrap_messages, _messages, _, _, _, ve_setup_args) =
            setup_bbs_ve("eq_tamper", "eq-ref", true, None);

        // ------------------------------------------------------------------
        // 2. VE message derived from BBS+ message[0] so equality holds.
        // ------------------------------------------------------------------
        let mut buf = [0u8; 32];
        _messages[0]
            .serialize_compressed(&mut buf[..])
            .expect("serialize Fr");
        let scalar = blstrs_plus::Scalar::from_le_bytes(&buf).into_option().expect("valid scalar bytes");
        let ve_message = WrapVeScalar::from(&scalar);

        // ------------------------------------------------------------------
        // 3. Create graph manually and add equality edge
        // ------------------------------------------------------------------
        let (mut graph, bbs_component_id, ve_component_id) = create_graph_manually_with_id("eq_tamper");

        let equality_label = graph
            .add_equality_spec(
                RegisteredEquality::EqualityArkBlsPlus,
                "eq_tamper_edge",
                (
                    bbs_component_id.clone(),
                    BbsSdDncpsCommitmentHandle(0).to_api().expect("to_api should succeed"),
                ),
                (
                    ve_component_id.clone(),
                    VerifiableEncryptionCommitmentHandle {
                        statement_id: ve_setup_args.id.clone(),
                        claim: 0,
                    }
                    .to_api()
                    .expect("to_api should succeed"),
                ),
            )
            .expect("add_equality_spec should succeed");

        // ------------------------------------------------------------------
        // 4. Run pipeline and capture all intermediate data
        // ------------------------------------------------------------------
        let (setups, _commit_openings, commit_output, prove_result, verify_result) = run_bbs_ve_pipeline(
            graph.clone(),
            bbs_message_count,
            bbs_setup_args,
            sig_bls,
            bls_pk.clone(),
            wrap_messages,
            ve_setup_args,
            ve_message,
            true,
        );

        assert!(verify_result.is_ok(), "verify should succeed before tampering");

        // ------------------------------------------------------------------
        // 5. Extract the equality proof from the valid result
        // ------------------------------------------------------------------
        let api_equality_proof = prove_result
            .equalities
            .get(&equality_label)
            .expect("equality proof should exist in result")
            .clone();

        let native_proof: EqualArkBlsPlusProof =
            EqualArkBlsPlusProof::from_api(api_equality_proof)
                .expect("should convert from_api");

        // ------------------------------------------------------------------
        // 6. Tamper each field and verify rejection
        // ------------------------------------------------------------------
        type TamperFn = dyn Fn(EqualArkBlsPlusProof)
            -> EqualArkBlsPlusProof;

        let tamper_fields: [(&str, Box<TamperFn>); 5] = [
            (
                "t1",
                Box::new(|mut p| {
                    p.t1[10] ^= 0xff;
                    p
                }),
            ),
            (
                "t2",
                Box::new(|mut p| {
                    p.t2[20] ^= 0xff;
                    p
                }),
            ),
            (
                "rv_bytes",
                Box::new(|mut p| {
                    p.rv_bytes[5] ^= 0xff;
                    p
                }),
            ),
            (
                "resp2_bbs",
                Box::new(|mut p| {
                    p.resp2_bbs[15] ^= 0xff;
                    p
                }),
            ),
            (
                "resp2_ve",
                Box::new(|mut p| {
                    p.resp2_ve[25] ^= 0xff;
                    p
                }),
            ),
        ];

        let bbs_component_id = graph
            .get_unique_component_id_by_type(RegisteredComponent::BBS_SD_DNCPS)
            .expect("graph should contain BBS_SD_DNCPS");
        let ve_component_id = graph
            .get_unique_component_id_by_type(RegisteredComponent::VERIFIABLE_ENCRYPTION)
            .expect("graph should contain VERIFIABLE_ENCRYPTION");
        let verify_map: std::collections::HashMap<_, _> = [
            (
                bbs_component_id,
                BbsSdDncpsVerifyArgs {
                    bls_public_key: bls_pk,
                    disclosed_messages: BTreeMap::new(),
                    context: None,
                    nonce: None,
                }
                .to_api()
                .expect("to_api should succeed"),
            ),
            (
                ve_component_id,
                VerifiableEncryptionVerifyArgs {
                    statement_id: "eq_tamper".to_string(),
                    reference_id: "eq-ref".to_string(),
                    claim: 0,
                    allow_message_decryption: true,
                }
                .to_api()
                .expect("to_api should succeed"),
            ),
        ]
        .into_iter()
        .collect();

        for (field_name, tamper_fn) in &tamper_fields {
            let tampered_native = tamper_fn(native_proof.clone());
            let tampered_api = tampered_native.to_api().expect("to_api should succeed");

            let mut tampered_proofs = prove_result.clone();
            tampered_proofs.equalities.insert(equality_label.clone(), tampered_api);

            let result = <_ as CCCGraphApi>::verify(
                &graph,
                &setups,
                &commit_output,
                &verify_map,
                &tampered_proofs,
            );

            match &result {
                Ok(_) => panic!(
                    "equality tamper test '{}' FAILED: expected verification error but got Ok",
                    field_name
                ),
                Err(e) => {
                    eprintln!(
                        "[eq_tamper] Field '{}' tampered → verify correctly rejected: {:?}",
                        field_name, e
                    );
                }
            }
        }
    }
}
