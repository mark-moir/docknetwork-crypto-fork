//! Graph that ties BBS+ selective disclosure to a Verifiable Encryption commitment
//! via a Pedersen-to-Pedersen equality proof.
//!
//! The equality proves that the value committed in the BBS+ Pedersen commitment
//! equals the value committed in the VE ElGamal c2 component (also Pedersen).

use std::collections::HashMap;

use crate::{
    api::CCCGraphCreator,
    implementations::{
        components::{
            bbs_sd_dncps::BbsSdDncpsCommitmentHandle as BbsHandle,
            verifiable_encryption::VerifiableEncryptionCommitmentHandle as VeHandle,
        },
        registry::{RegisteredComponent, RegisteredEquality},
    },
    types::api_types::ToApi,
    CCCGraph, CCCResult,
};

/// Graph that combines BBS+ selective disclosure with verifiable encryption,
/// linked by a Pedersen-to-Pedersen equality proof.
///
/// # Example
/// Build the graph, commit a message in both components, prove equality, and verify.
///
/// ```
/// use std::collections::HashMap;
/// use ark_bls12_381::Fr as BlsFr;
/// use focaccia::{
///     api::SetupCCCGraph,
///     example_graphs::bbs_sd_dncps_plus_verifiable_encryption::{
///         BbsSdDncpsPlusVerifiableEncryption,
///         BbsSdDncpsPlusVerifiableEncryptionSetupArgs,
///     },
///     implementations::components::{
///         bbs_sd_dncps::{
///             bbs_sd_dncps_common_setup, BbsSdDncpsCommitArgs, BbsSdDncpsCommonSetupArgs,
///             BbsSdDncpsProveArgs, BbsSdDncpsVerifyArgs,
///         },
///         verifiable_encryption::{
///             VerifiableEncryptionCommitArgs, VerifiableEncryptionCommonSetupArgs,
///             VerifiableEncryptionProveArgs, VerifiableEncryptionVerifyArgs,
///         },
///     },
///     implementations::registry::RegisteredComponent,
///     types::{api_types::ToApi, WrapVeScalar, WrapVeG1, WrapVeEncryptionKey},
///     CCCGraphApi,
/// };
/// use focaccia::utils::test_support::seed_from_str;
/// use bbs_plus::{prelude::KeypairG2, signature::SignatureG1};
/// use ark_bls12_381::Bls12_381;
/// use rand_core::OsRng;
/// use std::collections::BTreeMap;
/// use blstrs_plus::ff::Field;
/// use blstrs_plus::{G1Projective, Scalar as BlsScalar};
///
/// const MSG_COUNT: u32 = 3;
/// const EQUAL_IDX: usize = 0;
///
/// // Build the graph
/// let graph = BbsSdDncpsPlusVerifiableEncryption::setup(
///     BbsSdDncpsPlusVerifiableEncryptionSetupArgs { equal_idx: EQUAL_IDX },
///     "ve_eq_doc",
/// )
/// .unwrap();
///
/// let bbs_id = graph.get_unique_component_id_by_type(RegisteredComponent::BBS_SD_DNCPS).unwrap();
/// let ve_id = graph.get_unique_component_id_by_type(RegisteredComponent::VERIFIABLE_ENCRYPTION).unwrap();
///
/// // Common setup
/// let bbs_setup_args = BbsSdDncpsCommonSetupArgs { message_count: MSG_COUNT, seed: seed_from_str("bbs_seed".to_string()) };
/// let bbs_setup_api = bbs_setup_args.clone().to_api().unwrap();
/// let bbs_setup = bbs_sd_dncps_common_setup(&bbs_setup_args);
///
/// // VE setup: use G as message generator, and a random G1 as encryption key
/// let msg_gen = WrapVeG1::from(G1Projective::GENERATOR);
/// let enc_key_pk = G1Projective::GENERATOR * BlsScalar::random(&mut OsRng);
/// let enc_key_bytes: [u8; 48] = enc_key_pk.to_compressed();
/// let enc_key = WrapVeEncryptionKey(enc_key_bytes);
/// let ve_setup_args = VerifiableEncryptionCommonSetupArgs {
///     message_generator: msg_gen,
///     encryption_key: enc_key,
///     id: "ve_eq_doc".to_string(),
///     reference_id: "ref".to_string(),
///     claim: 0,
///     allow_message_decryption: false,
/// };
/// let ve_setup_api = ve_setup_args.clone().to_api().unwrap();
///
/// // Keys and messages
/// let mut rng = OsRng;
/// let bls_keypair = KeypairG2::<Bls12_381>::generate_using_rng(&mut rng, &bbs_setup.bls_sig_params);
/// let bls_public_key = bls_keypair.public_key.clone();
///
/// let shared_value = BlsFr::from(42u64);
/// let mut messages: Vec<BlsFr> = vec![shared_value, BlsFr::from(1u64), BlsFr::from(2u64)];
/// let sig = SignatureG1::<Bls12_381>::new(&mut rng, &messages, &bls_keypair.secret_key, &bbs_setup.bls_sig_params).unwrap();
///
/// let messages_wrapped: Vec<focaccia::types::WrapBlsFr> = messages.iter().map(|m| focaccia::types::WrapBlsFr::from_fr(m)).collect();
///
/// // Commit args
/// let bbs_commit = BbsSdDncpsCommitArgs {
///     messages: messages_wrapped.clone(),
///     idxs_to_commit: vec![EQUAL_IDX],
/// }.to_api().unwrap();
///
/// let shared_scalar = WrapVeScalar::from_blstrs_plus(&BlsScalar::from(42u16));
/// let blinder = WrapVeScalar::from_blstrs_plus(&BlsScalar::random(&mut OsRng));
/// let ve_commit = VerifiableEncryptionCommitArgs {
///     message: shared_scalar,
///     blinder,
/// }.to_api().unwrap();
///
/// // Prove args
/// let bbs_prove = BbsSdDncpsProveArgs {
///     sig_bls: sig.clone(),
///     messages: messages_wrapped.clone(),
///     disclosed_messages: BTreeMap::new(),
///     context: None,
///     nonce: None,
/// }.to_api().unwrap();
///
/// let ve_prove = VerifiableEncryptionProveArgs {
///     statement_id: "ve_eq_doc".to_string(),
///     reference_id: "ref".to_string(),
///     claim: 0,
///     allow_message_decryption: false,
/// }.to_api().unwrap();
///
/// // Verify args
/// let bbs_verify = BbsSdDncpsVerifyArgs {
///     bls_public_key,
///     disclosed_messages: BTreeMap::new(),
///     context: None,
///     nonce: None,
/// }.to_api().unwrap();
///
/// let ve_verify = VerifiableEncryptionVerifyArgs {
///     statement_id: "ve_eq_doc".to_string(),
///     reference_id: "ref".to_string(),
///     claim: 0,
///     allow_message_decryption: false,
/// }.to_api().unwrap();
///
/// // Run protocol
/// let setups = graph.setup_common(&HashMap::from([
///     (bbs_id.clone(), bbs_setup_api),
///     (ve_id.clone(), ve_setup_api),
/// ])).unwrap();
///
/// let (commits_for_prover, commits_for_verifier) = graph.commit(&setups, &HashMap::from([
///     (bbs_id.clone(), bbs_commit),
///     (ve_id.clone(), ve_commit),
/// ])).unwrap();
///
/// let proofs = graph.prove(&setups, &commits_for_prover, &commits_for_verifier, &HashMap::from([
///     (bbs_id.clone(), bbs_prove),
///     (ve_id.clone(), ve_prove),
/// ])).unwrap();
///
/// graph.verify(&setups, &commits_for_verifier, &HashMap::from([
///     (bbs_id, bbs_verify),
///     (ve_id, ve_verify),
/// ]), &proofs).unwrap();
/// ```
pub struct BbsSdDncpsPlusVerifiableEncryption;

/// Setup args specify which BBS+ message index equals the VE message.
pub struct BbsSdDncpsPlusVerifiableEncryptionSetupArgs {
    pub equal_idx: usize,
}

impl CCCGraphCreator for BbsSdDncpsPlusVerifiableEncryption {
    type GraphCreationArguments = BbsSdDncpsPlusVerifiableEncryptionSetupArgs;

    fn create_graph(
        args: BbsSdDncpsPlusVerifiableEncryptionSetupArgs,
        suffix: impl Into<String>,
    ) -> CCCResult<CCCGraph> {
        let suffix: String = suffix.into();

        let mut graph = CCCGraph::from_map(HashMap::new());

        let bbs_id = graph.add_component(RegisteredComponent::BBS_SD_DNCPS, &suffix)?;
        let ve_id = graph.add_component(RegisteredComponent::VERIFIABLE_ENCRYPTION, &suffix)?;

        // Add equality between BBS+ commitment at equal_idx and VE commitment at claim 0
        graph.add_equality_spec(
            RegisteredEquality::EqualityArkBlsPlus,
            format!("bbs_ve_eq-{suffix}"),
            (bbs_id.clone(), BbsHandle(args.equal_idx).to_api()?),
            (
                ve_id.clone(),
                VeHandle {
                    statement_id: suffix.clone(),
                    claim: 0,
                }
                .to_api()?,
            ),
        )?;

        graph.validate()?;
        graph.validate_connected()?;
        graph.set_graph_metadata(
            Some("BBS+ selective disclosure linked to Verifiable Encryption via Pedersen-Pedersen equality".to_string()),
            Some("bbs_sd_dncps_plus_verifiable_encryption".to_string()),
        );
        Ok(graph)
    }
}
