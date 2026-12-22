/// Shared test infrastructure for equality and VE integration tests.
///
/// This module provides helper functions and types used across multiple test files.

use std::collections::HashMap;

use ark_bls12_381;
use ark_std::UniformRand;
use bbs_plus::prelude::{KeypairG2, SignatureG1};
use blstrs_plus::{G1Projective, Scalar as BlsScalar};
use blstrs_plus::group::Curve;
use focaccia::{
    bbs_sd_dncps::{
        bbs_sd_dncps_common_setup, BbsSdDncpsCommitArgs, BbsSdDncpsCommonSetupArgs,
        BbsSdDncpsProveArgs, BbsSdDncpsVerifyArgs,
    },
    implementations::{
        components::verifiable_encryption::{
            VerifiableEncryptionCommitArgs, VerifiableEncryptionCommonSetupArgs,
            VerifiableEncryptionProveArgs, VerifiableEncryptionVerifyArgs,
        },
        registry::RegisteredComponent,
    },
    types::{
        api_types::{AllApiCommitments, AllApiCommitmentOpenings, AllApiCommonSetups, AllApiProofs, ComponentId, ToApi},
        WrapBlsFr, WrapVeEncryptionKey, WrapVeG1, WrapVeScalar, WrapVeSecretKey,
    },
    CCCGraph, CCCGraphApi, CCCError, RegisteredEquality,
};
use rand_core::{OsRng, RngCore};

// ---------------------------------------------------------------------------
// Random scalar generators
// ---------------------------------------------------------------------------

/// Generate a random blstrs_plus Scalar using OsRng.
pub fn random_scalar() -> BlsScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    BlsScalar::from_bytes_wide(&buf)
}

/// Generate a random WrapVeScalar using OsRng.
/// Uses from_bytes_wide to guarantee a valid scalar in canonical form.
pub fn random_ark_scalar() -> WrapVeScalar {
    let mut buf = [0u8; 64];
    OsRng.fill_bytes(&mut buf);
    let scalar = BlsScalar::from_bytes_wide(&buf);
    WrapVeScalar::from(&scalar)
}

// ---------------------------------------------------------------------------
// Reversible human-readable ASCII ↔ scalar encoding
// ---------------------------------------------------------------------------

/// Maximum ASCII content length (30 bytes: bytes [0..30] for content).
/// Bytes [30..31] hold length, byte [31] holds marker bit.
/// The high bit of byte 0 is always zero (BLS12-381 scalar field order
/// q = blstrs_plus::Scalar::MODULUS = 0x73eda753...ffffffff00000001),
/// guaranteeing a valid scalar via `from_be_bytes` without `from_bytes_wide` reduction.
#[allow(dead_code)]
pub const MAX_STRING_LEN: usize = 30;

/// Encode an ASCII string into a WrapVeScalar.
///
/// Layout (32 bytes big-endian):
///   bytes  0..30:  ASCII content (padded with zeros)
///   byte   30:     content length (lower 7 bits, high bit always 0)
///   byte   31:     marker bit (0x01 = encoded, 0x00 = raw scalar)
///
/// Max string: 30 ASCII characters.
#[allow(dead_code)]
pub fn string_to_scalar(s: &str) -> WrapVeScalar {
    let content = s.as_bytes();
    assert!(
        content.iter().all(|&b| b.is_ascii()),
        "string must be ASCII"
    );
    assert!(
        content.len() <= MAX_STRING_LEN,
        "string too long: {} bytes (max {})",
        content.len(),
        MAX_STRING_LEN
    );

    let mut buf = [0u8; 32];
    buf[0..content.len()].copy_from_slice(content);
    buf[30] = content.len() as u8;
    buf[31] = 0x01;

    let scalar: BlsScalar = BlsScalar::from_be_bytes(&buf).expect("byte 0 high bit is 0, always < field order");
    WrapVeScalar(scalar.to_be_bytes())
}

/// Recover an ASCII string from a WrapVeScalar, or None if not an encoded string.
#[allow(dead_code)]
pub fn scalar_to_string(scalar: &WrapVeScalar) -> Option<String> {
    let bytes = &scalar.0;

    if bytes[31] != 0x01 {
        return None;
    }

    let content_len = bytes[30] as usize;
    if content_len > MAX_STRING_LEN || bytes[content_len..30].iter().any(|&b| b != 0) {
        return None;
    }

    // All bytes are ASCII (0x00..=0x7F), safe to transmute to string
    Some(String::from_utf8_lossy(&bytes[0..content_len]).to_string())
}

// ---------------------------------------------------------------------------
// Shared setup helpers for BBS+ / VE integration tests
// ---------------------------------------------------------------------------

/// Generate BBS+ keys, sign messages, and build the VE setup for a two-component graph.
///
/// Returns all values needed by the commit, prove, and verify phases.
/// The BBS+ messages are random by default (suitable for tests where VE uses an independent value).
/// If `first_message_override` is provided, message[0] uses that value instead of a random one.
/// This is needed for tests where VE shares a value with BBS+ message[0].
pub fn setup_bbs_ve(
    id: &str,
    reference_id: &str,
    allow_message_decryption: bool,
    first_message_override: Option<ark_bls12_381::Fr>,
) -> (
    u32,                         // BBS message count
    BbsSdDncpsCommonSetupArgs,   // BBS setup args (for to_api)
    SignatureG1<ark_bls12_381::Bls12_381>, // BBS+ signature
    bbs_plus::prelude::PublicKeyG2<ark_bls12_381::Bls12_381>, // BBS+ public key
    Vec<WrapBlsFr>,              // Wrapped BBS+ messages
    Vec<ark_bls12_381::Fr>,      // Original ark Fr messages (for VE message derivation)
    WrapVeEncryptionKey,         // VE encryption key
    WrapVeSecretKey,             // VE decryption key
    WrapVeG1,                    // VE message generator
    VerifiableEncryptionCommonSetupArgs, // VE setup args (for to_api)
) {
    const BBS_MESSAGE_COUNT: u32 = 3;

    // BBS+ setup
    let bbs_setup_args = BbsSdDncpsCommonSetupArgs {
        message_count: BBS_MESSAGE_COUNT,
        seed: [0u8; 32],
    };
    let bbs_setup = bbs_sd_dncps_common_setup(&bbs_setup_args);

    let mut rng = OsRng;
    let bls_keypair = KeypairG2::<ark_bls12_381::Bls12_381>::generate_using_rng(&mut rng, &bbs_setup.bls_sig_params);
    let mut rng_bls = ark_std::rand::thread_rng();

    let messages: Vec<ark_bls12_381::Fr> = match first_message_override {
        Some(first) => {
            let mut msgs = vec![first];
            msgs.extend((1..BBS_MESSAGE_COUNT).map(|_| ark_bls12_381::Fr::rand(&mut rng_bls)));
            msgs
        }
        None => (0..BBS_MESSAGE_COUNT)
            .map(|_| ark_bls12_381::Fr::rand(&mut rng_bls))
            .collect(),
    };
    let sig_bls = SignatureG1::<ark_bls12_381::Bls12_381>::new(&mut rng, &messages, &bls_keypair.secret_key, &bbs_setup.bls_sig_params)
        .expect("BBS+ signature should succeed");
    let bls_pk = bls_keypair.public_key.clone();

    let wrap_messages: Vec<WrapBlsFr> = messages.iter().map(|m| WrapBlsFr::from_fr(m)).collect();

    // VE setup
    let encryption_key_scalar = random_scalar();
    let encryption_key_g1 = G1Projective::GENERATOR * encryption_key_scalar;
    let encryption_key = WrapVeEncryptionKey::from(&encryption_key_g1.to_affine());
    let decryption_key = WrapVeSecretKey::from(&encryption_key_scalar);
    let message_generator = WrapVeG1::from(G1Projective::GENERATOR);

    let ve_setup_args = VerifiableEncryptionCommonSetupArgs {
        message_generator: message_generator.clone(),
        encryption_key: encryption_key.clone(),
        id: id.to_string(),
        reference_id: reference_id.to_string(),
        claim: 0,
        allow_message_decryption,
    };

    (
        BBS_MESSAGE_COUNT, bbs_setup_args, sig_bls, bls_pk, wrap_messages, messages,
        encryption_key, decryption_key, message_generator, ve_setup_args,
    )
}

/// Create a two-component graph manually (same structure as the registered graph,
/// but built by hand so tests can extend it with additional edges or components).
/// Returns the graph and the component IDs.
pub fn create_graph_manually_with_id(label: &str) -> (CCCGraph, ComponentId, ComponentId) {
    let mut graph = CCCGraph::from_map(HashMap::new());
    let _bbs_label = graph
        .add_component(RegisteredComponent::BBS_SD_DNCPS, label)
        .expect("add_component BBS should succeed");
    let _ve_label = graph
        .add_component(RegisteredComponent::VERIFIABLE_ENCRYPTION, label)
        .expect("add_component VE should succeed");

    let bbs_component_id = graph
        .get_unique_component_id_by_type(RegisteredComponent::BBS_SD_DNCPS)
        .expect("graph should contain BBS_SD_DNCPS");
    let ve_component_id = graph
        .get_unique_component_id_by_type(RegisteredComponent::VERIFIABLE_ENCRYPTION)
        .expect("graph should contain VERIFIABLE_ENCRYPTION");

    (graph, bbs_component_id, ve_component_id)
}

/// Run the full setup → commit → prove → verify pipeline on a graph.
///
/// The `graph` can be created via
/// `BbsSdDncpsPlusVerifiableEncryption::create_graph` or manual construction
/// (with additional edges added as needed by the test).
///
/// Returns `(setups, commit_openings, commit_output, prove_result, verify_result)`.
#[allow(clippy::type_complexity)]
pub fn run_bbs_ve_pipeline(
    graph: CCCGraph,
    bbs_message_count: u32,
    bbs_setup_args: BbsSdDncpsCommonSetupArgs,
    sig_bls: SignatureG1<ark_bls12_381::Bls12_381>,
    bls_pk: bbs_plus::prelude::PublicKeyG2<ark_bls12_381::Bls12_381>,
    wrap_messages: Vec<WrapBlsFr>,
    ve_setup_args: VerifiableEncryptionCommonSetupArgs,
    ve_message: WrapVeScalar,
    allow_message_decryption: bool,
) -> (
    AllApiCommonSetups,
    AllApiCommitmentOpenings,
    AllApiCommitments,
    AllApiProofs,
    Result<(), CCCError>,
)
{
    use std::collections::BTreeMap;

    let bbs_component_id = graph
        .get_unique_component_id_by_type(RegisteredComponent::BBS_SD_DNCPS)
        .expect("graph should contain BBS_SD_DNCPS");
    let ve_component_id = graph
        .get_unique_component_id_by_type(RegisteredComponent::VERIFIABLE_ENCRYPTION)
        .expect("graph should contain VERIFIABLE_ENCRYPTION");

    // Setup
    let mut setup_map = HashMap::new();
    setup_map.insert(
        bbs_component_id.clone(),
        bbs_setup_args.to_api().expect("to_api should succeed"),
    );
    setup_map.insert(
        ve_component_id.clone(),
        ve_setup_args.clone().to_api().expect("to_api should succeed"),
    );

    let setups = <_ as CCCGraphApi>::setup(&graph, &setup_map)
        .expect("setup should succeed");

    // Commit
    let mut commit_map = HashMap::new();

    let bbs_commit_args = BbsSdDncpsCommitArgs {
        messages: wrap_messages.clone(),
        idxs_to_commit: (0..bbs_message_count).map(|x| x as usize).collect(),
    };
    commit_map.insert(
        bbs_component_id.clone(),
        bbs_commit_args.to_api().expect("to_api should succeed"),
    );

    let ve_blinder = random_ark_scalar();
    let ve_commit_args = VerifiableEncryptionCommitArgs {
        message: ve_message,
        blinder: ve_blinder,
    };
    commit_map.insert(
        ve_component_id.clone(),
        ve_commit_args.to_api().expect("to_api should succeed"),
    );

    let commit_result = <_ as CCCGraphApi>::commit(&graph, &setups, &commit_map)
        .expect("commit should succeed");

    // Prove
    let mut prove_map = HashMap::new();

    let bbs_prove_args = BbsSdDncpsProveArgs {
        sig_bls: sig_bls.clone(),
        messages: wrap_messages.clone(),
        disclosed_messages: BTreeMap::new(),
        context: None,
        nonce: None,
    };
    prove_map.insert(
        bbs_component_id.clone(),
        bbs_prove_args.to_api().expect("to_api should succeed"),
    );

    let ve_prove_args = VerifiableEncryptionProveArgs {
        statement_id: ve_setup_args.id.clone(),
        reference_id: ve_setup_args.reference_id.clone(),
        claim: 0,
        allow_message_decryption,
    };
    prove_map.insert(
        ve_component_id.clone(),
        ve_prove_args.to_api().expect("to_api should succeed"),
    );

    let prove_result = <_ as CCCGraphApi>::prove(&graph, &setups, &commit_result.0, &commit_result.1, &prove_map)
        .expect("prove should succeed");

    // Verify
    let mut verify_map = HashMap::new();

    let bbs_verify_args = BbsSdDncpsVerifyArgs {
        bls_public_key: bls_pk.clone(),
        disclosed_messages: BTreeMap::new(),
        context: None,
        nonce: None,
    };
    verify_map.insert(
        bbs_component_id.clone(),
        bbs_verify_args.to_api().expect("to_api should succeed"),
    );

    let ve_verify_args = VerifiableEncryptionVerifyArgs {
        statement_id: ve_setup_args.id.clone(),
        reference_id: ve_setup_args.reference_id.clone(),
        claim: 0,
        allow_message_decryption,
    };
    verify_map.insert(
        ve_component_id.clone(),
        ve_verify_args.to_api().expect("to_api should succeed"),
    );

    let verify_result = <_ as CCCGraphApi>::verify(&graph, &setups, &commit_result.1, &verify_map, &prove_result);

    (setups, commit_result.0, commit_result.1, prove_result, verify_result)
}

/// Add an equality edge between BBS+ and VE components.
/// Returns the equality label.
#[allow(dead_code)]
pub fn add_bbs_ve_equality(
    graph: &mut CCCGraph,
    bbs_component_id: &ComponentId,
    ve_component_id: &ComponentId,
    ve_statement_id: &str,
    label: &str,
) -> String {
    use focaccia::implementations::components::{
        bbs_sd_dncps::BbsSdDncpsCommitmentHandle,
        verifiable_encryption::VerifiableEncryptionCommitmentHandle,
    };

    graph.add_equality_spec(
        RegisteredEquality::EqualityArkBlsPlus,
        label,
        (
            bbs_component_id.clone(),
            BbsSdDncpsCommitmentHandle(0).to_api().expect("to_api should succeed"),
        ),
        (
            ve_component_id.clone(),
            VerifiableEncryptionCommitmentHandle {
                statement_id: ve_statement_id.to_string(),
                claim: 0,
            }
            .to_api()
            .expect("to_api should succeed"),
        ),
    ).expect("add_equality_spec should succeed")
}
