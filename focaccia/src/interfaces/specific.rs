//! Core traits and data structures that describe a composable committed
//! component (CCC).  Each backend implements the `ComposableCommittedComponent`
//! trait to provide the concrete cryptographic primitive (setup, commitment,
//! proof, verification).  Higher-level layers can then orchestrate those
//! implementations without depending on the concrete types.
//!
//! The interfaces here are intentionally immutable and clone-friendly so that
//! backends can be stored in dynamic registries (e.g., `DynamicComposableCommittedComponent`).

use crate::{error::CCCResult, types::*};
use std::clone::Clone;

/// Contract implemented by every committed component backend.  The associated
/// types describe the concrete objects produced/consumed by the
/// backend (e.g., setup arguments, commitment outputs, proof arguments).
#[allow(clippy::type_complexity)]
pub trait SpecificComposableCommittedComponent {
    type ValueType: Clone + 'static;
    type RandomnessType: Clone + 'static;
    type CommitmentType: Clone + ToApi<ApiCommitment> + FromApi<ApiCommitment> + 'static;
    type CommonSetupArgs;
    type CommonSetup;
    type CommitArgs;
    type CommitmentHandle;
    type ProveArgs;
    type Proof;
    type VerifyArgs;
    type VerifyReturn;
    fn common_setup(args: &Self::CommonSetupArgs) -> CCCResult<Self::CommonSetup>;
    fn commit(
        args: &Self::CommonSetup,
        setup: &Self::CommitArgs,
    ) -> CCCResult<(
        std::collections::HashMap<
            Self::CommitmentHandle,
            ValueAndRandomness<Self::ValueType, Self::RandomnessType>,
        >,
        std::collections::HashMap<Self::CommitmentHandle, Self::CommitmentType>,
    )>;
    fn prove(
        setup: &Self::CommonSetup,
        values: &std::collections::HashMap<
            Self::CommitmentHandle,
            ValueAndRandomness<Self::ValueType, Self::RandomnessType>,
        >,
        commitments: &std::collections::HashMap<Self::CommitmentHandle, Self::CommitmentType>,
        args: &Self::ProveArgs,
    ) -> CCCResult<Self::Proof>;

    fn verify(
        setup: &Self::CommonSetup,
        commitments: &std::collections::HashMap<Self::CommitmentHandle, Self::CommitmentType>,
        args: &Self::VerifyArgs,
        proof: &Self::Proof,
    ) -> CCCResult<()>;
}

pub trait SpecificEqualityOfCommittedValues<
    Component1: SpecificComposableCommittedComponent,
    Component2: SpecificComposableCommittedComponent,
>
{
    type Proof: Clone;
    fn prove(
        setup_1: &Component1::CommonSetup,
        setup_2: &Component2::CommonSetup,
        vr_1: &ValueAndRandomness<Component1::ValueType, Component1::RandomnessType>,
        vr_2: &ValueAndRandomness<Component2::ValueType, Component2::RandomnessType>,
        comm_1: &Component1::CommitmentType,
        comm_2: &Component2::CommitmentType,
    ) -> CCCResult<Self::Proof>;
    fn verify(
        setup_1: &Component1::CommonSetup,
        setup_2: &Component2::CommonSetup,
        comm_1: &Component1::CommitmentType,
        comm_2: &Component2::CommitmentType,
        proof: &Self::Proof,
    ) -> CCCResult<()>;
}
