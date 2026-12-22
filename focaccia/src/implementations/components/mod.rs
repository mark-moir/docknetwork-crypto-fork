pub mod bbs_sd_dncps;
pub mod pok_ecdsa_sig_verifies_against_committed_pk;
pub mod range_check_bpp;
pub mod verifiable_encryption;

pub use bbs_sd_dncps::{bbs_sd_dncps_component, *};
pub use pok_ecdsa_sig_verifies_against_committed_pk::*;
pub use range_check_bpp::{
    RangeCheckBpp, RangeCheckBppCommitArgs, RangeCheckBppCommitment, RangeCheckBppCommitmentHandle,
    RangeCheckBppCommonSetup, RangeCheckBppCommonSetupArgs, RangeCheckBppProof,
    RangeCheckBppProveArgs, RangeCheckBppVerifyArgs,
};
pub use verifiable_encryption::{
    verifiable_encryption_component, ChaumPedersenProof, GovernanceProofResult,
    VerifiableEncryption, VerifiableEncryptionCommitArgs, VerifiableEncryptionCommitment,
    VerifiableEncryptionCommitmentHandle, VerifiableEncryptionCommonSetup,
    VerifiableEncryptionCommonSetupArgs, VerifiableEncryptionProofWrapper,
    VerifiableEncryptionProveArgs, VerifiableEncryptionVerifyArgs,
    verify_governance_proof, WrapVeEncryptionKey, WrapVeG1, WrapVeSecretKey,
};

// Helper macros to generate paired ToApi / FromApi implementations that wrap
// opaque encoding/decoding. Kept crate-private for use inside component
// conversion modules.

/// Implement Ark-serialized round-trips for a native type and its API wrapper.
#[macro_export]
macro_rules! impl_api_roundtrip_ark {
    ($native:ty => $api:path) => {
        impl $crate::types::api_types::ToApi<$api> for $native {
            fn to_api(self) -> $crate::error::CCCResult<$api> {
                Ok($api($crate::types::to_opaque_ark(&self)?))
            }
        }
        impl $crate::types::api_types::FromApi<$api> for $native {
            fn from_api(api: $api) -> $crate::error::CCCResult<Self> {
                $crate::types::from_opaque_ark(&api.0)
            }
        }
    };
}

/// Implement JSON-serialized round-trips for a native type and its API wrapper.
#[macro_export]
macro_rules! impl_api_roundtrip_json {
    ($native:ty => $api:path) => {
        impl $crate::types::api_types::ToApi<$api> for $native {
            fn to_api(self) -> $crate::error::CCCResult<$api> {
                Ok($api($crate::types::to_opaque_json(&self)?))
            }
        }
        impl $crate::types::api_types::FromApi<$api> for $native {
            fn from_api(api: $api) -> $crate::error::CCCResult<Self> {
                $crate::types::from_opaque_json(&api.0)
            }
        }
    };
}

use crate::types::{
    api_types::{ApiValueAndRandomness, FromApi, ToApi},
    from_opaque_ark, from_opaque_json, to_opaque_ark, to_opaque_json, ValueAndRandomness,
    WrapBlsFr, WrapSecpFr, WrapTom256Fr, WrapVeScalar,
};
use ark_bls12_381::Fr as BlsFr;

// Implement ToApi/FromApi for ValueAndRandomness<BlsFr, BlsFr> (uses ark serialization of tuple)
impl ToApi<ApiValueAndRandomness> for ValueAndRandomness<BlsFr, BlsFr> {
    fn to_api(self) -> crate::error::CCCResult<ApiValueAndRandomness> {
        // Serialize as a tuple since ValueAndRandomness doesn't implement CanonicalSerialize
        let tuple = (self.value, self.randomness);
        Ok(ApiValueAndRandomness(to_opaque_ark(&tuple)?))
    }
}

impl FromApi<ApiValueAndRandomness> for ValueAndRandomness<BlsFr, BlsFr> {
    fn from_api(api: ApiValueAndRandomness) -> crate::error::CCCResult<Self> {
        let (value, randomness): (BlsFr, BlsFr) = from_opaque_ark(&api.0)?;
        Ok(ValueAndRandomness { value, randomness })
    }
}

// Implement ToApi/FromApi for ValueAndRandomness<WrapBlsFr, WrapBlsFr>
impl ToApi<ApiValueAndRandomness> for ValueAndRandomness<WrapBlsFr, WrapBlsFr> {
    fn to_api(self) -> crate::error::CCCResult<ApiValueAndRandomness> {
        Ok(ApiValueAndRandomness(to_opaque_json(&self)?))
    }
}

impl FromApi<ApiValueAndRandomness> for ValueAndRandomness<WrapBlsFr, WrapBlsFr> {
    fn from_api(api: ApiValueAndRandomness) -> crate::error::CCCResult<Self> {
        from_opaque_json(&api.0)
    }
}

// Implement ToApi/FromApi for ValueAndRandomness<WrapTom256Fr, WrapTom256Fr>
impl ToApi<ApiValueAndRandomness> for ValueAndRandomness<WrapTom256Fr, WrapTom256Fr> {
    fn to_api(self) -> crate::error::CCCResult<ApiValueAndRandomness> {
        Ok(ApiValueAndRandomness(to_opaque_json(&self)?))
    }
}

impl FromApi<ApiValueAndRandomness> for ValueAndRandomness<WrapTom256Fr, WrapTom256Fr> {
    fn from_api(api: ApiValueAndRandomness) -> crate::error::CCCResult<Self> {
        from_opaque_json(&api.0)
    }
}

// Implement ToApi/FromApi for ValueAndRandomness<WrapSecpFr, WrapSecpFr>
impl ToApi<ApiValueAndRandomness> for ValueAndRandomness<WrapSecpFr, WrapSecpFr> {
    fn to_api(self) -> crate::error::CCCResult<ApiValueAndRandomness> {
        Ok(ApiValueAndRandomness(to_opaque_json(&self)?))
    }
}

impl FromApi<ApiValueAndRandomness> for ValueAndRandomness<WrapSecpFr, WrapSecpFr> {
    fn from_api(api: ApiValueAndRandomness) -> crate::error::CCCResult<Self> {
        from_opaque_json(&api.0)
    }
}

// Implement ToApi/FromApi for ValueAndRandomness<WrapVeScalar, WrapVeScalar>
impl ToApi<ApiValueAndRandomness> for ValueAndRandomness<WrapVeScalar, WrapVeScalar> {
    fn to_api(self) -> crate::error::CCCResult<ApiValueAndRandomness> {
        Ok(ApiValueAndRandomness(to_opaque_json(&self)?))
    }
}

impl FromApi<ApiValueAndRandomness> for ValueAndRandomness<WrapVeScalar, WrapVeScalar> {
    fn from_api(api: ApiValueAndRandomness) -> crate::error::CCCResult<Self> {
        from_opaque_json(&api.0)
    }
}

