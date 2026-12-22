// Serde-only Wrap<> wrapper types for other external crates.
// These types store compressed bytes and implement serde by converting to/from
// those bytes. They do NOT implement ark-serialize traits.
// ark-serialize is confined to the minimal layer (conversion functions).

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

/// Wrapper for `kvac::bbs_sharp::ecdsa::Signature` (variable-size).
#[derive(Clone, Debug)]
pub struct WrapEcdsaSig(pub Vec<u8>);

impl serde::Serialize for WrapEcdsaSig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapEcdsaSig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = serde::Deserialize::deserialize(deserializer)?;
        Ok(WrapEcdsaSig(bytes))
    }
}

impl WrapEcdsaSig {
    pub fn from_signature(sig: &kvac::bbs_sharp::ecdsa::Signature) -> Self {
        let mut buf = Vec::new();
        CanonicalSerialize::serialize_compressed(sig, &mut buf)
            .expect("serialize ecdsa::Signature");
        WrapEcdsaSig(buf)
    }
    pub fn to_signature(&self) -> kvac::bbs_sharp::ecdsa::Signature {
        CanonicalDeserialize::deserialize_compressed(&self.0[..])
            .expect("valid ecdsa::Signature bytes")
    }
}

/// Wrapper for `bulletproofs_plus_plus::setup::SetupParams` (variable-size).
#[derive(Clone, Debug)]
pub struct WrapBppSetupParams(pub Vec<u8>);

impl serde::Serialize for WrapBppSetupParams {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapBppSetupParams {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = serde::Deserialize::deserialize(deserializer)?;
        Ok(WrapBppSetupParams(bytes))
    }
}

impl WrapBppSetupParams {
    pub fn from_setup_params<G: ark_ec::AffineRepr>(
        params: &bulletproofs_plus_plus::setup::SetupParams<G>,
    ) -> Self {
        let mut buf = Vec::new();
        CanonicalSerialize::serialize_compressed(params, &mut buf).expect("serialize SetupParams");
        WrapBppSetupParams(buf)
    }
    pub fn to_setup_params<G: ark_ec::AffineRepr>(
        &self,
    ) -> bulletproofs_plus_plus::setup::SetupParams<G> {
        CanonicalDeserialize::deserialize_compressed(&self.0[..]).expect("valid SetupParams bytes")
    }
}

/// Wrapper for `equality_across_groups::pok_ecdsa_pubkey::PoKEcdsaSigCommittedPublicKey` (variable-size).
#[derive(Clone, Debug)]
pub struct WrapPoKEcdsaSigCommittedPublicKey(pub Vec<u8>);

impl serde::Serialize for WrapPoKEcdsaSigCommittedPublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapPoKEcdsaSigCommittedPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = serde::Deserialize::deserialize(deserializer)?;
        Ok(WrapPoKEcdsaSigCommittedPublicKey(bytes))
    }
}

impl WrapPoKEcdsaSigCommittedPublicKey {
    pub fn from_proof(
        proof: &equality_across_groups::pok_ecdsa_pubkey::PoKEcdsaSigCommittedPublicKey,
    ) -> Self {
        let mut buf = Vec::new();
        CanonicalSerialize::serialize_compressed(proof, &mut buf)
            .expect("serialize PoKEcdsaSigCommittedPublicKey");
        WrapPoKEcdsaSigCommittedPublicKey(buf)
    }
    pub fn to_proof(
        &self,
    ) -> equality_across_groups::pok_ecdsa_pubkey::PoKEcdsaSigCommittedPublicKey {
        CanonicalDeserialize::deserialize_compressed(&self.0[..])
            .expect("valid PoKEcdsaSigCommittedPublicKey bytes")
    }
}
