//! Verifiable encryption wrapper types for `blstrs_plus` types.
//!
//! These types wrap `blstrs_plus` cryptographic primitives with serde serialization
//! and ark-serialize traits, providing a consistent API surface for the
//! verifiable encryption component.

// -----------------------------------------------------------------------------
const VE_SCALAR_BYTES: usize = 32;

/// Ark-serializable wrapper for `blstrs_plus::Scalar` (32-byte big-endian).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrapVeScalar(pub [u8; VE_SCALAR_BYTES]);

impl Default for WrapVeScalar {
    fn default() -> Self {
        WrapVeScalar([0u8; VE_SCALAR_BYTES])
    }
}

impl WrapVeScalar {
    /// Generate a random WrapVeScalar.
    pub fn random() -> Self {
        use rand_core::{OsRng, RngCore};
        let mut buf = [0u8; VE_SCALAR_BYTES];
        OsRng.fill_bytes(&mut buf);
        WrapVeScalar(buf)
    }
    /// Convert from `blstrs_plus::Scalar` (stores big-endian bytes).
    pub fn from_blstrs_plus(s: &blstrs_plus::Scalar) -> Self {
        WrapVeScalar(s.to_be_bytes())
    }
    /// Convert to `blstrs_plus::Scalar`.
    pub fn to_blstrs_plus(&self) -> blstrs_plus::Scalar {
        blstrs_plus::Scalar::from_be_bytes(&self.0).into_option().expect("valid scalar bytes")
    }
}

impl From<WrapVeScalar> for blstrs_plus::Scalar {
    fn from(v: WrapVeScalar) -> Self {
        v.to_blstrs_plus()
    }
}

impl From<&blstrs_plus::Scalar> for WrapVeScalar {
    fn from(s: &blstrs_plus::Scalar) -> Self {
        WrapVeScalar(s.to_be_bytes())
    }
}

impl From<blstrs_plus::Scalar> for WrapVeScalar {
    fn from(s: blstrs_plus::Scalar) -> Self {
        WrapVeScalar(s.to_be_bytes())
    }
}

impl ark_serialize::Valid for WrapVeScalar {
    fn check(&self) -> Result<(), ark_serialize::SerializationError> {
        Ok(())
    }
}

impl ark_serialize::CanonicalSerialize for WrapVeScalar {
    fn serialize_with_mode<W: ark_serialize::Write>(
        &self,
        mut w: W,
        _compress: ark_serialize::Compress,
    ) -> Result<(), ark_serialize::SerializationError> {
        w.write_all(&self.0)
            .map_err(ark_serialize::SerializationError::IoError)
    }
    fn serialized_size(&self, _compress: ark_serialize::Compress) -> usize {
        VE_SCALAR_BYTES
    }
}

impl ark_serialize::CanonicalDeserialize for WrapVeScalar {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        mut r: R,
        _compress: ark_serialize::Compress,
        _validate: ark_serialize::Validate,
    ) -> Result<Self, ark_serialize::SerializationError> {
        let mut bytes = [0u8; VE_SCALAR_BYTES];
        r.read_exact(&mut bytes)
            .map_err(ark_serialize::SerializationError::IoError)?;
        Ok(WrapVeScalar(bytes))
    }
}

impl serde::Serialize for WrapVeScalar {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(VE_SCALAR_BYTES))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapVeScalar {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = WrapVeScalar;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 32-byte array")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<WrapVeScalar, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut buf = [0u8; VE_SCALAR_BYTES];
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &"fewer bytes than expected"))?;
                }
                Ok(WrapVeScalar(buf))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

impl schemars::JsonSchema for WrapVeScalar {
    fn schema_name() -> String {
        "WrapVeScalar".to_string()
    }
    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::schema::Schema {
        schemars::schema::Schema::from(schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            string: Some(Box::new(schemars::schema::StringValidation::default())),
            ..Default::default()
        })
    }
}

// -----------------------------------------------------------------------------

/// Ark-serializable wrapper for `blstrs_plus::G1Projective` (48-byte compressed).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrapVeG1(pub [u8; 48]);

impl Default for WrapVeG1 {
    fn default() -> Self {
        WrapVeG1([0u8; 48])
    }
}

impl WrapVeG1 {
    /// Try to convert to `G1Projective`, returning None if invalid.
    pub fn try_into_g1(&self) -> Option<blstrs_plus::G1Projective> {
        let ct = blstrs_plus::G1Projective::from_compressed(&self.0);
        ct.into()
    }
    /// Convert to `G1Projective` (panics if invalid).
    pub fn to_g1(&self) -> blstrs_plus::G1Projective {
        self.try_into_g1().expect("valid G1 compressed bytes")
    }
}

impl From<blstrs_plus::G1Projective> for WrapVeG1 {
    fn from(g: blstrs_plus::G1Projective) -> Self {
        WrapVeG1(g.to_compressed())
    }
}

impl From<&blstrs_plus::G1Projective> for WrapVeG1 {
    fn from(g: &blstrs_plus::G1Projective) -> Self {
        WrapVeG1(g.to_compressed())
    }
}

impl From<WrapVeG1> for blstrs_plus::G1Projective {
    fn from(v: WrapVeG1) -> Self {
        v.to_g1()
    }
}

impl ark_serialize::Valid for WrapVeG1 {
    fn check(&self) -> Result<(), ark_serialize::SerializationError> {
        Ok(())
    }
}

impl ark_serialize::CanonicalSerialize for WrapVeG1 {
    fn serialize_with_mode<W: ark_serialize::Write>(
        &self,
        mut w: W,
        _compress: ark_serialize::Compress,
    ) -> Result<(), ark_serialize::SerializationError> {
        w.write_all(&self.0)
            .map_err(ark_serialize::SerializationError::IoError)
    }
    fn serialized_size(&self, _compress: ark_serialize::Compress) -> usize {
        48
    }
}

impl ark_serialize::CanonicalDeserialize for WrapVeG1 {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        mut r: R,
        _compress: ark_serialize::Compress,
        _validate: ark_serialize::Validate,
    ) -> Result<Self, ark_serialize::SerializationError> {
        let mut bytes = [0u8; 48];
        r.read_exact(&mut bytes)
            .map_err(ark_serialize::SerializationError::IoError)?;
        Ok(WrapVeG1(bytes))
    }
}

impl serde::Serialize for WrapVeG1 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(48))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapVeG1 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = WrapVeG1;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 48-byte array")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<WrapVeG1, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut buf = [0u8; 48];
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &"fewer bytes than expected"))?;
                }
                Ok(WrapVeG1(buf))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

impl schemars::JsonSchema for WrapVeG1 {
    fn schema_name() -> String {
        "WrapVeG1".to_string()
    }
    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::schema::Schema {
        schemars::schema::Schema::from(schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            string: Some(Box::new(schemars::schema::StringValidation::default())),
            ..Default::default()
        })
    }
}

// -----------------------------------------------------------------------------

/// Ark-serializable wrapper for `blstrs_plus::G1Affine` (48-byte compressed G1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrapVeEncryptionKey(pub [u8; 48]);

impl Default for WrapVeEncryptionKey {
    fn default() -> Self {
        WrapVeEncryptionKey([0u8; 48])
    }
}

impl WrapVeEncryptionKey {
    /// Convert to `blstrs_plus::G1Affine`.
    pub fn to_public_key(&self) -> blstrs_plus::G1Affine {
        blstrs_plus::G1Affine::from_compressed(&self.0).expect("valid G1 compressed bytes").into()
    }
    /// Convert from `blstrs_plus::G1Affine`.
    pub fn from_public_key(k: &blstrs_plus::G1Affine) -> Self {
        WrapVeEncryptionKey(k.to_compressed())
    }
}

impl From<&blstrs_plus::G1Affine> for WrapVeEncryptionKey {
    fn from(k: &blstrs_plus::G1Affine) -> Self {
        WrapVeEncryptionKey(k.to_compressed())
    }
}

impl From<WrapVeEncryptionKey> for blstrs_plus::G1Affine {
    fn from(v: WrapVeEncryptionKey) -> Self {
        v.to_public_key()
    }
}

impl ark_serialize::Valid for WrapVeEncryptionKey {
    fn check(&self) -> Result<(), ark_serialize::SerializationError> {
        Ok(())
    }
}

impl ark_serialize::CanonicalSerialize for WrapVeEncryptionKey {
    fn serialize_with_mode<W: ark_serialize::Write>(
        &self,
        mut w: W,
        _compress: ark_serialize::Compress,
    ) -> Result<(), ark_serialize::SerializationError> {
        w.write_all(&self.0)
            .map_err(ark_serialize::SerializationError::IoError)
    }
    fn serialized_size(&self, _compress: ark_serialize::Compress) -> usize {
        48
    }
}

impl ark_serialize::CanonicalDeserialize for WrapVeEncryptionKey {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        mut r: R,
        _compress: ark_serialize::Compress,
        _validate: ark_serialize::Validate,
    ) -> Result<Self, ark_serialize::SerializationError> {
        let mut bytes = [0u8; 48];
        r.read_exact(&mut bytes)
            .map_err(ark_serialize::SerializationError::IoError)?;
        Ok(WrapVeEncryptionKey(bytes))
    }
}

impl serde::Serialize for WrapVeEncryptionKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(48))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapVeEncryptionKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = WrapVeEncryptionKey;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 48-byte array")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<WrapVeEncryptionKey, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut buf = [0u8; 48];
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &"fewer bytes than expected"))?;
                }
                Ok(WrapVeEncryptionKey(buf))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

impl schemars::JsonSchema for WrapVeEncryptionKey {
    fn schema_name() -> String {
        "WrapVeEncryptionKey".to_string()
    }
    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::schema::Schema {
        schemars::schema::Schema::from(schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            string: Some(Box::new(schemars::schema::StringValidation::default())),
            ..Default::default()
        })
    }
}

// -----------------------------------------------------------------------------

/// Ark-serializable wrapper for `blstrs_plus::Scalar` (32-byte).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct WrapVeSecretKey(pub [u8; 32]);

impl WrapVeSecretKey {
    /// Convert to `blstrs_plus::Scalar`.
    pub fn to_secret_key(&self) -> blstrs_plus::Scalar {
        blstrs_plus::Scalar::from_be_bytes(&self.0).into_option().expect("valid scalar bytes")
    }
    /// Convert from `blstrs_plus::Scalar`.
    pub fn from_secret_key(k: &blstrs_plus::Scalar) -> Self {
        WrapVeSecretKey(k.to_be_bytes())
    }
}

impl From<&blstrs_plus::Scalar> for WrapVeSecretKey {
    fn from(k: &blstrs_plus::Scalar) -> Self {
        WrapVeSecretKey(k.to_be_bytes())
    }
}

impl From<WrapVeSecretKey> for blstrs_plus::Scalar {
    fn from(v: WrapVeSecretKey) -> Self {
        v.to_secret_key()
    }
}

impl ark_serialize::Valid for WrapVeSecretKey {
    fn check(&self) -> Result<(), ark_serialize::SerializationError> {
        Ok(())
    }
}

impl ark_serialize::CanonicalSerialize for WrapVeSecretKey {
    fn serialize_with_mode<W: ark_serialize::Write>(
        &self,
        mut w: W,
        _compress: ark_serialize::Compress,
    ) -> Result<(), ark_serialize::SerializationError> {
        w.write_all(&self.0)
            .map_err(ark_serialize::SerializationError::IoError)
    }
    fn serialized_size(&self, _compress: ark_serialize::Compress) -> usize {
        32
    }
}

impl ark_serialize::CanonicalDeserialize for WrapVeSecretKey {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        mut r: R,
        _compress: ark_serialize::Compress,
        _validate: ark_serialize::Validate,
    ) -> Result<Self, ark_serialize::SerializationError> {
        let mut bytes = [0u8; 32];
        r.read_exact(&mut bytes)
            .map_err(ark_serialize::SerializationError::IoError)?;
        Ok(WrapVeSecretKey(bytes))
    }
}

impl serde::Serialize for WrapVeSecretKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(32))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapVeSecretKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = WrapVeSecretKey;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 32-byte array")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<WrapVeSecretKey, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut buf = [0u8; 32];
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &"fewer bytes than expected"))?;
                }
                Ok(WrapVeSecretKey(buf))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

impl schemars::JsonSchema for WrapVeSecretKey {
    fn schema_name() -> String {
        "WrapVeSecretKey".to_string()
    }
    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::schema::Schema {
        schemars::schema::Schema::from(schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            string: Some(Box::new(schemars::schema::StringValidation::default())),
            ..Default::default()
        })
    }
}

// ------------------------------------------------------------------------------
// VE composite types (use serde derive directly — not byte wrappers)
// ------------------------------------------------------------------------------

/// Ark-serializable wrapper for `ByteProof` (blstrs_plus Scalar Schnorr proof of a single byte).
/// Contains `message` and `blinder` Schnorr proof responses.
/// AC2C-REFERENCE: anoncreds-v2-rs/src/presentation/verifiable_encryption_decryption.rs:272-280 (ByteProof struct)
/// AC2C: struct ByteProof { message: Scalar, blinder: Scalar }
/// AC2C: message = byte_blinder + challenge * Scalar::from(*message_byte)
/// AC2C: blinder = blinder_blinder + challenge * byte_blinder
#[derive(Clone, Copy, Default, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct WrapVeByteProof {
    /// The message Schnorr proof: byte_blinder + challenge * Scalar::from(message_byte)
    pub message: WrapVeScalar,
    /// The blinder Schnorr proof: blinder_blinder + challenge * byte_blinder
    pub blinder: WrapVeScalar,
}

/// Ark-serializable wrapper for byte-level ElGamal ciphertext (32 byte commitments).
/// AC2C-REFERENCE: anoncreds-v2-rs/src/presentation/verifiable_encryption_decryption.rs:283-291 (Ciphertext struct)
/// AC2C: struct Ciphertext { c1: [G1Projective; 32], c2: [G1Projective; 32] }
/// AC2C: For each byte i, c1[i] = G^byte_blinder[i], c2[i] = G^byte_i * P^byte_blinder[i]
#[derive(Clone, Default, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct WrapVeByteCiphertext {
    /// The ElGamal C1 values for each of the 32 bytes.
    pub c1: [WrapVeG1; 32],
    /// The ElGamal C2 values for each of the 32 bytes.
    pub c2: [WrapVeG1; 32],
}

/// Ark-serializable wrapper for `DecryptableScalarProof`.
/// AC2C-REFERENCE: anoncreds-v2-rs/src/presentation/verifiable_encryption.rs:323-337 (DecryptableScalarProof struct)
/// AC2C: struct DecryptableScalarProof { byte_proofs: [ByteProof; 32], range_proof: RangeProof, byte_ciphertext: Ciphertext }
/// AC2C: Contains 32 byte Schnorr proofs, a Bulletproof range proof, and byte-level ElGamal ciphertext.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct WrapVeDecryptableScalarProof {
    /// The 32 byte Schnorr proofs (one per byte of the 32-byte message).
    pub byte_proofs: [WrapVeByteProof; 32],
    /// The Bulletproof range proof proving each byte is in [0, 255], stored as raw bytes.
    #[serde(rename = "range_proof")]
    pub range_proof: Vec<u8>,
    /// The byte-level ElGamal ciphertext (32 byte commitments).
    pub byte_ciphertext: WrapVeByteCiphertext,
    /// The 32 byte blinding factors (as bytes, 32 bytes each = 1024 total).
    pub byte_blinders_bytes: Vec<u8>,
    /// The 32 inner blinding factors (as bytes, 32 bytes each = 1024 total).
    pub blinder_blinders_bytes: Vec<u8>,
}

// -----------------------------------------------------------------------------
/// Ark-serializable wrapper for 64-byte challenge values (from_bytes_wide input).
/// Used for challenge_intermediate which is derived via Scalar::from_bytes_wide(&[u8; 64]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrapVeChallenge(pub [u8; 64]);

impl Default for WrapVeChallenge {
    fn default() -> Self {
        WrapVeChallenge([0u8; 64])
    }
}

impl WrapVeChallenge {
    /// Convert to `blstrs_plus::Scalar` via from_bytes_wide.
    pub fn to_scalar(&self) -> blstrs_plus::Scalar {
        blstrs_plus::Scalar::from_bytes_wide(&self.0)
    }
    /// Convert from raw 64-byte challenge array.
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        WrapVeChallenge(bytes)
    }
}

impl From<[u8; 64]> for WrapVeChallenge {
    fn from(bytes: [u8; 64]) -> Self {
        WrapVeChallenge(bytes)
    }
}

impl From<WrapVeChallenge> for [u8; 64] {
    fn from(v: WrapVeChallenge) -> Self {
        v.0
    }
}

impl ark_serialize::Valid for WrapVeChallenge {
    fn check(&self) -> Result<(), ark_serialize::SerializationError> {
        Ok(())
    }
}

impl ark_serialize::CanonicalSerialize for WrapVeChallenge {
    fn serialize_with_mode<W: ark_serialize::Write>(
        &self,
        mut w: W,
        _compress: ark_serialize::Compress,
    ) -> Result<(), ark_serialize::SerializationError> {
        w.write_all(&self.0)
            .map_err(ark_serialize::SerializationError::IoError)
    }
    fn serialized_size(&self, _compress: ark_serialize::Compress) -> usize {
        64
    }
}

impl ark_serialize::CanonicalDeserialize for WrapVeChallenge {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        mut r: R,
        _compress: ark_serialize::Compress,
        _validate: ark_serialize::Validate,
    ) -> Result<Self, ark_serialize::SerializationError> {
        let mut bytes = [0u8; 64];
        r.read_exact(&mut bytes)
            .map_err(ark_serialize::SerializationError::IoError)?;
        Ok(WrapVeChallenge(bytes))
    }
}

impl serde::Serialize for WrapVeChallenge {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(64))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapVeChallenge {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = WrapVeChallenge;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a 64-byte array")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<WrapVeChallenge, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut buf = [0u8; 64];
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &"fewer bytes than expected"))?;
                }
                Ok(WrapVeChallenge(buf))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

impl schemars::JsonSchema for WrapVeChallenge {
    fn schema_name() -> String {
        "WrapVeChallenge".to_string()
    }
    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::schema::Schema {
        schemars::schema::Schema::from(schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            string: Some(Box::new(schemars::schema::StringValidation::default())),
            ..Default::default()
        })
    }
}
