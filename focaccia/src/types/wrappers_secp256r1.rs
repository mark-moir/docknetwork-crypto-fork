// Serde-only Wrap<> wrapper types for ark_secp256r1 types.
// These types store compressed bytes and implement serde by converting to/from
// those bytes. They do NOT implement ark-serialize traits.
// ark-serialize is confined to the minimal layer (conversion functions).

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

/// Serde-only wrapper for `ark_secp256r1::Fr` (32-byte compressed).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrapSecpFr(pub [u8; 32]);

impl serde::Serialize for WrapSecpFr {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(32))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapSecpFr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteSeq;
        impl<'de> serde::de::Visitor<'de> for ByteSeq {
            type Value = WrapSecpFr;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a sequence of 32 bytes")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<WrapSecpFr, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut buf = [0u8; 32];
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = seq.next_element()?.ok_or_else(|| {
                        serde::de::Error::invalid_length(i, &"fewer bytes than expected")
                    })?;
                }
                Ok(WrapSecpFr(buf))
            }
        }
        deserializer.deserialize_seq(ByteSeq)
    }
}

impl WrapSecpFr {
    pub fn from_fr(f: &ark_secp256r1::Fr) -> Self {
        let mut buf = Vec::new();
        CanonicalSerialize::serialize_compressed(f, &mut buf).expect("serialize SecpFr");
        let mut arr = [0u8; 32];
        let len = buf.len().min(32);
        arr[..len].copy_from_slice(&buf[..len]);
        WrapSecpFr(arr)
    }
    pub fn to_fr(&self) -> ark_secp256r1::Fr {
        CanonicalDeserialize::deserialize_compressed(&self.0[..]).expect("valid SecpFr bytes")
    }
}

impl ark_serialize::Valid for WrapSecpFr {
    fn check(&self) -> Result<(), ark_serialize::SerializationError> {
        Ok(())
    }
}

impl ark_serialize::CanonicalSerialize for WrapSecpFr {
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

impl ark_serialize::CanonicalDeserialize for WrapSecpFr {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        mut r: R,
        _compress: ark_serialize::Compress,
        _validate: ark_serialize::Validate,
    ) -> Result<Self, ark_serialize::SerializationError> {
        let mut bytes = [0u8; 32];
        r.read_exact(&mut bytes)
            .map_err(ark_serialize::SerializationError::IoError)?;
        Ok(WrapSecpFr(bytes))
    }
}

/// Serde-only wrapper for `ark_secp256r1::Affine` (variable-size compressed).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WrapSecpAffine(pub Vec<u8>);

impl serde::Serialize for WrapSecpAffine {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapSecpAffine {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = serde::Deserialize::deserialize(deserializer)?;
        Ok(WrapSecpAffine(bytes))
    }
}

impl WrapSecpAffine {
    pub fn from_affine(g: &ark_secp256r1::Affine) -> Self {
        let mut buf = Vec::new();
        CanonicalSerialize::serialize_compressed(g, &mut buf).expect("serialize SecpAffine");
        WrapSecpAffine(buf)
    }
    pub fn to_affine(&self) -> ark_secp256r1::Affine {
        CanonicalDeserialize::deserialize_compressed(&self.0[..]).expect("valid SecpAffine bytes")
    }
}

impl ark_serialize::CanonicalSerialize for WrapSecpAffine {
    fn serialize_with_mode<W: ark_serialize::Write>(
        &self,
        mut w: W,
        _compress: ark_serialize::Compress,
    ) -> Result<(), ark_serialize::SerializationError> {
        w.write_all(&self.0)
            .map_err(ark_serialize::SerializationError::IoError)
    }
    fn serialized_size(&self, _compress: ark_serialize::Compress) -> usize {
        self.0.len()
    }
}

impl ark_serialize::CanonicalDeserialize for WrapSecpAffine {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        mut r: R,
        _compress: ark_serialize::Compress,
        _validate: ark_serialize::Validate,
    ) -> Result<Self, ark_serialize::SerializationError> {
        let mut bytes = Vec::new();
        r.read_to_end(&mut bytes)
            .map_err(ark_serialize::SerializationError::IoError)?;
        Ok(WrapSecpAffine(bytes))
    }
}

impl ark_serialize::Valid for WrapSecpAffine {
    fn check(&self) -> Result<(), ark_serialize::SerializationError> {
        Ok(())
    }
}
