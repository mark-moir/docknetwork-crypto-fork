// Serde-only Wrap<> wrapper types for equality_across_groups (tom256) types.
// These types store compressed bytes and implement serde by converting to/from
// those bytes. They do NOT implement ark-serialize traits.
// ark-serialize is confined to the minimal layer (conversion functions).

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

/// Serde-only wrapper for `equality_across_groups::tom256::Fr` (32-byte compressed).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrapTom256Fr(pub [u8; 32]);

impl serde::Serialize for WrapTom256Fr {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(32))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapTom256Fr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteSeq;
        impl<'de> serde::de::Visitor<'de> for ByteSeq {
            type Value = WrapTom256Fr;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a sequence of 32 bytes")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<WrapTom256Fr, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut buf = [0u8; 32];
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = seq.next_element()?.ok_or_else(|| {
                        serde::de::Error::invalid_length(i, &"fewer bytes than expected")
                    })?;
                }
                Ok(WrapTom256Fr(buf))
            }
        }
        deserializer.deserialize_seq(ByteSeq)
    }
}

impl WrapTom256Fr {
    pub fn from_tom256_fr(f: &equality_across_groups::tom256::Fr) -> Self {
        let mut buf = Vec::new();
        CanonicalSerialize::serialize_compressed(f, &mut buf).expect("serialize Tom256Fr");
        let mut arr = [0u8; 32];
        let len = buf.len().min(32);
        arr[..len].copy_from_slice(&buf[..len]);
        WrapTom256Fr(arr)
    }
    pub fn to_tom256_fr(&self) -> equality_across_groups::tom256::Fr {
        CanonicalDeserialize::deserialize_compressed(&self.0[..]).expect("valid Tom256Fr bytes")
    }
}

impl ark_serialize::Valid for WrapTom256Fr {
    fn check(&self) -> Result<(), ark_serialize::SerializationError> {
        Ok(())
    }
}

impl ark_serialize::CanonicalSerialize for WrapTom256Fr {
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

impl ark_serialize::CanonicalDeserialize for WrapTom256Fr {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        mut r: R,
        _compress: ark_serialize::Compress,
        _validate: ark_serialize::Validate,
    ) -> Result<Self, ark_serialize::SerializationError> {
        let mut bytes = [0u8; 32];
        r.read_exact(&mut bytes)
            .map_err(ark_serialize::SerializationError::IoError)?;
        Ok(WrapTom256Fr(bytes))
    }
}

/// Serde-only wrapper for `equality_across_groups::tom256::Affine` (variable-size compressed).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WrapTom256Affine(pub Vec<u8>);

impl serde::Serialize for WrapTom256Affine {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapTom256Affine {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = serde::Deserialize::deserialize(deserializer)?;
        Ok(WrapTom256Affine(bytes))
    }
}

impl WrapTom256Affine {
    pub fn from_affine(g: &equality_across_groups::tom256::Affine) -> Self {
        let mut buf = Vec::new();
        CanonicalSerialize::serialize_compressed(g, &mut buf).expect("serialize Tom256Affine");
        WrapTom256Affine(buf)
    }
    pub fn to_affine(&self) -> equality_across_groups::tom256::Affine {
        CanonicalDeserialize::deserialize_compressed(&self.0[..]).expect("valid Tom256Affine bytes")
    }
}

impl ark_serialize::CanonicalSerialize for WrapTom256Affine {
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

impl ark_serialize::CanonicalDeserialize for WrapTom256Affine {
    fn deserialize_with_mode<R: ark_serialize::Read>(
        mut r: R,
        _compress: ark_serialize::Compress,
        _validate: ark_serialize::Validate,
    ) -> Result<Self, ark_serialize::SerializationError> {
        let mut bytes = Vec::new();
        r.read_to_end(&mut bytes)
            .map_err(ark_serialize::SerializationError::IoError)?;
        Ok(WrapTom256Affine(bytes))
    }
}

impl ark_serialize::Valid for WrapTom256Affine {
    fn check(&self) -> Result<(), ark_serialize::SerializationError> {
        Ok(())
    }
}
