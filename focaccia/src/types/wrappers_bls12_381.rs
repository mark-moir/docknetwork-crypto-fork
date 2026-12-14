// Serde-only Wrap<> wrapper types for ark_bls12_381 types.
// These types store compressed bytes and implement serde by converting to/from
// those bytes. They do NOT implement ark-serialize traits.
// ark-serialize is confined to the minimal layer (conversion functions).

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

/// Serde-only wrapper for `ark_bls12_381::G1Affine` (48-byte compressed).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrapBlsG1Affine(pub [u8; 48]);

impl serde::Serialize for WrapBlsG1Affine {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(48))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapBlsG1Affine {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteSeq;
        impl<'de> serde::de::Visitor<'de> for ByteSeq {
            type Value = WrapBlsG1Affine;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a sequence of 48 bytes")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<WrapBlsG1Affine, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut buf = [0u8; 48];
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = seq.next_element()?.ok_or_else(|| {
                        serde::de::Error::invalid_length(i, &"fewer bytes than expected")
                    })?;
                }
                Ok(WrapBlsG1Affine(buf))
            }
        }
        deserializer.deserialize_seq(ByteSeq)
    }
}

impl WrapBlsG1Affine {
    pub fn from_affine(g: &ark_bls12_381::G1Affine) -> Self {
        let mut buf = Vec::new();
        CanonicalSerialize::serialize_compressed(g, &mut buf).expect("serialize G1Affine");
        let mut arr = [0u8; 48];
        arr.copy_from_slice(&buf);
        WrapBlsG1Affine(arr)
    }
    pub fn to_affine(&self) -> ark_bls12_381::G1Affine {
        CanonicalDeserialize::deserialize_compressed(&self.0[..]).expect("valid G1Affine bytes")
    }
}

/// Serde-only wrapper for `ark_bls12_381::Fr` (48-byte compressed).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrapBlsFr(pub [u8; 48]);

impl serde::Serialize for WrapBlsFr {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(48))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapBlsFr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteSeq;
        impl<'de> serde::de::Visitor<'de> for ByteSeq {
            type Value = WrapBlsFr;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a sequence of 48 bytes")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<WrapBlsFr, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut buf = [0u8; 48];
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = seq.next_element()?.ok_or_else(|| {
                        serde::de::Error::invalid_length(i, &"fewer bytes than expected")
                    })?;
                }
                Ok(WrapBlsFr(buf))
            }
        }
        deserializer.deserialize_seq(ByteSeq)
    }
}

impl WrapBlsFr {
    pub fn from_fr(f: &ark_bls12_381::Fr) -> Self {
        let mut buf = Vec::new();
        CanonicalSerialize::serialize_compressed(f, &mut buf).expect("serialize Fr");
        let mut arr = [0u8; 48];
        let len = buf.len().min(48);
        arr[..len].copy_from_slice(&buf[..len]);
        WrapBlsFr(arr)
    }
    pub fn to_fr(&self) -> ark_bls12_381::Fr {
        CanonicalDeserialize::deserialize_compressed(&self.0[..]).expect("valid Fr bytes")
    }
}

/// Serde-only wrapper for `ark_bls12_381::G2Affine` (96-byte compressed).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrapBlsG2Affine(pub [u8; 96]);

impl serde::Serialize for WrapBlsG2Affine {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(96))?;
        for byte in &self.0 {
            seq.serialize_element(byte)?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for WrapBlsG2Affine {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteSeq;
        impl<'de> serde::de::Visitor<'de> for ByteSeq {
            type Value = WrapBlsG2Affine;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a sequence of 96 bytes")
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<WrapBlsG2Affine, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut buf = [0u8; 96];
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = seq.next_element()?.ok_or_else(|| {
                        serde::de::Error::invalid_length(i, &"fewer bytes than expected")
                    })?;
                }
                Ok(WrapBlsG2Affine(buf))
            }
        }
        deserializer.deserialize_seq(ByteSeq)
    }
}

impl WrapBlsG2Affine {
    pub fn from_affine(g: &ark_bls12_381::G2Affine) -> Self {
        let mut buf = Vec::new();
        CanonicalSerialize::serialize_compressed(g, &mut buf).expect("serialize G2Affine");
        let mut arr = [0u8; 96];
        arr.copy_from_slice(&buf);
        WrapBlsG2Affine(arr)
    }
    pub fn to_affine(&self) -> ark_bls12_381::G2Affine {
        CanonicalDeserialize::deserialize_compressed(&self.0[..]).expect("valid G2Affine bytes")
    }
}
