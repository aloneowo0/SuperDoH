use crate::{edns, serde_bridge, svcb};
use domain::base::iana::Rtype;
use domain::base::name::{FlattenInto, ParsedName};
use domain::base::rdata::{ComposeRecordData, ParseAnyRecordData};
use domain::base::{Name, RecordData};
use domain::rdata::{AllRecordData, ZoneRecordData};
use octseq::parse::Parser;
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, EnumAccess, MapAccess, VariantAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};
use std::fmt;

pub type OwnedData = AllRecordData<Vec<u8>, Name<Vec<u8>>>;
pub type ZoneData = ZoneRecordData<Vec<u8>, Name<Vec<u8>>>;

#[derive(Clone, Debug)]
pub enum Rdata {
    Raw(Vec<u8>),
    Opt(edns::OptData),
    Svcb(svcb::ServiceBinding),
    Https(svcb::ServiceBinding),
    Zone(ZoneData),
}

impl Serialize for Rdata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Zone(zone) => zone.serialize(serializer),
            Self::Raw(bytes) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("Raw", bytes)?;
                map.end()
            }
            Self::Opt(opt) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("Opt", opt)?;
                map.end()
            }
            Self::Svcb(svc) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("Svcb", svc)?;
                map.end()
            }
            Self::Https(svc) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("Https", svc)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Rdata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RdataVisitor;

        impl<'de> Visitor<'de> for RdataVisitor {
            type Value = Rdata;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a single-variant RDATA object")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let Some(key) = map.next_key::<String>()? else {
                    return Err(de::Error::custom("RDATA must contain exactly one variant"));
                };
                let value = match key.as_str() {
                    "Raw" => Rdata::Raw(map.next_value()?),
                    "Opt" => Rdata::Opt(map.next_value()?),
                    "Svcb" => Rdata::Svcb(map.next_value()?),
                    "Https" => Rdata::Https(map.next_value()?),
                    "Unknown" => {
                        return Err(de::Error::custom("use Raw for opaque RDATA"));
                    }
                    _ => Rdata::Zone(ZoneData::deserialize(SingleVariantDeserializer {
                        key,
                        map: &mut map,
                    })?),
                };
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("RDATA must contain exactly one variant"));
                }
                Ok(value)
            }
        }

        deserializer.deserialize_map(RdataVisitor)
    }
}

struct SingleVariantDeserializer<'a, M> {
    key: String,
    map: &'a mut M,
}

impl<'de, 'a, M: MapAccess<'de>> Deserializer<'de> for SingleVariantDeserializer<'a, M> {
    type Error = M::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_enum(SingleVariantEnumAccess {
            key: self.key,
            map: self.map,
        })
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_any(visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map struct identifier
        ignored_any
    }
}

struct SingleVariantEnumAccess<'a, M> {
    key: String,
    map: &'a mut M,
}

impl<'de, 'a, M: MapAccess<'de>> EnumAccess<'de> for SingleVariantEnumAccess<'a, M> {
    type Error = M::Error;
    type Variant = SingleVariantAccess<'a, M>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let variant = seed.deserialize(de::value::StringDeserializer::<M::Error>::new(self.key))?;
        Ok((variant, SingleVariantAccess(self.map)))
    }
}

struct SingleVariantAccess<'a, M>(&'a mut M);

impl<'de, 'a, M: MapAccess<'de>> VariantAccess<'de> for SingleVariantAccess<'a, M> {
    type Error = M::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        self.0.next_value::<()>()
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        self.0.next_value_seed(serde_bridge::StreamSeed(seed))
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        struct TupleSeed<V> {
            len: usize,
            visitor: V,
        }
        impl<'de, V: Visitor<'de>> DeserializeSeed<'de> for TupleSeed<V> {
            type Value = V::Value;
            fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                serde_bridge::StreamBridge(d).deserialize_tuple(self.len, self.visitor)
            }
        }
        self.0.next_value_seed(TupleSeed { len, visitor })
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        struct StructSeed<V> {
            fields: &'static [&'static str],
            visitor: V,
        }
        impl<'de, V: Visitor<'de>> DeserializeSeed<'de> for StructSeed<V> {
            type Value = V::Value;
            fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                serde_bridge::StreamBridge(d).deserialize_struct("", self.fields, self.visitor)
            }
        }
        self.0.next_value_seed(StructSeed { fields, visitor })
    }
}

pub fn compose(data: &impl ComposeRecordData) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let _ = data.compose_rdata(&mut bytes);
    if bytes.len() > 65535 {
        return Err("RDATA exceeds 65535 bytes".into());
    }
    Ok(bytes)
}

pub fn decode(data: OwnedData) -> Result<Rdata, String> {
    match data {
        AllRecordData::Opt(opt) => Ok(Rdata::Opt(edns::OptData {
            options: edns::decode_options(&opt.for_slice_ref())?,
        })),
        AllRecordData::Svcb(data) => Ok(Rdata::Svcb(svcb::decode(
            data.priority(),
            data.target(),
            data.params(),
        )?)),
        AllRecordData::Https(data) => Ok(Rdata::Https(svcb::decode(
            data.priority(),
            data.target(),
            data.params(),
        )?)),
        AllRecordData::Unknown(data) => Ok(Rdata::Raw(data.data().clone())),
        other => {
            let zone: Result<ZoneData, OwnedData> = other.into();
            match zone {
                Ok(zone) => Ok(Rdata::Zone(zone)),
                Err(pseudo) => Ok(Rdata::Raw(compose(&pseudo)?)),
            }
        }
    }
}

pub fn decode_bytes(rtype: u16, bytes: &[u8]) -> Result<Rdata, String> {
    if bytes.len() > 65535 {
        return Err("RDATA exceeds 65535 bytes".into());
    }
    let mut parser = Parser::from_ref(bytes);
    let data =
        AllRecordData::<_, ParsedName<_>>::parse_any_rdata(Rtype::from_int(rtype), &mut parser)
            .map_err(|e| e.to_string())?;
    if parser.remaining() != 0 {
        return Err("trailing bytes in RDATA".into());
    }
    if compose(&data)? != bytes {
        return Err("standalone RDATA must not contain compressed names".into());
    }
    let owned: OwnedData = data
        .try_flatten_into()
        .map_err(|_| "failed to flatten RDATA".to_string())?;
    decode(owned)
}

/// Single-pass RDATA encoding. Structured variants validate and compose once;
/// opaque `{ "Raw": [...] }` passes through directly with only a 16-bit wire length cap.
pub fn encode_owned(rtype: u16, value: Rdata) -> Result<Vec<u8>, String> {
    match value {
        Rdata::Raw(bytes) => {
            if bytes.len() > 65535 {
                return Err("RDATA exceeds 65535 bytes".into());
            }
            Ok(bytes)
        }
        Rdata::Opt(options) => {
            if rtype != 41 {
                return Err("Opt RDATA requires type 41".into());
            }
            edns::encode_options(&options.options)
        }
        Rdata::Svcb(svc) => {
            if rtype != 64 {
                return Err("SVCB/HTTPS RDATA type mismatch".into());
            }
            svcb::encode(64, &svc)
        }
        Rdata::Https(svc) => {
            if rtype != 65 {
                return Err("SVCB/HTTPS RDATA type mismatch".into());
            }
            svcb::encode(65, &svc)
        }
        Rdata::Zone(data) => {
            if matches!(data, ZoneData::Unknown(_)) {
                return Err("use Raw for opaque RDATA".into());
            }
            if RecordData::rtype(&data).to_int() != rtype {
                return Err("record type and RDATA variant do not match".into());
            }
            if let ZoneData::Ipseckey(key) = &data
                && !key.gateway().is_correct_gateway_type(key.gateway_type())
            {
                return Err("IPSECKEY gateway and gateway_type do not match".into());
            }
            if let ZoneData::Zonemd(z) = &data
                && z.digest().len() < 12
            {
                return Err("ZONEMD digest must be at least 12 bytes".into());
            }
            compose(&data)
        }
    }
}

#[cfg(test)]
pub fn encode_json(rtype: u16, value: &serde_json::Value) -> Result<Vec<u8>, String> {
    let json = serde_json::to_string(value).map_err(|e| e.to_string())?;
    let rdata: Rdata = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    encode_owned(rtype, rdata)
}
