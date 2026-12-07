use crate::rdata;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use core::net::{Ipv4Addr, Ipv6Addr};
use domain::base::Name;
use domain::base::iana::SvcParamKey;
use domain::rdata::svcb::{
    SvcParams, SvcParamsBuilder, UnknownSvcParam,
    value::{DohPath, Ech, TlsSupportedGroups},
};
use domain::rdata::{Https, Svcb};
use octseq::parse::Parser;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum DecodedParam {
    Null,
    Port(u16),
    Keys(Vec<u16>),
    Strings(Vec<String>),
    String(String),
    Bytes(Vec<u8>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AlpnEntry {
    Str(String),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Param {
    pub key: u16,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceBinding {
    pub priority: u16,
    pub target: String,
    #[serde(default)]
    pub params: Vec<Param>,
}

/// Zero-copy validation of wire-format SvcParams slice without allocating Vec<Param>.
pub fn validate_wire(priority: u16, slice: &[u8]) -> Result<(), String> {
    parse_wire_params(priority, slice, None)
}

pub fn decode(
    priority: u16,
    target: &Name<Vec<u8>>,
    params: &SvcParams<Vec<u8>>,
) -> Result<ServiceBinding, String> {
    let mut out_params = Vec::new();
    parse_wire_params(priority, params.as_slice(), Some(&mut out_params))?;
    Ok(ServiceBinding {
        priority,
        target: crate::message::display_name(target),
        params: out_params,
    })
}

fn parse_wire_params(
    priority: u16,
    slice: &[u8],
    mut out_params: Option<&mut Vec<Param>>,
) -> Result<(), String> {
    let mut parser = Parser::from_ref(slice);
    let mut last_key: Option<u16> = None;
    let mut has_alpn = false;
    let mut has_no_default_alpn = false;
    let mut mandatory_data: Option<&[u8]> = None;
    let mut mand_pos = 0usize;

    while parser.remaining() > 0 {
        let key = parser.parse_u16_be().map_err(|e| e.to_string())?;
        if key == 65535 || last_key.is_some_and(|prev| key <= prev) {
            return Err("reserved, unordered or duplicate SvcParam key".into());
        }
        last_key = Some(key);
        let len = usize::from(parser.parse_u16_be().map_err(|e| e.to_string())?);
        let data = parser.parse_octets(len).map_err(|e| e.to_string())?;
        validate_param_wire(key, data)?;
        if key == 0 {
            mandatory_data = Some(data);
        } else if let Some(m) = mandatory_data
            && mand_pos < m.len()
            && key == u16::from_be_bytes([m[mand_pos], m[mand_pos + 1]])
        {
            mand_pos += 2;
        }
        if key == 1 {
            has_alpn = true;
        } else if key == 2 {
            has_no_default_alpn = true;
        }
        if let Some(ref mut out) = out_params {
            out.push(Param {
                key,
                data: data.to_vec(),
            });
        }
    }

    // RFC 9460: clients ignore AliasMode parameters; preserve them without ServiceMode semantics.
    if priority != 0 {
        if has_no_default_alpn && !has_alpn {
            return Err("no-default-alpn requires alpn".into());
        }
        if mandatory_data.is_some_and(|m| mand_pos != m.len()) {
            return Err("mandatory references a missing/invalid key".into());
        }
    }
    Ok(())
}

fn validate(svc: &ServiceBinding) -> Result<(), String> {
    let mut keys = Vec::with_capacity(svc.params.len());
    let mut mandatory_data: Option<&[u8]> = None;
    for p in &svc.params {
        if p.key == 65535 {
            return Err("reserved or duplicate SvcParam key".into());
        }
        validate_param_wire(p.key, &p.data)?;
        if p.key == 0 {
            mandatory_data = Some(&p.data);
        }
        keys.push(p.key);
    }
    keys.sort_unstable();
    if keys.windows(2).any(|w| w[0] == w[1]) {
        return Err("reserved or duplicate SvcParam key".into());
    }
    if svc.priority != 0 {
        if keys.binary_search(&2).is_ok() && keys.binary_search(&1).is_err() {
            return Err("no-default-alpn requires alpn".into());
        }
        if let Some(data) = mandatory_data {
            for chunk in data.as_chunks::<2>().0 {
                let key = u16::from_be_bytes([chunk[0], chunk[1]]);
                if key == 0 || keys.binary_search(&key).is_err() {
                    return Err("mandatory references a missing/invalid key".into());
                }
            }
        }
    }
    Ok(())
}

pub fn encode(rtype: u16, svc: &ServiceBinding) -> Result<Vec<u8>, String> {
    validate(svc)?;
    let target: Name<Vec<u8>> = svc
        .target
        .parse()
        .map_err(|e| format!("invalid SVCB target: {e}"))?;
    let mut builder = SvcParamsBuilder::<Vec<u8>>::empty();
    for p in &svc.params {
        let value = UnknownSvcParam::new(SvcParamKey::from_int(p.key), &p.data)
            .map_err(|e| e.to_string())?;
        builder.push(&value).map_err(|e| e.to_string())?;
    }
    let Ok(params) = builder.freeze::<Vec<u8>>();
    if rtype == 64 {
        rdata::compose(&Svcb::new(svc.priority, target, params).map_err(|e| e.to_string())?)
    } else {
        rdata::compose(&Https::new(svc.priority, target, params).map_err(|e| e.to_string())?)
    }
}

/// Filter a `mandatory(key 0)` payload, keeping only keys not in `removed_keys`.
pub fn prune_mandatory_bytes(mandatory_bytes: &[u8], removed_keys: &[u16]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(mandatory_bytes.len());
    for chunk in mandatory_bytes.as_chunks::<2>().0 {
        let key = u16::from_be_bytes(*chunk);
        if !removed_keys.contains(&key) {
            kept.extend_from_slice(chunk);
        }
    }
    kept
}

/// Remove a SvcParam key from `params`, automatically pruning it from `mandatory(key 0)`
/// and removing `key 0` if it becomes empty. Returns `true` if `params` changed.
pub fn remove_param(params: &mut Vec<Param>, key: u16) -> bool {
    let before = params.len();
    params.retain(|p| p.key != key);
    let mut changed = params.len() != before;
    if key != 0
        && changed
        && let Some(pos) = params.iter().position(|p| p.key == 0)
    {
        let pruned = prune_mandatory_bytes(&params[pos].data, &[key]);
        if pruned.is_empty() {
            params.remove(pos);
        } else if pruned != params[pos].data {
            params[pos].data = pruned;
        }
        changed = true;
    }
    changed
}

/// Set or replace a SvcParam key in `params`, keeping keys sorted in ascending order.
/// Returns `true` if the value was inserted or changed.
pub fn set_param(params: &mut Vec<Param>, key: u16, data: Vec<u8>) -> bool {
    if let Some(existing) = params.iter_mut().find(|p| p.key == key) {
        if existing.data == data {
            return false;
        }
        existing.data = data;
        return true;
    }
    let idx = params.partition_point(|p| p.key < key);
    params.insert(idx, Param { key, data });
    true
}

pub fn check_ech(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 6 || usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) != bytes.len() - 2 {
        return Err("invalid ECHConfigList length".into());
    }
    let mut p = 2;
    while p < bytes.len() {
        if p + 4 > bytes.len() {
            return Err("truncated ECHConfig".into());
        }
        let n = usize::from(u16::from_be_bytes([bytes[p + 2], bytes[p + 3]]));
        p += 4 + n;
        if p > bytes.len() {
            return Err("truncated ECHConfig contents".into());
        }
    }
    Ok(())
}

/// Fast wire validation without constructing serde_json::Value.
pub fn validate_param_wire(key: u16, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > u16::MAX as usize {
        return Err("SvcParam value exceeds 65535 bytes".into());
    }
    match key {
        0 => {
            if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
                return Err("invalid mandatory parameter".into());
            }
            let mut prev = 0u16;
            for chunk in bytes.as_chunks::<2>().0 {
                let k = u16::from_be_bytes([chunk[0], chunk[1]]);
                if k == 0 || k == 65535 || k <= prev {
                    return Err("mandatory keys must be nonzero, sorted and unique".into());
                }
                prev = k;
            }
            Ok(())
        }
        1 => {
            let mut p = 0;
            let mut count = 0usize;
            while p < bytes.len() {
                let n = usize::from(bytes[p]);
                p += 1;
                if n == 0 || p + n > bytes.len() {
                    return Err("invalid ALPN parameter".into());
                }
                p += n;
                count += 1;
            }
            if count == 0 {
                return Err("empty ALPN parameter".into());
            }
            Ok(())
        }
        2 => {
            if !bytes.is_empty() {
                return Err("no-default-alpn must be empty".into());
            }
            Ok(())
        }
        3 => {
            if bytes.len() != 2 {
                return Err("port must be two bytes".into());
            }
            Ok(())
        }
        4 => {
            if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
                return Err("invalid ipv4hint".into());
            }
            Ok(())
        }
        5 => {
            let _ = Ech::from_slice(bytes).map_err(|e| e.to_string())?;
            check_ech(bytes)
        }
        6 => {
            if bytes.is_empty() || !bytes.len().is_multiple_of(16) {
                return Err("invalid ipv6hint".into());
            }
            Ok(())
        }
        7 => {
            let path = DohPath::from_slice(bytes).map_err(|e| e.to_string())?;
            let _ = std::str::from_utf8(path.as_slice())
                .map_err(|_| "dohpath must be valid UTF-8")?;
            Ok(())
        }
        8 => {
            if !bytes.is_empty() {
                return Err("ohttp parameter must be empty".into());
            }
            Ok(())
        }
        9 => {
            let _ = TlsSupportedGroups::from_slice(bytes).map_err(|e| e.to_string())?;
            Ok(())
        }
        65535 => Err("reserved SvcParam key".into()),
        _ => Ok(()),
    }
}

pub fn decode_param(key: u16, bytes: &[u8]) -> Result<DecodedParam, String> {
    if bytes.len() > u16::MAX as usize {
        return Err("SvcParam value exceeds 65535 bytes".into());
    }
    match key {
        0 => {
            validate_param_wire(0, bytes)?;
            let keys: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_be_bytes([b[0], b[1]]))
                .collect();
            Ok(DecodedParam::Keys(keys))
        }
        1 => {
            let mut values = Vec::new();
            let mut p = 0;
            while p < bytes.len() {
                let n = usize::from(bytes[p]);
                p += 1;
                if n == 0 || p + n > bytes.len() {
                    return Err("invalid ALPN parameter".into());
                }
                // ALPN IDs are opaque octets; map each byte 1:1 (Latin-1) so ASCII IDs
                // like "h2"/"h3" decode cleanly while arbitrary non-UTF-8 bytes never fail.
                values.push(bytes[p..p + n].iter().map(|&b| char::from(b)).collect());
                p += n;
            }
            if values.is_empty() {
                return Err("empty ALPN parameter".into());
            }
            Ok(DecodedParam::Strings(values))
        }
        2 => {
            validate_param_wire(2, bytes)?;
            Ok(DecodedParam::Null)
        }
        3 => {
            validate_param_wire(3, bytes)?;
            Ok(DecodedParam::Port(u16::from_be_bytes([bytes[0], bytes[1]])))
        }
        4 => {
            validate_param_wire(4, bytes)?;
            Ok(DecodedParam::Strings(
                bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|b| Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string())
                    .collect(),
            ))
        }
        5 => {
            validate_param_wire(5, bytes)?;
            Ok(DecodedParam::String(STANDARD.encode(bytes)))
        }
        6 => {
            validate_param_wire(6, bytes)?;
            Ok(DecodedParam::Strings(
                bytes
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|b| {
                        let mut a = [0; 16];
                        a.copy_from_slice(b);
                        Ipv6Addr::from(a).to_string()
                    })
                    .collect(),
            ))
        }
        7 => {
            let path = DohPath::from_slice(bytes).map_err(|e| e.to_string())?;
            let text = std::str::from_utf8(path.as_slice())
                .map_err(|_| "dohpath must be valid UTF-8")?;
            Ok(DecodedParam::String(text.into()))
        }
        8 => {
            validate_param_wire(8, bytes)?;
            Ok(DecodedParam::Null)
        }
        9 => {
            let groups = TlsSupportedGroups::from_slice(bytes).map_err(|e| e.to_string())?;
            let ids: Vec<u16> = groups.iter().collect();
            Ok(DecodedParam::Keys(ids))
        }
        65535 => Err("reserved SvcParam key".into()),
        _ => Ok(DecodedParam::Bytes(bytes.to_vec())),
    }
}

pub fn encode_param_json(key: u16, json: &str) -> Result<Vec<u8>, String> {
    let bytes = match key {
        0 => {
            let mut keys: Vec<u16> = serde_json::from_str(json).map_err(|e| e.to_string())?;
            keys.sort_unstable();
            keys.iter().flat_map(|k| k.to_be_bytes()).collect()
        }
        1 => {
            let items: Vec<AlpnEntry> = serde_json::from_str(json).map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for item in items {
                let bytes = match item {
                    AlpnEntry::Str(s) => s.into_bytes(),
                    AlpnEntry::Bytes(b) => b,
                };
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err("ALPN ID length must be 1..255".into());
                }
                out.push(bytes.len() as u8);
                out.extend(bytes);
            }
            out
        }
        2 => {
            serde_json::from_str::<()>(json).map_err(|_| "no-default-alpn value must be null")?;
            Vec::new()
        }
        3 => serde_json::from_str::<u16>(json)
            .map_err(|e| e.to_string())?
            .to_be_bytes()
            .to_vec(),
        4 => {
            let items: Vec<String> = serde_json::from_str(json).map_err(|e| e.to_string())?;
            let mut out = Vec::with_capacity(items.len() * 4);
            for v in items {
                out.extend(
                    v.parse::<Ipv4Addr>()
                        .map_err(|_| "invalid IPv4 hint")?
                        .octets(),
                );
            }
            out
        }
        5 => {
            let s: String =
                serde_json::from_str(json).map_err(|_| "ECH must be a Base64 string")?;
            STANDARD
                .decode(&s)
                .or_else(|_| URL_SAFE_NO_PAD.decode(&s))
                .map_err(|e| e.to_string())?
        }
        6 => {
            let items: Vec<String> = serde_json::from_str(json).map_err(|e| e.to_string())?;
            let mut out = Vec::with_capacity(items.len() * 16);
            for v in items {
                out.extend(
                    v.parse::<Ipv6Addr>()
                        .map_err(|_| "invalid IPv6 hint")?
                        .octets(),
                );
            }
            out
        }
        7 => {
            let s: String = serde_json::from_str(json)
                .map_err(|_| "dohpath must be a UTF-8 URI template string")?;
            s.into_bytes()
        }
        8 => {
            serde_json::from_str::<()>(json).map_err(|_| "ohttp value must be null")?;
            Vec::new()
        }
        9 => {
            let ids: Vec<u16> = serde_json::from_str(json).map_err(|e| e.to_string())?;
            if ids.is_empty() {
                return Err("tls-supported-groups must not be empty".into());
            }
            ids.iter().flat_map(|k| k.to_be_bytes()).collect()
        }
        65535 => return Err("reserved SvcParam key".into()),
        _ => serde_json::from_str::<Vec<u8>>(json).map_err(|e| e.to_string())?,
    };
    if bytes.len() > 65535 {
        return Err("SvcParam value exceeds 65535 bytes".into());
    }
    validate_param_wire(key, &bytes)?;
    Ok(bytes)
}
