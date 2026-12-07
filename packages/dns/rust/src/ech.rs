use crate::{edns, message};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use domain::base::iana::{Class, Rtype, SvcParamKey};
use domain::base::name::ToName;
use domain::base::{Message, MessageBuilder, Name, ParsedName, StaticCompressor, Ttl};
use domain::rdata::svcb::{SvcParamsBuilder, UnknownSvcParam};
use domain::rdata::{AllRecordData, Https};
use octseq::parse::Parser;
use serde::Serialize;

const ECH_VERSION_DRAFT_18: u16 = 0xfe0d;
const MAX_ECH_CONFIG_LIST_BYTES: usize = 65537;
const MAX_ECH_CONFIG_LIST_BASE64_CHARS: usize = 87384;
const HPKE_KEM_DHKEM_X25519_HKDF_SHA256: u16 = 0x0020;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EchCipherSuiteDto {
    pub kdf_id: u16,
    pub aead_id: u16,
}

#[derive(Serialize)]
pub struct EchExtensionDto {
    #[serde(rename = "type")]
    pub ext_type: u16,
    pub data: Vec<u8>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum ParsedEchConfigDto {
    Known {
        version: u16,
        known: bool,
        contents: Vec<u8>,
        #[serde(rename = "configId")]
        config_id: u8,
        #[serde(rename = "kemId")]
        kem_id: u16,
        #[serde(rename = "publicKey")]
        public_key: Vec<u8>,
        #[serde(rename = "cipherSuites")]
        cipher_suites: Vec<EchCipherSuiteDto>,
        #[serde(rename = "maximumNameLength")]
        maximum_name_length: u8,
        #[serde(rename = "publicName")]
        public_name: String,
        extensions: Vec<EchExtensionDto>,
    },
    Unknown {
        version: u16,
        known: bool,
        contents: Vec<u8>,
    },
}

#[derive(Serialize)]
pub struct ParsedEchConfigListDto {
    pub bytes: Vec<u8>,
    pub base64: String,
    pub configs: Vec<ParsedEchConfigDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpsWireSummaryDto {
    pub rcode: u16,
    pub answer_count: usize,
    pub service_mode_count: usize,
    pub ech_configs: Vec<String>,
    pub alpn: Vec<String>,
    pub ipv4_hints: Vec<[u8; 4]>,
    pub ipv6_hints: Vec<[u8; 16]>,
}

#[derive(Serialize)]
pub struct HttpsRewriteResultDto {
    pub changed: bool,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wire: Option<Vec<u8>>,
}

pub fn decode_ech_base64(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("INVALID_BASE64:ECHConfigList Base64 string must not be empty.".into());
    }
    if input.len() > MAX_ECH_CONFIG_LIST_BASE64_CHARS {
        return Err("LIMIT:ECHConfigList exceeds its uint16 vector size.".into());
    }

    let bytes = input.as_bytes();
    let is_std_char = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
    let is_url_char = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';

    let pad_len = if input.ends_with("==") {
        2usize
    } else if input.ends_with('=') {
        1usize
    } else {
        0usize
    };
    let body = &bytes[..bytes.len() - pad_len];

    if pad_len > 0 {
        if !bytes.len().is_multiple_of(4) || body.len() < (4 - pad_len) {
            return Err(
                "INVALID_BASE64:ECHConfigList must be valid Base64 or Base64url.".into(),
            );
        }
        if body.iter().copied().all(is_std_char) {
            return STANDARD
                .decode(input)
                .map_err(|_| "INVALID_BASE64:Non-canonical Base64 ECHConfigList.".into());
        }
        if body.iter().copied().all(is_url_char) {
            return URL_SAFE
                .decode(input)
                .map_err(|_| "INVALID_BASE64:Non-canonical Base64url ECHConfigList.".into());
        }
        return Err("INVALID_BASE64:ECHConfigList must be valid Base64 or Base64url.".into());
    }

    if bytes.len().is_multiple_of(4) && bytes.iter().copied().all(is_std_char) {
        return STANDARD
            .decode(input)
            .map_err(|_| "INVALID_BASE64:Non-canonical Base64 ECHConfigList.".into());
    }

    if (bytes.len() & 3) != 1 && bytes.iter().copied().all(is_url_char) {
        return URL_SAFE_NO_PAD
            .decode(input)
            .map_err(|_| "INVALID_BASE64:Non-canonical Base64url ECHConfigList.".into());
    }

    Err("INVALID_BASE64:ECHConfigList must be valid Base64 or Base64url.".into())
}

fn validate_ech_public_name(name_bytes: &[u8]) -> Result<String, String> {
    if name_bytes.is_empty() || name_bytes.len() > 253 || !name_bytes.is_ascii() {
        return Err("MALFORMED:ECH public_name must be an ASCII DNS hostname.".into());
    }
    let public_name = core::str::from_utf8(name_bytes)
        .map_err(|_| "MALFORMED:ECH public_name must be an ASCII DNS hostname.".to_string())?;

    let mut last_label = "";
    for label in public_name.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return Err("MALFORMED:ECH public_name must be an ASCII DNS hostname.".into());
        }
        if !lb[0].is_ascii_alphanumeric() || !lb[lb.len() - 1].is_ascii_alphanumeric() {
            return Err("MALFORMED:ECH public_name must be an ASCII DNS hostname.".into());
        }
        if !lb
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err("MALFORMED:ECH public_name must be an ASCII DNS hostname.".into());
        }
        last_label = label;
    }

    let is_all_digits = !last_label.is_empty() && last_label.bytes().all(|c| c.is_ascii_digit());
    let is_hex_num = last_label
        .strip_prefix("0x")
        .or_else(|| last_label.strip_prefix("0X"))
        .is_some_and(|rest| rest.bytes().all(|c| c.is_ascii_hexdigit()));
    if is_all_digits || is_hex_num {
        return Err("MALFORMED:ECH public_name must be an ASCII DNS hostname.".into());
    }

    Ok(public_name.to_owned())
}

fn parse_ech_extensions(ext_bytes: &[u8]) -> Result<Vec<EchExtensionDto>, String> {
    let mut cursor = Parser::from_ref(ext_bytes);
    let mut extensions = Vec::new();
    while cursor.remaining() > 0 {
        let ext_type = cursor
            .parse_u16_be()
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
        let ext_len = usize::from(
            cursor
                .parse_u16_be()
                .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?,
        );
        let data = cursor
            .parse_octets(ext_len)
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
        if extensions
            .iter()
            .any(|e: &EchExtensionDto| e.ext_type == ext_type)
        {
            return Err("MALFORMED:Duplicate ECH extension.".into());
        }
        extensions.push(EchExtensionDto {
            ext_type,
            data: data.to_vec(),
        });
    }
    Ok(extensions)
}

fn parse_known_ech_contents(contents_slice: &[u8]) -> Result<ParsedEchConfigDto, String> {
    let mut cfg = Parser::from_ref(contents_slice);
    let config_id = cfg
        .parse_u8()
        .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
    let kem_id = cfg
        .parse_u16_be()
        .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
    let pk_len = usize::from(
        cfg.parse_u16_be()
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?,
    );
    let public_key = cfg
        .parse_octets(pk_len)
        .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
    if public_key.is_empty()
        || (kem_id == HPKE_KEM_DHKEM_X25519_HKDF_SHA256 && public_key.len() != 32)
    {
        return Err("MALFORMED:Invalid ECH public key length.".into());
    }

    let suites_len = usize::from(
        cfg.parse_u16_be()
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?,
    );
    let suites_slice = cfg
        .parse_octets(suites_len)
        .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
    if suites_slice.is_empty() || !suites_slice.len().is_multiple_of(4) {
        return Err("MALFORMED:Invalid ECH cipher suites.".into());
    }
    let mut cipher_suites = Vec::with_capacity(suites_slice.len() / 4);
    for chunk in suites_slice.as_chunks::<4>().0 {
        cipher_suites.push(EchCipherSuiteDto {
            kdf_id: u16::from_be_bytes([chunk[0], chunk[1]]),
            aead_id: u16::from_be_bytes([chunk[2], chunk[3]]),
        });
    }

    let maximum_name_length = cfg
        .parse_u8()
        .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
    let name_len = usize::from(
        cfg.parse_u8()
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?,
    );
    let name_bytes = cfg
        .parse_octets(name_len)
        .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
    let public_name = validate_ech_public_name(name_bytes)?;

    let ext_len = usize::from(
        cfg.parse_u16_be()
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?,
    );
    let ext_slice = cfg
        .parse_octets(ext_len)
        .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
    let extensions = parse_ech_extensions(ext_slice)?;
    if cfg.remaining() != 0 {
        return Err("MALFORMED:Unexpected trailing ECH bytes.".into());
    }

    Ok(ParsedEchConfigDto::Known {
        version: ECH_VERSION_DRAFT_18,
        known: true,
        contents: contents_slice.to_vec(),
        config_id,
        kem_id,
        public_key: public_key.to_vec(),
        cipher_suites,
        maximum_name_length,
        public_name,
        extensions,
    })
}

pub fn parse_ech_config_list_bytes(data: &[u8]) -> Result<ParsedEchConfigListDto, String> {
    if data.len() > MAX_ECH_CONFIG_LIST_BYTES {
        return Err("LIMIT:ECHConfigList exceeds its uint16 vector size.".into());
    }
    let mut outer = Parser::from_ref(data);
    let list_len = usize::from(
        outer
            .parse_u16_be()
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?,
    );
    let mut list = outer
        .parse_parser(list_len)
        .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
    if outer.remaining() != 0 {
        return Err("MALFORMED:Unexpected trailing ECH bytes.".into());
    }
    if list.remaining() == 0 {
        return Err("MALFORMED:ECHConfigList must not be empty.".into());
    }

    let mut configs = Vec::new();
    while list.remaining() > 0 {
        let version = list
            .parse_u16_be()
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
        let contents_len = usize::from(
            list.parse_u16_be()
                .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?,
        );
        let contents_slice = list
            .parse_octets(contents_len)
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;

        if version != ECH_VERSION_DRAFT_18 {
            configs.push(ParsedEchConfigDto::Unknown {
                version,
                known: false,
                contents: contents_slice.to_vec(),
            });
            continue;
        }
        configs.push(parse_known_ech_contents(contents_slice)?);
    }

    Ok(ParsedEchConfigListDto {
        bytes: data.to_vec(),
        base64: STANDARD.encode(data),
        configs,
    })
}

pub fn parse_ech_config_list_base64(input: &str) -> Result<ParsedEchConfigListDto, String> {
    let bytes = decode_ech_base64(input)?;
    parse_ech_config_list_bytes(&bytes)
}

pub fn inspect_https_wire_bin(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let summary = inspect_https_wire(bytes)?;
    let mut out = Vec::with_capacity(
        14 + summary.ech_configs.len() * 64
            + summary.alpn.len() * 8
            + summary.ipv4_hints.len() * 4
            + summary.ipv6_hints.len() * 16,
    );
    out.extend_from_slice(&summary.rcode.to_be_bytes());
    out.extend_from_slice(&(summary.answer_count as u16).to_be_bytes());
    out.extend_from_slice(&(summary.service_mode_count as u16).to_be_bytes());
    out.extend_from_slice(&(summary.ech_configs.len() as u16).to_be_bytes());
    out.extend_from_slice(&(summary.alpn.len() as u16).to_be_bytes());
    out.extend_from_slice(&(summary.ipv4_hints.len() as u16).to_be_bytes());
    out.extend_from_slice(&(summary.ipv6_hints.len() as u16).to_be_bytes());
    for cfg in &summary.ech_configs {
        let b = cfg.as_bytes();
        out.extend_from_slice(&(b.len() as u16).to_be_bytes());
        out.extend_from_slice(b);
    }
    for a in &summary.alpn {
        let b = a.as_bytes();
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    for v4 in &summary.ipv4_hints {
        out.extend_from_slice(v4);
    }
    for v6 in &summary.ipv6_hints {
        out.extend_from_slice(v6);
    }
    Ok(out)
}

pub struct FilteredEchResult {
    pub bytes: Vec<u8>,
    pub base64: String,
    pub configs_json: String,
}

/// Parse an ECHConfigList once, optionally filter `Known` entries by `public_name` (case-insensitive,
/// optional trailing dot), and reassemble the 2-byte length header + raw entry slices with zero re-validation.
pub fn filter_ech_config_list_bytes(
    data: &[u8],
    public_name_filter: Option<&str>,
) -> Result<FilteredEchResult, String> {
    if data.len() > MAX_ECH_CONFIG_LIST_BYTES {
        return Err("LIMIT:ECHConfigList exceeds its uint16 vector size.".into());
    }
    let mut outer = Parser::from_ref(data);
    let list_len = usize::from(
        outer
            .parse_u16_be()
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?,
    );
    let mut list = outer
        .parse_parser(list_len)
        .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
    if outer.remaining() != 0 {
        return Err("MALFORMED:Unexpected trailing ECH bytes.".into());
    }
    if list.remaining() == 0 {
        return Err("MALFORMED:ECHConfigList must not be empty.".into());
    }

    let target_name = public_name_filter.map(|s| s.trim().trim_end_matches('.'));
    let mut kept_raw: Vec<u8> = Vec::with_capacity(data.len());
    kept_raw.extend_from_slice(&[0u8, 0u8]); // placeholder for 2-byte total length
    let mut kept_configs: Vec<ParsedEchConfigDto> = Vec::new();

    while list.remaining() > 0 {
        let entry_start = 2 + (list_len - list.remaining());
        let version = list
            .parse_u16_be()
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
        let contents_len = usize::from(
            list.parse_u16_be()
                .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?,
        );
        let contents_slice = list
            .parse_octets(contents_len)
            .map_err(|_| "MALFORMED:Truncated ECH protocol field.".to_string())?;
        let entry_end = 2 + (list_len - list.remaining());

        if version != ECH_VERSION_DRAFT_18 {
            continue;
        }

        let parsed = parse_known_ech_contents(contents_slice)?;
        let matches = match target_name {
            Some(t) => matches!(&parsed, ParsedEchConfigDto::Known { public_name, .. } if public_name.eq_ignore_ascii_case(t)),
            None => true,
        };
        if !matches {
            continue;
        }

        kept_raw.extend_from_slice(&data[entry_start..entry_end]);
        kept_configs.push(parsed);
    }

    let body_len = (kept_raw.len() - 2) as u16;
    kept_raw[0..2].copy_from_slice(&body_len.to_be_bytes());
    let base64 = STANDARD.encode(&kept_raw);
    let configs_json = serde_json::to_string(&kept_configs).map_err(|e| e.to_string())?;
    Ok(FilteredEchResult {
        bytes: kept_raw,
        base64,
        configs_json,
    })
}

pub fn filter_ech_config_list_base64(
    input: &str,
    public_name_filter: Option<&str>,
) -> Result<FilteredEchResult, String> {
    let bytes = decode_ech_base64(input)?;
    filter_ech_config_list_bytes(&bytes, public_name_filter)
}

pub fn inspect_https_wire(bytes: &[u8]) -> Result<HttpsWireSummaryDto, String> {
    if bytes.len() > 65535 {
        return Err("DNS message exceeds 65535 bytes".into());
    }
    let msg = Message::from_slice(bytes).map_err(|e| e.to_string())?;
    let (q_sec, mut ans_sec, mut auth_sec, mut add_sec) =
        msg.sections().map_err(|e| e.to_string())?;
    for q in q_sec {
        let _ = q.map_err(|e| e.to_string())?;
    }

    let mut answer_count = 0usize;
    let mut service_mode_count = 0usize;
    let mut ech_configs: Vec<String> = Vec::new();
    let mut alpn: Vec<String> = Vec::new();
    let mut alpn_captured = false;
    let mut ipv4_hints: Vec<[u8; 4]> = Vec::new();
    let mut ipv6_hints: Vec<[u8; 16]> = Vec::new();

    for raw in ans_sec.by_ref() {
        let rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        answer_count += 1;
        if rr.rtype() == Rtype::OPT {
            return Err("OPT only allowed in additional section".into());
        }
        if let AllRecordData::Https(h) = rr.data() {
            crate::svcb::validate_wire(h.priority(), h.params().as_slice())?;
            if h.priority() > 0 {
                service_mode_count += 1;
                let mut p = Parser::from_ref(h.params().as_slice());
                while p.remaining() > 0 {
                    let key = p.parse_u16_be().map_err(|e| e.to_string())?;
                    let len = usize::from(p.parse_u16_be().map_err(|e| e.to_string())?);
                    let val = p.parse_octets(len).map_err(|e| e.to_string())?;
                    match key {
                        1 if !alpn_captured => {
                            let mut ap = 0usize;
                            while ap < val.len() {
                                let n = usize::from(val[ap]);
                                ap += 1;
                                if n > 0
                                    && ap + n <= val.len()
                                    && let Ok(s) = core::str::from_utf8(&val[ap..ap + n])
                                {
                                    alpn.push(s.to_owned());
                                }
                                ap += n;
                            }
                            if !alpn.is_empty() {
                                alpn_captured = true;
                            }
                        }
                        4 => {
                            for chunk in val.as_chunks::<4>().0 {
                                ipv4_hints.push(*chunk);
                            }
                        }
                        5 => {
                            let encoded = STANDARD.encode(val);
                            if !ech_configs.contains(&encoded) {
                                ech_configs.push(encoded);
                            }
                        }
                        6 => {
                            for chunk in val.as_chunks::<16>().0 {
                                ipv6_hints.push(*chunk);
                            }
                        }
                        _ => {}
                    }
                }
            }
        } else if let AllRecordData::Svcb(s) = rr.data() {
            crate::svcb::validate_wire(s.priority(), s.params().as_slice())?;
        }
    }

    for raw in auth_sec.by_ref() {
        let rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        if rr.rtype() == Rtype::OPT {
            return Err("OPT only allowed in additional section".into());
        }
    }

    let mut opt_count = 0usize;
    let mut ext_rcode = 0u16;
    for raw in add_sec.by_ref() {
        let rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        if rr.rtype() == Rtype::OPT {
            opt_count += 1;
            if opt_count > 1 {
                return Err("multiple OPT records".into());
            }
            if !rr.owner().is_root() {
                return Err("OPT owner must be root".into());
            }
            if let AllRecordData::Opt(opt) = rr.data() {
                edns::validate_options(&opt.for_slice_ref())?;
            }
            ext_rcode = (rr.ttl().as_secs() >> 24) as u16;
        }
    }

    if add_sec.pos() != bytes.len() {
        return Err("trailing bytes after DNS message".into());
    }

    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    let rcode = (flags & 15) | (ext_rcode << 4);
    Ok(HttpsWireSummaryDto {
        rcode,
        answer_count,
        service_mode_count,
        ech_configs,
        alpn,
        ipv4_hints,
        ipv6_hints,
    })
}

fn encode_alpn_wire(alpn: &[String]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for proto in alpn {
        let b = proto.as_bytes();
        if b.is_empty() || b.len() > 255 {
            return Err("ALPN ID length must be 1..255".into());
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    Ok(out)
}

pub fn rewrite_https_ech_wire(
    response_wire: &[u8],
    query_wire: &[u8],
    ech_bytes: &[u8],
    fallback_alpn: &[String],
    strip_cname: bool,
    strip_hints: bool,
    override_alpn: bool,
    ttl: u32,
) -> Result<HttpsRewriteResultDto, String> {
    if response_wire.len() > 65535 || query_wire.len() > 65535 {
        return Err("DNS message exceeds 65535 bytes".into());
    }
    parse_ech_config_list_bytes(ech_bytes)?;

    let resp_msg = Message::from_slice(response_wire).map_err(|e| e.to_string())?;
    let query_msg = Message::from_slice(query_wire).map_err(|e| e.to_string())?;
    let query_flags = u16::from_be_bytes([query_wire[2], query_wire[3]]);
    let resp_flags = u16::from_be_bytes([response_wire[2], response_wire[3]]);

    let mut query_questions = Vec::new();
    for q in query_msg.question() {
        let q = q.map_err(|e| e.to_string())?;
        query_questions.push((q.qname().to_name::<Vec<u8>>(), q.qtype(), q.qclass()));
    }
    if query_questions.is_empty() {
        return Ok(HttpsRewriteResultDto {
            changed: false,
            status: "failed",
            wire: None,
        });
    }

    let (resp_q_sec, ans_sec, auth_sec, add_sec) =
        resp_msg.sections().map_err(|e| e.to_string())?;
    for q in resp_q_sec {
        let _ = q.map_err(|e| e.to_string())?;
    }

    // Check extended RCODE from additional OPT first.
    let mut ext_rcode = 0u16;
    let mut opt_count = 0usize;
    let mut add_check = add_sec.clone();
    for raw in add_check.by_ref() {
        let rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        if rr.rtype() == Rtype::OPT {
            opt_count += 1;
            if opt_count > 1 || !rr.owner().is_root() {
                return Err("invalid OPT record".into());
            }
            if let AllRecordData::Opt(opt) = rr.data() {
                edns::validate_options(&opt.for_slice_ref())?;
            }
            ext_rcode = (rr.ttl().as_secs() >> 24) as u16;
        }
    }
    if add_check.pos() != response_wire.len() {
        return Err("trailing bytes after DNS message".into());
    }

    let rcode = (resp_flags & 15) | (ext_rcode << 4);
    if rcode != 0 {
        return Ok(HttpsRewriteResultDto {
            changed: false,
            status: "rcode_not_noerror",
            wire: None,
        });
    }

    let build_synthesized = || -> Result<HttpsRewriteResultDto, String> {
        let (ref qname, qtype, qclass) = query_questions[0];
        let mut params_builder = SvcParamsBuilder::<Vec<u8>>::empty();
        if !fallback_alpn.is_empty() {
            let alpn_wire = encode_alpn_wire(fallback_alpn)?;
            let alpn_param =
                UnknownSvcParam::new(SvcParamKey::ALPN, &alpn_wire).map_err(|e| e.to_string())?;
            params_builder.push(&alpn_param).map_err(|e| e.to_string())?;
        }
        let ech_param =
            UnknownSvcParam::new(SvcParamKey::ECH, ech_bytes).map_err(|e| e.to_string())?;
        params_builder.push(&ech_param).map_err(|e| e.to_string())?;
        let Ok(params) = params_builder.freeze::<Vec<u8>>();
        let https_rdata = Https::new(1, Name::root_slice(), params).map_err(|e| e.to_string())?;

        let Ok(mut b) = MessageBuilder::from_target(StaticCompressor::new(Vec::with_capacity(
            64 + ech_bytes.len(),
        )));
        b.header_mut().set_id(query_msg.header().id());
        b.set_push_limit(65536);

        let mut qb = b.question();
        for (qn, qt, qc) in &query_questions {
            qb.push((qn, *qt, *qc)).map_err(|e| e.to_string())?;
        }
        let mut ab = qb.answer();
        ab.push((qname, qclass, Ttl::from_secs(ttl), &https_rdata))
            .map_err(|e| e.to_string())?;

        let mut out = ab.finish().into_target();
        let flags = 0x8000 | 0x0080 | (query_flags & (0x0100 | 0x0010));
        out[2..4].copy_from_slice(&flags.to_be_bytes());
        if out.len() > 65535 {
            return Ok(HttpsRewriteResultDto {
                changed: false,
                status: "failed",
                wire: None,
            });
        }
        let _ = qtype;
        Ok(HttpsRewriteResultDto {
            changed: true,
            status: "built",
            wire: Some(out),
        })
    };

    if strip_cname {
        return build_synthesized();
    }

    // Scan answers once to classify AliasMode vs self-targeted ServiceMode HTTPS records.
    let mut has_alias_mode_https = false;
    let mut has_any_service_mode_https = false;
    let mut service_mode_owners: Vec<(Name<Vec<u8>>, Class)> = Vec::new();
    let mut scan_ans = ans_sec.clone();
    for raw in scan_ans.by_ref() {
        let rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        if rr.rtype() == Rtype::OPT {
            return Err("OPT only allowed in additional section".into());
        }
        if let AllRecordData::Https(h) = rr.data() {
            crate::svcb::validate_wire(h.priority(), h.params().as_slice())?;
            if h.priority() == 0 {
                has_alias_mode_https = true;
            } else {
                has_any_service_mode_https = true;
                let is_self_target = h.target().is_root() || h.target().name_eq(&rr.owner());
                if is_self_target {
                    let owner_owned = rr.owner().to_name::<Vec<u8>>();
                    let cls = rr.class();
                    if !service_mode_owners
                        .iter()
                        .any(|(o, c)| *c == cls && o.name_eq(&owner_owned))
                    {
                        service_mode_owners.push((owner_owned, cls));
                    }
                }
            }
        }
    }

    if service_mode_owners.is_empty() {
        if has_alias_mode_https || has_any_service_mode_https {
            return Ok(HttpsRewriteResultDto {
                changed: false,
                status: "unchanged",
                wire: None,
            });
        }
        return build_synthesized();
    }

    let fallback_alpn_wire = if fallback_alpn.is_empty() {
        None
    } else {
        Some(encode_alpn_wire(fallback_alpn)?)
    };

    let Ok(mut b) = MessageBuilder::from_target(StaticCompressor::new(Vec::with_capacity(
        response_wire.len() + ech_bytes.len() + 32,
    )));
    b.header_mut().set_id(query_msg.header().id());
    b.set_push_limit(65536);

    let mut qb = b.question();
    for (qn, qt, qc) in &query_questions {
        qb.push((qn, *qt, *qc)).map_err(|e| e.to_string())?;
    }

    let is_invalidated_https_rrsig = |owner: &ParsedName<&[u8]>, cls: Class, rdata_bytes: &[u8]| {
        if rdata_bytes.len() < 2 {
            return false;
        }
        let covered = u16::from_be_bytes([rdata_bytes[0], rdata_bytes[1]]);
        covered == 65
            && service_mode_owners
                .iter()
                .any(|(inv_owner, inv_cls)| *inv_cls == cls && inv_owner.name_eq(owner))
    };

    let mut ab = qb.answer();
    for raw in ans_sec {
        let raw = raw.map_err(|e| e.to_string())?;
        let rtype = raw.rtype();
        let cls = raw.class();
        let rr_ttl = raw.ttl();
        let owner = raw.owner();

        if rtype == Rtype::HTTPS {
            let parsed_rr = raw
                .into_any_record::<AllRecordData<_, ParsedName<_>>>()
                .map_err(|e| e.to_string())?;
            if let AllRecordData::Https(h) = parsed_rr.data() {
                let is_self_target =
                    h.priority() > 0 && (h.target().is_root() || h.target().name_eq(&owner));
                if is_self_target {
                    let target_owned = h.target().to_name::<Vec<u8>>();
                    let mut p = Parser::from_ref(h.params().as_slice());
                    let mut pb = SvcParamsBuilder::<Vec<u8>>::empty();
                    let mut has_alpn = false;
                    while p.remaining() > 0 {
                        let key = p.parse_u16_be().map_err(|e| e.to_string())?;
                        let len = usize::from(p.parse_u16_be().map_err(|e| e.to_string())?);
                        let val = p.parse_octets(len).map_err(|e| e.to_string())?;
                        if key == 5 {
                            continue;
                        }
                        if override_alpn && key == 2 {
                            continue;
                        }
                        if strip_hints && (key == 4 || key == 6) {
                            continue;
                        }
                        if (strip_hints || override_alpn) && key == 0 {
                            let mut remove_keys = Vec::with_capacity(3);
                            if strip_hints {
                                remove_keys.push(4u16);
                                remove_keys.push(6u16);
                            }
                            if override_alpn {
                                remove_keys.push(2u16);
                            }
                            let kept = crate::svcb::prune_mandatory_bytes(val, &remove_keys);
                            if !kept.is_empty() {
                                let param =
                                    UnknownSvcParam::new(SvcParamKey::MANDATORY, &kept)
                                        .map_err(|e| e.to_string())?;
                                pb.push(&param).map_err(|e| e.to_string())?;
                            }
                            continue;
                        }
                        if key == 1 {
                            if override_alpn && fallback_alpn_wire.is_some() {
                                continue;
                            }
                            has_alpn = true;
                        }
                        let param = UnknownSvcParam::new(SvcParamKey::from_int(key), val)
                            .map_err(|e| e.to_string())?;
                        pb.push(&param).map_err(|e| e.to_string())?;
                    }
                    if (!has_alpn || override_alpn)
                        && let Some(ref alpn_bytes) = fallback_alpn_wire
                    {
                        let param = UnknownSvcParam::new(SvcParamKey::ALPN, alpn_bytes)
                            .map_err(|e| e.to_string())?;
                        pb.push(&param).map_err(|e| e.to_string())?;
                    }
                    let ech_param = UnknownSvcParam::new(SvcParamKey::ECH, ech_bytes)
                        .map_err(|e| e.to_string())?;
                    pb.push(&ech_param).map_err(|e| e.to_string())?;
                    let Ok(frozen) = pb.freeze::<Vec<u8>>();
                    let updated =
                        Https::new(h.priority(), target_owned, frozen).map_err(|e| e.to_string())?;
                    ab.push((&owner, cls, rr_ttl, &updated))
                        .map_err(|e| e.to_string())?;
                    continue;
                }
                ab.push((&owner, cls, rr_ttl, h))
                    .map_err(|e| e.to_string())?;
                continue;
            }
        } else {
            let parsed_rr = raw
                .into_any_record::<AllRecordData<_, ParsedName<_>>>()
                .map_err(|e| e.to_string())?;
            if rtype == Rtype::RRSIG {
                let composed = crate::rdata::compose(parsed_rr.data())?;
                if is_invalidated_https_rrsig(&owner, cls, &composed) {
                    continue;
                }
            }
            ab.push((&owner, cls, rr_ttl, parsed_rr.data()))
                .map_err(|e| e.to_string())?;
        }
    }

    let mut auth_b = ab.authority();
    for raw in auth_sec {
        let parsed_rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        if parsed_rr.rtype() == Rtype::OPT {
            return Err("OPT only allowed in additional section".into());
        }
        if parsed_rr.rtype() == Rtype::TSIG {
            continue;
        }
        if parsed_rr.rtype().to_int() == 24 {
            let composed = crate::rdata::compose(parsed_rr.data())?;
            if composed.starts_with(&[0, 0]) {
                continue;
            }
        }
        if parsed_rr.rtype() == Rtype::RRSIG {
            let composed = crate::rdata::compose(parsed_rr.data())?;
            if is_invalidated_https_rrsig(parsed_rr.owner(), parsed_rr.class(), &composed) {
                continue;
            }
        }
        auth_b
            .push((
                parsed_rr.owner(),
                parsed_rr.class(),
                parsed_rr.ttl(),
                parsed_rr.data(),
            ))
            .map_err(|e| e.to_string())?;
    }

    let mut add_b = auth_b.additional();
    for raw in add_sec {
        let parsed_rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        if parsed_rr.rtype() == Rtype::TSIG {
            continue;
        }
        if parsed_rr.rtype().to_int() == 24 {
            let composed = crate::rdata::compose(parsed_rr.data())?;
            if composed.starts_with(&[0, 0]) {
                continue;
            }
        }
        if parsed_rr.rtype() == Rtype::RRSIG {
            let composed = crate::rdata::compose(parsed_rr.data())?;
            if is_invalidated_https_rrsig(parsed_rr.owner(), parsed_rr.class(), &composed) {
                continue;
            }
        }
        add_b
            .push((
                parsed_rr.owner(),
                parsed_rr.class(),
                parsed_rr.ttl(),
                parsed_rr.data(),
            ))
            .map_err(|e| e.to_string())?;
    }

    let mut out = add_b.finish().into_target();
    let mut out_flags = (resp_flags & !(0x0100 | 0x0010 | 0x0200 | 0x0020))
        | (query_flags & (0x0100 | 0x0010));
    out_flags |= 0x8000;
    out[2..4].copy_from_slice(&out_flags.to_be_bytes());

    if out.len() > 65535 {
        return Ok(HttpsRewriteResultDto {
            changed: false,
            status: "failed",
            wire: None,
        });
    }
    let _ = message::display_name(".");
    Ok(HttpsRewriteResultDto {
        changed: true,
        status: "injected",
        wire: Some(out),
    })
}

pub fn encode_ech_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

#[allow(clippy::too_many_arguments)]
pub fn rewrite_https_ech_wire_bin(
    response_wire: &[u8],
    query_wire: &[u8],
    ech_bytes: &[u8],
    alpn_packed: &[u8],
    strip_cname: bool,
    strip_hints: bool,
    override_alpn: bool,
    ttl: u32,
) -> Result<Vec<u8>, String> {
    let mut alpn = Vec::new();
    let mut p = 0usize;
    while p < alpn_packed.len() {
        let n = usize::from(alpn_packed[p]);
        p += 1;
        if n == 0 || p + n > alpn_packed.len() {
            return Err("invalid packed ALPN".into());
        }
        let s = core::str::from_utf8(&alpn_packed[p..p + n])
            .map_err(|_| "ALPN ID must be valid UTF-8")?;
        alpn.push(s.to_owned());
        p += n;
    }
    let res = rewrite_https_ech_wire(
        response_wire,
        query_wire,
        ech_bytes,
        &alpn,
        strip_cname,
        strip_hints,
        override_alpn,
        ttl,
    )?;
    let status_code: u8 = match res.status {
        "injected" => 0,
        "built" => 1,
        "unchanged" => 2,
        "rcode_not_noerror" => 3,
        _ => 4,
    };
    let wire_len = res.wire.as_ref().map_or(0, Vec::len);
    let mut out = Vec::with_capacity(2 + wire_len);
    out.push(status_code);
    out.push(u8::from(res.changed));
    if let Some(w) = res.wire {
        out.extend_from_slice(&w);
    }
    Ok(out)
}
