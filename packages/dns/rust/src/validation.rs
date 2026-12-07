use crate::{edns, message, svcb};
use domain::base::name::ToName;
use domain::base::{Message, ParsedName};
use domain::rdata::{A, Aaaa, AllRecordData};
use serde::Serialize;

#[cfg(test)]
#[derive(Serialize)]
pub struct Validation {
    pub valid: bool,
    pub id: u16,
    pub is_response: bool,
    pub rcode: u16,
    pub question_count: usize,
    pub answer_count: usize,
}

#[cfg(test)]
#[derive(Serialize)]
pub struct ExtractedIp {
    pub name: String,
    pub rtype: u16,
    pub address: String,
    pub bytes: Vec<u8>,
    pub ttl: u32,
}

struct ScanSummary {
    id: u16,
    flags: u16,
    ext_rcode: u16,
    question_count: usize,
    answer_count: usize,
    authority_count: usize,
    additional_count: usize,
    first_question: Option<(String, u16, u16)>,
    has_edns: bool,
    edns_version: u8,
    edns_udp_payload: u16,
    edns_dnssec_ok: bool,
    client_ecs: Option<edns::Ecs>,
    min_answer_ttl: Option<u32>,
}

/// Zero-copy structural & semantic validation on wire without constructing serde_json::Value trees.
fn scan_wire(bytes: &[u8]) -> Result<ScanSummary, String> {
    if bytes.len() > 65535 {
        return Err("DNS message exceeds 65535 bytes".into());
    }
    let msg = Message::from_slice(bytes).map_err(|e| e.to_string())?;
    let (q_sec, ans_sec, auth_sec, add_sec) = msg.sections().map_err(|e| e.to_string())?;
    let mut question_count = 0usize;
    let mut first_question: Option<(String, u16, u16)> = None;
    for q in q_sec {
        let q = q.map_err(|e| e.to_string())?;
        if first_question.is_none() {
            first_question = Some((
                message::display_name(q.qname()),
                q.qtype().to_int(),
                q.qclass().to_int(),
            ));
        }
        question_count += 1;
    }

    let mut answer_count = 0usize;
    let mut authority_count = 0usize;
    let mut additional_count = 0usize;
    let mut opt_count = 0usize;
    let mut ext_rcode = 0u16;
    let mut has_edns = false;
    let mut edns_version = 0u8;
    let mut edns_udp_payload = 0u16;
    let mut edns_dnssec_ok = false;
    let mut client_ecs: Option<edns::Ecs> = None;
    let mut min_answer_ttl: Option<u32> = None;
    let mut end = 12usize;

    for (section_idx, mut group) in [ans_sec, auth_sec, add_sec].into_iter().enumerate() {
        for raw in group.by_ref() {
            let rr = raw
                .map_err(|e| e.to_string())?
                .into_any_record::<AllRecordData<_, ParsedName<_>>>()
                .map_err(|e| e.to_string())?;
            match section_idx {
                0 => {
                    answer_count += 1;
                    let t = rr.ttl().as_secs();
                    min_answer_ttl = Some(min_answer_ttl.map_or(t, |m| m.min(t)));
                }
                1 => authority_count += 1,
                _ => additional_count += 1,
            }
            if rr.rtype().to_int() == 41 {
                if section_idx != 2 {
                    return Err("OPT only allowed in additional section".into());
                }
                opt_count += 1;
                if opt_count > 1 {
                    return Err("multiple OPT records".into());
                }
                if !rr.owner().is_root() {
                    return Err("OPT owner must be root".into());
                }
                has_edns = true;
                let ttl_secs = rr.ttl().as_secs();
                ext_rcode = (ttl_secs >> 24) as u16;
                edns_version = ((ttl_secs >> 16) & 0xff) as u8;
                edns_dnssec_ok = (ttl_secs & 0x8000) != 0;
                edns_udp_payload = rr.class().to_int();
            }
            match rr.data() {
                AllRecordData::Opt(opt) => {
                    client_ecs = edns::validate_options_with_ecs(&opt.for_slice_ref())?;
                }
                AllRecordData::Svcb(s) => svcb::validate_wire(s.priority(), s.params().as_slice())?,
                AllRecordData::Https(h) => {
                    svcb::validate_wire(h.priority(), h.params().as_slice())?
                }
                _ => {}
            }
        }
        end = group.pos();
    }

    if end != bytes.len() {
        return Err("trailing bytes after DNS message".into());
    }

    Ok(ScanSummary {
        id: msg.header().id(),
        flags: u16::from_be_bytes([bytes[2], bytes[3]]),
        ext_rcode,
        question_count,
        answer_count,
        authority_count,
        additional_count,
        first_question,
        has_edns,
        edns_version,
        edns_udp_payload,
        edns_dnssec_ok,
        client_ecs,
        min_answer_ttl,
    })
}

/// Zero-copy structural validation on wire without constructing serde_json::Value trees.
#[cfg(test)]
pub fn validate(bytes: &[u8], expected: Option<&[u8]>) -> Result<Validation, String> {
    let summary = scan_wire(bytes)?;

    if let Some(query_bytes) = expected {
        match_wire_identity(bytes, query_bytes)?;
    }

    Ok(Validation {
        valid: true,
        id: summary.id,
        is_response: summary.flags & 0x8000 != 0,
        rcode: (summary.flags & 15) | (summary.ext_rcode << 4),
        question_count: summary.question_count,
        answer_count: summary.answer_count,
    })
}

/// Zero-JSON compact binary inspection output for JS `DataView` decoding.
pub fn inspect_wire_bin(bytes: &[u8], expected: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let summary = scan_wire(bytes)?;
    if let Some(query_bytes) = expected {
        match_wire_identity(bytes, query_bytes)?;
    }

    let rcode = (summary.flags & 15) | (summary.ext_rcode << 4);
    let mut presence: u8 = 0;
    if summary.first_question.is_some() {
        presence |= 1;
    }
    if summary.has_edns {
        presence |= 2;
    }
    if summary.edns_dnssec_ok {
        presence |= 4;
    }
    if summary.client_ecs.is_some() {
        presence |= 8;
    }
    if summary.min_answer_ttl.is_some() {
        presence |= 16;
    }

    let (qname, qtype, qclass) = match summary.first_question {
        Some((ref n, qt, qc)) => (n.as_bytes(), qt, qc),
        None => (&[][..], 0u16, 0u16),
    };

    let mut out = Vec::with_capacity(28 + qname.len() + 48);
    out.extend_from_slice(&summary.id.to_be_bytes());
    out.extend_from_slice(&summary.flags.to_be_bytes());
    out.extend_from_slice(&rcode.to_be_bytes());
    out.extend_from_slice(&(summary.question_count as u16).to_be_bytes());
    out.extend_from_slice(&(summary.answer_count as u16).to_be_bytes());
    out.extend_from_slice(&(summary.authority_count as u16).to_be_bytes());
    out.extend_from_slice(&(summary.additional_count as u16).to_be_bytes());
    out.push(presence);
    out.push(summary.edns_version);
    out.extend_from_slice(&summary.edns_udp_payload.to_be_bytes());
    out.extend_from_slice(&summary.min_answer_ttl.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&qclass.to_be_bytes());
    out.extend_from_slice(&(qname.len() as u16).to_be_bytes());
    out.extend_from_slice(qname);
    if let Some(ecs) = summary.client_ecs {
        let addr_bytes = ecs.address.as_bytes();
        out.push(ecs.source_prefix);
        out.push(ecs.scope_prefix);
        out.push(addr_bytes.len() as u8);
        out.extend_from_slice(addr_bytes);
    }
    Ok(out)
}

/// Zero-copy comparison of QR, ID, opcode, and all questions directly on wire.
/// Validates query header + questions without scanning query answer/authority/additional RDATA.
fn match_wire_identity(response_bytes: &[u8], query_bytes: &[u8]) -> Result<(), String> {
    if query_bytes.len() > 65535 {
        return Err("DNS message exceeds 65535 bytes".into());
    }
    let resp = Message::from_slice(response_bytes).map_err(|e| e.to_string())?;
    let query = Message::from_slice(query_bytes).map_err(|e| e.to_string())?;
    let resp_flags = u16::from_be_bytes([response_bytes[2], response_bytes[3]]);
    let query_flags = u16::from_be_bytes([query_bytes[2], query_bytes[3]]);

    if resp_flags & 0x8000 == 0 || query_flags & 0x8000 != 0 {
        return Err("response/query QR mismatch".into());
    }
    if resp.header().id() != query.header().id()
        || (resp_flags & 0x7800) != (query_flags & 0x7800)
        || resp.header_counts().qdcount() != query.header_counts().qdcount()
    {
        return Err("query identity mismatch".into());
    }

    for (a, b) in resp.question().zip(query.question()) {
        let a = a.map_err(|e| e.to_string())?;
        let b = b.map_err(|e| e.to_string())?;
        if a.qtype() != b.qtype() || a.qclass() != b.qclass() || a.qname() != b.qname() {
            return Err("question mismatch".into());
        }
    }
    Ok(())
}

/// Match response header/questions directly against wire query without re-parsing response wire.
pub fn match_packet_identity(
    resp_id: u16,
    resp_flags: u16,
    resp_questions: &[message::Question],
    query_bytes: &[u8],
) -> Result<(), String> {
    if query_bytes.len() > 65535 {
        return Err("DNS message exceeds 65535 bytes".into());
    }
    let query = Message::from_slice(query_bytes).map_err(|e| e.to_string())?;
    let query_flags = u16::from_be_bytes([query_bytes[2], query_bytes[3]]);

    if resp_flags & 0x8000 == 0 || query_flags & 0x8000 != 0 {
        return Err("response/query QR mismatch".into());
    }
    if resp_id != query.header().id()
        || (resp_flags & 0x7800) != (query_flags & 0x7800)
        || resp_questions.len() != usize::from(query.header_counts().qdcount())
    {
        return Err("query identity mismatch".into());
    }

    for (a, b) in resp_questions.iter().zip(query.question()) {
        let b = b.map_err(|e| e.to_string())?;
        if a.rtype != b.qtype().to_int() || a.class != b.qclass().to_int() {
            return Err("question mismatch".into());
        }
        let qname = message::name(&a.name)?;
        if !qname.name_eq(&b.qname()) {
            return Err("question mismatch".into());
        }
    }
    Ok(())
}

/// Fast zero-copy IP extraction from the Answer section without full packet decode.
#[cfg(test)]
pub fn extract_ips(bytes: &[u8], rtype_filter: Option<u16>) -> Result<Vec<ExtractedIp>, String> {
    if bytes.len() > 65535 {
        return Err("DNS message exceeds 65535 bytes".into());
    }
    let msg = Message::from_slice(bytes).map_err(|e| e.to_string())?;
    let mut result = Vec::new();
    let answers = msg.answer().map_err(|e| e.to_string())?;
    for raw in answers {
        let raw = raw.map_err(|e| e.to_string())?;
        let rtype = raw.rtype().to_int();
        if rtype != 1 && rtype != 28 {
            continue;
        }
        if rtype_filter.is_some_and(|t| t != rtype) {
            continue;
        }
        if rtype == 1 {
            if let Some(rr) = raw.into_record::<A>().map_err(|e| e.to_string())? {
                let addr = rr.data().addr();
                result.push(ExtractedIp {
                    name: message::display_name(rr.owner()),
                    rtype: 1,
                    address: addr.to_string(),
                    bytes: addr.octets().to_vec(),
                    ttl: rr.ttl().as_secs(),
                });
            }
        } else if let Some(rr) = raw.into_record::<Aaaa>().map_err(|e| e.to_string())? {
            let addr = rr.data().addr();
            result.push(ExtractedIp {
                name: message::display_name(rr.owner()),
                rtype: 28,
                address: addr.to_string(),
                bytes: addr.octets().to_vec(),
                ttl: rr.ttl().as_secs(),
            });
        }
    }
    Ok(result)
}

/// Zero-JSON binary IP extraction for JS `DataView` decoding (`ttl`, `Uint8Array` bytes).
pub fn extract_ips_bin(bytes: &[u8], rtype_filter: Option<u16>) -> Result<Vec<u8>, String> {
    if bytes.len() > 65535 {
        return Err("DNS message exceeds 65535 bytes".into());
    }
    let msg = Message::from_slice(bytes).map_err(|e| e.to_string())?;
    let answers = msg.answer().map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&[0u8, 0u8]); // count placeholder
    let mut count = 0u16;

    for raw in answers {
        let raw = raw.map_err(|e| e.to_string())?;
        let rtype = raw.rtype().to_int();
        if rtype != 1 && rtype != 28 {
            continue;
        }
        if rtype_filter.is_some_and(|t| t != rtype) {
            continue;
        }
        if rtype == 1 {
            if let Some(rr) = raw.into_record::<A>().map_err(|e| e.to_string())? {
                let addr = rr.data().addr();
                let name = message::display_name(rr.owner());
                let addr_str = addr.to_string();
                out.push(1);
                out.extend_from_slice(&rr.ttl().as_secs().to_be_bytes());
                out.extend_from_slice(&addr.octets());
                out.extend_from_slice(&(name.len() as u16).to_be_bytes());
                out.extend_from_slice(name.as_bytes());
                out.push(addr_str.len() as u8);
                out.extend_from_slice(addr_str.as_bytes());
                count += 1;
            }
        } else if let Some(rr) = raw.into_record::<Aaaa>().map_err(|e| e.to_string())? {
            let addr = rr.data().addr();
            let name = message::display_name(rr.owner());
            let addr_str = addr.to_string();
            out.push(28);
            out.extend_from_slice(&rr.ttl().as_secs().to_be_bytes());
            out.extend_from_slice(&addr.octets());
            out.extend_from_slice(&(name.len() as u16).to_be_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(addr_str.len() as u8);
            out.extend_from_slice(addr_str.as_bytes());
            count += 1;
        }
    }
    out[0..2].copy_from_slice(&count.to_be_bytes());
    Ok(out)
}

#[derive(Serialize)]
pub struct DnsJsonQuestion {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: u16,
    pub class: u16,
}

#[derive(Serialize)]
pub struct DnsJsonRecord {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: u16,
    pub class: u16,
    #[serde(rename = "TTL")]
    pub ttl: u32,
    pub data: String,
}

#[derive(Serialize)]
#[allow(non_snake_case)]
pub struct DnsJson {
    pub Status: u16,
    pub TC: bool,
    pub RD: bool,
    pub RA: bool,
    pub AD: bool,
    pub CD: bool,
    pub Question: Vec<DnsJsonQuestion>,
    pub Answer: Vec<DnsJsonRecord>,
    pub Authority: Vec<DnsJsonRecord>,
    pub Additional: Vec<DnsJsonRecord>,
}

/// Direct single-pass wire to DNS-JSON without building intermediate RDATA serde models.
pub fn dns_json(bytes: &[u8]) -> Result<DnsJson, String> {
    if bytes.len() > 65535 {
        return Err("DNS message exceeds 65535 bytes".into());
    }
    let msg = Message::from_slice(bytes).map_err(|e| e.to_string())?;
    let counts = msg.header_counts();
    let max_rrs = bytes.len() / 12;
    let (q_sec, ans_sec, auth_sec, add_sec) = msg.sections().map_err(|e| e.to_string())?;
    let mut questions = Vec::with_capacity(usize::from(counts.qdcount()).min(bytes.len() / 5));
    for q in q_sec {
        let q = q.map_err(|e| e.to_string())?;
        questions.push(DnsJsonQuestion {
            name: message::display_name(q.qname()),
            rtype: q.qtype().to_int(),
            class: q.qclass().to_int(),
        });
    }

    let mut sections: [Vec<DnsJsonRecord>; 3] = [
        Vec::with_capacity(usize::from(counts.ancount()).min(max_rrs)),
        Vec::with_capacity(usize::from(counts.nscount()).min(max_rrs)),
        Vec::with_capacity(usize::from(counts.arcount()).min(max_rrs)),
    ];
    let mut ext_rcode = 0u16;
    let mut opt_count = 0usize;
    let mut end = 12usize;

    for (section_idx, mut group) in [ans_sec, auth_sec, add_sec].into_iter().enumerate() {
        for raw in group.by_ref() {
            let rr = raw
                .map_err(|e| e.to_string())?
                .into_any_record::<AllRecordData<_, ParsedName<_>>>()
                .map_err(|e| e.to_string())?;
            let rtype = rr.rtype().to_int();
            if rtype == 41 {
                if section_idx != 2 {
                    return Err("OPT only allowed in additional section".into());
                }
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
                continue;
            }
            match rr.data() {
                AllRecordData::Svcb(s) => svcb::validate_wire(s.priority(), s.params().as_slice())?,
                AllRecordData::Https(h) => {
                    svcb::validate_wire(h.priority(), h.params().as_slice())?
                }
                _ => {}
            }
            sections[section_idx].push(DnsJsonRecord {
                name: message::display_name(rr.owner()),
                rtype,
                class: rr.class().to_int(),
                ttl: rr.ttl().as_secs(),
                data: rr.data().to_string(),
            });
        }
        end = group.pos();
    }

    if end != bytes.len() {
        return Err("trailing bytes after DNS message".into());
    }

    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    let [answers, authority, additional] = sections;
    Ok(DnsJson {
        Status: (flags & 15) | (ext_rcode << 4),
        TC: flags & 0x0200 != 0,
        RD: flags & 0x0100 != 0,
        RA: flags & 0x0080 != 0,
        AD: flags & 0x0020 != 0,
        CD: flags & 0x0010 != 0,
        Question: questions,
        Answer: answers,
        Authority: authority,
        Additional: additional,
    })
}

/// Encode response in a single pass, check maximum size, then verify query identity without re-parsing response wire.
pub fn encode_response(
    packet: message::Packet,
    query: &[u8],
    maximum: usize,
    options: message::EncodeOptions,
) -> Result<Option<Vec<u8>>, String> {
    let resp_id = packet.id;
    let resp_flags = packet.flags;
    let resp_questions = packet.questions;
    let wire = message::encode_parts(
        resp_id,
        resp_flags,
        &resp_questions,
        packet.answers,
        packet.authority,
        packet.additional,
        options,
    )?;
    if wire.len() > maximum {
        return Ok(None);
    }
    match_packet_identity(resp_id, resp_flags, &resp_questions, query)?;
    Ok(Some(wire))
}
