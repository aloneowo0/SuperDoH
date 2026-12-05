use crate::edns;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use domain::base::iana::{Class, ExtendedErrorCode, OptionCode, Rtype};
use domain::base::name::ToName;
use domain::base::opt::{ClientSubnet, ComposeOptData, ExtendedError, UnknownOptData};
use domain::base::{
    Message, MessageBuilder, Name, ParsedName, StaticCompressor, StreamTarget, Ttl,
    UnknownRecordData,
};
use domain::rdata::{A, Aaaa, AllRecordData};

pub fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let bits = v4.to_bits();
    let [a, b, c, _] = v4.octets();
    // Reject:
    // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (CGNAT), 127.0.0.0/8, 169.254.0.0/16,
    // 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16,
    // 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 (multicast + reserved).
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    if a == 169 && b == 254 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return false;
    }
    if a == 192 && b == 88 && c == 99 {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    if a == 198 && b == 51 && c == 100 {
        return false;
    }
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    let _ = bits;
    true
}

pub fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return false;
    }
    if v6.to_ipv4_mapped().is_some() {
        return false;
    }
    let bits = v6.to_bits();
    // fc00::/7 (ULA)
    if (bits >> 121) == 0b1111_110 {
        return false;
    }
    // fe80::/10 (link-local)
    if (bits >> 118) == 0b1111_1110_10 {
        return false;
    }
    // 2001:db8::/32 (documentation)
    if (bits >> 96) == 0x2001_0db8 {
        return false;
    }
    // 100::/64 (discard-only RFC 6666)
    if (bits >> 64) == 0x0100_0000_0000_0000 {
        return false;
    }
    true
}

pub fn is_public_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

pub fn parse_ip_bytes(ip: &str) -> Option<Vec<u8>> {
    let trimmed = ip.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(v4.octets().to_vec()),
        IpAddr::V6(v6) => Some(v6.octets().to_vec()),
    }
}

pub fn is_public_ip_str(ip: &str) -> bool {
    let trimmed = ip.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.parse::<IpAddr>().is_ok_and(is_public_addr)
}

pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_base64url(value: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    if max_bytes == 0 {
        return Err("RANGE:maxBytes must be a positive safe integer.".into());
    }
    let max_chars = max_bytes.saturating_mul(4).div_ceil(3);
    if value.len() > max_chars {
        return Err("URI_TOO_LONG:DNS query exceeds the configured byte limit.".into());
    }
    if value.is_empty() || (value.len() & 3) == 1 {
        return Err("INVALID_BASE64URL:Invalid base64url DNS payload.".into());
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("INVALID_BASE64URL:Invalid base64url DNS payload.".into());
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| "INVALID_BASE64URL:Non-canonical base64url DNS payload.".to_string())?;
    if decoded.len() > max_bytes {
        return Err("URI_TOO_LONG:DNS query exceeds the configured byte limit.".into());
    }
    Ok(decoded)
}

fn append_edns_option(buf: &mut Vec<u8>, code: OptionCode, data: &impl ComposeOptData) {
    buf.extend_from_slice(&code.to_int().to_be_bytes());
    let len_pos = buf.len();
    buf.extend_from_slice(&[0, 0]);
    let start = buf.len();
    let _ = data.compose_option(buf);
    let len = (buf.len() - start) as u16;
    buf[len_pos..len_pos + 2].copy_from_slice(&len.to_be_bytes());
}

fn compose_query_into_builder<Target: domain::base::wire::Composer>(
    mut b: MessageBuilder<StaticCompressor<Target>>,
    id: u16,
    flags: u16,
    msg: &Message<[u8]>,
    udp_payload_size: u16,
    opt_ttl: u32,
    opt_bytes: Vec<u8>,
) -> Result<Target, String> {
    b.header_mut().set_id(id);
    b.set_push_limit(65536);

    let (q_sec, ans_sec, auth_sec, add_sec) = msg.sections().map_err(|e| e.to_string())?;
    let mut qb = b.question();
    for q in q_sec {
        let q = q.map_err(|e| e.to_string())?;
        qb.push((q.qname(), q.qtype(), q.qclass()))
            .map_err(|e| e.to_string())?;
    }

    let mut ab = qb.answer();
    for raw in ans_sec {
        let rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        ab.push((rr.owner(), rr.class(), rr.ttl(), rr.data()))
            .map_err(|e| e.to_string())?;
    }

    let mut auth_b = ab.authority();
    for raw in auth_sec {
        let rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        auth_b
            .push((rr.owner(), rr.class(), rr.ttl(), rr.data()))
            .map_err(|e| e.to_string())?;
    }

    let mut add_b = auth_b.additional();
    for raw in add_sec {
        let rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        if rr.rtype() == Rtype::OPT {
            continue;
        }
        add_b
            .push((rr.owner(), rr.class(), rr.ttl(), rr.data()))
            .map_err(|e| e.to_string())?;
    }

    let opt_data = UnknownRecordData::from_octets(Rtype::OPT, opt_bytes).map_err(|e| e.to_string())?;
    add_b
        .push((
            Name::root_slice(),
            Class::from_int(udp_payload_size),
            Ttl::from_secs(opt_ttl),
            &opt_data,
        ))
        .map_err(|e| e.to_string())?;

    let mut target = add_b.finish().into_target();
    target.as_mut()[2..4].copy_from_slice(&flags.to_be_bytes());
    Ok(target)
}

/// Zero-JSON `wire -> wire` query preparation:
/// Ensures EDNS(0) (`udp_payload_size`, `DO` bit), injects masked public ECS if `client_ip`
/// is a public unicast IP and no ECS option exists, and optionally prefixes the RFC 1035
/// 2-byte TCP length header via `domain::base::StreamTarget`.
pub fn prepare_query_wire(
    query_wire: &[u8],
    client_ip: Option<&str>,
    v4_prefix: u8,
    v6_prefix: u8,
    udp_payload_size: u16,
    dnssec_ok: bool,
    tcp_framed: bool,
) -> Result<Vec<u8>, String> {
    if query_wire.len() < 12 || query_wire.len() > 65535 {
        return Err("DNS query wire length must be in 12..65535 bytes".into());
    }
    if v4_prefix > 32 || v6_prefix > 128 {
        return Err("ECS prefix exceeds address width".into());
    }

    let msg = Message::from_slice(query_wire).map_err(|e| e.to_string())?;
    let (q_sec, mut ans_sec, mut auth_sec, mut add_sec) =
        msg.sections().map_err(|e| e.to_string())?;
    for q in q_sec {
        let _ = q.map_err(|e| e.to_string())?;
    }
    for raw in ans_sec.by_ref() {
        let rr = raw.map_err(|e| e.to_string())?;
        if rr.rtype() == Rtype::OPT {
            return Err("OPT only allowed in additional section".into());
        }
    }
    for raw in auth_sec.by_ref() {
        let rr = raw.map_err(|e| e.to_string())?;
        if rr.rtype() == Rtype::OPT {
            return Err("OPT only allowed in additional section".into());
        }
    }

    let public_ip = client_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<IpAddr>().ok())
        .filter(|&ip| is_public_addr(ip));

    let mut opt_count = 0usize;
    let mut existing_udp_size = 0u16;
    let mut existing_opt_ttl = 0u32;
    let mut has_existing_ecs = false;
    let mut preserved_opt_bytes = Vec::new();

    for raw in add_sec.by_ref() {
        let rr = raw
            .map_err(|e| e.to_string())?
            .into_any_record::<AllRecordData<_, ParsedName<_>>>()
            .map_err(|e| e.to_string())?;
        if rr.rtype() == Rtype::OPT {
            opt_count += 1;
            if opt_count > 1 || !rr.owner().is_root() {
                return Err("invalid OPT record".into());
            }
            existing_udp_size = rr.class().to_int();
            existing_opt_ttl = rr.ttl().as_secs();
            if let AllRecordData::Opt(opt) = rr.data() {
                let slice_opt = opt.for_slice_ref();
                edns::validate_options(&slice_opt)?;
                for item in slice_opt.iter::<UnknownOptData<_>>() {
                    let item = item.map_err(|e| e.to_string())?;
                    if item.code() == OptionCode::CLIENT_SUBNET {
                        has_existing_ecs = true;
                    }
                    append_edns_option(&mut preserved_opt_bytes, item.code(), &item);
                }
            }
        }
    }

    if add_sec.pos() != query_wire.len() {
        return Err("trailing bytes after DNS message".into());
    }

    let need_ecs = public_ip.is_some() && !has_existing_ecs;
    let do_mask: u32 = if dnssec_ok { 0x0000_8000 } else { 0 };
    let target_opt_ttl = existing_opt_ttl | do_mask;

    // Zero-allocation passthrough when wire already satisfies EDNS + ECS requirements.
    if !tcp_framed
        && opt_count == 1
        && !need_ecs
        && existing_udp_size == udp_payload_size
        && existing_opt_ttl == target_opt_ttl
    {
        return Ok(query_wire.to_vec());
    }

    if let Some(addr) = public_ip
        && need_ecs
    {
        let prefix = if addr.is_ipv4() { v4_prefix } else { v6_prefix };
        let ecs = ClientSubnet::new(prefix, 0, addr);
        append_edns_option(&mut preserved_opt_bytes, OptionCode::CLIENT_SUBNET, &ecs);
    }

    let id = msg.header().id();
    let flags = u16::from_be_bytes([query_wire[2], query_wire[3]]);
    let est_cap = (query_wire.len() + 32).min(65535);

    if tcp_framed {
        let Ok(stream_target) = StreamTarget::new(Vec::with_capacity(est_cap + 2));
        let builder = MessageBuilder::from_target(StaticCompressor::new(stream_target))
            .map_err(|e| e.to_string())?;
        let finished = compose_query_into_builder(
            builder,
            id,
            flags,
            &msg,
            udp_payload_size,
            target_opt_ttl,
            preserved_opt_bytes,
        )?;
        if finished.as_dgram_slice().len() > 65535 {
            return Err("DNS message exceeds 65535 bytes".into());
        }
        Ok(finished.as_stream_slice().to_vec())
    } else {
        let Ok(builder) =
            MessageBuilder::from_target(StaticCompressor::new(Vec::with_capacity(est_cap)));
        let finished = compose_query_into_builder(
            builder,
            id,
            flags,
            &msg,
            udp_payload_size,
            target_opt_ttl,
            preserved_opt_bytes,
        )?;
        if finished.len() > 65535 {
            return Err("DNS message exceeds 65535 bytes".into());
        }
        Ok(finished)
    }
}

/// Build an error DNS response (`SERVFAIL`, `NXDOMAIN`, `REFUSED`, etc.) directly from `query_wire`,
/// optionally attaching an RFC 8914 Extended DNS Error (`EDE`) option.
/// Gracefully falls back to a minimal 12-byte response header if `query_wire` is malformed.
pub fn build_error_response_wire(
    query_wire: &[u8],
    rcode: u16,
    ede_code: Option<u16>,
    ede_text: Option<&str>,
    udp_payload_size: u16,
    require_client_opt_for_ede: bool,
) -> Result<Vec<u8>, String> {
    if rcode > 0x0fff {
        return Err("rcode must be in 0..4095".into());
    }

    if query_wire.len() >= 12
        && query_wire.len() <= 65535
        && let Ok(msg) = Message::from_slice(query_wire)
        && let Ok((q_sec, _, _, mut add_sec)) = msg.sections()
    {
        let mut questions = Vec::new();
        let mut q_ok = true;
        for q in q_sec {
            match q {
                Ok(parsed_q) => {
                    questions.push((
                        parsed_q.qname().to_name::<Vec<u8>>(),
                        parsed_q.qtype(),
                        parsed_q.qclass(),
                    ));
                }
                Err(_) => {
                    q_ok = false;
                    break;
                }
            }
        }

        let mut client_had_opt = false;
        if q_ok {
            for raw in add_sec.by_ref() {
                if let Ok(rr) = raw {
                    if rr.rtype() == Rtype::OPT {
                        client_had_opt = true;
                    }
                } else {
                    q_ok = false;
                    break;
                }
            }
        }

        if q_ok {
            let Ok(mut b) =
                MessageBuilder::from_target(StaticCompressor::new(Vec::with_capacity(128)));
            b.header_mut().set_id(msg.header().id());
            b.set_push_limit(65536);

            let mut qb = b.question();
            for (qn, qt, qc) in &questions {
                qb.push((qn, *qt, *qc)).map_err(|e| e.to_string())?;
            }

            let attach_ede =
                ede_code.is_some() && (!require_client_opt_for_ede || client_had_opt);
            let need_opt = rcode > 15 || attach_ede;

            let mut add_b = qb.additional();
            if need_opt {
                let mut opt_bytes = Vec::new();
                if attach_ede && let Some(code) = ede_code {
                    let text = ede_text.unwrap_or("");
                    let ede = ExtendedError::<Vec<u8>>::new_with_str(
                        ExtendedErrorCode::from_int(code),
                        text,
                    )
                    .map_err(|e| e.to_string())?;
                    append_edns_option(&mut opt_bytes, OptionCode::EXTENDED_ERROR, &ede);
                }
                let opt_ttl = u32::from(rcode >> 4) << 24;
                let opt_data =
                    UnknownRecordData::from_octets(Rtype::OPT, opt_bytes).map_err(|e| e.to_string())?;
                add_b
                    .push((
                        Name::root_slice(),
                        Class::from_int(udp_payload_size),
                        Ttl::from_secs(opt_ttl),
                        &opt_data,
                    ))
                    .map_err(|e| e.to_string())?;
            }

            let mut out = add_b.finish().into_target();
            let q_flags = u16::from_be_bytes([query_wire[2], query_wire[3]]);
            let flags = 0x8000 | 0x0080 | (q_flags & (0x7800 | 0x0100 | 0x0010)) | (rcode & 0x000f);
            out[2..4].copy_from_slice(&flags.to_be_bytes());
            return Ok(out);
        }
    }

    // Minimal 12-byte fallback header when query_wire is truncated or malformed.
    let mut fallback = vec![0u8; 12];
    if query_wire.len() >= 2 {
        fallback[0] = query_wire[0];
        fallback[1] = query_wire[1];
    }
    let rd_high = if query_wire.len() >= 3 {
        query_wire[2] & 0x01
    } else {
        0
    };
    let cd_low = if query_wire.len() >= 4 {
        query_wire[3] & 0x10
    } else {
        0
    };
    fallback[2] = 0x80 | rd_high;
    fallback[3] = 0x80 | cd_low | ((rcode as u8) & 0x0f);
    Ok(fallback)
}

/// Build an `A` (1) or `AAAA` (28) DNS response directly from `query_wire` and flat packed IP bytes
/// (`4 * N` bytes for IPv4, `16 * N` bytes for IPv6, or empty for `NODATA`/`NXDOMAIN`),
/// compressing Answer owner names via `StaticCompressor`.
pub fn build_ip_response_wire(
    query_wire: &[u8],
    rtype: u16,
    packed_ips: &[u8],
    ttl: u32,
    rcode: u16,
) -> Result<Vec<u8>, String> {
    if query_wire.len() < 12 || query_wire.len() > 65535 {
        return Err("DNS query wire length must be in 12..65535 bytes".into());
    }
    if rcode > 0x0fff {
        return Err("rcode must be in 0..4095".into());
    }
    if rtype == 1 && !packed_ips.len().is_multiple_of(4) {
        return Err("packed IPv4 bytes length must be a multiple of 4".into());
    }
    if rtype == 28 && !packed_ips.len().is_multiple_of(16) {
        return Err("packed IPv6 bytes length must be a multiple of 16".into());
    }
    if rtype != 1 && rtype != 28 && !packed_ips.is_empty() {
        return Err("build_ip_response_wire only accepts IP bytes for A (1) or AAAA (28)".into());
    }

    let msg = Message::from_slice(query_wire).map_err(|e| e.to_string())?;
    let mut questions = Vec::new();
    for q in msg.question() {
        let q = q.map_err(|e| e.to_string())?;
        questions.push((q.qname().to_name::<Vec<u8>>(), q.qtype(), q.qclass()));
    }
    let owner = questions
        .first()
        .map(|(n, _, _)| n.clone())
        .unwrap_or_else(|| Name::root_vec());

    let est_cap = (64 + packed_ips.len() * 2).min(65535);
    let Ok(mut b) = MessageBuilder::from_target(StaticCompressor::new(Vec::with_capacity(est_cap)));
    b.header_mut().set_id(msg.header().id());
    b.set_push_limit(65536);

    let mut qb = b.question();
    for (qn, qt, qc) in &questions {
        qb.push((qn, *qt, *qc)).map_err(|e| e.to_string())?;
    }

    let mut ab = qb.answer();
    let rr_ttl = Ttl::from_secs(ttl);
    if rtype == 1 {
        for chunk in packed_ips.as_chunks::<4>().0 {
            let rec = A::new(Ipv4Addr::from(*chunk));
            ab.push((&owner, Class::IN, rr_ttl, &rec))
                .map_err(|e| e.to_string())?;
        }
    } else if rtype == 28 {
        for chunk in packed_ips.as_chunks::<16>().0 {
            let rec = Aaaa::new(Ipv6Addr::from(*chunk));
            ab.push((&owner, Class::IN, rr_ttl, &rec))
                .map_err(|e| e.to_string())?;
        }
    }

    let mut add_b = ab.additional();
    if rcode > 15 {
        let opt_ttl = u32::from(rcode >> 4) << 24;
        let opt_data = UnknownRecordData::from_octets(Rtype::OPT, Vec::new())
            .map_err(|e| e.to_string())?;
        add_b
            .push((
                Name::root_slice(),
                Class::from_int(4096),
                Ttl::from_secs(opt_ttl),
                &opt_data,
            ))
            .map_err(|e| e.to_string())?;
    }

    let mut out = add_b.finish().into_target();
    let q_flags = u16::from_be_bytes([query_wire[2], query_wire[3]]);
    let flags = 0x8000 | 0x0080 | (q_flags & (0x7800 | 0x0100 | 0x0010)) | (rcode & 0x000f);
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    if out.len() > 65535 {
        return Err("DNS message exceeds 65535 bytes".into());
    }
    Ok(out)
}

/// Single-pass RFC 8467 EDNS(0) block padding directly on wire bytes without JSON roundtrips.
pub fn pad_message_wire(
    wire: &[u8],
    block_size: Option<u16>,
    udp_payload_size: Option<u16>,
) -> Result<Vec<u8>, String> {
    if wire.len() < 12 || wire.len() > 65535 {
        return Err("DNS message length must be in 12..65535 bytes".into());
    }
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    let is_response = (flags & 0x8000) != 0;
    let block = block_size.unwrap_or(if is_response { 468 } else { 128 });
    if block == 0 {
        return Err("blockSize must be in 1..65535".into());
    }
    let packet = crate::message::parse(wire, false)?;
    crate::message::encode(
        packet,
        crate::message::EncodeOptions {
            strip_message_authentication: false,
            invalidate_rrsets: Vec::new(),
            pad_block_size: Some(block),
            pad_udp_payload_size: udp_payload_size,
        },
    )
}
