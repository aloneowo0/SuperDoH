use crate::edns;
use crate::rdata::{self, Rdata};
use domain::base::iana::{Class, Rtype};
use domain::base::name::FlattenInto;
use domain::base::{
    Message, MessageBuilder, Name, ParsedName, StaticCompressor, Ttl, UnknownRecordData,
};
use domain::rdata::AllRecordData;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Question {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Rdata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Packet {
    pub id: u16,
    pub flags: u16,
    #[serde(default)]
    pub questions: Vec<Question>,
    #[serde(default)]
    pub answers: Vec<Record>,
    #[serde(default)]
    pub authority: Vec<Record>,
    #[serde(default)]
    pub additional: Vec<Record>,
}

#[derive(Default, Deserialize)]
pub struct EncodeOptions {
    #[serde(default)]
    pub strip_message_authentication: bool,
    #[serde(default)]
    pub invalidate_rrsets: Vec<Question>,
    #[serde(default)]
    pub pad_block_size: Option<u16>,
    #[serde(default)]
    pub pad_udp_payload_size: Option<u16>,
}

pub fn name(value: &str) -> Result<Name<Vec<u8>>, String> {
    value.parse().map_err(|e| format!("invalid DNS name: {e}"))
}

pub fn display_name(value: impl std::fmt::Display) -> String {
    let text = value.to_string();
    if text.is_empty() { ".".into() } else { text }
}

fn is_root_name(value: &str) -> Result<bool, String> {
    if value == "." {
        return Ok(true);
    }
    Ok(name(value)?.is_root())
}

pub fn parse(bytes: &[u8], include_display: bool) -> Result<Packet, String> {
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
        questions.push(Question {
            name: display_name(q.qname()),
            rtype: q.qtype().to_int(),
            class: q.qclass().to_int(),
        });
    }

    let mut sections: [Vec<Record>; 3] = [
        Vec::with_capacity(usize::from(counts.ancount()).min(max_rrs)),
        Vec::with_capacity(usize::from(counts.nscount()).min(max_rrs)),
        Vec::with_capacity(usize::from(counts.arcount()).min(max_rrs)),
    ];
    let mut end = 12;
    let mut opt_count = 0usize;

    for (section_idx, mut group) in [ans_sec, auth_sec, add_sec].into_iter().enumerate() {
        let records = &mut sections[section_idx];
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
            }
            let display = if include_display {
                Some(rr.data().to_string())
            } else {
                None
            };
            let owner_name = display_name(rr.owner());
            let class = rr.class().to_int();
            let ttl = rr.ttl().as_secs();
            let owned: rdata::OwnedData = rr
                .into_data()
                .try_flatten_into()
                .map_err(|_| "failed to flatten RDATA".to_string())?;
            records.push(Record {
                name: owner_name,
                rtype,
                class,
                ttl,
                data: display,
                rdata: rdata::decode(owned)?,
            });
        }
        end = group.pos();
    }

    if end != bytes.len() {
        return Err("trailing bytes after DNS message".into());
    }

    let [answers, authority, additional] = sections;
    Ok(Packet {
        id: msg.header().id(),
        flags: u16::from_be_bytes([bytes[2], bytes[3]]),
        questions,
        answers,
        authority,
        additional,
    })
}

struct InvalidatedKey {
    name: Name<Vec<u8>>,
    rtype: u16,
    class: u16,
}

/// Single-pass encode with DNSSEC invalidation, TSIG/SIG(0) checks, and optional RFC 8467 padding.
/// Does NOT re-parse the encoded output wire.
pub fn encode(packet: Packet, options: EncodeOptions) -> Result<Vec<u8>, String> {
    encode_parts(
        packet.id,
        packet.flags,
        &packet.questions,
        packet.answers,
        packet.authority,
        packet.additional,
        options,
    )
}

pub fn encode_parts(
    id: u16,
    raw_flags: u16,
    questions: &[Question],
    answers: Vec<Record>,
    authority: Vec<Record>,
    additional: Vec<Record>,
    options: EncodeOptions,
) -> Result<Vec<u8>, String> {
    if let Some(0) = options.pad_block_size {
        return Err("pad_block_size must be in 1..=65535".into());
    }

    let invalidated: Vec<InvalidatedKey> = options
        .invalidate_rrsets
        .iter()
        .map(|q| {
            Ok(InvalidatedKey {
                name: name(&q.name)?,
                rtype: q.rtype,
                class: q.class,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let flags = if invalidated.is_empty() {
        raw_flags
    } else {
        raw_flags & !0x0020
    };

    let total_rrs = answers.len() + authority.len() + additional.len();
    let est_cap = (64 + questions.len() * 24 + total_rrs * 48)
        .max(usize::from(options.pad_block_size.unwrap_or(0)))
        .min(65535);
    let Ok(mut b) =
        MessageBuilder::from_target(StaticCompressor::new(Vec::with_capacity(est_cap)));
    b.header_mut().set_id(id);
    // Note: domain::base::MessageBuilder::set_push_limit checks `new_pos >= limit` (exclusive).
    b.set_push_limit(65536);

    let mut b = b.question();
    for q in questions {
        if q.name == "." {
            b.push((
                Name::root_slice(),
                Rtype::from_int(q.rtype),
                Class::from_int(q.class),
            ))
            .map_err(|e| e.to_string())?;
        } else {
            let n = name(&q.name)?;
            b.push((&n, Rtype::from_int(q.rtype), Class::from_int(q.class)))
                .map_err(|e| e.to_string())?;
        }
    }

    struct OwnerCache(Option<(String, Name<Vec<u8>>)>);
    impl OwnerCache {
        fn resolve(&mut self, value: String) -> Result<&Name<Vec<u8>>, String> {
            if !matches!(&self.0, Some((cached, _)) if *cached == value) {
                let parsed = name(&value)?;
                return Ok(&self.0.insert((value, parsed)).1);
            }
            match &self.0 {
                Some((_, n)) => Ok(n),
                None => Err("owner cache empty".into()),
            }
        }
    }

    type PreparedRecord<'a> = (&'a Name<Vec<u8>>, Class, Ttl, UnknownRecordData<Vec<u8>>);

    fn prepare_record<'a>(
        rr: Record,
        strip_auth: bool,
        invalidated: &[InvalidatedKey],
        owner_cache: &'a mut OwnerCache,
    ) -> Result<Option<PreparedRecord<'a>>, String> {
        if rr.rtype == 250 {
            if !strip_auth {
                return Err("cannot re-encode TSIG/SIG(0) without explicit removal".into());
            }
            return Ok(None);
        }
        let bytes = rdata::encode_owned(rr.rtype, rr.rdata)?;
        if rr.rtype == 24 && bytes.starts_with(&[0, 0]) {
            if !strip_auth {
                return Err("cannot re-encode TSIG/SIG(0) without explicit removal".into());
            }
            return Ok(None);
        }
        let owner = owner_cache.resolve(rr.name)?;
        if rr.rtype == 46 && !invalidated.is_empty() && bytes.len() >= 2 {
            let covered = u16::from_be_bytes([bytes[0], bytes[1]]);
            if invalidated
                .iter()
                .any(|key| covered == key.rtype && rr.class == key.class && *owner == key.name)
            {
                return Ok(None);
            }
        }
        let data = UnknownRecordData::from_octets(Rtype::from_int(rr.rtype), bytes)
            .map_err(|e| e.to_string())?;
        Ok(Some((
            owner,
            Class::from_int(rr.class),
            Ttl::from_secs(rr.ttl),
            data,
        )))
    }

    let mut owner_cache = OwnerCache(None);

    let mut b = b.answer();
    for rr in answers {
        if rr.rtype == 41 {
            return Err("OPT only allowed in additional section".into());
        }
        if let Some((owner, class, ttl, data)) = prepare_record(
            rr,
            options.strip_message_authentication,
            &invalidated,
            &mut owner_cache,
        )? {
            b.push((owner, class, ttl, &data))
                .map_err(|e| e.to_string())?;
        }
    }

    let mut b = b.authority();
    for rr in authority {
        if rr.rtype == 41 {
            return Err("OPT only allowed in additional section".into());
        }
        if let Some((owner, class, ttl, data)) = prepare_record(
            rr,
            options.strip_message_authentication,
            &invalidated,
            &mut owner_cache,
        )? {
            b.push((owner, class, ttl, &data))
                .map_err(|e| e.to_string())?;
        }
    }

    let mut b = b.additional();
    let mut opt_count = 0usize;
    let mut pending_opt: Option<(u16, u32, Vec<u8>)> = None;

    for rr in additional {
        if rr.rtype == 41 {
            opt_count += 1;
            if opt_count > 1 {
                return Err("multiple OPT records".into());
            }
            if !is_root_name(&rr.name)? {
                return Err("OPT owner must be root".into());
            }
            if options.pad_block_size.is_some() {
                let opt_bytes = match rr.rdata {
                    Rdata::Opt(opt_data) => edns::encode_options_filtered(&opt_data.options, true)?,
                    Rdata::Raw(raw) => edns::strip_padding_raw(&raw)?,
                    other => rdata::encode_owned(41, other)?,
                };
                let udp_size = options.pad_udp_payload_size.unwrap_or(rr.class);
                pending_opt = Some((udp_size, rr.ttl, opt_bytes));
                continue;
            }
            let bytes = rdata::encode_owned(41, rr.rdata)?;
            let data = UnknownRecordData::from_octets(Rtype::OPT, bytes)
                .map_err(|e| e.to_string())?;
            b.push((
                Name::root_slice(),
                Class::from_int(rr.class),
                Ttl::from_secs(rr.ttl),
                &data,
            ))
            .map_err(|e| e.to_string())?;
            continue;
        }
        if let Some((owner, class, ttl, data)) = prepare_record(
            rr,
            options.strip_message_authentication,
            &invalidated,
            &mut owner_cache,
        )? {
            b.push((owner, class, ttl, &data))
                .map_err(|e| e.to_string())?;
        }
    }

    if let Some(block) = options.pad_block_size {
        let (udp_size, opt_ttl, mut opt_bytes) = pending_opt
            .unwrap_or_else(|| (options.pad_udp_payload_size.unwrap_or(1232), 0, Vec::new()));
        // OPT RR header (root owner 1B + type 2B + class 2B + ttl 4B + rdlen 2B = 11B)
        // plus 4B EDNS option 12 (Padding) header.
        let base_len = b.as_slice().len() + 11 + opt_bytes.len() + 4;
        let blk = usize::from(block);
        let rem = base_len % blk;
        let pad_len = if rem == 0 { 0 } else { blk - rem };
        if base_len + pad_len > 65535 {
            return Err("padded DNS message exceeds 65535 bytes".into());
        }
        opt_bytes.reserve(4 + pad_len);
        opt_bytes.extend_from_slice(&12u16.to_be_bytes());
        opt_bytes.extend_from_slice(&(pad_len as u16).to_be_bytes());
        opt_bytes.resize(opt_bytes.len() + pad_len, 0);
        let data = UnknownRecordData::from_octets(Rtype::OPT, opt_bytes)
            .map_err(|e| e.to_string())?;
        b.push((
            Name::root_slice(),
            Class::from_int(udp_size),
            Ttl::from_secs(opt_ttl),
            &data,
        ))
        .map_err(|e| e.to_string())?;
    }

    let mut out = b.finish().into_target();
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    if out.len() > 65535 {
        return Err("DNS message exceeds 65535 bytes".into());
    }
    Ok(out)
}

/// Fast direct query builder without intermediate Packet allocation or JSON.
pub fn query(name_value: &str, rtype: u16, id: u16, flags: u16, class: u16) -> Result<Vec<u8>, String> {
    let Ok(mut b) =
        MessageBuilder::from_target(StaticCompressor::new(Vec::with_capacity(20 + name_value.len())));
    b.header_mut().set_id(id);
    b.set_push_limit(65536);
    let mut b = b.question();
    if name_value == "." {
        b.push((
            Name::root_slice(),
            Rtype::from_int(rtype),
            Class::from_int(class),
        ))
        .map_err(|e| e.to_string())?;
    } else {
        let qname = name(name_value)?;
        b.push((&qname, Rtype::from_int(rtype), Class::from_int(class)))
            .map_err(|e| e.to_string())?;
    }
    let mut out = b.finish().into_target();
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    Ok(out)
}
