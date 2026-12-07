use crate::{ech, edns, message, rdata, svcb, validation};
use core::net::{Ipv4Addr, Ipv6Addr};
use domain::base::iana::Rtype;
use domain::base::rdata::ParseAnyRecordData;
use domain::base::{Message, ParsedName};
use domain::rdata::{A, Aaaa, AllRecordData, Cname};
use octseq::parse::Parser;
use std::collections::HashSet;
use wasm_bindgen::prelude::*;

fn js_err(msg: impl Into<String>) -> JsError {
    JsError::new(&msg.into())
}

fn canonical_name(name: &str) -> String {
    if name.is_empty() || name == "." {
        return ".".to_owned();
    }
    let bytes = name.as_bytes();
    let mut end = bytes.len();
    if bytes[end - 1] == b'.' {
        let mut backslashes = 0usize;
        let mut i = end - 1;
        while i > 0 && bytes[i - 1] == b'\\' {
            backslashes += 1;
            i -= 1;
        }
        if backslashes.is_multiple_of(2) {
            end -= 1;
            if end == 0 {
                return ".".to_owned();
            }
        }
    }
    name[..end].to_ascii_lowercase()
}

fn canonical_name_eq(a: &str, b: &str) -> bool {
    canonical_name(a) == canonical_name(b)
}

fn section_mut(packet: &mut message::Packet, section: u8) -> Result<&mut Vec<message::Record>, String> {
    match section {
        0 => Ok(&mut packet.answers),
        1 => Ok(&mut packet.authority),
        2 => Ok(&mut packet.additional),
        _ => Err("section must be 0 (answers), 1 (authority), or 2 (additional)".into()),
    }
}

#[derive(Clone)]
#[wasm_bindgen]
pub struct WasmPacket {
    packet: message::Packet,
    invalidated: Vec<message::Question>,
    invalidated_keys: HashSet<(String, u16, u16)>,
    question_changed: bool,
    pad_block_size: Option<u16>,
    pad_udp_payload_size: Option<u16>,
}

impl WasmPacket {
    fn track_rrset_inner(&mut self, name: &str, rtype: u16, class: u16) {
        if rtype == 41 {
            return;
        }
        let key = (canonical_name(name), rtype, class);
        if self.invalidated_keys.insert(key) {
            self.invalidated.push(message::Question {
                name: name.to_owned(),
                rtype,
                class,
            });
        }
    }

    fn rcode_inner(&self) -> u16 {
        let ext = self
            .packet
            .additional
            .iter()
            .find(|r| r.rtype == 41)
            .map_or(0, |r| (r.ttl >> 24) as u16);
        (self.packet.flags & 15) | (ext << 4)
    }

    fn find_opt_index(&self) -> Result<Option<usize>, String> {
        let mut found = None;
        for (i, rr) in self.packet.additional.iter().enumerate() {
            if rr.rtype == 41 {
                if found.is_some() {
                    return Err("multiple OPT records".into());
                }
                found = Some(i);
            }
        }
        Ok(found)
    }

    fn ensure_opt_options_mut(&mut self, idx: usize) -> Result<&mut Vec<edns::EdnsOption>, String> {
        let rr = &mut self.packet.additional[idx];
        if let rdata::Rdata::Raw(raw) = &rr.rdata {
            let opt = domain::base::opt::Opt::from_slice(raw.as_slice()).map_err(|e| e.to_string())?;
            let decoded = edns::decode_options(&opt.for_slice_ref())?;
            rr.rdata = rdata::Rdata::Opt(edns::OptData { options: decoded });
        }
        match &mut rr.rdata {
            rdata::Rdata::Opt(opt) => Ok(&mut opt.options),
            _ => Err("expected Opt RDATA on OPT record".into()),
        }
    }

    fn set_edns_option_inner(&mut self, code: u16, data: Vec<u8>) -> Result<(), String> {
        let idx = self
            .find_opt_index()?
            .ok_or_else(|| "create OPT explicitly with edns.set first".to_string())?;
        let opts = self.ensure_opt_options_mut(idx)?;
        opts.retain(|o| o.code != code);
        opts.push(edns::EdnsOption { code, data });
        Ok(())
    }

    fn encode_candidate(
        &self,
        id_override: Option<u16>,
        strip_auth: bool,
        pad_block_override: Option<u16>,
        pad_udp_override: Option<u16>,
        extra_flags: u16,
        drop_non_opt_additional: bool,
        drop_authority: bool,
        answer_limit: Option<usize>,
        drop_opt: bool,
    ) -> Result<Vec<u8>, String> {
        let mut flags = self.packet.flags | extra_flags;
        if self.question_changed {
            flags &= !0x0020;
        }
        let filter_sig = |r: &message::Record| !(self.question_changed && r.rtype == 46);
        let ans_slice = match answer_limit {
            Some(lim) => &self.packet.answers[..lim.min(self.packet.answers.len())],
            None => &self.packet.answers[..],
        };
        let answers: Vec<message::Record> = ans_slice.iter().filter(|r| filter_sig(r)).cloned().collect();
        let authority: Vec<message::Record> = if drop_authority {
            Vec::new()
        } else {
            self.packet
                .authority
                .iter()
                .filter(|r| filter_sig(r))
                .cloned()
                .collect()
        };
        let additional: Vec<message::Record> = self
            .packet
            .additional
            .iter()
            .filter(|r| {
                if !filter_sig(r) {
                    return false;
                }
                if r.rtype == 41 {
                    return !drop_opt;
                }
                !drop_non_opt_additional
            })
            .cloned()
            .collect();

        let pad_block = if drop_opt {
            None
        } else {
            pad_block_override.or(self.pad_block_size)
        };
        let pad_udp = pad_udp_override.or(self.pad_udp_payload_size);

        message::encode_parts(
            id_override.unwrap_or(self.packet.id),
            flags,
            &self.packet.questions,
            answers,
            authority,
            additional,
            message::EncodeOptions {
                strip_message_authentication: strip_auth,
                invalidate_rrsets: self.invalidated.clone(),
                pad_block_size: pad_block,
                pad_udp_payload_size: pad_udp,
            },
        )
    }

    fn to_wire_inner(
        &self,
        id_override: Option<u16>,
        strip_auth: bool,
        max_bytes: Option<usize>,
        truncate: bool,
        pad_block_override: Option<u16>,
        pad_udp_override: Option<u16>,
    ) -> Result<Option<Vec<u8>>, String> {
        let full = self.encode_candidate(
            id_override,
            strip_auth,
            pad_block_override,
            pad_udp_override,
            0,
            false,
            false,
            None,
            false,
        )?;
        let Some(limit) = max_bytes else {
            return Ok(Some(full));
        };
        if full.len() <= limit {
            return Ok(Some(full));
        }
        if !truncate {
            return Ok(None);
        }

        // Truncate progressively with TC=1 (0x0200): non-OPT additional -> authority -> answers -> OPT.
        let tc = 0x0200u16;
        if let Ok(w) = self.encode_candidate(
            id_override,
            strip_auth,
            pad_block_override,
            pad_udp_override,
            tc,
            true,
            false,
            None,
            false,
        ) && w.len() <= limit
        {
            return Ok(Some(w));
        }
        if let Ok(w) = self.encode_candidate(
            id_override,
            strip_auth,
            pad_block_override,
            pad_udp_override,
            tc,
            true,
            true,
            None,
            false,
        ) && w.len() <= limit
        {
            return Ok(Some(w));
        }

        let mut lo = 0usize;
        let mut hi = self.packet.answers.len();
        let mut best: Option<Vec<u8>> = None;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            match self.encode_candidate(
                id_override,
                strip_auth,
                pad_block_override,
                pad_udp_override,
                tc,
                true,
                true,
                Some(mid),
                false,
            ) {
                Ok(w) if w.len() <= limit => {
                    best = Some(w);
                    lo = mid + 1;
                }
                _ => {
                    if mid == 0 {
                        break;
                    }
                    hi = mid - 1;
                }
            }
        }
        if best.is_some() {
            return Ok(best);
        }
        if let Ok(w) =
            self.encode_candidate(id_override, strip_auth, None, None, tc, true, true, Some(0), true)
            && w.len() <= limit
        {
            return Ok(Some(w));
        }
        Ok(None)
    }
}

#[wasm_bindgen]
impl WasmPacket {
    #[wasm_bindgen(js_name = fromWire)]
    pub fn from_wire(bytes: &[u8]) -> Result<WasmPacket, JsError> {
        let packet = message::parse(bytes, false).map_err(js_err)?;
        Ok(WasmPacket {
            packet,
            invalidated: Vec::new(),
            invalidated_keys: HashSet::new(),
            question_changed: false,
            pad_block_size: None,
            pad_udp_payload_size: None,
        })
    }

    #[wasm_bindgen(js_name = clonePacket)]
    pub fn clone_packet(&self) -> WasmPacket {
        self.clone()
    }

    pub fn id(&self) -> u16 {
        self.packet.id
    }

    #[wasm_bindgen(js_name = setId)]
    pub fn set_id(&mut self, id: u16) {
        self.packet.id = id;
    }

    pub fn flags(&self) -> u16 {
        self.packet.flags
    }

    #[wasm_bindgen(js_name = setFlags)]
    pub fn set_flags(&mut self, flags: u16) {
        self.packet.flags = flags;
    }

    pub fn rcode(&self) -> u16 {
        self.rcode_inner()
    }

    #[wasm_bindgen(js_name = setRcode)]
    pub fn set_rcode(&mut self, rcode: u16, udp_payload_size: Option<u16>) -> Result<(), JsError> {
        if rcode > 4095 {
            return Err(js_err("rcode must be an integer in 0..4095"));
        }
        let prev = self.rcode_inner();
        let has_opt = self.find_opt_index().map_err(js_err)?.is_some();
        if rcode > 15 || has_opt {
            self.set_edns(
                udp_payload_size,
                Some((rcode >> 4) as u8),
                None,
                None,
                None,
                false,
                &[],
            )?;
        }
        self.packet.flags = (self.packet.flags & !15) | (rcode & 15);
        if self.rcode_inner() != prev {
            self.packet.flags &= !0x0020;
        }
        Ok(())
    }

    #[wasm_bindgen(js_name = alignToQuery)]
    pub fn align_to_query(&mut self, query_wire: &[u8]) -> Result<(), JsError> {
        if query_wire.len() > 65535 {
            return Err(js_err("DNS message exceeds 65535 bytes"));
        }
        let msg = Message::from_slice(query_wire).map_err(|e| js_err(e.to_string()))?;
        let mut q_questions = Vec::new();
        for q in msg.question() {
            let q = q.map_err(|e| js_err(e.to_string()))?;
            q_questions.push(message::Question {
                name: message::display_name(q.qname()),
                rtype: q.qtype().to_int(),
                class: q.qclass().to_int(),
            });
        }
        let differs = q_questions.len() != self.packet.questions.len()
            || q_questions.iter().zip(&self.packet.questions).any(|(a, b)| {
                a.rtype != b.rtype || a.class != b.class || !canonical_name_eq(&a.name, &b.name)
            });
        if differs {
            self.question_changed = true;
            self.packet.flags &= !0x0020;
        }
        self.packet.id = msg.header().id();
        self.packet.questions = q_questions;
        Ok(())
    }

    #[wasm_bindgen(js_name = rewriteQuery)]
    pub fn rewrite_query(
        &mut self,
        name: Option<String>,
        rtype: Option<u16>,
        class: Option<u16>,
        index: usize,
    ) -> Result<(), JsError> {
        let q = self
            .packet
            .questions
            .get_mut(index)
            .ok_or_else(|| js_err(format!("question index {index} out of range")))?;
        let mut changed = false;
        if let Some(n) = name {
            if n.is_empty() {
                return Err(js_err("question name must be non-empty"));
            }
            let _ = message::name(&n).map_err(js_err)?;
            if !canonical_name_eq(&q.name, &n) {
                changed = true;
            }
            q.name = n;
        }
        if let Some(t) = rtype
            && q.rtype != t
        {
            changed = true;
            q.rtype = t;
        }
        if let Some(c) = class
            && q.class != c
        {
            changed = true;
            q.class = c;
        }
        if changed {
            self.question_changed = true;
            self.packet.flags &= !0x0020;
        }
        Ok(())
    }

    #[wasm_bindgen(js_name = questionChanged)]
    pub fn question_changed(&self) -> bool {
        self.question_changed
    }

    #[wasm_bindgen(js_name = invalidateRrset)]
    pub fn invalidate_rrset(&mut self, name: &str, rtype: u16, class: u16) -> Result<(), JsError> {
        let _ = message::name(name).map_err(js_err)?;
        self.track_rrset_inner(name, rtype, class);
        Ok(())
    }

    #[wasm_bindgen(js_name = addA)]
    pub fn add_a(&mut self, name: &str, addr: &str, ttl: u32, section: u8) -> Result<(), JsError> {
        let _ = message::name(name).map_err(js_err)?;
        let ip: Ipv4Addr = addr.parse().map_err(|_| js_err("invalid IPv4 address"))?;
        let sec = section_mut(&mut self.packet, section).map_err(js_err)?;
        sec.push(message::Record {
            name: name.to_owned(),
            rtype: 1,
            class: 1,
            ttl,
            rdata: rdata::Rdata::Zone(rdata::ZoneData::A(A::new(ip))),
            data: None,
        });
        self.track_rrset_inner(name, 1, 1);
        Ok(())
    }

    #[wasm_bindgen(js_name = addAaaa)]
    pub fn add_aaaa(&mut self, name: &str, addr: &str, ttl: u32, section: u8) -> Result<(), JsError> {
        let _ = message::name(name).map_err(js_err)?;
        let ip: Ipv6Addr = addr.parse().map_err(|_| js_err("invalid IPv6 address"))?;
        let sec = section_mut(&mut self.packet, section).map_err(js_err)?;
        sec.push(message::Record {
            name: name.to_owned(),
            rtype: 28,
            class: 1,
            ttl,
            rdata: rdata::Rdata::Zone(rdata::ZoneData::Aaaa(Aaaa::new(ip))),
            data: None,
        });
        self.track_rrset_inner(name, 28, 1);
        Ok(())
    }

    #[wasm_bindgen(js_name = addCname)]
    pub fn add_cname(
        &mut self,
        name: &str,
        target: &str,
        ttl: u32,
        section: u8,
    ) -> Result<(), JsError> {
        let _ = message::name(name).map_err(js_err)?;
        let cname_target = message::name(target).map_err(js_err)?;
        let sec = section_mut(&mut self.packet, section).map_err(js_err)?;
        sec.push(message::Record {
            name: name.to_owned(),
            rtype: 5,
            class: 1,
            ttl,
            rdata: rdata::Rdata::Zone(rdata::ZoneData::Cname(Cname::new(cname_target))),
            data: None,
        });
        self.track_rrset_inner(name, 5, 1);
        Ok(())
    }

    #[wasm_bindgen(js_name = addTxt)]
    pub fn add_txt(
        &mut self,
        name: &str,
        texts_packed: &[u8],
        ttl: u32,
        section: u8,
    ) -> Result<(), JsError> {
        let _ = message::name(name).map_err(js_err)?;
        let mut parser = Parser::from_ref(texts_packed);
        let mut wire_txt = Vec::with_capacity(texts_packed.len());
        while parser.remaining() > 0 {
            let len = usize::from(
                parser
                    .parse_u16_be()
                    .map_err(|e| js_err(e.to_string()))?,
            );
            let slice = parser
                .parse_octets(len)
                .map_err(|e| js_err(e.to_string()))?;
            if len > 255 {
                return Err(js_err("TXT character-string exceeds 255 bytes"));
            }
            wire_txt.push(len as u8);
            wire_txt.extend_from_slice(slice);
        }
        let decoded = rdata::decode_bytes(16, &wire_txt).map_err(js_err)?;
        let sec = section_mut(&mut self.packet, section).map_err(js_err)?;
        sec.push(message::Record {
            name: name.to_owned(),
            rtype: 16,
            class: 1,
            ttl,
            rdata: decoded,
            data: None,
        });
        self.track_rrset_inner(name, 16, 1);
        Ok(())
    }

    #[wasm_bindgen(js_name = removeRecords)]
    pub fn remove_records(
        &mut self,
        rtype_opt: Option<u16>,
        name_opt: Option<String>,
        class_opt: Option<u16>,
        section_mask: u8,
        priority_zero_https_only: bool,
    ) -> Result<u32, JsError> {
        let target_name = name_opt.as_deref().map(canonical_name);
        let mut removed = 0u32;
        let mut to_track: Vec<(String, u16, u16)> = Vec::new();
        for (bit, sec) in [
            (1u8, &mut self.packet.answers),
            (2u8, &mut self.packet.authority),
            (4u8, &mut self.packet.additional),
        ] {
            if (section_mask & bit) == 0 {
                continue;
            }
            let mut kept = Vec::with_capacity(sec.len());
            for rr in sec.drain(..) {
                let mut matched = true;
                if let Some(ref tn) = target_name
                    && canonical_name(&rr.name) != *tn
                {
                    matched = false;
                }
                if matched && rtype_opt.is_some_and(|t| t != rr.rtype) {
                    matched = false;
                }
                if matched && class_opt.is_some_and(|c| c != rr.class) {
                    matched = false;
                }
                if matched && priority_zero_https_only {
                    matched = matches!(&rr.rdata, rdata::Rdata::Https(h) if h.priority == 0);
                }
                if matched {
                    to_track.push((rr.name, rr.rtype, rr.class));
                    removed += 1;
                } else {
                    kept.push(rr);
                }
            }
            *sec = kept;
        }
        for (n, rt, cl) in to_track {
            self.track_rrset_inner(&n, rt, cl);
        }
        Ok(removed)
    }

    #[wasm_bindgen(js_name = setTtl)]
    pub fn set_ttl(
        &mut self,
        ttl: u32,
        rtype_opt: Option<u16>,
        name_opt: Option<String>,
        class_opt: Option<u16>,
        section_mask: u8,
    ) -> Result<u32, JsError> {
        let target_name = name_opt.as_deref().map(canonical_name);
        let mut changed = 0u32;
        let mut to_track: Vec<(String, u16, u16)> = Vec::new();
        for (bit, sec) in [
            (1u8, &mut self.packet.answers),
            (2u8, &mut self.packet.authority),
            (4u8, &mut self.packet.additional),
        ] {
            if (section_mask & bit) == 0 {
                continue;
            }
            for rr in sec.iter_mut() {
                if rtype_opt.is_none() && (rr.rtype == 41 || rr.rtype == 46) {
                    continue;
                }
                if let Some(ref tn) = target_name
                    && canonical_name(&rr.name) != *tn
                {
                    continue;
                }
                if rtype_opt.is_some_and(|t| t != rr.rtype) {
                    continue;
                }
                if class_opt.is_some_and(|c| c != rr.class) {
                    continue;
                }
                if rr.ttl != ttl {
                    rr.ttl = ttl;
                    to_track.push((rr.name.clone(), rr.rtype, rr.class));
                    changed += 1;
                }
            }
        }
        for (n, rt, cl) in to_track {
            self.track_rrset_inner(&n, rt, cl);
        }
        Ok(changed)
    }

    #[wasm_bindgen(js_name = clampTtl)]
    pub fn clamp_ttl(
        &mut self,
        min_ttl: u32,
        max_ttl: u32,
        rtype_opt: Option<u16>,
    ) -> Result<u32, JsError> {
        if min_ttl > max_ttl {
            return Err(js_err("minTtl must be <= maxTtl"));
        }
        let mut changed = 0u32;
        let mut to_track: Vec<(String, u16, u16)> = Vec::new();
        for sec in [
            &mut self.packet.answers,
            &mut self.packet.authority,
            &mut self.packet.additional,
        ] {
            for rr in sec.iter_mut() {
                if rtype_opt.is_none() && (rr.rtype == 41 || rr.rtype == 46) {
                    continue;
                }
                if rtype_opt.is_some_and(|t| t != rr.rtype) {
                    continue;
                }
                let clamped = rr.ttl.clamp(min_ttl, max_ttl);
                if clamped != rr.ttl {
                    rr.ttl = clamped;
                    to_track.push((rr.name.clone(), rr.rtype, rr.class));
                    changed += 1;
                }
            }
        }
        for (n, rt, cl) in to_track {
            self.track_rrset_inner(&n, rt, cl);
        }
        Ok(changed)
    }

    #[wasm_bindgen(js_name = renameRecords)]
    pub fn rename_records(
        &mut self,
        new_name: &str,
        rtype_opt: Option<u16>,
        old_name_opt: Option<String>,
        class_opt: Option<u16>,
        section_mask: u8,
    ) -> Result<u32, JsError> {
        if new_name.is_empty() {
            return Err(js_err("newName must be a non-empty string"));
        }
        let _ = message::name(new_name).map_err(js_err)?;
        let target_old = old_name_opt.as_deref().map(canonical_name);
        let mut changed = 0u32;
        let mut to_track: Vec<(String, u16, u16)> = Vec::new();
        for (bit, sec) in [
            (1u8, &mut self.packet.answers),
            (2u8, &mut self.packet.authority),
            (4u8, &mut self.packet.additional),
        ] {
            if (section_mask & bit) == 0 {
                continue;
            }
            for rr in sec.iter_mut() {
                if rtype_opt.is_none() && (rr.rtype == 41 || rr.rtype == 46) {
                    continue;
                }
                if let Some(ref old_n) = target_old
                    && canonical_name(&rr.name) != *old_n
                {
                    continue;
                }
                if rtype_opt.is_some_and(|t| t != rr.rtype) {
                    continue;
                }
                if class_opt.is_some_and(|c| c != rr.class) {
                    continue;
                }
                if rr.name != new_name {
                    to_track.push((rr.name.clone(), rr.rtype, rr.class));
                    rr.name = new_name.to_owned();
                    to_track.push((new_name.to_owned(), rr.rtype, rr.class));
                    changed += 1;
                }
            }
        }
        for (n, rt, cl) in to_track {
            self.track_rrset_inner(&n, rt, cl);
        }
        Ok(changed)
    }

    #[wasm_bindgen(js_name = removeEdns)]
    pub fn remove_edns(&mut self) {
        let prev = self.rcode_inner();
        self.packet.additional.retain(|r| r.rtype != 41);
        self.pad_block_size = None;
        self.pad_udp_payload_size = None;
        if self.rcode_inner() != prev {
            self.packet.flags &= !0x0020;
        }
    }

    #[wasm_bindgen(js_name = setEdns)]
    #[allow(clippy::too_many_arguments)]
    pub fn set_edns(
        &mut self,
        udp_payload_size: Option<u16>,
        extended_rcode: Option<u8>,
        version: Option<u8>,
        flags: Option<u16>,
        dnssec_ok: Option<bool>,
        replace_options: bool,
        packed_options: &[u8],
    ) -> Result<(), JsError> {
        let prev_rcode = self.rcode_inner();
        let existing_idx = self.find_opt_index().map_err(js_err)?;
        if existing_idx.is_none() && udp_payload_size.is_none() {
            return Err(js_err("udpPayloadSize is required when creating OPT"));
        }

        let (cur_payload, cur_ext, cur_ver, cur_flags) = if let Some(idx) = existing_idx {
            let rr = &self.packet.additional[idx];
            (
                rr.class,
                (rr.ttl >> 24) as u8,
                ((rr.ttl >> 16) & 0xff) as u8,
                (rr.ttl & 0xffff) as u16,
            )
        } else {
            (0, 0, 0, 0)
        };

        let payload = udp_payload_size.unwrap_or(cur_payload);
        let ext = extended_rcode.unwrap_or(cur_ext);
        let ver = version.unwrap_or(cur_ver);
        let mut edns_flags = flags.unwrap_or(cur_flags);
        match dnssec_ok {
            Some(true) => edns_flags |= 0x8000,
            Some(false) => edns_flags &= !0x8000,
            None => {}
        }
        let ttl = (u32::from(ext) << 24) | (u32::from(ver) << 16) | u32::from(edns_flags);

        let new_options = if replace_options {
            let mut p = Parser::from_ref(packed_options);
            let mut opts = Vec::new();
            while p.remaining() > 0 {
                let code = p.parse_u16_be().map_err(|e| js_err(e.to_string()))?;
                let len = usize::from(p.parse_u16_be().map_err(|e| js_err(e.to_string()))?);
                let data = p.parse_octets(len).map_err(|e| js_err(e.to_string()))?;
                opts.push(edns::EdnsOption {
                    code,
                    data: data.to_vec(),
                });
            }
            Some(opts)
        } else {
            None
        };

        if let Some(idx) = existing_idx {
            if let Some(opts) = new_options {
                self.packet.additional[idx].rdata = rdata::Rdata::Opt(edns::OptData { options: opts });
            } else {
                let _ = self.ensure_opt_options_mut(idx).map_err(js_err)?;
            }
            self.packet.additional[idx].name = ".".to_owned();
            self.packet.additional[idx].class = payload;
            self.packet.additional[idx].ttl = ttl;
        } else {
            self.packet.additional.push(message::Record {
                name: ".".to_owned(),
                rtype: 41,
                class: payload,
                ttl,
                rdata: rdata::Rdata::Opt(edns::OptData {
                    options: new_options.unwrap_or_default(),
                }),
                data: None,
            });
        }

        if self.rcode_inner() != prev_rcode {
            self.packet.flags &= !0x0020;
        }
        Ok(())
    }

    #[wasm_bindgen(js_name = setEdnsOption)]
    pub fn set_edns_option(&mut self, code: u16, data: &[u8]) -> Result<(), JsError> {
        self.set_edns_option_inner(code, data.to_vec())
            .map_err(js_err)
    }

    #[wasm_bindgen(js_name = removeEdnsOption)]
    pub fn remove_edns_option(&mut self, code: u16) -> Result<(), JsError> {
        if let Some(idx) = self.find_opt_index().map_err(js_err)? {
            let opts = self.ensure_opt_options_mut(idx).map_err(js_err)?;
            opts.retain(|o| o.code != code);
        }
        Ok(())
    }

    #[wasm_bindgen(js_name = setEcs)]
    pub fn set_ecs(
        &mut self,
        address: &str,
        source_prefix: u8,
        scope_prefix: u8,
    ) -> Result<(), JsError> {
        let bytes = edns::encode_ecs(edns::Ecs {
            address: address.to_owned(),
            source_prefix,
            scope_prefix,
        })
        .map_err(js_err)?;
        self.set_edns_option_inner(8, bytes).map_err(js_err)
    }

    #[wasm_bindgen(js_name = setEde)]
    pub fn set_ede(&mut self, code: u16, text: Option<String>) -> Result<(), JsError> {
        let bytes = edns::encode_ede(edns::Ede {
            code,
            text: text.unwrap_or_default(),
        })
        .map_err(js_err)?;
        self.set_edns_option_inner(15, bytes).map_err(js_err)
    }

    #[wasm_bindgen(js_name = setCookie)]
    pub fn set_cookie(&mut self, client: &[u8], server: Option<Vec<u8>>) -> Result<(), JsError> {
        let bytes = edns::encode_cookie(edns::EdnsCookie {
            client: client.to_vec(),
            server,
        })
        .map_err(js_err)?;
        self.set_edns_option_inner(10, bytes).map_err(js_err)
    }

    #[wasm_bindgen(js_name = setKeepalive)]
    pub fn set_keepalive(&mut self, timeout: Option<u16>) -> Result<(), JsError> {
        let bytes = edns::encode_keepalive(edns::Keepalive { timeout }).map_err(js_err)?;
        self.set_edns_option_inner(11, bytes).map_err(js_err)
    }

    #[wasm_bindgen(js_name = setPadding)]
    pub fn set_padding(&mut self, length: u16) -> Result<(), JsError> {
        let bytes = edns::encode_padding(length).map_err(js_err)?;
        self.set_edns_option_inner(12, bytes).map_err(js_err)?;
        self.pad_block_size = None;
        self.pad_udp_payload_size = None;
        Ok(())
    }

    #[wasm_bindgen(js_name = setPadBlock)]
    pub fn set_pad_block(
        &mut self,
        block_size: Option<u16>,
        udp_payload_size: Option<u16>,
    ) -> Result<(), JsError> {
        let is_resp = (self.packet.flags & 0x8000) != 0;
        let target_block = block_size.unwrap_or(if is_resp { 468 } else { 128 });
        if target_block == 0 {
            return Err(js_err("blockSize must be an integer in 1..65535"));
        }
        self.pad_block_size = Some(target_block);
        self.pad_udp_payload_size = udp_payload_size;
        Ok(())
    }

    #[wasm_bindgen(js_name = applyEch)]
    #[allow(clippy::too_many_arguments)]
    pub fn apply_ech(
        &mut self,
        ech_bytes: &[u8],
        name_opt: Option<String>,
        alpn_packed: &[u8],
        has_alpn: bool,
        override_alpn: bool,
        strip_hints: bool,
        strip_cname: bool,
        synthesize_ttl: Option<u32>,
    ) -> Result<u32, JsError> {
        ech::parse_ech_config_list_bytes(ech_bytes).map_err(js_err)?;
        if has_alpn && !alpn_packed.is_empty() {
            svcb::validate_param_wire(1, alpn_packed).map_err(js_err)?;
        }
        let target_name = name_opt.as_deref().map(canonical_name);
        let mut changed = 0u32;
        let mut to_track: Vec<(String, u16, u16)> = Vec::new();

        if strip_cname {
            let mut kept = Vec::with_capacity(self.packet.answers.len());
            for rr in self.packet.answers.drain(..) {
                if rr.rtype == 5 {
                    to_track.push((rr.name, rr.rtype, rr.class));
                    changed += 1;
                } else {
                    kept.push(rr);
                }
            }
            self.packet.answers = kept;
        }

        let mut matched_service_mode = false;
        for rr in &mut self.packet.answers {
            if rr.rtype != 65 {
                continue;
            }
            if let Some(ref tn) = target_name
                && canonical_name(&rr.name) != *tn
            {
                continue;
            }
            let rdata::Rdata::Https(ref mut svc) = rr.rdata else {
                continue;
            };
            if svc.priority == 0 {
                continue;
            }
            matched_service_mode = true;
            let mut modified = false;
            if strip_hints {
                modified |= svcb::remove_param(&mut svc.params, 4);
                modified |= svcb::remove_param(&mut svc.params, 6);
            }
            if override_alpn {
                modified |= svcb::remove_param(&mut svc.params, 2);
                if has_alpn && !alpn_packed.is_empty() {
                    modified |= svcb::set_param(&mut svc.params, 1, alpn_packed.to_vec());
                } else {
                    modified |= svcb::remove_param(&mut svc.params, 1);
                }
            } else if has_alpn
                && !alpn_packed.is_empty()
                && !svc.params.iter().any(|p| p.key == 1)
            {
                modified |= svcb::set_param(&mut svc.params, 1, alpn_packed.to_vec());
            }
            modified |= svcb::set_param(&mut svc.params, 5, ech_bytes.to_vec());
            if modified {
                to_track.push((rr.name.clone(), rr.rtype, rr.class));
                changed += 1;
            }
        }

        if !matched_service_mode && let Some(ttl) = synthesize_ttl {
            let owner = name_opt.unwrap_or_else(|| {
                self.packet
                    .questions
                    .first()
                    .map_or_else(|| ".".to_owned(), |q| q.name.clone())
            });
            let _ = message::name(&owner).map_err(js_err)?;
            let mut params = Vec::new();
            if has_alpn && !alpn_packed.is_empty() {
                svcb::set_param(&mut params, 1, alpn_packed.to_vec());
            }
            svcb::set_param(&mut params, 5, ech_bytes.to_vec());
            self.packet.answers.push(message::Record {
                name: owner.clone(),
                rtype: 65,
                class: 1,
                ttl,
                rdata: rdata::Rdata::Https(svcb::ServiceBinding {
                    priority: 1,
                    target: ".".to_owned(),
                    params,
                }),
                data: None,
            });
            to_track.push((owner, 65, 1));
            changed += 1;
        }

        for (n, rt, cl) in to_track {
            self.track_rrset_inner(&n, rt, cl);
        }
        Ok(changed)
    }

    #[wasm_bindgen(js_name = flattenHttps)]
    pub fn flatten_https(&mut self, qname: Option<String>) -> Result<u32, JsError> {
        let target_owner = match qname {
            Some(n) => {
                if n.is_empty() {
                    return Err(js_err("qname must be non-empty"));
                }
                let _ = message::name(&n).map_err(js_err)?;
                n
            }
            None => self
                .packet
                .questions
                .first()
                .map_or_else(|| ".".to_owned(), |q| q.name.clone()),
        };

        let mut changed = 0u32;
        let mut to_track: Vec<(String, u16, u16)> = Vec::new();
        let mut kept = Vec::with_capacity(self.packet.answers.len());
        for mut rr in self.packet.answers.drain(..) {
            if rr.rtype == 5 {
                to_track.push((rr.name, rr.rtype, rr.class));
                changed += 1;
                continue;
            }
            if rr.rtype == 65 {
                if let rdata::Rdata::Https(ref mut svc) = rr.rdata {
                    if svc.priority == 0 {
                        to_track.push((rr.name, rr.rtype, rr.class));
                        changed += 1;
                        continue;
                    }
                    let owner_differs = !canonical_name_eq(&rr.name, &target_owner);
                    let target_differs = svc.target != ".";
                    if owner_differs || target_differs {
                        to_track.push((rr.name.clone(), rr.rtype, rr.class));
                        rr.name = target_owner.clone();
                        svc.target = ".".to_owned();
                        to_track.push((target_owner.clone(), rr.rtype, rr.class));
                        changed += 1;
                    }
                }
            }
            kept.push(rr);
        }
        self.packet.answers = kept;
        for (n, rt, cl) in to_track {
            self.track_rrset_inner(&n, rt, cl);
        }
        Ok(changed)
    }

    #[wasm_bindgen(js_name = setHttpsHints)]
    pub fn set_https_hints(
        &mut self,
        v4_packed: &[u8],
        update_v4: bool,
        v6_packed: &[u8],
        update_v6: bool,
    ) -> Result<u32, JsError> {
        if update_v4 && !v4_packed.is_empty() {
            svcb::validate_param_wire(4, v4_packed).map_err(js_err)?;
        }
        if update_v6 && !v6_packed.is_empty() {
            svcb::validate_param_wire(6, v6_packed).map_err(js_err)?;
        }
        let mut changed = 0u32;
        let mut to_track: Vec<(String, u16, u16)> = Vec::new();
        for sec in [
            &mut self.packet.answers,
            &mut self.packet.authority,
            &mut self.packet.additional,
        ] {
            for rr in sec.iter_mut() {
                if rr.rtype != 65 {
                    continue;
                }
                let rdata::Rdata::Https(ref mut svc) = rr.rdata else {
                    continue;
                };
                if svc.priority == 0 {
                    continue;
                }
                let mut modified = false;
                if update_v4 {
                    if v4_packed.is_empty() {
                        modified |= svcb::remove_param(&mut svc.params, 4);
                    } else {
                        modified |= svcb::set_param(&mut svc.params, 4, v4_packed.to_vec());
                    }
                }
                if update_v6 {
                    if v6_packed.is_empty() {
                        modified |= svcb::remove_param(&mut svc.params, 6);
                    } else {
                        modified |= svcb::set_param(&mut svc.params, 6, v6_packed.to_vec());
                    }
                }
                if modified {
                    to_track.push((rr.name.clone(), rr.rtype, rr.class));
                    changed += 1;
                }
            }
        }
        for (n, rt, cl) in to_track {
            self.track_rrset_inner(&n, rt, cl);
        }
        Ok(changed)
    }

    #[wasm_bindgen(js_name = addServiceRecord)]
    #[allow(clippy::too_many_arguments)]
    pub fn add_service_record(
        &mut self,
        is_https: bool,
        name: &str,
        ttl: u32,
        section: u8,
        priority: u16,
        target: &str,
        alpn_packed: &[u8],
        has_alpn: bool,
        port_opt: Option<u16>,
        ech_bytes: &[u8],
        ipv4_packed: &[u8],
        has_v4: bool,
        ipv6_packed: &[u8],
        has_v6: bool,
    ) -> Result<(), JsError> {
        let _ = message::name(name).map_err(js_err)?;
        let _ = message::name(target).map_err(js_err)?;
        let mut params = Vec::new();
        if has_alpn && !alpn_packed.is_empty() {
            svcb::validate_param_wire(1, alpn_packed).map_err(js_err)?;
            svcb::set_param(&mut params, 1, alpn_packed.to_vec());
        }
        if let Some(port) = port_opt {
            svcb::set_param(&mut params, 3, port.to_be_bytes().to_vec());
        }
        if has_v4 && !ipv4_packed.is_empty() {
            svcb::validate_param_wire(4, ipv4_packed).map_err(js_err)?;
            svcb::set_param(&mut params, 4, ipv4_packed.to_vec());
        }
        if !ech_bytes.is_empty() {
            ech::parse_ech_config_list_bytes(ech_bytes).map_err(js_err)?;
            svcb::set_param(&mut params, 5, ech_bytes.to_vec());
        }
        if has_v6 && !ipv6_packed.is_empty() {
            svcb::validate_param_wire(6, ipv6_packed).map_err(js_err)?;
            svcb::set_param(&mut params, 6, ipv6_packed.to_vec());
        }
        let binding = svcb::ServiceBinding {
            priority,
            target: target.to_owned(),
            params,
        };
        let rtype = if is_https { 65 } else { 64 };
        let rdata = if is_https {
            rdata::Rdata::Https(binding)
        } else {
            rdata::Rdata::Svcb(binding)
        };
        let sec = section_mut(&mut self.packet, section).map_err(js_err)?;
        sec.push(message::Record {
            name: name.to_owned(),
            rtype,
            class: 1,
            ttl,
            rdata,
            data: None,
        });
        self.track_rrset_inner(name, rtype, 1);
        Ok(())
    }

    #[wasm_bindgen(js_name = toWire)]
    pub fn to_wire(
        &self,
        strip_auth: bool,
        max_bytes_opt: Option<u32>,
        truncate: bool,
    ) -> Result<Vec<u8>, JsError> {
        let max_bytes = max_bytes_opt.map(|m| m as usize);
        match self
            .to_wire_inner(None, strip_auth, max_bytes, truncate, None, None)
            .map_err(js_err)?
        {
            Some(wire) => Ok(wire),
            None => Err(js_err("DNS message exceeds maxBytes")),
        }
    }

    #[wasm_bindgen(js_name = toWireWithPad)]
    pub fn to_wire_with_pad(
        &self,
        strip_auth: bool,
        max_bytes_opt: Option<u32>,
        truncate: bool,
        pad_block_override: Option<u16>,
        pad_udp_override: Option<u16>,
    ) -> Result<Vec<u8>, JsError> {
        let max_bytes = max_bytes_opt.map(|m| m as usize);
        match self
            .to_wire_inner(
                None,
                strip_auth,
                max_bytes,
                truncate,
                pad_block_override,
                pad_udp_override,
            )
            .map_err(js_err)?
        {
            Some(wire) => Ok(wire),
            None => Err(js_err("DNS message exceeds maxBytes")),
        }
    }

    #[wasm_bindgen(js_name = toResponseWire)]
    pub fn to_response_wire(
        &self,
        query_wire: &[u8],
        max_bytes: u32,
        strip_auth: bool,
        truncate: bool,
        align_id: bool,
    ) -> Result<Option<Vec<u8>>, JsError> {
        if query_wire.len() > 65535 {
            return Err(js_err("DNS message exceeds 65535 bytes"));
        }
        let id_override = if align_id {
            let qmsg = Message::from_slice(query_wire).map_err(|e| js_err(e.to_string()))?;
            Some(qmsg.header().id())
        } else {
            None
        };
        let effective_id = id_override.unwrap_or(self.packet.id);
        let Some(wire) = self
            .to_wire_inner(id_override, strip_auth, Some(max_bytes as usize), truncate, None, None)
            .map_err(js_err)?
        else {
            return Ok(None);
        };
        let out_flags = u16::from_be_bytes([wire[2], wire[3]]);
        validation::match_packet_identity(effective_id, out_flags, &self.packet.questions, query_wire)
            .map_err(js_err)?;
        Ok(Some(wire))
    }

    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self, include_display: bool) -> Result<String, JsError> {
        if !include_display {
            return serde_json::to_string(&self.packet).map_err(|e| js_err(e.to_string()));
        }
        let mut cloned = self.packet.clone();
        for sec in [
            &mut cloned.answers,
            &mut cloned.authority,
            &mut cloned.additional,
        ] {
            for rr in sec.iter_mut() {
                if rr.data.is_some() {
                    continue;
                }
                let display = match &rr.rdata {
                    rdata::Rdata::Zone(z) => z.to_string(),
                    _ => {
                        let bytes = rdata::encode_owned(rr.rtype, rr.rdata.clone()).map_err(js_err)?;
                        let mut p = Parser::from_ref(bytes.as_slice());
                        let parsed = AllRecordData::<_, ParsedName<_>>::parse_any_rdata(
                            Rtype::from_int(rr.rtype),
                            &mut p,
                        )
                        .map_err(|e| js_err(e.to_string()))?;
                        parsed.to_string()
                    }
                };
                rr.data = Some(display);
            }
        }
        serde_json::to_string(&cloned).map_err(|e| js_err(e.to_string()))
    }

    #[wasm_bindgen(js_name = invalidatedRrsetsJson)]
    pub fn invalidated_rrsets_json(&self) -> Result<String, JsError> {
        serde_json::to_string(&self.invalidated).map_err(|e| js_err(e.to_string()))
    }
}
