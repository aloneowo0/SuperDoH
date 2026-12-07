use crate::{edns, message, rdata, svcb, validation};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

fn packet() -> message::Packet {
    message::parse(
        &message::query("example.com", 1, 0x4242, 0x0100, 1).unwrap(),
        false,
    )
    .unwrap()
}

fn rdata_from_json(value: Value) -> rdata::Rdata {
    serde_json::from_str(&serde_json::to_string(&value).unwrap()).unwrap()
}

fn rdata_to_json(value: &rdata::Rdata) -> Value {
    serde_json::from_str(&serde_json::to_string(value).unwrap()).unwrap()
}

fn record(name: &str, rtype: u16, rdata: Value) -> message::Record {
    message::Record {
        name: name.into(),
        rtype,
        class: 1,
        ttl: 60,
        rdata: rdata_from_json(rdata),
        data: None,
    }
}

fn roundtrip_json_packet(packet: &message::Packet) -> message::Packet {
    let text = serde_json::to_string(packet).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn encode_param(key: u16, value: Value) -> Result<Vec<u8>, String> {
    svcb::encode_param_json(key, &serde_json::to_string(&value).unwrap())
}

fn decode_param(key: u16, bytes: &[u8]) -> Result<Value, String> {
    let param = svcb::decode_param(key, bytes)?;
    Ok(serde_json::from_str(&serde_json::to_string(&param).unwrap()).unwrap())
}

#[test]
fn query_round_trip() {
    for rtype in [1, 28, 64, 65, 65280] {
        let wire = message::query("x.com.", rtype, 0x4242, 0x0100, 1).unwrap();
        let p = message::parse(&wire, false).unwrap();
        assert_eq!(p.id, 0x4242);
        assert_eq!(p.questions[0].rtype, rtype);
        assert_eq!(p.questions[0].name, "x.com");
        let p = roundtrip_json_packet(&p);
        assert_eq!(
            message::encode(p, message::EncodeOptions::default()).unwrap(),
            wire
        );
    }
}

#[test]
fn parse_omits_display_by_default_and_includes_on_opt_in() {
    let mut p = packet();
    p.flags = 0x8180;
    p.answers
        .push(record("example.com", 1, json!({"A":{"addr":"1.2.3.4"}})));
    let wire = message::encode(p, message::EncodeOptions::default()).unwrap();

    let fast = message::parse(&wire, false).unwrap();
    assert_eq!(fast.answers[0].data, None);
    assert_eq!(
        rdata_to_json(&fast.answers[0].rdata),
        json!({"A":{"addr":"1.2.3.4"}})
    );
    let fast_json: Value = serde_json::from_str(&serde_json::to_string(&fast).unwrap()).unwrap();
    assert!(fast_json["answers"][0].get("data").is_none());

    let with_display = message::parse(&wire, true).unwrap();
    assert_eq!(with_display.answers[0].data.as_deref(), Some("1.2.3.4"));
}

#[test]
fn rejects_short_oversized_trailing_and_cycle() {
    for bytes in [
        vec![],
        vec![0; 11],
        vec![0; 65536],
        vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1],
    ] {
        assert!(message::parse(&bytes, false).is_err());
        assert!(validation::validate(&bytes, None).is_err());
        assert!(validation::dns_json(&bytes).is_err());
    }
    let mut q = message::query("x.com", 1, 1, 0x0100, 1).unwrap();
    q.push(0);
    assert!(message::parse(&q, false).is_err());
    assert!(validation::validate(&q, None).is_err());
    assert!(validation::dns_json(&q).is_err());
    q.pop();
    q.pop();
    assert!(message::parse(&q, false).is_err());
    assert!(validation::validate(&q, None).is_err());
    assert!(validation::dns_json(&q).is_err());
}

#[test]
fn native_a_can_be_edited_via_json_bridge() {
    let mut p = packet();
    p.flags = 0x85b0;
    p.answers
        .push(record("example.com", 1, json!({"A":{"addr":"1.2.3.4"}})));
    let wire = message::encode(p, message::EncodeOptions::default()).unwrap();
    let parsed = message::parse(&wire, true).unwrap();
    let mut v: Value = serde_json::from_str(&serde_json::to_string(&parsed).unwrap()).unwrap();
    assert_eq!(v["flags"], 0x85b0);
    assert_eq!(v["answers"][0]["data"], "1.2.3.4");
    v["answers"][0]["rdata"]["A"]["addr"] = json!("8.8.8.8");
    v["answers"][0]["ttl"] = json!(120);
    let edited: message::Packet =
        serde_json::from_str(&serde_json::to_string(&v).unwrap()).unwrap();
    let p = message::parse(
        &message::encode(edited, message::EncodeOptions::default()).unwrap(),
        true,
    )
    .unwrap();
    assert_eq!(p.answers[0].data.as_deref(), Some("8.8.8.8"));
    assert_eq!(p.answers[0].ttl, 120);
}

#[test]
fn root_names_round_trip_empty_and_dot() {
    assert_eq!(rdata::encode_json(2, &json!({"Ns":{"nsdname":""}})).unwrap(), vec![0]);
    assert_eq!(rdata::encode_json(2, &json!({"Ns":{"nsdname":"."}})).unwrap(), vec![0]);
    let decoded = rdata_to_json(&rdata::decode_bytes(2, &[0]).unwrap());
    assert_eq!(rdata::encode_json(2, &decoded).unwrap(), vec![0]);
    let q = message::query(".", 2, 0, 0x0100, 1).unwrap();
    let p = message::parse(&q, false).unwrap();
    assert_eq!(p.questions[0].name, ".");
}

#[test]
fn ecs_masks_network_and_rejects_overflow() {
    let b = edns::encode_ecs(edns::Ecs {
        address: "192.168.1.255".into(),
        source_prefix: 25,
        scope_prefix: 0,
    })
    .unwrap();
    assert_eq!(b, vec![0, 1, 25, 0, 192, 168, 1, 128]);
    assert_eq!(edns::decode_ecs(&b).unwrap().address, "192.168.1.128");
    assert!(
        edns::encode_ecs(edns::Ecs {
            address: "1.2.3.4".into(),
            source_prefix: 33,
            scope_prefix: 0
        })
        .is_err()
    );
}

#[test]
fn edns_padding_cookie_keepalive_round_trip() {
    assert!(edns::encode_padding(0).unwrap().is_empty());
    assert_eq!(edns::decode_padding(&[]).unwrap(), 0);
    let pad = edns::encode_padding(16).unwrap();
    assert_eq!(pad, vec![0u8; 16]);
    assert_eq!(edns::decode_padding(&pad).unwrap(), 16);
    assert_eq!(edns::decode_padding(&[0, 1, 0]).unwrap(), 3);
    assert_eq!(edns::decode_padding(&[0xde, 0xad, 0xbe, 0xef]).unwrap(), 4);

    let client = vec![1, 2, 3, 4, 5, 6, 7, 8];
    let server = vec![9, 10, 11, 12, 13, 14, 15, 16];
    let cookie_bytes = edns::encode_cookie(edns::EdnsCookie {
        client: client.clone(),
        server: Some(server.clone()),
    })
    .unwrap();
    assert_eq!(
        edns::decode_cookie(&cookie_bytes).unwrap(),
        edns::EdnsCookie {
            client: client.clone(),
            server: Some(server),
        }
    );
    let client_only = edns::encode_cookie(edns::EdnsCookie {
        client: client.clone(),
        server: None,
    })
    .unwrap();
    assert_eq!(client_only.len(), 8);
    assert_eq!(
        edns::decode_cookie(&client_only).unwrap(),
        edns::EdnsCookie {
            client: client.clone(),
            server: None,
        }
    );
    // Max 32-byte server cookie succeeds, 7/33-byte server cookie and short client fail.
    let server32 = vec![0xaa; 32];
    let max_cookie = edns::encode_cookie(edns::EdnsCookie {
        client: client.clone(),
        server: Some(server32.clone()),
    })
    .unwrap();
    assert_eq!(max_cookie.len(), 40);
    assert_eq!(
        edns::decode_cookie(&max_cookie).unwrap().server.as_deref(),
        Some(server32.as_slice())
    );
    assert!(
        edns::encode_cookie(edns::EdnsCookie {
            client: vec![1, 2, 3],
            server: None
        })
        .is_err()
    );
    assert!(
        edns::encode_cookie(edns::EdnsCookie {
            client: client.clone(),
            server: Some(vec![1; 7])
        })
        .is_err()
    );
    assert!(
        edns::encode_cookie(edns::EdnsCookie {
            client,
            server: Some(vec![1; 33])
        })
        .is_err()
    );
    for bad_cookie in [vec![0u8; 7], vec![0u8; 9], vec![0u8; 15], vec![0u8; 41]] {
        assert!(edns::decode_cookie(&bad_cookie).is_err());
    }

    let ka_some = edns::encode_keepalive(edns::Keepalive { timeout: Some(300) }).unwrap();
    assert_eq!(ka_some, vec![0x01, 0x2c]);
    assert_eq!(
        edns::decode_keepalive(&ka_some).unwrap(),
        edns::Keepalive { timeout: Some(300) }
    );
    let ka_none = edns::encode_keepalive(edns::Keepalive { timeout: None }).unwrap();
    assert!(ka_none.is_empty());
    assert_eq!(
        edns::decode_keepalive(&ka_none).unwrap(),
        edns::Keepalive { timeout: None }
    );
    assert!(edns::decode_keepalive(&[1]).is_err());
    assert!(edns::decode_keepalive(&[1, 2, 3]).is_err());
}

#[test]
fn service_params_support_dohpath_ohttp_tls_groups_and_sort() {
    let dohpath = encode_param(7, json!("/dns-query{?dns}")).unwrap();
    assert_eq!(decode_param(7, &dohpath).unwrap(), json!("/dns-query{?dns}"));
    assert!(decode_param(7, &[0xff, 0xfe]).is_err());

    let ohttp = encode_param(8, Value::Null).unwrap();
    assert!(ohttp.is_empty());
    assert_eq!(decode_param(8, &ohttp).unwrap(), Value::Null);
    assert!(decode_param(8, &[1]).is_err());
    assert!(encode_param(8, json!("bad")).is_err());

    let tls_groups = encode_param(9, json!([0x11ec, 0x001d, 0x0017])).unwrap();
    assert_eq!(
        decode_param(9, &tls_groups).unwrap(),
        json!([0x11ec, 0x001d, 0x0017])
    );
    assert!(encode_param(9, json!([])).is_err());
    assert!(decode_param(9, &[]).is_err());
    assert!(decode_param(9, &[0x00, 0x1d, 0x00]).is_err());

    // ALPN accepts both strings and opaque byte arrays, and decodes to string[].
    let alpn = encode_param(1, json!(["h2", [0x68, 0x33]])).unwrap();
    assert_eq!(decode_param(1, &alpn).unwrap(), json!(["h2", "h3"]));
    assert_eq!(decode_param(1, &[1, 0xff]).unwrap(), json!(["\u{00ff}"]));

    // Mandatory sorts keys and rejects reserved key 65535.
    let mand = encode_param(0, json!([7, 1])).unwrap();
    assert_eq!(decode_param(0, &mand).unwrap(), json!([1, 7]));
    assert!(encode_param(0, json!([65535])).is_err());
    assert!(decode_param(0, &[0xff, 0xff]).is_err());

    let value = json!({"Https":{"priority":1,"target":".","params":[
        {"key":8,"data":[]},
        {"key":7,"data":dohpath},
        {"key":3,"data":[1,187]},
        {"key":1,"data":[2,104,50]}
    ]}});
    let bytes = rdata::encode_json(65, &value).unwrap();
    let decoded = rdata_to_json(&rdata::decode_bytes(65, &bytes).unwrap());
    let keys: Vec<u64> = decoded["Https"]["params"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["key"].as_u64().unwrap())
        .collect();
    assert_eq!(keys, vec![1, 3, 7, 8]);
    assert_eq!(decode_param(3, &[1, 187]).unwrap(), 443);
}

#[test]
fn generic_responses_do_not_force_in_class_or_single_question() {
    let mut p = packet();
    p.questions.push(message::Question {
        name: "version.bind".into(),
        rtype: 16,
        class: 3,
    });
    let query = message::encode(p.clone(), message::EncodeOptions::default()).unwrap();
    p.flags = 0x8100;
    // Case-insensitive question name match on wire.
    p.questions[0].name = "EXAMPLE.COM".into();
    let wire = message::encode(p, message::EncodeOptions::default()).unwrap();
    assert!(validation::validate(&wire, Some(&query)).is_ok());
}

#[test]
fn native_record_matrix_round_trips_and_matches_models() {
    let rows: Value = serde_json::from_str(include_str!(
        "../../test/fixtures/records.json"
    ))
    .unwrap();
    let expected_models: Value = serde_json::from_str(include_str!(
        "../../test/fixtures/native-models.json"
    ))
    .unwrap();
    for row in rows.as_array().unwrap() {
        let label = row["label"].as_str().unwrap();
        let rtype = row["rtype"].as_u64().unwrap() as u16;
        let bytes: Vec<u8> = serde_json::from_value(row["bytes"].clone()).unwrap();
        let decoded = rdata::decode_bytes(rtype, &bytes).unwrap_or_else(|e| panic!("{label}: {e}"));
        let decoded_json = rdata_to_json(&decoded);
        if let Some(expected) = expected_models.get(label) {
            assert_eq!(&decoded_json, expected, "schema mismatch for {label}");
        }
        assert_eq!(
            rdata::encode_json(rtype, &decoded_json)
                .unwrap_or_else(|e| panic!("{label}: {e}; {decoded_json}")),
            bytes,
            "{label}"
        );
        let mut p = packet();
        p.answers.push(message::Record {
            name: "example.com".into(),
            rtype,
            class: 1,
            ttl: 60,
            rdata: decoded,
            data: None,
        });
        p.flags |= 0x8000;
        let p = roundtrip_json_packet(&p);
        let wire = message::encode(p, message::EncodeOptions::default()).unwrap();
        assert!(validation::validate(&wire, None).is_ok(), "{label}");
        let p = message::parse(&wire, false).unwrap();
        assert_eq!(p.answers[0].rtype, rtype);
    }
}

#[test]
fn real_dns_captures_round_trip_and_validate() {
    let captures: std::collections::BTreeMap<String, String> = serde_json::from_str(include_str!(
        "../../test/fixtures/real-dns.json"
    ))
    .unwrap();
    assert_eq!(captures.len(), 21);
    for (label, b64) in &captures {
        let wire = STANDARD.decode(b64).unwrap();
        let summary = validation::validate(&wire, None).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert!(summary.valid);
        assert!(summary.is_response);
        let parsed = message::parse(&wire, true).unwrap_or_else(|e| panic!("{label}: {e}"));
        let json1 = serde_json::to_string(&parsed).unwrap();
        let roundtripped: message::Packet = serde_json::from_str(&json1).unwrap();
        let reencoded = message::encode(roundtripped, message::EncodeOptions::default())
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        let reparsed = message::parse(&reencoded, true).unwrap();
        assert_eq!(serde_json::to_string(&reparsed).unwrap(), json1, "{label}");
        let dns_json = validation::dns_json(&wire).unwrap();
        assert_eq!(dns_json.Answer.len(), parsed.answers.len(), "{label}");
        let _ = validation::extract_ips(&wire, None).unwrap();
    }
}

#[test]
fn extract_ips_fast_scan_and_dns_json() {
    let mut p = packet();
    p.flags = 0x8180;
    p.answers
        .push(record("example.com", 1, json!({"A":{"addr":"192.0.2.10"}})));
    p.answers.push(record(
        "example.com",
        28,
        json!({"Aaaa":{"addr":"2001:db8::1"}}),
    ));
    p.answers
        .push(record("example.com", 16, json!({"Txt":["hello"]})));
    let wire = message::encode(p, message::EncodeOptions::default()).unwrap();

    let all_ips = validation::extract_ips(&wire, None).unwrap();
    assert_eq!(all_ips.len(), 2);
    assert_eq!(all_ips[0].address, "192.0.2.10");
    assert_eq!(all_ips[0].bytes, vec![192, 0, 2, 10]);
    assert_eq!(all_ips[1].address, "2001:db8::1");
    assert_eq!(all_ips[1].bytes.len(), 16);

    let only_v4 = validation::extract_ips(&wire, Some(1)).unwrap();
    assert_eq!(only_v4.len(), 1);

    let dns_json = validation::dns_json(&wire).unwrap();
    assert_eq!(dns_json.Status, 0);
    assert_eq!(dns_json.Answer.len(), 3);
    assert_eq!(dns_json.Answer[0].data, "192.0.2.10");
}

#[test]
fn records_can_move_across_sections_and_change_owner() {
    let mut p = packet();
    p.flags = 0xffff;
    p.questions.push(message::Question {
        name: "_service.example".into(),
        rtype: 33,
        class: 3,
    });
    p.answers.push(message::Record {
        name: "a.example".into(),
        rtype: 5,
        class: 1,
        ttl: 60,
        rdata: rdata::decode_bytes(
            5,
            &[1, b'b', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0],
        )
        .unwrap(),
        data: None,
    });
    p.authority.push(message::Record {
        name: "example".into(),
        rtype: 2,
        class: 1,
        ttl: 60,
        rdata: rdata::decode_bytes(
            2,
            &[
                2, b'n', b's', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
            ],
        )
        .unwrap(),
        data: None,
    });
    let mut raw = record("binary.example", 65280, json!({"Raw":[192,12,255]}));
    raw.class = 3;
    p.additional.push(raw);
    let mut decoded = message::parse(
        &message::encode(p, message::EncodeOptions::default()).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(decoded.flags, 0xffff);
    assert_eq!(decoded.questions.len(), 2);
    decoded.answers[0].name = "longer-owner.example".into();
    decoded.additional.push(decoded.authority.remove(0));
    let decoded = message::parse(
        &message::encode(decoded, message::EncodeOptions::default()).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(decoded.answers[0].name, "longer-owner.example");
    assert_eq!(decoded.additional.len(), 2);
}

#[test]
fn opt_preserves_unknown_options_and_metadata() {
    let mut p = packet();
    p.additional.push(message::Record {
        name: ".".into(),
        rtype: 41,
        class: 1232,
        ttl: 0xab078001,
        rdata: rdata_from_json(
            json!({"Opt":{"options":[{"code":65001,"data":[0,255]},{"code":12,"data":[0,0]}]}}),
        ),
        data: None,
    });
    let p = message::parse(
        &message::encode(p, message::EncodeOptions::default()).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(p.additional[0].ttl, 0xab078001);
    assert_eq!(p.additional[0].class, 1232);
    let opt_json = rdata_to_json(&p.additional[0].rdata);
    assert_eq!(opt_json["Opt"]["options"][0]["data"], json!([0, 255]));
}

#[test]
fn rejects_duplicate_opt_bad_owner_and_bad_rdata_variant() {
    let mut p = packet();
    let mut opt = record(".", 41, json!({"Opt":{"options":[]}}));
    opt.class = 1232;
    p.additional.extend([opt.clone(), opt.clone()]);
    assert!(message::encode(p.clone(), message::EncodeOptions::default()).is_err());
    p.additional.pop();
    p.additional[0].name = "not.root".into();
    assert!(message::encode(p, message::EncodeOptions::default()).is_err());
    assert!(rdata::encode_json(28, &json!({"A":{"addr":"1.2.3.4"}})).is_err());
    assert!(rdata::encode_json(1, &json!({})).is_err());
    assert!(rdata::encode_json(1, &json!({"A":{"addr":"1.2.3.4"},"Raw":[1,2,3,4]})).is_err());
    assert!(rdata::decode_bytes(5, &[0xc0, 0]).is_err());
}

#[test]
fn validate_and_dns_json_reject_malformed_opt_and_svcb_wire() {
    // RFC 7830 §3.1: non-zero Padding bytes MUST be accepted in received messages.
    let mut q_nonzero_pad = message::query("example.com", 1, 0x1234, 0x0100, 1).unwrap();
    q_nonzero_pad[11] = 1; // ARCOUNT = 1
    // root ".", type 41, class 1232, ttl 0, rdlen 6, option code 12, len 2, data [0, 1]
    q_nonzero_pad
        .extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 6, 0, 12, 0, 2, 0, 1]);
    assert!(message::parse(&q_nonzero_pad, false).is_ok());
    assert!(validation::validate(&q_nonzero_pad, None).is_ok());
    assert!(validation::dns_json(&q_nonzero_pad).is_ok());

    // Craft a raw packet with a valid-framed OPT record carrying short EDE (invalid).
    let mut q = message::query("example.com", 1, 0x1234, 0x0100, 1).unwrap();
    q[11] = 1; // ARCOUNT = 1
    // root ".", type 41, class 1232, ttl 0, rdlen 5, option code 15 (EDE), len 1, data [0]
    q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 5, 0, 15, 0, 1, 0]);
    assert!(message::parse(&q, false).is_err());
    assert!(validation::validate(&q, None).is_err());
    assert!(validation::dns_json(&q, ).is_err());

    // Craft a raw packet with duplicate ECS options in a single OPT record (RFC 7871 §6 invalid).
    let mut q_dup_ecs = message::query("example.com", 1, 0x1234, 0x0100, 1).unwrap();
    q_dup_ecs[11] = 1;
    q_dup_ecs.extend_from_slice(&[
        0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 16, // OPT header, rdlen = 16
        0, 8, 0, 4, 0, 1, 0, 0, // ECS #1: 0.0.0.0/0
        0, 8, 0, 4, 0, 1, 0, 0, // ECS #2: 0.0.0.0/0
    ]);
    assert!(message::parse(&q_dup_ecs, false).is_err());
    assert!(validation::validate(&q_dup_ecs, None).is_err());
    assert!(validation::dns_json(&q_dup_ecs).is_err());

    // Craft a raw packet with an HTTPS record containing no-default-alpn (2) without alpn (1).
    let mut h = message::query("example.com", 65, 0x1234, 0x8180, 1).unwrap();
    h[7] = 1; // ANCOUNT = 1
    // ptr 0xc00c, type 65, class 1, ttl 60, rdlen 7, prio 1, target ".", key 2, len 0
    h.extend_from_slice(&[0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 0, 60, 0, 7, 0, 1, 0, 0, 2, 0, 0]);
    assert!(message::parse(&h, false).is_err());
    assert!(validation::validate(&h, None).is_err());
    assert!(validation::dns_json(&h).is_err());
}

#[test]
fn ecs_ipv6_boundaries_and_malformed_options() {
    for prefix in [0, 1, 7, 56, 127, 128] {
        let b = edns::encode_ecs(edns::Ecs {
            address: "2001:db8::abcd".into(),
            source_prefix: prefix,
            scope_prefix: 0,
        })
        .unwrap();
        assert_eq!(b.len(), 4 + usize::from(prefix).div_ceil(8));
        assert_eq!(edns::encode_ecs(edns::decode_ecs(&b).unwrap()).unwrap(), b);
    }
    for bytes in [
        vec![0, 1, 33, 0, 1, 2, 3, 4, 5],
        vec![0, 1, 0, 33],
        vec![0, 2, 129, 0],
        vec![0, 1, 25, 0, 1, 2, 3, 255],
    ] {
        assert!(edns::decode_ecs(&bytes).is_err());
    }
}

#[test]
fn ede_unicode_round_trip() {
    let bytes = edns::encode_ede(edns::Ede {
        code: 22,
        text: "测试 DNS".into(),
    })
    .unwrap();
    assert_eq!(edns::decode_ede(&bytes).unwrap().text, "测试 DNS");
    assert!(edns::decode_ede(&[0]).is_err());
}

#[test]
fn svcb_rejects_duplicates_mandatory_and_bad_values() {
    for value in [
        json!({"Https":{"priority":1,"target":".","params":[{"key":3,"data":[1]}]}}),
        json!({"Https":{"priority":1,"target":".","params":[{"key":0,"data":[0,3]}]}}),
        json!({"Https":{"priority":1,"target":".","params":[{"key":1,"data":[1,104]},{"key":1,"data":[1,104]}]}}),
        json!({"Https":{"priority":1,"target":".","params":[{"key":2,"data":[]}]}}),
        json!({"Https":{"priority":1,"target":".","params":[{"key":8,"data":[1]}]}}),
        json!({"Https":{"priority":1,"target":".","params":[{"key":9,"data":[]}]}}),
    ] {
        assert!(rdata::encode_json(65, &value).is_err());
    }
    let alias =
        json!({"Https":{"priority":0,"target":"alias.example","params":[{"key":3,"data":[1,187]}]}});
    assert_eq!(
        rdata_to_json(&rdata::decode_bytes(65, &rdata::encode_json(65, &alias).unwrap()).unwrap()),
        alias
    );
}

#[test]
fn rrsig_invalidation_clears_ad_and_strips_only_matching_rrsets() {
    let rows: Value = serde_json::from_str(include_str!(
        "../../test/fixtures/records.json"
    ))
    .unwrap();
    let rrsig_a_bytes: Vec<u8> = serde_json::from_value(
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| r["rtype"] == 46)
            .unwrap()["bytes"]
            .clone(),
    )
    .unwrap();
    // Create an RRSIG covering AAAA (type 28) by flipping type_covered bytes [0..2].
    let mut rrsig_aaaa_bytes = rrsig_a_bytes.clone();
    rrsig_aaaa_bytes[0] = 0;
    rrsig_aaaa_bytes[1] = 28;

    let mut p = packet();
    p.flags = 0x81a0; // QR | RD | RA | AD
    p.answers
        .push(record("example.com", 1, json!({"A":{"addr":"1.2.3.4"}})));
    p.answers.push(message::Record {
        name: "example.com".into(),
        rtype: 46,
        class: 1,
        ttl: 60,
        rdata: rdata::decode_bytes(46, &rrsig_a_bytes).unwrap(),
        data: None,
    });
    p.answers.push(message::Record {
        name: "example.com".into(),
        rtype: 46,
        class: 1,
        ttl: 60,
        rdata: rdata::decode_bytes(46, &rrsig_aaaa_bytes).unwrap(),
        data: None,
    });
    p.answers.push(message::Record {
        name: "other.example".into(),
        rtype: 46,
        class: 1,
        ttl: 60,
        rdata: rdata::decode_bytes(46, &rrsig_a_bytes).unwrap(),
        data: None,
    });
    // Also place a matching RRSIG in authority to ensure all sections are filtered.
    p.authority.push(message::Record {
        name: "ExAmPlE.CoM".into(),
        rtype: 46,
        class: 1,
        ttl: 60,
        rdata: rdata::decode_bytes(46, &rrsig_a_bytes).unwrap(),
        data: None,
    });

    // Without invalidation: AD and all RRSIGs are preserved.
    let preserved = message::parse(
        &message::encode(p.clone(), message::EncodeOptions::default()).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(preserved.flags & 0x0020, 0x0020);
    assert_eq!(
        preserved.answers.iter().filter(|r| r.rtype == 46).count(),
        3
    );
    assert_eq!(preserved.authority.len(), 1);

    // With invalidation for (EXAMPLE.COM., A, IN): AD is cleared, only matching RRSIGs removed.
    let stripped = message::parse(
        &message::encode(
            p,
            message::EncodeOptions {
                strip_message_authentication: false,
                invalidate_rrsets: vec![message::Question {
                    name: "EXAMPLE.COM.".into(),
                    rtype: 1,
                    class: 1,
                }],
                ..Default::default()
            },
        )
        .unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(stripped.flags & 0x0020, 0);
    let remaining: Vec<_> = stripped.answers.iter().filter(|r| r.rtype == 46).collect();
    assert_eq!(remaining.len(), 2);
    assert_eq!(remaining[0].name, "example.com"); // covers AAAA
    assert_eq!(remaining[1].name, "other.example"); // different owner
    assert!(stripped.authority.is_empty());
}

#[test]
fn malformed_inputs_never_panic_and_parser_recovers() {
    let seeds: Vec<Vec<u8>> = serde_json::from_str::<Value>(include_str!(
        "../../test/fixtures/records.json"
    ))
    .unwrap()
    .as_array()
    .unwrap()
    .iter()
    .map(|row| {
        let mut p = packet();
        let t = row["rtype"].as_u64().unwrap() as u16;
        let bytes: Vec<u8> = serde_json::from_value(row["bytes"].clone()).unwrap();
        p.answers.push(message::Record {
            name: "example.com".into(),
            rtype: t,
            class: 1,
            ttl: 60,
            rdata: rdata::decode_bytes(t, &bytes).unwrap(),
            data: None,
        });
        message::encode(p, message::EncodeOptions::default()).unwrap()
    })
    .collect();
    let mut state = 0x12345678u32;
    for n in 0..4000 {
        let mut bytes = seeds[n % seeds.len()].clone();
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        let pos = (state as usize) % bytes.len();
        bytes[pos] = (state >> 16) as u8;
        let _ = message::parse(&bytes, false);
        let _ = validation::validate(&bytes, None);
        let _ = validation::extract_ips(&bytes, None);
        let _ = validation::dns_json(&bytes);
    }
    assert!(message::query("still.works", 1, 1, 0x0100, 1).is_ok());
}

#[test]
fn refuses_message_authentication_without_explicit_removal() {
    for rtype in [24, 250] {
        let mut p = packet();
        p.additional
            .push(record("example.com", rtype, json!({"Raw":[0,0,1,2]})));
        assert!(message::encode(p.clone(), message::EncodeOptions::default()).is_err());
        let options = message::EncodeOptions {
            strip_message_authentication: true,
            ..Default::default()
        };
        let parsed = message::parse(&message::encode(p, options).unwrap(), false).unwrap();
        assert!(parsed.additional.is_empty());
    }
    // Non-SIG(0) SIG record (type_covered != 0) is NOT message authentication and stays allowed.
    let mut p = packet();
    p.additional
        .push(record("example.com", 24, json!({"Raw":[0,1,1,2]})));
    let parsed = message::parse(
        &message::encode(p, message::EncodeOptions::default()).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(parsed.additional.len(), 1);
}

#[test]
fn malformed_native_values_and_oversize_records_fail() {
    assert!(rdata::encode_json(1, &json!({"A":{"addr":"not.an.ip"}})).is_err());
    assert!(rdata::encode_json(5, &json!({"Cname":{"cname":"x".repeat(64)}})).is_err());
    assert!(rdata::encode_json(65280, &json!({"Raw":vec![0;65536]})).is_err());
    let mut p = packet();
    let rr = record("example.com", 65280, json!({"Raw":vec![0;1000]}));
    p.answers = vec![rr; 70];
    assert!(message::encode(p, message::EncodeOptions::default()).is_err());
}

#[test]
fn native_json_cannot_bypass_gateway_invariant() {
    let data = json!({"Ipseckey":{"precedence":10,"gateway_type":1,"gateway":"None","algorithm":2,"key":[1,2,3,4]}});
    assert!(rdata::encode_json(45, &data).is_err());

    // Valid IPSECKEY with Name root `""` and IPv4 gateway round-trip through streaming bridge.
    let domain_gw = json!({"Ipseckey":{"precedence":10,"gateway_type":3,"gateway":{"Name":""},"algorithm":2,"key":[1,2,3,4]}});
    let wire = rdata::encode_json(45, &domain_gw).unwrap();
    let decoded = rdata_to_json(&rdata::decode_bytes(45, &wire).unwrap());
    assert_eq!(rdata::encode_json(45, &decoded).unwrap(), wire);

    let v4_gw = json!({"Ipseckey":{"precedence":10,"gateway_type":1,"gateway":{"Ipv4":{"addr":"192.0.2.1"}},"algorithm":2,"key":[1,2,3,4]}});
    let wire_v4 = rdata::encode_json(45, &v4_gw).unwrap();
    assert_eq!(rdata_to_json(&rdata::decode_bytes(45, &wire_v4).unwrap()), v4_gw);
}

#[test]
fn domain_013_protocol_invariants_txt_zonemd_and_sha512() {
    // RFC 1035: empty TXT RDATA (0 bytes) is rejected on wire.
    assert!(rdata::decode_bytes(16, &[]).is_err());
    // RFC 8976: ZONEMD digest shorter than 12 bytes is rejected on both wire and JSON encode.
    assert!(rdata::decode_bytes(63, &[0, 0, 0, 1, 1, 1, 1, 2, 3]).is_err());
    assert!(
        rdata::encode_json(
            63,
            &json!({"Zonemd":{"serial":1,"scheme":1,"algo":1,"digest":[1,2,3,4,5,6,7,8,9,10,11]}})
        )
        .is_err()
    );
    // DS with SHA-512 DigestType (6) round-trips cleanly.
    let ds = json!({"Ds":{"key_tag":1234,"algorithm":15,"digest_type":6,"digest":"42".repeat(64)}});
    let ds_wire = rdata::encode_json(43, &ds).unwrap();
    assert_eq!(rdata_to_json(&rdata::decode_bytes(43, &ds_wire).unwrap()), ds);
}

#[test]
fn rejects_unknown_rdata_variant_and_oversized_standalone_decoders() {
    // ZoneRecordData::Unknown must never bypass Raw/OPT/SVCB/native wire validation.
    for (rtype, bad) in [
        (1, json!({"Unknown": {"rtype": "A", "data": "010203"}})),
        (16, json!({"Unknown": {"rtype": "TXT", "data": ""}})),
        (5, json!({"Unknown": {"rtype": "CNAME", "data": "c000"}})),
        (41, json!({"Unknown": {"rtype": "OPT", "data": "000c00020001"}})),
        (65, json!({"Unknown": {"rtype": "HTTPS", "data": "00010000020000"}})),
        (65280, json!({"Unknown": {"rtype": "TYPE65280", "data": "deadbeef"}})),
    ] {
        assert!(rdata::encode_json(rtype, &bad).is_err(), "rtype {rtype}");
    }
    // Defense-in-depth: even constructing Rdata::Zone(ZoneData::Unknown(..)) directly is rejected.
    let direct = domain::base::UnknownRecordData::from_octets(
        domain::base::iana::Rtype::A,
        vec![1, 2, 3],
    )
    .unwrap();
    assert!(
        rdata::encode_owned(1, rdata::Rdata::Zone(rdata::ZoneData::Unknown(direct))).is_err()
    );

    // Standalone decoders must enforce the 16-bit DNS wire length cap (<= 65535 bytes).
    let oversized_ede = vec![0u8; 65536];
    assert!(edns::decode_ede(&oversized_ede).is_err());

    let mut oversized_alpn = Vec::with_capacity(65536);
    while oversized_alpn.len() < 65536 {
        oversized_alpn.push(1);
        oversized_alpn.push(b'a');
    }
    assert!(svcb::decode_param(1, &oversized_alpn).is_err());
    assert!(svcb::decode_param(4, &vec![0u8; 65536]).is_err());
    assert!(svcb::decode_param(6, &vec![0u8; 65536]).is_err());
    assert!(svcb::decode_param(10, &vec![0u8; 65536]).is_err());
}

#[test]
fn single_pass_rfc8467_padding_and_raw_passthrough_and_unknown_fields() {
    // 1. Single-pass RFC 8467 padding without existing OPT creates OPT(1232) and aligns to block size.
    for block in [1u16, 16, 128, 468] {
        let mut p = packet();
        p.flags = 0x8180;
        p.answers
            .push(record("example.com", 1, json!({"A":{"addr":"1.2.3.4"}})));
        let wire = message::encode(
            p,
            message::EncodeOptions {
                pad_block_size: Some(block),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(wire.len() % usize::from(block), 0, "block={block}");
        let parsed = message::parse(&wire, false).unwrap();
        assert_eq!(parsed.additional.len(), 1);
        assert_eq!(parsed.additional[0].rtype, 41);
        assert_eq!(parsed.additional[0].class, 1232);
        let opt_json = rdata_to_json(&parsed.additional[0].rdata);
        let opts = opt_json["Opt"]["options"].as_array().unwrap();
        assert_eq!(opts.len(), 1);
        assert_eq!(opts[0]["code"], 12);
    }

    // 2. Existing OPT preserves non-12 options, ttl/ext-rcode/DO, replaces old padding, and honors pad_udp_payload_size.
    let mut p = packet();
    p.flags = 0x81a0; // AD=1
    p.answers
        .push(record("example.com", 1, json!({"A":{"addr":"1.2.3.4"}})));
    p.additional.push(message::Record {
        name: ".".into(),
        rtype: 41,
        class: 1400,
        ttl: 0x01008000, // ext_rcode=1, DO=1
        rdata: rdata_from_json(json!({"Opt":{"options":[
            {"code": 12, "data": [0, 0, 0, 0]},
            {"code": 65001, "data": [1, 2, 3]}
        ]}})),
        data: None,
    });
    let wire = message::encode(
        p.clone(),
        message::EncodeOptions {
            pad_block_size: Some(128),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(wire.len() % 128, 0);
    let parsed = message::parse(&wire, false).unwrap();
    assert_eq!(parsed.additional[0].class, 1400);
    assert_eq!(parsed.additional[0].ttl, 0x01008000);
    let opt_json = rdata_to_json(&parsed.additional[0].rdata);
    let opts = opt_json["Opt"]["options"].as_array().unwrap();
    assert_eq!(opts.len(), 2);
    assert_eq!(opts[0]["code"], 65001);
    assert_eq!(opts[0]["data"], json!([1, 2, 3]));
    assert_eq!(opts[1]["code"], 12);

    // Override udp_payload_size when explicitly requested.
    let wire2 = message::encode(
        p,
        message::EncodeOptions {
            pad_block_size: Some(468),
            pad_udp_payload_size: Some(4096),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(wire2.len() % 468, 0);
    assert_eq!(message::parse(&wire2, false).unwrap().additional[0].class, 4096);

    // Exact-multiple base_len emits 0-byte option 12 (matching RFC 8467 / padMessage).
    let q_base = message::query("example.com", 1, 0x4242, 0x0100, 1).unwrap();
    // base_len = q_base.len() + 11 (OPT) + 4 (option 12 header)
    let exact_block = (q_base.len() + 15) as u16;
    let exact_wire = message::encode(
        packet(),
        message::EncodeOptions {
            pad_block_size: Some(exact_block),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(exact_wire.len(), usize::from(exact_block));
    let parsed_exact = message::parse(&exact_wire, false).unwrap();
    let opts = rdata_to_json(&parsed_exact.additional[0].rdata)["Opt"]["options"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(opts.len(), 1);
    assert_eq!(opts[0]["code"], 12);
    assert_eq!(opts[0]["data"], json!([]));

    // Block size 0 rejected.
    assert!(
        message::encode(
            packet(),
            message::EncodeOptions {
                pad_block_size: Some(0),
                ..Default::default()
            }
        )
        .is_err()
    );

    // Combined RRSIG invalidation + single-pass padding computes padding AFTER stripping RRSIGs.
    let rows: Value = serde_json::from_str(include_str!(
        "../../test/fixtures/records.json"
    ))
    .unwrap();
    let rrsig_a_bytes: Vec<u8> = serde_json::from_value(
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| r["rtype"] == 46)
            .unwrap()["bytes"]
            .clone(),
    )
    .unwrap();
    let mut signed = packet();
    signed.flags = 0x81a0;
    signed
        .answers
        .push(record("example.com", 1, json!({"A":{"addr":"8.8.8.8"}})));
    signed.answers.push(message::Record {
        name: "example.com".into(),
        rtype: 46,
        class: 1,
        ttl: 60,
        rdata: rdata::decode_bytes(46, &rrsig_a_bytes).unwrap(),
        data: None,
    });
    let combined = message::encode(
        signed,
        message::EncodeOptions {
            invalidate_rrsets: vec![message::Question {
                name: "example.com".into(),
                rtype: 1,
                class: 1,
            }],
            pad_block_size: Some(468),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(combined.len(), 468);
    let parsed_combined = message::parse(&combined, false).unwrap();
    assert_eq!(parsed_combined.flags & 0x0020, 0);
    assert_eq!(parsed_combined.answers.len(), 1);
    assert_eq!(parsed_combined.additional.len(), 1);

    // 3. Raw passthrough does not double-parse known types, only checks <= 65535.
    assert_eq!(
        rdata::encode_json(1, &json!({"Raw": [1, 2]})).unwrap(),
        vec![1, 2]
    );
    assert!(rdata::encode_json(1, &json!({"Raw": vec![0u8; 65536]})).is_err());

    // 4. Extra/unknown JSON fields are ignored (e.g., ParsedMessage header snapshots).
    let raw_json = json!({
        "id": 0x4242,
        "flags": 0x8180,
        "is_response": true,
        "opcode": 0,
        "rcode": 0,
        "truncated": false,
        "questions": [{"name": "example.com", "rtype": 1, "class": 1, "extra": true}],
        "answers": [{"name": "example.com", "rtype": 1, "class": 1, "ttl": 60, "rdata": {"A": {"addr": "1.2.3.4"}}, "extra": 123}],
        "authority": [],
        "additional": []
    });
    let pkt: message::Packet = serde_json::from_str(&raw_json.to_string()).unwrap();
    let opts: message::EncodeOptions =
        serde_json::from_str(r#"{"pad_block_size":128,"unknown_opt":true}"#).unwrap();
    let wire = message::encode(pkt, opts).unwrap();
    assert_eq!(wire.len() % 128, 0);
}

#[test]
fn checked_response_keeps_identity_and_size_error_precedence() {
    let query = message::query("example.com", 1, 0x4242, 0x0100, 1).unwrap();
    let mut p = packet();
    p.flags = 0x8180;
    let strip_authentication = || message::EncodeOptions {
        strip_message_authentication: true,
        ..Default::default()
    };
    let wire = validation::encode_response(p.clone(), &query, 65535, strip_authentication())
        .unwrap()
        .unwrap();
    assert!(validation::validate(&wire, Some(&query)).unwrap().valid);
    assert!(
        validation::encode_response(p.clone(), &query, wire.len() - 1, strip_authentication())
            .unwrap()
            .is_none()
    );
    p.id = 7;
    assert!(validation::encode_response(p.clone(), &query, 65535, strip_authentication()).is_err());
    assert!(
        validation::encode_response(p.clone(), &query, 0, strip_authentication())
            .unwrap()
            .is_none()
    );
    // Invalid RDATA (Ipseckey gateway mismatch) fails even when maximum == 0.
    p.answers.push(record(
        "example.com",
        45,
        json!({"Ipseckey":{"precedence":10,"gateway_type":1,"gateway":"None","algorithm":2,"key":[1,2,3,4]}}),
    ));
    assert!(validation::encode_response(p, &query, 0, strip_authentication()).is_err());
}

#[test]
fn checked_response_requires_explicit_authentication_removal() {
    let query = message::query("example.com", 1, 0x4242, 0x0100, 1).unwrap();
    for rtype in [24, 250] {
        let mut p = packet();
        p.flags = 0x8180;
        p.additional
            .push(record("example.com", rtype, json!({"Raw":[0, 0, 1, 2]})));
        assert!(validation::encode_response(p.clone(), &query, 65535, Default::default()).is_err());
        let output = validation::encode_response(
            p,
            &query,
            65535,
            message::EncodeOptions {
                strip_message_authentication: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert!(message::parse(&output, false).unwrap().additional.is_empty());
    }
}

#[test]
fn wire_ops_public_ip_base64url_and_prepare_query_stream_target() {
    use crate::wire_ops;

    // Public vs bogon IP checks (including embedded IPv4 in IPv6)
    assert!(wire_ops::is_public_ip_str("8.8.8.8"));
    assert!(wire_ops::is_public_ip_str("2400:cb00::1"));
    assert!(wire_ops::is_public_ip_str("64:ff9b::8.8.8.8"));
    assert_eq!(
        wire_ops::parse_ip_bytes("64:ff9b::8.8.8.8").unwrap().len(),
        16
    );
    for bogon in [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "172.16.0.1",
        "192.168.1.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "::",
        "::1",
        "::ffff:8.8.8.8",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "100::1",
    ] {
        assert!(!wire_ops::is_public_ip_str(bogon), "expected bogon: {bogon}");
    }

    // Canonical base64url round-trip & trailing-bit rejection
    let q = message::query("sub.example.com", 1, 0x1234, 0x0100, 1).unwrap();
    let b64 = wire_ops::encode_base64url(&q);
    assert!(!b64.contains('='));
    assert_eq!(wire_ops::decode_base64url(&b64, 65535).unwrap(), q);
    assert!(wire_ops::decode_base64url("AB", 65535).is_err()); // non-zero trailing bits
    assert!(
        wire_ops::decode_base64url(&b64, q.len() - 1)
            .unwrap_err()
            .starts_with("URI_TOO_LONG:")
    );

    // prepare_query_wire injects OPT(4096, DO=1) + masked ECS, and supports native StreamTarget TCP framing
    let prepared =
        wire_ops::prepare_query_wire(&q, Some("203.0.114.77"), 24, 56, 4096, 1, false).unwrap();
    let parsed = message::parse(&prepared, false).unwrap();
    assert_eq!(parsed.additional.len(), 1);
    assert_eq!(parsed.additional[0].class, 4096);
    assert_ne!(parsed.additional[0].ttl & 0x8000, 0);
    let opt_json = rdata_to_json(&parsed.additional[0].rdata);
    let ecs_bytes: Vec<u8> = serde_json::from_value(opt_json["Opt"]["options"][0]["data"].clone()).unwrap();
    assert_eq!(
        edns::decode_ecs(&ecs_bytes).unwrap().address,
        "203.0.114.0"
    );

    // Second call with already-prepared wire hits fast zero-rebuild passthrough
    let passthrough =
        wire_ops::prepare_query_wire(&prepared, Some("1.1.1.1"), 24, 56, 4096, 1, false).unwrap();
    assert_eq!(passthrough, prepared);

    // do_mode = 0 clears existing DO=1 -> DO=0; do_mode = 2 preserves existing DO bit
    let cleared_do = wire_ops::prepare_query_wire(&prepared, None, 24, 56, 4096, 0, false).unwrap();
    let parsed_cleared = message::parse(&cleared_do, false).unwrap();
    assert_eq!(parsed_cleared.additional[0].ttl & 0x8000, 0);
    let preserved_do1 = wire_ops::prepare_query_wire(&prepared, None, 24, 56, 4096, 2, false).unwrap();
    assert_eq!(preserved_do1, prepared);
    let preserved_do0 = wire_ops::prepare_query_wire(&cleared_do, None, 24, 56, 4096, 2, false).unwrap();
    assert_eq!(preserved_do0, cleared_do);
    let preserved_no_opt = wire_ops::prepare_query_wire(&q, None, 24, 56, 4096, 2, false).unwrap();
    assert_eq!(message::parse(&preserved_no_opt, false).unwrap().additional[0].ttl & 0x8000, 0);

    // Native StreamTarget 2-byte big-endian TCP framing
    let tcp_framed =
        wire_ops::prepare_query_wire(&q, Some("203.0.114.77"), 24, 56, 4096, 1, true).unwrap();
    assert_eq!(tcp_framed.len(), prepared.len() + 2);
    assert_eq!(
        usize::from(u16::from_be_bytes([tcp_framed[0], tcp_framed[1]])),
        prepared.len()
    );
    assert_eq!(&tcp_framed[2..], prepared.as_slice());
}

#[test]
fn wire_ops_compressed_ip_and_error_responses() {
    use crate::wire_ops;

    let q = message::query("www.very-long-domain-name.example.com", 1, 0x9999, 0x0110, 1).unwrap();
    let packed = [1u8, 1, 1, 1, 8, 8, 8, 8, 9, 9, 9, 9];
    let ip_resp = wire_ops::build_ip_response_wire(&q, 1, &packed, 60, 0).unwrap();

    // Verify StaticCompressor compressed all 3 Answer owner names to 2-byte pointers (`0xC00C`):
    // Header (12) + Question (39 + 4 = 43) + 3 * (2B ptr + 10B type/class/ttl/rdlen + 4B IPv4 = 16B) = 103 bytes!
    assert!(ip_resp.len() < 110, "expected compressed wire, got {} bytes", ip_resp.len());
    let extracted = validation::extract_ips(&ip_resp, Some(1)).unwrap();
    assert_eq!(extracted.len(), 3);
    assert_eq!(extracted[0].address, "1.1.1.1");
    assert_eq!(extracted[2].address, "9.9.9.9");

    // Error response with client OPT attaches EDE; truncated 3-byte wire falls back to 12-byte header
    let q_with_opt = wire_ops::prepare_query_wire(&q, None, 24, 56, 4096, 1, false).unwrap();
    let sf = wire_ops::build_error_response_wire(
        &q_with_opt,
        2,
        Some(17),
        Some("Filtered"),
        4096,
        true,
    )
    .unwrap();
    let parsed_sf = message::parse(&sf, false).unwrap();
    assert_eq!(parsed_sf.flags & 0x0f, 2);
    assert_eq!(parsed_sf.additional.len(), 1);

    let fallback =
        wire_ops::build_error_response_wire(&[0xab, 0xcd, 0x01], 2, Some(17), None, 4096, true)
            .unwrap();
    assert_eq!(fallback.len(), 12);
    assert_eq!(&fallback[0..2], &[0xab, 0xcd]);
    assert_eq!(fallback[3] & 0x0f, 2);
}

#[test]
fn ech_wire_parse_inspect_and_rewrite() {
    use crate::ech;

    // Construct valid draft-18 ECHConfigList wire bytes
    let pub_name = b"cloudflare-ech.com";
    let mut contents = Vec::new();
    contents.push(1); // config_id
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // X25519
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(&[0x42u8; 32]);
    contents.extend_from_slice(&4u16.to_be_bytes());
    contents.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    contents.push(64);
    contents.push(pub_name.len() as u8);
    contents.extend_from_slice(pub_name);
    contents.extend_from_slice(&0u16.to_be_bytes());

    let mut cfg = Vec::new();
    cfg.extend_from_slice(&0xfe0du16.to_be_bytes());
    cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    cfg.extend_from_slice(&contents);

    let mut ech_list = Vec::new();
    ech_list.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
    ech_list.extend_from_slice(&cfg);

    let parsed = ech::parse_ech_config_list_bytes(&ech_list).unwrap();
    assert_eq!(parsed.configs.len(), 1);

    // Build an HTTPS query & empty NOERROR response -> synthesizes ("built") clean HTTPS answer
    let q = message::query("app.example.com", 65, 0x5555, 0x0100, 1).unwrap();
    let empty_resp = crate::wire_ops::build_ip_response_wire(&q, 1, &[], 60, 0).unwrap();
    let built = ech::rewrite_https_ech_wire(
        &empty_resp,
        &q,
        &ech_list,
        &["h2".into(), "h3".into()],
        false,
        false,
        false,
        300,
    )
    .unwrap();
    assert_eq!(built.status, "built");
    let built_wire = built.wire.unwrap();
    let summary = ech::inspect_https_wire(&built_wire).unwrap();
    assert_eq!(summary.service_mode_count, 1);
    assert_eq!(summary.alpn, vec!["h2".to_string(), "h3".to_string()]);
    assert_eq!(summary.ech_configs, vec![parsed.base64.clone()]);

    // Verify strip_hints + override_alpn on existing ServiceMode HTTPS record
    let overridden = ech::rewrite_https_ech_wire(
        &built_wire,
        &q,
        &ech_list,
        &["h2".into()],
        false,
        true,
        true,
        300,
    )
    .unwrap();
    assert_eq!(overridden.status, "injected");
    let over_summary = ech::inspect_https_wire(&overridden.wire.unwrap()).unwrap();
    assert_eq!(over_summary.alpn, vec!["h2".to_string()]);
    assert_eq!(over_summary.ech_configs, vec![parsed.base64]);
}

#[test]
fn prepare_query_wire_strips_hop_by_hop_clamps_ecs_and_rejects_bad_scope() {
    use crate::wire_ops;

    // 1. Reject query ECS with scope_prefix != 0 (RFC 7871 §6)
    let mut p_bad_scope = packet();
    p_bad_scope.additional.push(message::Record {
        name: ".".into(),
        rtype: 41,
        class: 4096,
        ttl: 0x8000,
        rdata: rdata_from_json(json!({"Opt":{"options":[
            {"code": 8, "data": [0, 1, 24, 24, 203, 0, 114]}
        ]}})),
        data: None,
    });
    let q_bad_scope = message::encode(p_bad_scope, Default::default()).unwrap();
    let scope_err =
        wire_ops::prepare_query_wire(&q_bad_scope, Some("8.8.8.8"), 24, 56, 4096, 1, false)
            .unwrap_err();
    assert!(scope_err.contains("scope prefix-length must be 0"), "{scope_err}");

    // 2. Strip COOKIE(10), TCP_KEEPALIVE(11), PADDING(12), CHAIN(13) even when udp_size=4096 & DO=1
    let mut p_hop = packet();
    p_hop.additional.push(message::Record {
        name: ".".into(),
        rtype: 41,
        class: 4096,
        ttl: 0x8000,
        rdata: rdata_from_json(json!({"Opt":{"options":[
            {"code": 10, "data": [1, 2, 3, 4, 5, 6, 7, 8]},
            {"code": 11, "data": [0, 100]},
            {"code": 12, "data": [1, 2, 3, 4]},
            {"code": 13, "data": [0]},
            {"code": 65001, "data": [0xaa, 0xbb]}
        ]}})),
        data: None,
    });
    let q_hop = message::encode(p_hop, Default::default()).unwrap();
    let prep_hop =
        wire_ops::prepare_query_wire(&q_hop, None, 24, 56, 4096, 1, false).unwrap();
    let parsed_hop = message::parse(&prep_hop, false).unwrap();
    let hop_opts = rdata_to_json(&parsed_hop.additional[0].rdata)["Opt"]["options"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(hop_opts.len(), 1);
    assert_eq!(hop_opts[0]["code"], 65001);

    // 3. Preserve 0.0.0.0/0 and ::/0 privacy opt-out and NEVER overwrite with client_ip
    for opt_out_addr in ["0.0.0.0", "::"] {
        let ecs_raw = edns::encode_ecs(edns::Ecs {
            address: opt_out_addr.into(),
            source_prefix: 0,
            scope_prefix: 0,
        })
        .unwrap();
        let mut p = packet();
        p.additional.push(message::Record {
            name: ".".into(),
            rtype: 41,
            class: 4096,
            ttl: 0x8000,
            rdata: rdata_from_json(json!({"Opt":{"options":[{"code": 8, "data": ecs_raw}]}})),
            data: None,
        });
        let q_wire = message::encode(p, Default::default()).unwrap();
        let prep = wire_ops::prepare_query_wire(
            &q_wire,
            Some("203.0.114.77"),
            24,
            56,
            4096,
            1,
            false,
        )
        .unwrap();
        let parsed = message::parse(&prep, false).unwrap();
        let opts = rdata_to_json(&parsed.additional[0].rdata)["Opt"]["options"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(opts.len(), 1);
        let out_ecs_bytes: Vec<u8> = serde_json::from_value(opts[0]["data"].clone()).unwrap();
        let decoded = edns::decode_ecs(&out_ecs_bytes).unwrap();
        assert_eq!(decoded.source_prefix, 0);
        assert_eq!(decoded.scope_prefix, 0);
        assert_eq!(decoded.address, opt_out_addr);
    }

    // 4. Clamp /32 -> /24 and /128 -> /56 (zeroing trailing host bits) without overwriting with client_ip
    for (in_addr, in_prefix, expected_addr, expected_prefix) in [
        ("198.51.101.99", 32u8, "198.51.101.0", 24u8),
        ("198.51.101.0", 16u8, "198.51.101.0", 16u8), // narrower preserved as-is
        ("2400:cb00:2048:1::abcd", 128u8, "2400:cb00:2048::", 56u8),
        ("2400:cb00:2048::", 48u8, "2400:cb00:2048::", 48u8), // narrower preserved as-is
    ] {
        let ecs_raw = edns::encode_ecs(edns::Ecs {
            address: in_addr.into(),
            source_prefix: in_prefix,
            scope_prefix: 0,
        })
        .unwrap();
        let mut p = packet();
        p.additional.push(message::Record {
            name: ".".into(),
            rtype: 41,
            class: 4096,
            ttl: 0x8000,
            rdata: rdata_from_json(json!({"Opt":{"options":[{"code": 8, "data": ecs_raw}]}})),
            data: None,
        });
        let q_wire = message::encode(p, Default::default()).unwrap();
        let prep =
            wire_ops::prepare_query_wire(&q_wire, Some("8.8.8.8"), 24, 56, 4096, 1, false)
                .unwrap();
        let parsed = message::parse(&prep, false).unwrap();
        let opts = rdata_to_json(&parsed.additional[0].rdata)["Opt"]["options"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(opts.len(), 1);
        let out_ecs_bytes: Vec<u8> = serde_json::from_value(opts[0]["data"].clone()).unwrap();
        let decoded = edns::decode_ecs(&out_ecs_bytes).unwrap();
        assert_eq!(decoded.source_prefix, expected_prefix);
        assert_eq!(decoded.scope_prefix, 0);
        let expected_canonical = edns::decode_ecs(
            &edns::encode_ecs(edns::Ecs {
                address: expected_addr.into(),
                source_prefix: expected_prefix,
                scope_prefix: 0,
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(decoded, expected_canonical);
    }
}

#[test]
fn sanitize_doh_response_wire_privacy_dnssec_padding_and_cache_ttl() {
    use crate::wire_ops;

    let rows: Value = serde_json::from_str(include_str!("../../test/fixtures/records.json")).unwrap();
    let rrsig_a_bytes: Vec<u8> = serde_json::from_value(
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| r["rtype"] == 46)
            .unwrap()["bytes"]
            .clone(),
    )
    .unwrap();
    let nsec_bytes: Vec<u8> = serde_json::from_value(
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| r["rtype"] == 47)
            .unwrap()["bytes"]
            .clone(),
    )
    .unwrap();

    // Client query with OPT(4096), DO=0, NO ECS, ID=0x7777, RD=1, CD=1
    let mut q_opt_no_ecs = packet();
    q_opt_no_ecs.id = 0x7777;
    q_opt_no_ecs.flags = 0x0110; // RD | CD
    q_opt_no_ecs.additional.push(message::Record {
        name: ".".into(),
        rtype: 41,
        class: 4096,
        ttl: 0, // DO=0
        rdata: rdata_from_json(json!({"Opt":{"options":[]}})),
        data: None,
    });
    let q_opt_no_ecs_wire = message::encode(q_opt_no_ecs, Default::default()).unwrap();

    // Upstream response with different ID, AD=1, A(ttl=120), A(ttl=45), RRSIG(ttl=10), NSEC in auth,
    // TSIG in additional, and OPT carrying server-injected ECS + COOKIE + KEEPALIVE + PADDING + EDE
    let server_ecs = edns::encode_ecs(edns::Ecs {
        address: "203.0.114.0".into(),
        source_prefix: 24,
        scope_prefix: 24,
    })
    .unwrap();
    let ede_bytes = edns::encode_ede(edns::Ede {
        code: 15,
        text: "Blocked".into(),
    })
    .unwrap();

    let mut upstream = packet();
    upstream.id = 0x1111;
    upstream.flags = 0x80a0; // QR | RA | AD (RD=0, CD=0)
    upstream.answers.push(message::Record {
        name: "example.com".into(),
        rtype: 1,
        class: 1,
        ttl: 120,
        rdata: rdata_from_json(json!({"A":{"addr":"1.1.1.1"}})),
        data: None,
    });
    upstream.answers.push(message::Record {
        name: "example.com".into(),
        rtype: 1,
        class: 1,
        ttl: 45,
        rdata: rdata_from_json(json!({"A":{"addr":"1.0.0.1"}})),
        data: None,
    });
    upstream.answers.push(message::Record {
        name: "example.com".into(),
        rtype: 46,
        class: 1,
        ttl: 10, // RRSIG stripped for DO=0 client -> must NOT lower min_answer_ttl to 10!
        rdata: rdata::decode_bytes(46, &rrsig_a_bytes).unwrap(),
        data: None,
    });
    upstream.authority.push(message::Record {
        name: "example.com".into(),
        rtype: 47,
        class: 1,
        ttl: 30,
        rdata: rdata::decode_bytes(47, &nsec_bytes).unwrap(),
        data: None,
    });
    upstream.additional.push(message::Record {
        name: ".".into(),
        rtype: 41,
        class: 4096,
        ttl: 0x0000_8000, // upstream had DO=1
        rdata: rdata_from_json(json!({"Opt":{"options":[
            {"code": 8, "data": server_ecs},
            {"code": 10, "data": [1,2,3,4,5,6,7,8]},
            {"code": 11, "data": [0, 50]},
            {"code": 12, "data": [9, 9, 9]},
            {"code": 13, "data": [0]},
            {"code": 15, "data": ede_bytes}
        ]}})),
        data: None,
    });
    let mut upstream_wire = message::encode(upstream.clone(), Default::default()).unwrap();
    // Append a valid raw TSIG(250) record and SIG(0)(24, type_covered=0) record to Additional
    let arcount = u16::from_be_bytes([upstream_wire[10], upstream_wire[11]]) + 2;
    upstream_wire[10..12].copy_from_slice(&arcount.to_be_bytes());
    let mut sig0_rdata = vec![0, 0, 15, 0, 0, 0, 0, 0, 0x71, 0, 0, 0, 0x65, 0, 0, 0, 0x04, 0xd2, 0];
    sig0_rdata.extend_from_slice(&[0x42; 64]);
    // owner ".", type 24, class 1, ttl 0, rdlen, sig0_rdata
    upstream_wire.extend_from_slice(&[0, 0, 24, 0, 1, 0, 0, 0, 0]);
    upstream_wire.extend_from_slice(&(sig0_rdata.len() as u16).to_be_bytes());
    upstream_wire.extend_from_slice(&sig0_rdata);
    // owner ".", type 250 (TSIG), class 255 (ANY), ttl 0
    let mut tsig_rdata = vec![
        11, b'h', b'm', b'a', b'c', b'-', b's', b'h', b'a', b'2', b'5', b'6', 0, // alg
        0, 0, 0, 0, 0, 1, // time signed
        0x01, 0x2c, // fudge 300
        0, 32, // mac len
    ];
    tsig_rdata.extend_from_slice(&[0x42; 32]);
    tsig_rdata.extend_from_slice(&[0x11, 0x11, 0, 0, 0, 0]); // orig id, error, other len
    upstream_wire.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0]);
    upstream_wire.extend_from_slice(&(tsig_rdata.len() as u16).to_be_bytes());
    upstream_wire.extend_from_slice(&tsig_rdata);

    // Sanitize with 468B padding for DO=0, !clientHadEcs client
    let res1 = wire_ops::sanitize_doh_response_wire(&upstream_wire, &q_opt_no_ecs_wire, Some(468))
        .unwrap();
    assert_eq!(res1.rcode, 0);
    assert_eq!(res1.cache_ttl, Some(45));
    assert_eq!(res1.wire.len(), 468);
    let p1 = message::parse(&res1.wire, false).unwrap();
    assert_eq!(p1.id, 0x7777);
    assert_ne!(p1.flags & 0x0100, 0); // RD aligned to query
    assert_ne!(p1.flags & 0x0010, 0); // CD aligned to query
    assert_ne!(p1.flags & 0x0020, 0); // AD preserved per RFC 6840 §5.7
    assert_eq!(p1.answers.len(), 2); // RRSIG stripped!
    assert!(p1.authority.is_empty()); // NSEC stripped!
    assert_eq!(p1.additional.len(), 1); // TSIG stripped, only OPT kept
    assert_eq!(p1.additional[0].ttl & 0x8000, 0); // DO=0 aligned to client
    let p1_opts = rdata_to_json(&p1.additional[0].rdata)["Opt"]["options"]
        .as_array()
        .unwrap()
        .clone();
    let p1_codes: Vec<u64> = p1_opts.iter().map(|o| o["code"].as_u64().unwrap()).collect();
    assert_eq!(p1_codes, vec![15, 12]); // ECS/COOKIE/KEEPALIVE/CHAIN stripped; EDE + fresh PADDING kept!

    // Same upstream with DO=1 + clientHadEcs=true -> RRSIG, NSEC, and ECS are KEPT!
    let mut q_do_ecs = packet();
    q_do_ecs.id = 0x8888;
    q_do_ecs.additional.push(message::Record {
        name: ".".into(),
        rtype: 41,
        class: 4096,
        ttl: 0x8000, // DO=1
        rdata: rdata_from_json(json!({"Opt":{"options":[
            {"code": 8, "data": [0, 1, 24, 0, 203, 0, 114]}
        ]}})),
        data: None,
    });
    let q_do_ecs_wire = message::encode(q_do_ecs, Default::default()).unwrap();
    let res2 =
        wire_ops::sanitize_doh_response_wire(&upstream_wire, &q_do_ecs_wire, Some(468)).unwrap();
    assert_eq!(res2.cache_ttl, Some(10)); // RRSIG kept (ttl=10)
    assert_eq!(res2.wire.len() % 468, 0);
    let p2 = message::parse(&res2.wire, false).unwrap();
    assert_eq!(p2.answers.len(), 3);
    assert_eq!(p2.authority.len(), 1);
    assert_ne!(p2.additional[0].ttl & 0x8000, 0);
    let p2_codes: Vec<u64> = rdata_to_json(&p2.additional[0].rdata)["Opt"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["code"].as_u64().unwrap())
        .collect();
    assert_eq!(p2_codes, vec![8, 15, 12]);

    // Client OPT with small UDP payload size (class=300 -> clamped to 512) and response ~490B -> pads to 512, never 936!
    let mut q_512 = packet();
    q_512.additional.push(message::Record {
        name: ".".into(),
        rtype: 41,
        class: 300, // clamped to 512 per RFC 6891 §6.2.3
        ttl: 0,
        rdata: rdata_from_json(json!({"Opt":{"options":[]}})),
        data: None,
    });
    let q_512_wire = message::encode(q_512, Default::default()).unwrap();
    let mut med_resp = packet();
    med_resp.flags = 0x8180;
    med_resp.answers.push(message::Record {
        name: "example.com".into(),
        rtype: 16,
        class: 1,
        ttl: 100,
        rdata: rdata::decode_bytes(16, &{
            let mut v = vec![220u8];
            v.extend_from_slice(&[b'x'; 220]);
            v.push(220);
            v.extend_from_slice(&[b'y'; 220]);
            v
        })
        .unwrap(),
        data: None,
    });
    let med_resp_wire = message::encode(med_resp, Default::default()).unwrap();
    // Notice med_resp_wire has NO OPT, so sanitize synthesizes OPT AND clamps padding to 512!
    let res_clamped =
        wire_ops::sanitize_doh_response_wire(&med_resp_wire, &q_512_wire, Some(468)).unwrap();
    assert_eq!(res_clamped.wire.len(), 512);

    // Client sent 0.0.0.0/0 opt-out and upstream omitted OPT -> synthesizes OPT and echoes 0.0.0.0/0 scope=0
    let mut q_opt_out = packet();
    q_opt_out.additional.push(message::Record {
        name: ".".into(),
        rtype: 41,
        class: 1232,
        ttl: 0,
        rdata: rdata_from_json(json!({"Opt":{"options":[
            {"code": 8, "data": [0, 1, 0, 0]}
        ]}})),
        data: None,
    });
    let q_opt_out_wire = message::encode(q_opt_out, Default::default()).unwrap();
    let res_echo =
        wire_ops::sanitize_doh_response_wire(&med_resp_wire, &q_opt_out_wire, None).unwrap();
    let p_echo = message::parse(&res_echo.wire, false).unwrap();
    let echo_opts = rdata_to_json(&p_echo.additional[0].rdata)["Opt"]["options"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(echo_opts.len(), 1);
    assert_eq!(echo_opts[0]["code"], 8);
    assert_eq!(echo_opts[0]["data"], json!([0, 1, 0, 0]));

    // Negative NXDOMAIN response with SOA in Authority -> cache_ttl = min(soa_rr_ttl, soa_minimum)
    let q_plain = message::query("missing.example.com", 1, 0x3333, 0x0100, 1).unwrap();
    let soa_rdata = rdata::encode_json(
        6,
        &json!({
            "Soa": {
                "mname": "ns1.example.com",
                "rname": "admin.example.com",
                "serial": 1,
                "refresh": 3600,
                "retry": 600,
                "expire": 86400,
                "minimum": 180
            }
        }),
    )
    .unwrap();
    let mut nx_resp = message::parse(&q_plain, false).unwrap();
    nx_resp.flags = 0x8183; // NXDOMAIN
    nx_resp.authority.push(message::Record {
        name: "example.com".into(),
        rtype: 6,
        class: 1,
        ttl: 600,
        rdata: rdata::decode_bytes(6, &soa_rdata).unwrap(),
        data: None,
    });
    nx_resp.additional.push(message::Record {
        name: ".".into(),
        rtype: 41,
        class: 4096,
        ttl: 0,
        rdata: rdata_from_json(json!({"Opt":{"options":[]}})),
        data: None,
    });
    let nx_wire = message::encode(nx_resp, Default::default()).unwrap();

    // Notice q_plain has clientHadOpt = false and rcode = 3 <= 15 -> OPT MUST be stripped and NO padding added!
    let res_nx = wire_ops::sanitize_doh_response_wire(&nx_wire, &q_plain, Some(468)).unwrap();
    assert_eq!(res_nx.rcode, 3);
    assert_eq!(res_nx.cache_ttl, Some(180)); // min(600, 180)
    let p_nx = message::parse(&res_nx.wire, false).unwrap();
    assert!(p_nx.additional.is_empty()); // OPT stripped for non-EDNS client!

    // BADVERS = 16 with clientHadOpt = false -> OPT MUST be kept to carry extended RCODE 16 (unpadded), cache_ttl = None!
    let badvers_wire =
        wire_ops::build_error_response_wire(&q_plain, 16, None, None, 1232, true).unwrap();
    let res_bv =
        wire_ops::sanitize_doh_response_wire(&badvers_wire, &q_plain, Some(468)).unwrap();
    assert_eq!(res_bv.rcode, 16);
    assert_eq!(res_bv.cache_ttl, None);
    let p_bv = message::parse(&res_bv.wire, false).unwrap();
    assert_eq!(p_bv.additional.len(), 1);
    assert_eq!(p_bv.additional[0].rtype, 41);
    assert_ne!(res_bv.wire.len() % 468, 0);
}

#[test]
fn ech_rewrite_preserves_alias_skips_third_party_targets_and_cleans_no_default_alpn() {
    use crate::ech;

    let pub_name = b"cloudflare-ech.com";
    let mut contents = Vec::new();
    contents.push(1);
    contents.extend_from_slice(&0x0020u16.to_be_bytes());
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(&[0x42u8; 32]);
    contents.extend_from_slice(&4u16.to_be_bytes());
    contents.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    contents.push(64);
    contents.push(pub_name.len() as u8);
    contents.extend_from_slice(pub_name);
    contents.extend_from_slice(&0u16.to_be_bytes());
    let mut cfg = Vec::new();
    cfg.extend_from_slice(&0xfe0du16.to_be_bytes());
    cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    cfg.extend_from_slice(&contents);
    let mut ech_list = Vec::new();
    ech_list.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
    ech_list.extend_from_slice(&cfg);

    let q = message::query("app.example.com", 65, 0x5555, 0x0100, 1).unwrap();

    // 1. AliasMode (priority == 0) is preserved untouched when strip_cname == false
    let mut alias_pkt = message::parse(&q, false).unwrap();
    alias_pkt.flags = 0x8180;
    alias_pkt.answers.push(record(
        "app.example.com",
        65,
        json!({"Https":{"priority": 0, "target": "svc.example.net", "params": []}}),
    ));
    let alias_wire = message::encode(alias_pkt, Default::default()).unwrap();
    let alias_res = ech::rewrite_https_ech_wire(
        &alias_wire,
        &q,
        &ech_list,
        &["h2".into()],
        false,
        false,
        false,
        300,
    )
    .unwrap();
    assert!(!alias_res.changed);
    assert_eq!(alias_res.status, "unchanged");
    assert!(alias_res.wire.is_none());

    // 2. Third-party-only ServiceMode record is NOT modified, changed == false, RRSIG & AD preserved
    let rows: Value = serde_json::from_str(include_str!("../../test/fixtures/records.json")).unwrap();
    let mut https_sig: Vec<u8> = serde_json::from_value(
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| r["rtype"] == 46)
            .unwrap()["bytes"]
            .clone(),
    )
    .unwrap();
    https_sig[0] = 0;
    https_sig[1] = 65; // type_covered = HTTPS (65)

    let mut third_party_pkt = message::parse(&q, false).unwrap();
    third_party_pkt.flags = 0x81a0; // AD=1
    third_party_pkt.answers.push(record(
        "app.example.com",
        65,
        json!({"Https":{"priority": 2, "target": "backup.other-cdn.example", "params": [
            {"key": 1, "data": [2, b'h', b'2']}
        ]}}),
    ));
    third_party_pkt.answers.push(message::Record {
        name: "app.example.com".into(),
        rtype: 46,
        class: 1,
        ttl: 60,
        rdata: rdata::decode_bytes(46, &https_sig).unwrap(),
        data: None,
    });
    let third_party_wire = message::encode(third_party_pkt, Default::default()).unwrap();
    let tp_res = ech::rewrite_https_ech_wire(
        &third_party_wire,
        &q,
        &ech_list,
        &["h3".into()],
        false,
        true,
        true,
        300,
    )
    .unwrap();
    assert!(!tp_res.changed);
    assert_eq!(tp_res.status, "unchanged");
    assert!(tp_res.wire.is_none());

    // 3. Mixed self-targeted (target = "APP.EXAMPLE.COM") + third-party ServiceMode + no-default-alpn(2) in mandatory(0)
    let mut mixed_pkt = message::parse(&q, false).unwrap();
    mixed_pkt.flags = 0x81a0;
    mixed_pkt.answers.push(record(
        "app.example.com",
        65,
        json!({"Https":{"priority": 1, "target": "APP.EXAMPLE.COM", "params": [
            {"key": 0, "data": [0, 1, 0, 2]},
            {"key": 1, "data": [2, b'h', b'3']},
            {"key": 2, "data": []}
        ]}}),
    ));
    mixed_pkt.answers.push(record(
        "app.example.com",
        65,
        json!({"Https":{"priority": 2, "target": "backup.other-cdn.example", "params": [
            {"key": 1, "data": [2, b'h', b'3']},
            {"key": 4, "data": [198, 51, 100, 9]}
        ]}}),
    ));
    let mixed_wire = message::encode(mixed_pkt, Default::default()).unwrap();
    let mixed_res = ech::rewrite_https_ech_wire(
        &mixed_wire,
        &q,
        &ech_list,
        &["h2".into()],
        false,
        true,
        true,
        300,
    )
    .unwrap();
    assert!(mixed_res.changed);
    assert_eq!(mixed_res.status, "injected");
    let mixed_parsed = message::parse(mixed_res.wire.as_ref().unwrap(), false).unwrap();
    assert_eq!(mixed_parsed.answers.len(), 2);

    // Self-targeted record: key 2 (no-default-alpn) stripped, mandatory updated to [1], ALPN = h2, ECH injected
    let self_params = rdata_to_json(&mixed_parsed.answers[0].rdata)["Https"]["params"]
        .as_array()
        .unwrap()
        .clone();
    let self_keys: Vec<u64> = self_params.iter().map(|p| p["key"].as_u64().unwrap()).collect();
    assert_eq!(self_keys, vec![0, 1, 5]);
    assert_eq!(self_params[0]["data"], json!([0, 1]));
    assert_eq!(self_params[1]["data"], json!([2, b'h', b'2']));

    // Third-party target record: completely untouched (still ALPN=h3, still ipv4hint, no ECH)
    let tp_params = rdata_to_json(&mixed_parsed.answers[1].rdata)["Https"]["params"]
        .as_array()
        .unwrap()
        .clone();
    let tp_keys: Vec<u64> = tp_params.iter().map(|p| p["key"].as_u64().unwrap()).collect();
    assert_eq!(tp_keys, vec![1, 4]);
}

#[test]
fn svcb_remove_param_prunes_mandatory_and_ech_filter_reassembles() {
    let mut params = vec![
        svcb::Param { key: 0, data: vec![0, 4, 0, 6] },
        svcb::Param { key: 1, data: vec![2, b'h', b'2'] },
        svcb::Param { key: 4, data: vec![1, 1, 1, 1] },
        svcb::Param { key: 6, data: vec![0; 16] },
    ];
    assert!(svcb::remove_param(&mut params, 4));
    assert_eq!(params[0].key, 0);
    assert_eq!(params[0].data, vec![0, 6]);
    assert!(svcb::remove_param(&mut params, 6));
    assert_eq!(params.iter().map(|p| p.key).collect::<Vec<_>>(), vec![1]);

    let make_entry = |id: u8, name: &[u8]| -> Vec<u8> {
        let mut contents = vec![id, 0x00, 0x20, 0x00, 32];
        contents.extend_from_slice(&[id; 32]);
        contents.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 64, name.len() as u8]);
        contents.extend_from_slice(name);
        contents.extend_from_slice(&[0x00, 0x00]);
        let mut entry = Vec::new();
        entry.extend_from_slice(&0xfe0du16.to_be_bytes());
        entry.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        entry.extend_from_slice(&contents);
        entry
    };
    let e1 = make_entry(1, b"alpha.example");
    let e2 = make_entry(2, b"beta.example");
    let mut list = Vec::new();
    list.extend_from_slice(&((e1.len() + e2.len()) as u16).to_be_bytes());
    list.extend_from_slice(&e1);
    list.extend_from_slice(&e2);

    let filtered = crate::ech::filter_ech_config_list_bytes(&list, Some("BETA.EXAMPLE.")).unwrap();
    let reparsed = crate::ech::parse_ech_config_list_bytes(&filtered.bytes).unwrap();
    assert_eq!(reparsed.configs.len(), 1);
    assert!(matches!(&reparsed.configs[0], crate::ech::ParsedEchConfigDto::Known { config_id: 2, public_name, .. } if public_name == "beta.example"));
}

#[test]
fn build_query_with_options_and_pad_message_wire_are_zero_json() {
    use crate::wire_ops;

    let q_wire = wire_ops::build_query_with_options_wire(
        "fast.example",
        65,
        0x1337,
        0x0100,
        1,
        true,
        4096,
        true,
        Some("203.0.114.99"),
        24,
        56,
        None,
        0,
        0,
        Some(128),
        false,
    )
    .unwrap();
    assert_eq!(q_wire.len() % 128, 0);
    let bin = validation::inspect_wire_bin(&q_wire, None).unwrap();
    assert_eq!(u16::from_be_bytes([bin[0], bin[1]]), 0x1337);
    assert_ne!(bin[14] & 2, 0); // has_edns
    assert_ne!(bin[14] & 4, 0); // DO=1
    assert_ne!(bin[14] & 8, 0); // client_ecs

    let padded = wire_ops::pad_message_wire(&q_wire, Some(256), Some(1400)).unwrap();
    assert_eq!(padded.len() % 256, 0);
    let parsed = message::parse(&padded, false).unwrap();
    assert_eq!(parsed.additional[0].class, 1400);
}

#[test]
fn wasm_packet_rewrite_query_clears_ad_and_clone_packet_isolates_state() {
    use crate::packet::WasmPacket;

    let mut pkt = packet();
    pkt.flags = 0x81a0; // QR | RD | RA | AD
    pkt.answers
        .push(record("example.com", 1, json!({"A":{"addr":"1.2.3.4"}})));
    let wire = message::encode(pkt, Default::default()).unwrap();

    let mut wp = WasmPacket::from_wire(&wire).unwrap();
    // No-op rewrite preserves AD and questionChanged = false.
    wp.rewrite_query(Some("EXAMPLE.COM.".into()), Some(1), Some(1), 0)
        .unwrap();
    assert_eq!(wp.flags() & 0x0020, 0x0020);
    assert!(!wp.question_changed());

    wp.invalidate_rrset("example.com", 1, 1).unwrap();
    wp.set_pad_block(Some(256), Some(1400)).unwrap();

    let mut cloned = wp.clone_packet();
    cloned
        .rewrite_query(Some("changed.example".into()), Some(28), None, 0)
        .unwrap();
    assert!(cloned.question_changed());
    assert_eq!(cloned.flags() & 0x0020, 0);
    assert_eq!(
        cloned.invalidated_rrsets_json().unwrap(),
        wp.invalidated_rrsets_json().unwrap()
    );

    // Original WasmPacket remains untouched by mutations on the clone.
    assert!(!wp.question_changed());
    assert_eq!(wp.flags() & 0x0020, 0x0020);
    let orig_padded = wp.to_wire(false, None, false).unwrap();
    assert_eq!(orig_padded.len() % 256, 0);
}
