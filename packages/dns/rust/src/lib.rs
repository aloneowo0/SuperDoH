mod ech;
mod edns;
mod message;
mod rdata;
mod serde_bridge;
mod svcb;
#[cfg(test)]
mod tests;
mod validation;
mod wire_ops;

use domain::base::iana::Rtype;
use serde::{Serialize, de::DeserializeOwned};
use wasm_bindgen::prelude::*;

fn input<T: DeserializeOwned>(json: &str) -> Result<T, JsValue> {
    serde_json::from_str(json).map_err(|e| JsValue::from_str(&e.to_string()))
}
fn output<T: Serialize>(value: Result<T, String>) -> Result<String, JsValue> {
    let value = value.map_err(|e| JsValue::from_str(&e))?;
    serde_json::to_string(&value).map_err(|e| JsValue::from_str(&e.to_string()))
}
fn binary(value: Result<Vec<u8>, String>) -> Result<Vec<u8>, JsValue> {
    value.map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen(js_name = parseMessageJson)]
pub fn parse_message(packet: &[u8], include_display: bool) -> Result<String, JsValue> {
    output(message::parse(packet, include_display))
}

#[wasm_bindgen(js_name = encodeMessageJson)]
pub fn encode_message(json: &str, options: &str) -> Result<Vec<u8>, JsValue> {
    binary(message::encode(input(json)?, input(options)?))
}

#[wasm_bindgen(js_name = encodeResponseJson)]
pub fn encode_response(
    json: &str,
    query: &[u8],
    maximum: u32,
    options: &str,
) -> Result<Vec<u8>, JsValue> {
    let wire = validation::encode_response(input(json)?, query, maximum as usize, input(options)?)
        .map_err(|error| JsValue::from_str(&error))?;
    wire.ok_or(JsValue::NULL)
}

#[wasm_bindgen(js_name = buildQuery)]
pub fn build_query(name: &str, rtype: u16, id: u16, flags: u16, class: u16) -> Result<Vec<u8>, JsValue> {
    binary(message::query(name, rtype, id, flags, class))
}

#[wasm_bindgen(js_name = decodeRdataJson)]
pub fn decode_rdata(rtype: u16, bytes: &[u8]) -> Result<String, JsValue> {
    output(rdata::decode_bytes(rtype, bytes))
}

#[wasm_bindgen(js_name = encodeRdataJson)]
pub fn encode_rdata(rtype: u16, json: &str) -> Result<Vec<u8>, JsValue> {
    binary(rdata::encode_owned(rtype, input(json)?))
}

#[wasm_bindgen(js_name = encodeEcsJson)]
pub fn encode_ecs(json: &str) -> Result<Vec<u8>, JsValue> {
    binary(edns::encode_ecs(input(json)?))
}

#[wasm_bindgen(js_name = decodeEcsJson)]
pub fn decode_ecs(bytes: &[u8]) -> Result<String, JsValue> {
    output(edns::decode_ecs(bytes))
}

#[wasm_bindgen(js_name = encodeEdeJson)]
pub fn encode_ede(json: &str) -> Result<Vec<u8>, JsValue> {
    binary(edns::encode_ede(input(json)?))
}

#[wasm_bindgen(js_name = decodeEdeJson)]
pub fn decode_ede(bytes: &[u8]) -> Result<String, JsValue> {
    output(edns::decode_ede(bytes))
}

#[wasm_bindgen(js_name = encodeCookieJson)]
pub fn encode_cookie(json: &str) -> Result<Vec<u8>, JsValue> {
    binary(edns::encode_cookie(input(json)?))
}

#[wasm_bindgen(js_name = decodeCookieJson)]
pub fn decode_cookie(bytes: &[u8]) -> Result<String, JsValue> {
    output(edns::decode_cookie(bytes))
}

#[wasm_bindgen(js_name = encodeKeepaliveJson)]
pub fn encode_keepalive(json: &str) -> Result<Vec<u8>, JsValue> {
    binary(edns::encode_keepalive(input(json)?))
}

#[wasm_bindgen(js_name = decodeKeepaliveJson)]
pub fn decode_keepalive(bytes: &[u8]) -> Result<String, JsValue> {
    output(edns::decode_keepalive(bytes))
}

#[wasm_bindgen(js_name = encodePadding)]
pub fn encode_padding(length: u16) -> Result<Vec<u8>, JsValue> {
    binary(edns::encode_padding(length))
}

#[wasm_bindgen(js_name = decodePadding)]
pub fn decode_padding(bytes: &[u8]) -> Result<u16, JsValue> {
    edns::decode_padding(bytes).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen(js_name = encodeSvcParamJson)]
pub fn encode_svc_param(key: u16, json: &str) -> Result<Vec<u8>, JsValue> {
    binary(svcb::encode_param_json(key, json))
}

#[wasm_bindgen(js_name = decodeSvcParamJson)]
pub fn decode_svc_param(key: u16, bytes: &[u8]) -> Result<String, JsValue> {
    output(svcb::decode_param(key, bytes))
}

#[wasm_bindgen(js_name = validateMessageJson)]
pub fn validate_message(bytes: &[u8]) -> Result<String, JsValue> {
    output(validation::validate(bytes, None))
}

#[wasm_bindgen(js_name = matchResponseJson)]
pub fn match_response(bytes: &[u8], query: &[u8]) -> Result<String, JsValue> {
    output(validation::validate(bytes, Some(query)))
}

#[wasm_bindgen(js_name = extractIpsJson)]
pub fn extract_ips(bytes: &[u8], rtype: Option<u16>) -> Result<String, JsValue> {
    output(validation::extract_ips(bytes, rtype))
}

#[wasm_bindgen(js_name = toDnsJson)]
pub fn to_dns_json(bytes: &[u8]) -> Result<String, JsValue> {
    output(validation::dns_json(bytes))
}

#[wasm_bindgen(js_name = typeCode)]
pub fn type_code(name: &str) -> Result<u16, JsValue> {
    name.parse::<Rtype>()
        .map(|t| t.to_int())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen(js_name = typeName)]
pub fn type_name(code: u16) -> String {
    Rtype::from_int(code).to_string()
}

#[wasm_bindgen(js_name = parseIpBytes)]
pub fn parse_ip_bytes(ip: &str) -> Option<Vec<u8>> {
    wire_ops::parse_ip_bytes(ip)
}

#[wasm_bindgen(js_name = isPublicIp)]
pub fn is_public_ip(ip: &str) -> bool {
    wire_ops::is_public_ip_str(ip)
}

#[wasm_bindgen(js_name = encodeDnsBase64Url)]
pub fn encode_dns_base64url(bytes: &[u8]) -> String {
    wire_ops::encode_base64url(bytes)
}

#[wasm_bindgen(js_name = decodeDnsBase64Url)]
pub fn decode_dns_base64url(value: &str, max_bytes: u32) -> Result<Vec<u8>, JsValue> {
    binary(wire_ops::decode_base64url(value, max_bytes as usize))
}

#[wasm_bindgen(js_name = prepareQueryWire)]
pub fn prepare_query_wire(
    query_wire: &[u8],
    client_ip: Option<String>,
    v4_prefix: u8,
    v6_prefix: u8,
    udp_payload_size: u16,
    dnssec_ok: bool,
    tcp_framed: bool,
) -> Result<Vec<u8>, JsValue> {
    binary(wire_ops::prepare_query_wire(
        query_wire,
        client_ip.as_deref(),
        v4_prefix,
        v6_prefix,
        udp_payload_size,
        dnssec_ok,
        tcp_framed,
    ))
}

#[wasm_bindgen(js_name = buildErrorResponseWire)]
pub fn build_error_response_wire(
    query_wire: &[u8],
    rcode: u16,
    ede_code: Option<u16>,
    ede_text: Option<String>,
    udp_payload_size: u16,
    require_client_opt_for_ede: bool,
) -> Result<Vec<u8>, JsValue> {
    binary(wire_ops::build_error_response_wire(
        query_wire,
        rcode,
        ede_code,
        ede_text.as_deref(),
        udp_payload_size,
        require_client_opt_for_ede,
    ))
}

#[wasm_bindgen(js_name = buildIpResponseWire)]
pub fn build_ip_response_wire(
    query_wire: &[u8],
    rtype: u16,
    packed_ips: &[u8],
    ttl: u32,
    rcode: u16,
) -> Result<Vec<u8>, JsValue> {
    binary(wire_ops::build_ip_response_wire(
        query_wire, rtype, packed_ips, ttl, rcode,
    ))
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = Object)]
    type JsObject;

    #[wasm_bindgen(constructor, js_class = "Object")]
    fn new() -> JsObject;

    #[wasm_bindgen(method, setter)]
    fn set_wire(this: &JsObject, val: Vec<u8>);

    #[wasm_bindgen(method, setter)]
    fn set_rcode(this: &JsObject, val: u16);

    #[wasm_bindgen(method, setter, js_name = cacheTtl)]
    fn set_cache_ttl(this: &JsObject, val: JsValue);
}

#[wasm_bindgen(js_name = padMessageWire)]
pub fn pad_message_wire(
    wire: &[u8],
    block_size: Option<u16>,
    udp_payload_size: Option<u16>,
) -> Result<Vec<u8>, JsValue> {
    binary(wire_ops::pad_message_wire(wire, block_size, udp_payload_size))
}

#[wasm_bindgen(js_name = sanitizeDohResponseWire)]
pub fn sanitize_doh_response_wire(
    response_wire: &[u8],
    query_wire: &[u8],
    pad_block_size: Option<u16>,
) -> Result<JsValue, JsError> {
    let res = wire_ops::sanitize_doh_response_wire(response_wire, query_wire, pad_block_size)
        .map_err(|e| JsError::new(&e))?;
    let obj = JsObject::new();
    obj.set_wire(res.wire);
    obj.set_rcode(res.rcode);
    obj.set_cache_ttl(match res.cache_ttl {
        Some(ttl) => JsValue::from_f64(f64::from(ttl)),
        None => JsValue::NULL,
    });
    Ok(obj.into())
}

#[wasm_bindgen(js_name = decodeEchBase64)]
pub fn decode_ech_base64(value: &str) -> Result<Vec<u8>, JsValue> {
    binary(ech::decode_ech_base64(value))
}

#[wasm_bindgen(js_name = parseEchConfigListBytesJson)]
pub fn parse_ech_config_list_bytes_json(bytes: &[u8]) -> Result<String, JsValue> {
    output(ech::parse_ech_config_list_bytes(bytes))
}

#[wasm_bindgen(js_name = parseEchConfigListStrJson)]
pub fn parse_ech_config_list_str_json(value: &str) -> Result<String, JsValue> {
    output(ech::parse_ech_config_list_base64(value))
}

#[wasm_bindgen(js_name = inspectHttpsWireJson)]
pub fn inspect_https_wire_json(bytes: &[u8]) -> Result<String, JsValue> {
    output(ech::inspect_https_wire(bytes))
}

#[wasm_bindgen(js_name = rewriteHttpsEchWireJson)]
#[allow(clippy::too_many_arguments)]
pub fn rewrite_https_ech_wire_json(
    response_wire: &[u8],
    query_wire: &[u8],
    ech_bytes: &[u8],
    alpn_json: &str,
    strip_cname: bool,
    strip_hints: bool,
    override_alpn: bool,
    ttl: u32,
) -> Result<String, JsValue> {
    let alpn: Vec<String> = input(alpn_json)?;
    output(ech::rewrite_https_ech_wire(
        response_wire,
        query_wire,
        ech_bytes,
        &alpn,
        strip_cname,
        strip_hints,
        override_alpn,
        ttl,
    ))
}
