/* tslint:disable */
/* eslint-disable */

export class WasmPacket {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    addA(name: string, addr: string, ttl: number, section: number): void;
    addAaaa(name: string, addr: string, ttl: number, section: number): void;
    addCname(name: string, target: string, ttl: number, section: number): void;
    addServiceRecord(is_https: boolean, name: string, ttl: number, section: number, priority: number, target: string, alpn_packed: Uint8Array, has_alpn: boolean, port_opt: number | null | undefined, ech_bytes: Uint8Array, ipv4_packed: Uint8Array, has_v4: boolean, ipv6_packed: Uint8Array, has_v6: boolean): void;
    addTxt(name: string, texts_packed: Uint8Array, ttl: number, section: number): void;
    alignToQuery(query_wire: Uint8Array): void;
    applyEch(ech_bytes: Uint8Array, name_opt: string | null | undefined, alpn_packed: Uint8Array, has_alpn: boolean, override_alpn: boolean, strip_hints: boolean, strip_cname: boolean, synthesize_ttl?: number | null): number;
    clampTtl(min_ttl: number, max_ttl: number, rtype_opt?: number | null): number;
    clonePacket(): WasmPacket;
    flags(): number;
    flattenHttps(qname?: string | null): number;
    static fromWire(bytes: Uint8Array): WasmPacket;
    id(): number;
    invalidateRrset(name: string, rtype: number, _class: number): void;
    invalidatedRrsetsJson(): string;
    questionChanged(): boolean;
    rcode(): number;
    removeEdnsOption(code: number): void;
    removeEdns(): void;
    removeRecords(rtype_opt: number | null | undefined, name_opt: string | null | undefined, class_opt: number | null | undefined, section_mask: number, priority_zero_https_only: boolean): number;
    renameRecords(new_name: string, rtype_opt: number | null | undefined, old_name_opt: string | null | undefined, class_opt: number | null | undefined, section_mask: number): number;
    rewriteQuery(name: string | null | undefined, rtype: number | null | undefined, _class: number | null | undefined, index: number): void;
    setCookie(client: Uint8Array, server?: Uint8Array | null): void;
    setEcs(address: string, source_prefix: number, scope_prefix: number): void;
    setEde(code: number, text?: string | null): void;
    setEdnsOption(code: number, data: Uint8Array): void;
    setEdns(udp_payload_size: number | null | undefined, extended_rcode: number | null | undefined, version: number | null | undefined, flags: number | null | undefined, dnssec_ok: boolean | null | undefined, replace_options: boolean, packed_options: Uint8Array): void;
    setFlags(flags: number): void;
    setHttpsHints(v4_packed: Uint8Array, update_v4: boolean, v6_packed: Uint8Array, update_v6: boolean): number;
    setId(id: number): void;
    setKeepalive(timeout?: number | null): void;
    setPadBlock(block_size?: number | null, udp_payload_size?: number | null): void;
    setPadding(length: number): void;
    setRcode(rcode: number, udp_payload_size?: number | null): void;
    setTtl(ttl: number, rtype_opt: number | null | undefined, name_opt: string | null | undefined, class_opt: number | null | undefined, section_mask: number): number;
    toJson(include_display: boolean): string;
    toResponseWire(query_wire: Uint8Array, max_bytes: number, strip_auth: boolean, truncate: boolean, align_id: boolean): Uint8Array | undefined;
    toWireWithPad(strip_auth: boolean, max_bytes_opt: number | null | undefined, truncate: boolean, pad_block_override?: number | null, pad_udp_override?: number | null): Uint8Array;
    toWire(strip_auth: boolean, max_bytes_opt: number | null | undefined, truncate: boolean): Uint8Array;
}

export function buildErrorResponseWire(query_wire: Uint8Array, rcode: number, ede_code: number | null | undefined, ede_text: string | null | undefined, udp_payload_size: number, require_client_opt_for_ede: boolean): Uint8Array;

export function buildIpResponseWire(query_wire: Uint8Array, rtype: number, packed_ips: Uint8Array, ttl: number, rcode: number): Uint8Array;

export function buildQuery(name: string, rtype: number, id: number, flags: number, _class: number): Uint8Array;

export function buildQueryWithOptionsWire(name: string, rtype: number, id: number, flags: number, _class: number, include_edns: boolean, udp_payload_size: number, dnssec_ok: boolean, client_ip: string | null | undefined, v4_prefix: number, v6_prefix: number, ecs_addr: string | null | undefined, ecs_src_prefix: number, ecs_scope_prefix: number, pad_block_size: number | null | undefined, tcp_framed: boolean): Uint8Array;

export function decodeCookieJson(bytes: Uint8Array): string;

export function decodeDnsBase64Url(value: string, max_bytes: number): Uint8Array;

export function decodeEchBase64(value: string): Uint8Array;

export function decodeEcsJson(bytes: Uint8Array): string;

export function decodeEdeJson(bytes: Uint8Array): string;

export function decodeKeepaliveJson(bytes: Uint8Array): string;

export function decodePadding(bytes: Uint8Array): number;

export function decodeRdataJson(rtype: number, bytes: Uint8Array): string;

export function decodeSvcParamJson(key: number, bytes: Uint8Array): string;

export function encodeCookieJson(json: string): Uint8Array;

export function encodeDnsBase64Url(bytes: Uint8Array): string;

export function encodeEchBase64(bytes: Uint8Array): string;

export function encodeEcsJson(json: string): Uint8Array;

export function encodeEdeJson(json: string): Uint8Array;

export function encodeKeepaliveJson(json: string): Uint8Array;

export function encodeMessageJson(json: string, options: string): Uint8Array;

export function encodePadding(length: number): Uint8Array;

export function encodeRdataJson(rtype: number, json: string): Uint8Array;

export function encodeResponseJson(json: string, query: Uint8Array, maximum: number, options: string): Uint8Array;

export function encodeSvcParamJson(key: number, json: string): Uint8Array;

export function extractIpsBin(bytes: Uint8Array, rtype?: number | null): Uint8Array;

export function filterEchConfigListBytes(bytes: Uint8Array, public_name_filter?: string | null): any;

export function filterEchConfigListStr(value: string, public_name_filter?: string | null): any;

export function inspectHttpsWireBin(bytes: Uint8Array): Uint8Array;

export function inspectWireBin(bytes: Uint8Array, expected_query?: Uint8Array | null): Uint8Array;

export function isPublicIp(ip: string): boolean;

export function padMessageWire(wire: Uint8Array, block_size?: number | null, udp_payload_size?: number | null): Uint8Array;

export function parseEchConfigListBytesJson(bytes: Uint8Array): string;

export function parseEchConfigListStrJson(value: string): string;

export function parseIpBytes(ip: string): Uint8Array | undefined;

export function parseMessageJson(packet: Uint8Array, include_display: boolean): string;

export function prepareQueryWire(query_wire: Uint8Array, client_ip: string | null | undefined, v4_prefix: number, v6_prefix: number, udp_payload_size: number, dnssec_ok: boolean, tcp_framed: boolean): Uint8Array;

export function rewriteHttpsEchWireBin(response_wire: Uint8Array, query_wire: Uint8Array, ech_bytes: Uint8Array, alpn_packed: Uint8Array, strip_cname: boolean, strip_hints: boolean, override_alpn: boolean, ttl: number): Uint8Array;

export function sanitizeDohResponseWire(response_wire: Uint8Array, query_wire: Uint8Array, pad_block_size?: number | null): any;

export function toDnsJson(bytes: Uint8Array): string;

export function typeCode(name: string): number;

export function typeName(code: number): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_wasmpacket_free: (a: number, b: number) => void;
    readonly buildErrorResponseWire: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => void;
    readonly buildIpResponseWire: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly buildQuery: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly buildQueryWithOptionsWire: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number, o: number, p: number, q: number, r: number, s: number, t: number) => void;
    readonly decodeCookieJson: (a: number, b: number, c: number) => void;
    readonly decodeDnsBase64Url: (a: number, b: number, c: number, d: number) => void;
    readonly decodeEchBase64: (a: number, b: number, c: number) => void;
    readonly decodeEcsJson: (a: number, b: number, c: number) => void;
    readonly decodeEdeJson: (a: number, b: number, c: number) => void;
    readonly decodeKeepaliveJson: (a: number, b: number, c: number) => void;
    readonly decodePadding: (a: number, b: number, c: number) => void;
    readonly decodeRdataJson: (a: number, b: number, c: number, d: number) => void;
    readonly decodeSvcParamJson: (a: number, b: number, c: number, d: number) => void;
    readonly encodeCookieJson: (a: number, b: number, c: number) => void;
    readonly encodeDnsBase64Url: (a: number, b: number, c: number) => void;
    readonly encodeEchBase64: (a: number, b: number, c: number) => void;
    readonly encodeEcsJson: (a: number, b: number, c: number) => void;
    readonly encodeEdeJson: (a: number, b: number, c: number) => void;
    readonly encodeKeepaliveJson: (a: number, b: number, c: number) => void;
    readonly encodeMessageJson: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly encodePadding: (a: number, b: number) => void;
    readonly encodeRdataJson: (a: number, b: number, c: number, d: number) => void;
    readonly encodeResponseJson: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly encodeSvcParamJson: (a: number, b: number, c: number, d: number) => void;
    readonly extractIpsBin: (a: number, b: number, c: number, d: number) => void;
    readonly filterEchConfigListBytes: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly filterEchConfigListStr: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly inspectHttpsWireBin: (a: number, b: number, c: number) => void;
    readonly inspectWireBin: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly isPublicIp: (a: number, b: number) => number;
    readonly padMessageWire: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly parseEchConfigListBytesJson: (a: number, b: number, c: number) => void;
    readonly parseEchConfigListStrJson: (a: number, b: number, c: number) => void;
    readonly parseIpBytes: (a: number, b: number, c: number) => void;
    readonly parseMessageJson: (a: number, b: number, c: number, d: number) => void;
    readonly prepareQueryWire: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => void;
    readonly rewriteHttpsEchWireBin: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number) => void;
    readonly sanitizeDohResponseWire: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly toDnsJson: (a: number, b: number, c: number) => void;
    readonly typeCode: (a: number, b: number, c: number) => void;
    readonly typeName: (a: number, b: number) => void;
    readonly wasmpacket_addA: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly wasmpacket_addAaaa: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly wasmpacket_addCname: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly wasmpacket_addServiceRecord: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number, o: number, p: number, q: number, r: number, s: number, t: number, u: number, v: number) => void;
    readonly wasmpacket_addTxt: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly wasmpacket_alignToQuery: (a: number, b: number, c: number, d: number) => void;
    readonly wasmpacket_applyEch: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number) => void;
    readonly wasmpacket_clampTtl: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmpacket_clonePacket: (a: number) => number;
    readonly wasmpacket_flags: (a: number) => number;
    readonly wasmpacket_flattenHttps: (a: number, b: number, c: number, d: number) => void;
    readonly wasmpacket_fromWire: (a: number, b: number, c: number) => void;
    readonly wasmpacket_id: (a: number) => number;
    readonly wasmpacket_invalidateRrset: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly wasmpacket_invalidatedRrsetsJson: (a: number, b: number) => void;
    readonly wasmpacket_questionChanged: (a: number) => number;
    readonly wasmpacket_rcode: (a: number) => number;
    readonly wasmpacket_removeEdns: (a: number) => void;
    readonly wasmpacket_removeEdnsOption: (a: number, b: number, c: number) => void;
    readonly wasmpacket_removeRecords: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly wasmpacket_renameRecords: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => void;
    readonly wasmpacket_rewriteQuery: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly wasmpacket_setCookie: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly wasmpacket_setEcs: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly wasmpacket_setEde: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmpacket_setEdns: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => void;
    readonly wasmpacket_setEdnsOption: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmpacket_setFlags: (a: number, b: number) => void;
    readonly wasmpacket_setHttpsHints: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly wasmpacket_setId: (a: number, b: number) => void;
    readonly wasmpacket_setKeepalive: (a: number, b: number, c: number) => void;
    readonly wasmpacket_setPadBlock: (a: number, b: number, c: number, d: number) => void;
    readonly wasmpacket_setPadding: (a: number, b: number, c: number) => void;
    readonly wasmpacket_setRcode: (a: number, b: number, c: number, d: number) => void;
    readonly wasmpacket_setTtl: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly wasmpacket_toJson: (a: number, b: number, c: number) => void;
    readonly wasmpacket_toResponseWire: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly wasmpacket_toWire: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly wasmpacket_toWireWithPad: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly __wbindgen_export: (a: number, b: number, c: number) => void;
    readonly __wbindgen_add_to_stack_pointer: (a: number) => number;
    readonly __wbindgen_export2: (a: number, b: number) => number;
    readonly __wbindgen_export3: (a: number, b: number, c: number, d: number) => number;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
