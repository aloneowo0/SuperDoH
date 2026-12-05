/* tslint:disable */
/* eslint-disable */

export function buildErrorResponseWire(query_wire: Uint8Array, rcode: number, ede_code: number | null | undefined, ede_text: string | null | undefined, udp_payload_size: number, require_client_opt_for_ede: boolean): Uint8Array;

export function buildIpResponseWire(query_wire: Uint8Array, rtype: number, packed_ips: Uint8Array, ttl: number, rcode: number): Uint8Array;

export function buildQuery(name: string, rtype: number, id: number, flags: number, _class: number): Uint8Array;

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

export function encodeEcsJson(json: string): Uint8Array;

export function encodeEdeJson(json: string): Uint8Array;

export function encodeKeepaliveJson(json: string): Uint8Array;

export function encodeMessageJson(json: string, options: string): Uint8Array;

export function encodePadding(length: number): Uint8Array;

export function encodeRdataJson(rtype: number, json: string): Uint8Array;

export function encodeResponseJson(json: string, query: Uint8Array, maximum: number, options: string): Uint8Array;

export function encodeSvcParamJson(key: number, json: string): Uint8Array;

export function extractIpsJson(bytes: Uint8Array, rtype?: number | null): string;

export function inspectHttpsWireJson(bytes: Uint8Array): string;

export function isPublicIp(ip: string): boolean;

export function matchResponseJson(bytes: Uint8Array, query: Uint8Array): string;

export function padMessageWire(wire: Uint8Array, block_size?: number | null, udp_payload_size?: number | null): Uint8Array;

export function parseEchConfigListBytesJson(bytes: Uint8Array): string;

export function parseEchConfigListStrJson(value: string): string;

export function parseIpBytes(ip: string): Uint8Array | undefined;

export function parseMessageJson(packet: Uint8Array, include_display: boolean): string;

export function prepareQueryWire(query_wire: Uint8Array, client_ip: string | null | undefined, v4_prefix: number, v6_prefix: number, udp_payload_size: number, dnssec_ok: boolean, tcp_framed: boolean): Uint8Array;

export function rewriteHttpsEchWireJson(response_wire: Uint8Array, query_wire: Uint8Array, ech_bytes: Uint8Array, alpn_json: string, strip_cname: boolean, strip_hints: boolean, override_alpn: boolean, ttl: number): string;

export function sanitizeDohResponseWire(response_wire: Uint8Array, query_wire: Uint8Array, pad_block_size?: number | null): any;

export function toDnsJson(bytes: Uint8Array): string;

export function typeCode(name: string): number;

export function typeName(code: number): string;

export function validateMessageJson(bytes: Uint8Array): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly buildErrorResponseWire: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => void;
    readonly buildIpResponseWire: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly buildQuery: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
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
    readonly encodeEcsJson: (a: number, b: number, c: number) => void;
    readonly encodeEdeJson: (a: number, b: number, c: number) => void;
    readonly encodeKeepaliveJson: (a: number, b: number, c: number) => void;
    readonly encodeMessageJson: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly encodePadding: (a: number, b: number) => void;
    readonly encodeRdataJson: (a: number, b: number, c: number, d: number) => void;
    readonly encodeResponseJson: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly encodeSvcParamJson: (a: number, b: number, c: number, d: number) => void;
    readonly extractIpsJson: (a: number, b: number, c: number, d: number) => void;
    readonly inspectHttpsWireJson: (a: number, b: number, c: number) => void;
    readonly isPublicIp: (a: number, b: number) => number;
    readonly matchResponseJson: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly padMessageWire: (a: number, b: number, c: number, d: number, e: number) => void;
    readonly parseEchConfigListBytesJson: (a: number, b: number, c: number) => void;
    readonly parseEchConfigListStrJson: (a: number, b: number, c: number) => void;
    readonly parseIpBytes: (a: number, b: number, c: number) => void;
    readonly parseMessageJson: (a: number, b: number, c: number, d: number) => void;
    readonly prepareQueryWire: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => void;
    readonly rewriteHttpsEchWireJson: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number) => void;
    readonly sanitizeDohResponseWire: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly toDnsJson: (a: number, b: number, c: number) => void;
    readonly typeCode: (a: number, b: number, c: number) => void;
    readonly typeName: (a: number, b: number) => void;
    readonly validateMessageJson: (a: number, b: number, c: number) => void;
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
