export const DEFAULT_TRUST_ANCHORS: Readonly<Record<string, never>>;
export function prepareTrustAnchors(caCertificates?: readonly (string | ArrayBuffer | ArrayBufferView | readonly number[])[]): Uint8Array[];
