import {
  EchProbeError,
  parseEchConfigList,
  probeEch,
  probeWithConnect,
  type AuthenticatedEchProbeResult,
  type ByteInput,
  type ConnectFn,
  type EchProbeErrorCode,
  type ParsedEchConfigList,
  type ProbeOptions,
  type UnauthenticatedEchProbeResult,
  type UnverifiedProbeOptions,
  type VerifiedProbeOptions,
} from '@superdoh/ech-probe';
import { parseEchConfigList as parseConfigOnly } from '@superdoh/ech-probe/config';
import {
  parseTrustAnchors,
  probeEch as probeEchPolymorphic,
  probeEchVerified,
  probeWithConnect as probeWithConnectPolymorphic,
  probeWithConnectVerified,
} from '@superdoh/ech-probe/verified';

const input: ByteInput = new Uint8Array([0, 0]);
const parsed: ParsedEchConfigList = parseEchConfigList(input);
const parsed2: ParsedEchConfigList = parseConfigOnly(input);

const fastOpts: UnverifiedProbeOptions = {
  hostname: '192.0.2.1',
  serverName: 'ech.example.com',
  port: 443,
  alpn: ['h2'],
  timeoutMs: 2000,
  maxBytes: 65536,
};
const fastRes: Promise<UnauthenticatedEchProbeResult> = probeEch(fastOpts);

// @ts-expect-error main @superdoh/ech-probe probeEch forbids verifyCertificate: true
const badMainVerify: UnverifiedProbeOptions = { hostname: 'example.com', verifyCertificate: true };
// @ts-expect-error main @superdoh/ech-probe probeEch forbids caCertificates
const badMainCa: UnverifiedProbeOptions = { hostname: 'example.com', caCertificates: [input] };

const verifiedOpts: VerifiedProbeOptions = {
  hostname: 'example.com',
  port: 8443,
  serverName: 'ech.example.com',
  caCertificates: ['-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----', input],
  signal: new AbortController().signal,
};
const verifiedRes: Promise<AuthenticatedEchProbeResult> = probeEchVerified(verifiedOpts);

const polyTrue: Promise<AuthenticatedEchProbeResult> = probeEchPolymorphic({
  hostname: 'example.com',
  verifyCertificate: true,
  caCertificates: [input],
});
const polyFalse: Promise<UnauthenticatedEchProbeResult> = probeEchPolymorphic({
  hostname: 'example.com',
});
declare const dynVerify: boolean;
const dynOpts: ProbeOptions = { hostname: 'example.com', verifyCertificate: dynVerify };
const polyDyn: Promise<AuthenticatedEchProbeResult | UnauthenticatedEchProbeResult> =
  probeEchPolymorphic(dynOpts);

// @ts-expect-error custom trust requires verifyCertificate: true in polymorphic ProbeOptions
const badImplicitCa: ProbeOptions = { hostname: 'example.com', caCertificates: [input] };
// @ts-expect-error hostname is required
const missingHost: ProbeOptions = {};

declare const customConnect: ConnectFn;
const customFast: Promise<UnauthenticatedEchProbeResult> = probeWithConnect(customConnect, fastOpts);
const customVerified: Promise<AuthenticatedEchProbeResult> = probeWithConnectVerified(customConnect, verifiedOpts);
const customPoly: Promise<AuthenticatedEchProbeResult> = probeWithConnectPolymorphic(customConnect, {
  hostname: 'example.com',
  verifyCertificate: true,
});

const anchors: Uint8Array[] = parseTrustAnchors();
const err = new EchProbeError('ABORTED' satisfies EchProbeErrorCode, 'cancelled');

void [
  parsed,
  parsed2,
  fastRes,
  badMainVerify,
  badMainCa,
  verifiedRes,
  polyTrue,
  polyFalse,
  polyDyn,
  badImplicitCa,
  missingHost,
  customFast,
  customVerified,
  customPoly,
  anchors,
  err,
];
