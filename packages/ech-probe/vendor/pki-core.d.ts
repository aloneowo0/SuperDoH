export interface Asn1IdBlock {
  tagClass: number;
  tagNumber: number;
  isConstructed: boolean;
}

export interface Asn1ValueBlock {
  value?: Asn1Schema[];
  valueHex?: ArrayBuffer;
  valueHexView?: Uint8Array;
  unusedBits?: number;
  toString?: () => string;
}

export interface Asn1Schema {
  idBlock: Asn1IdBlock;
  valueBlock: Asn1ValueBlock;
  toBER(sizeOnly?: boolean): ArrayBuffer;
}

export interface FromBerResult {
  offset: number;
  result: Asn1Schema;
}

export function fromBER(inputBuffer: ArrayBuffer | Uint8Array): FromBerResult;

export class CryptoEngine {
  constructor(parameters?: { name?: string; crypto?: Crypto });
}

export class AlgorithmIdentifier {
  algorithmId: string;
  algorithmParams?: Asn1Schema;
  constructor(parameters?: { schema?: Asn1Schema });
  toSchema(): Asn1Schema;
}

export class RSASSAPSSParams {
  hashAlgorithm: AlgorithmIdentifier;
  maskGenAlgorithm: AlgorithmIdentifier;
  saltLength: number;
  trailerField: number;
  constructor(parameters?: { schema?: Asn1Schema });
}

export class RelativeDistinguishedNames {
  constructor(parameters?: { schema?: Asn1Schema });
  isEqual(other: RelativeDistinguishedNames): boolean;
}

export interface PkiExtension {
  extnID: string;
  critical: boolean;
  parsedValue?: unknown;
}

export interface PkiTime {
  value: Date;
}

export interface PkiPublicKeyInfo {
  algorithm: AlgorithmIdentifier;
  toSchema(): Asn1Schema;
}

export class Certificate {
  signature?: AlgorithmIdentifier;
  signatureAlgorithm: AlgorithmIdentifier;
  issuer: RelativeDistinguishedNames;
  subject: RelativeDistinguishedNames;
  notBefore: PkiTime;
  notAfter: PkiTime;
  subjectPublicKeyInfo: PkiPublicKeyInfo;
  extensions?: PkiExtension[];
  constructor(parameters?: { schema?: Asn1Schema });
  toSchema(): Asn1Schema;
  verify(issuerCertificate?: Certificate, cryptoEngine?: CryptoEngine): Promise<boolean>;
}
