export interface TrustStoreMetadata {
  readonly source: string;
  readonly snapshotDate: string;
  readonly sha256: string;
  readonly license: string;
}

export interface TrustStoreEntry {
  readonly subject: string;
  readonly certificate: string;
}

export declare const TRUST_STORE_METADATA: TrustStoreMetadata;
export declare const DEFAULT_CA_PEM: string;
export declare const DEFAULT_CA_INDEX: readonly TrustStoreEntry[];
