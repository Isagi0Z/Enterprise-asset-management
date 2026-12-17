import { createHmac, timingSafeEqual } from 'node:crypto';

export interface SignatureResult {
  keyId: string;
  signatureHex: string;
}

/** Port for signing audit entry hashes using key material held outside PostgreSQL. */
export interface AuditSignerPort {
  readonly keyId: string;
  sign(entryHashHex: string): SignatureResult;
  verify(entryHashHex: string, signatureHex: string, keyId: string): boolean;
}

export class ExternalHmacAuditSigner implements AuditSignerPort {
  readonly keyId: string;
  private readonly keyBytes: Buffer;

  constructor(keyId: string, keyHex: string) {
    if (!keyId) {
      throw new Error('Audit signer keyId is required');
    }
    if (!/^[0-9a-fA-F]{64}$/.test(keyHex)) {
      throw new Error('Audit signing key must be 64 hex chars (256-bit)');
    }
    this.keyId = keyId;
    this.keyBytes = Buffer.from(keyHex, 'hex');
  }

  sign(entryHashHex: string): SignatureResult {
    const signatureHex = createHmac('sha256', this.keyBytes)
      .update(entryHashHex, 'utf8')
      .digest('hex');
    return { keyId: this.keyId, signatureHex };
  }

  verify(entryHashHex: string, signatureHex: string, keyId: string): boolean {
    if (keyId !== this.keyId) {
      return false;
    }
    const expected = createHmac('sha256', this.keyBytes)
      .update(entryHashHex, 'utf8')
      .digest();
    const actual = Buffer.from(signatureHex, 'hex');
    if (actual.length !== expected.length) {
      return false;
    }
    return timingSafeEqual(expected, actual);
  }
}
