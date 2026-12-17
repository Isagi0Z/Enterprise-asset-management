import { createHash, randomUUID } from 'node:crypto';
import { appendFile, mkdir, readFile } from 'node:fs/promises';
import { dirname } from 'node:path';

export interface TsaReceipt {
  tsaPolicyOid: string;
  serialNumber: string;
  genTime: string;
  messageImprint: string;
  status: 'granted_mock';
}

export interface AnchorRecord {
  anchorId: string;
  anchoredAt: string;
  headSeqNo: number;
  headEntryHash: string;
  prevAnchorHash: string;
  anchorHash: string;
  tsaReceipt: TsaReceipt;
}

/** Port for publishing periodic audit head hashes outside the mutable DB (WORM + RFC 3161 TSA). */
export interface TimeAnchorPort {
  publishAnchor(headSeqNo: number, headEntryHash: string): Promise<AnchorRecord>;
  readAnchors(): Promise<AnchorRecord[]>;
}

export function computeAnchorHash(
  anchorId: string,
  anchoredAt: string,
  headSeqNo: number,
  headEntryHash: string,
  prevAnchorHash: string,
): string {
  return createHash('sha256')
    .update(`v1|${anchorId}|${anchoredAt}|${headSeqNo}|${headEntryHash}|${prevAnchorHash}`, 'utf8')
    .digest('hex');
}

export class LocalWormAndMockRfc3161Anchor implements TimeAnchorPort {
  constructor(private readonly filePath: string) {}

  async publishAnchor(headSeqNo: number, headEntryHash: string): Promise<AnchorRecord> {
    const existing = await this.readAnchors();
    const prevAnchorHash =
      existing.length > 0 ? existing[existing.length - 1]!.anchorHash : '0'.repeat(64);

    const anchorId = randomUUID();
    const anchoredAt = new Date().toISOString();
    const anchorHash = computeAnchorHash(
      anchorId,
      anchoredAt,
      headSeqNo,
      headEntryHash,
      prevAnchorHash,
    );

    const record: AnchorRecord = {
      anchorId,
      anchoredAt,
      headSeqNo,
      headEntryHash,
      prevAnchorHash,
      anchorHash,
      tsaReceipt: {
        tsaPolicyOid: '1.3.6.1.4.1.99999.1.1',
        serialNumber: randomUUID(),
        genTime: anchoredAt,
        messageImprint: anchorHash,
        status: 'granted_mock',
      },
    };

    await mkdir(dirname(this.filePath), { recursive: true });
    await appendFile(this.filePath, `${JSON.stringify(record)}\n`, { encoding: 'utf8', flag: 'a' });
    return record;
  }

  async readAnchors(): Promise<AnchorRecord[]> {
    try {
      const content = await readFile(this.filePath, 'utf8');
      return content
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0)
        .map((line) => JSON.parse(line) as AnchorRecord);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return [];
      }
      throw err;
    }
  }
}
