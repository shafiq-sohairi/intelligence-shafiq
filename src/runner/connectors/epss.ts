import zlib from 'node:zlib';
import type { TiDatabase } from '../../db/client';
import { setSyncCursor, upsertEpssBatch } from '../../db/upsert';
import { fetchWithRetry } from '../http';

const EPSS_BULK_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';

export function parseEpssCsv(
  csvText: string,
  knownCves?: Set<string>
): Array<{ cveId: string; epss: number; percentile: number }> {
  const lines = csvText.split(/\r?\n/);
  const rows: Array<{ cveId: string; epss: number; percentile: number }> = [];

  for (const line of lines) {
    if (!line || line.startsWith('#') || line.startsWith('cve,')) continue;
    const [cveRaw, epssRaw, pctRaw] = line.split(',');
    if (!cveRaw || !epssRaw || !pctRaw) continue;
    const cveId = cveRaw.trim().toUpperCase();
    if (knownCves && !knownCves.has(cveId)) continue;

    const epss = Number(epssRaw);
    const percentile = Number(pctRaw);
    if (Number.isNaN(epss) || Number.isNaN(percentile)) continue;
    rows.push({ cveId, epss, percentile });
  }

  return rows;
}

export async function syncEpssConnector(db: TiDatabase): Promise<number> {
  const existingRows = db.prepare(`SELECT id FROM cves`).all<{ id: string }>();
  if (existingRows.length === 0) return 0;
  const knownCves = new Set(existingRows.map((r) => r.id.toUpperCase()));

  const res = await fetchWithRetry(EPSS_BULK_URL, { timeoutMs: 45000 });
  if (!res.ok) {
    throw new Error(`FIRST EPSS bulk CSV HTTP ${res.status}`);
  }

  const compressedBuf = Buffer.from(await res.arrayBuffer());
  const csvText = zlib.gunzipSync(compressedBuf).toString('utf8');
  const parsed = parseEpssCsv(csvText, knownCves);

  let updated = 0;
  const chunkSize = 5000;
  for (let i = 0; i < parsed.length; i += chunkSize) {
    updated += upsertEpssBatch(db, parsed.slice(i, i + chunkSize));
  }

  setSyncCursor(db, 'first_epss', new Date().toISOString());
  return updated;
}
