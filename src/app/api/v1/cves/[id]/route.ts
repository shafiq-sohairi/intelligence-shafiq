import type { NextRequest } from 'next/server';
import { resolveOrFetchCveDossier } from '@/lib/resolve-cve';
import { apiJson } from '@/lib/rate-limit';

export const dynamic = 'force-dynamic';

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const startedAtMs = performance.now();
  const { id } = await context.params;
  const dossier = await resolveOrFetchCveDossier(id);
  if (!dossier) {
    return apiJson(
      req,
      { error: `Invalid CVE identifier '${id}'. Expected format CVE-YYYY-NNNN.` },
      { status: 404, cacheSeconds: 0, startedAtMs }
    );
  }
  return apiJson(req, dossier, { status: 200, cacheSeconds: 180, startedAtMs });
}
