import type { TiDatabase } from '../../db/client';
import {
  setSyncCursor,
  upsertExploitsBatch,
  type ExploitUpsertInput,
} from '../../db/upsert';
import { extractCveIds } from '../../lib/defang';
import { fetchWithRetry } from '../http';

interface RawGithubRepo {
  id: number;
  full_name: string;
  html_url: string;
  description?: string | null;
  stargazers_count?: number;
  pushed_at?: string | null;
}

export function parseGithubPocRepos(repos: RawGithubRepo[]): ExploitUpsertInput[] {
  const results: ExploitUpsertInput[] = [];
  const now = new Date().toISOString();

  for (const repo of repos) {
    const text = `${repo.full_name} ${repo.description ?? ''}`;
    const cveIds = extractCveIds(text);
    if (cveIds.length === 0) continue;

    // Associate repo with primary CVE mentioned in repository name/description
    results.push({
      repoId: repo.id,
      cveId: cveIds[0],
      fullName: repo.full_name,
      htmlUrl: repo.html_url,
      description: repo.description ? repo.description.slice(0, 400) : null,
      stars: repo.stargazers_count ?? 0,
      pushedAt: repo.pushed_at ?? null,
      discoveredAt: now,
    });
  }

  return results;
}

export async function syncPocsConnector(db: TiDatabase): Promise<number> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (process.env.GITHUB_TOKEN?.trim()) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN.trim()}`;
  }

  const currentYear = new Date().getUTCFullYear();
  const prevYear = currentYear - 1;
  const query = encodeURIComponent(`CVE-${currentYear}- OR CVE-${prevYear}- in:name,description`);
  const url = `https://api.github.com/search/repositories?q=${query}&sort=updated&order=desc&per_page=100`;

  const res = await fetchWithRetry(url, { headers, timeoutMs: 30000 });
  if (!res.ok) {
    throw new Error(`GitHub PoC Search HTTP ${res.status}`);
  }

  const payload = (await res.json()) as { items?: RawGithubRepo[] };
  const parsed = parseGithubPocRepos(payload.items ?? []);
  const count = upsertExploitsBatch(db, parsed);

  setSyncCursor(db, 'github_pocs', new Date().toISOString());
  return count;
}
