import { getDb, type TiDatabase } from './client';
import { detectOmniboxIntent, refangIndicator, toSafeFtsQuery } from '../lib/defang';
import { splitStackTokens, TECH_STACK_CATALOG } from '../lib/tech-stacks';
import type { SignalPriorityMode } from '../lib/stack-server';

function buildCveStackClause(stackIds?: string[]): { sql: string; bindings: unknown[] } | null {
  const { builtinIds, keywords } = splitStackTokens(stackIds);
  if (builtinIds.length === 0 && keywords.length === 0) return null;

  const parts: string[] = [];
  const bindings: unknown[] = [];

  if (builtinIds.length > 0) {
    const ph = builtinIds.map(() => '?').join(', ');
    parts.push(`EXISTS (SELECT 1 FROM cve_stack_tags st WHERE st.cve_id = c.id AND st.stack_id IN (${ph}))`);
    bindings.push(...builtinIds);
  }

  for (const kw of keywords) {
    const like = `%${kw}%`;
    parts.push(
      `(c.id LIKE ? OR c.description LIKE ? OR c.cpe_vendors_json LIKE ? OR c.cpe_products_json LIKE ?)`
    );
    bindings.push(like, like, like, like);
  }

  return { sql: `(${parts.join(' OR ')})`, bindings };
}

function buildAdvisoryStackClause(stackIds?: string[]): { sql: string; bindings: unknown[] } | null {
  const { builtinIds, keywords } = splitStackTokens(stackIds);
  if (builtinIds.length === 0 && keywords.length === 0) return null;

  const parts: string[] = [];
  const bindings: unknown[] = [];

  if (builtinIds.length > 0) {
    const ph = builtinIds.map(() => '?').join(', ');
    parts.push(
      `EXISTS (SELECT 1 FROM advisory_stack_tags ast WHERE ast.ghsa_id = a.ghsa_id AND ast.stack_id IN (${ph}))`
    );
    parts.push(
      `(a.cve_id IS NOT NULL AND EXISTS (SELECT 1 FROM cve_stack_tags cst WHERE cst.cve_id = a.cve_id AND cst.stack_id IN (${ph})))`
    );
    bindings.push(...builtinIds, ...builtinIds);
  }

  for (const kw of keywords) {
    const like = `%${kw}%`;
    parts.push(
      `(a.package_name LIKE ? OR a.summary LIKE ? OR a.ecosystem LIKE ? OR COALESCE(a.cve_id, '') LIKE ?)`
    );
    bindings.push(like, like, like, like);
  }

  return { sql: `(${parts.join(' OR ')})`, bindings };
}

function buildExploitStackClause(stackIds?: string[]): { sql: string; bindings: unknown[] } | null {
  const { builtinIds, keywords } = splitStackTokens(stackIds);
  if (builtinIds.length === 0 && keywords.length === 0) return null;

  const parts: string[] = [];
  const bindings: unknown[] = [];

  if (builtinIds.length > 0) {
    const ph = builtinIds.map(() => '?').join(', ');
    parts.push(`EXISTS (SELECT 1 FROM cve_stack_tags st WHERE st.cve_id = e.cve_id AND st.stack_id IN (${ph}))`);
    bindings.push(...builtinIds);
  }

  for (const kw of keywords) {
    const like = `%${kw}%`;
    parts.push(`(e.full_name LIKE ? OR COALESCE(e.description, '') LIKE ? OR e.cve_id LIKE ?)`);
    bindings.push(like, like, like);
  }

  return { sql: `(${parts.join(' OR ')})`, bindings };
}

function buildBriefingStackClause(stackIds?: string[]): { sql: string; bindings: unknown[] } | null {
  const { builtinIds, keywords } = splitStackTokens(stackIds);
  if (builtinIds.length === 0 && keywords.length === 0) return null;

  const parts: string[] = [];
  const bindings: unknown[] = [];

  if (builtinIds.length > 0) {
    const ph = builtinIds.map(() => '?').join(', ');
    parts.push(
      `EXISTS (SELECT 1 FROM briefing_stack_tags bst WHERE bst.briefing_id = b.id AND bst.stack_id IN (${ph}))`
    );
    bindings.push(...builtinIds);
  }

  for (const kw of keywords) {
    const like = `%${kw}%`;
    parts.push(`(b.title LIKE ? OR COALESCE(b.summary, '') LIKE ? OR b.source_name LIKE ?)`);
    bindings.push(like, like, like);
  }

  return { sql: `(${parts.join(' OR ')})`, bindings };
}

function buildIocStackClause(
  stackIds?: string[],
  includeUntagged?: boolean
): { sql: string; bindings: unknown[] } | null {
  const { builtinIds, keywords } = splitStackTokens(stackIds);
  if (builtinIds.length === 0 && keywords.length === 0) return null;

  const parts: string[] = [];
  const bindings: unknown[] = [];

  if (builtinIds.length > 0) {
    const ph = builtinIds.map(() => '?').join(', ');
    parts.push(`EXISTS (SELECT 1 FROM ioc_stack_tags ist WHERE ist.ioc_id = i.id AND ist.stack_id IN (${ph}))`);
    bindings.push(...builtinIds);
  }

  for (const kw of keywords) {
    const like = `%${kw}%`;
    parts.push(
      `(i.ioc_value LIKE ? OR COALESCE(i.malware_family, '') LIKE ? OR i.tags_json LIKE ? OR COALESCE(i.threat_type, '') LIKE ?)`
    );
    bindings.push(like, like, like, like);
  }

  if (includeUntagged) {
    parts.push(`i.stack_tags_json = '[]'`);
  }

  return { sql: `(${parts.join(' OR ')})`, bindings };
}

export interface CveRecord {
  id: string;
  description: string;
  publishedAt: string;
  lastModifiedAt: string;
  vulnStatus: string | null;
  cvssVersion: string | null;
  cvssScore: number | null;
  cvssSeverity: string | null;
  cvssVector: string | null;
  cweIds: string[];
  cpeVendors: string[];
  cpeProducts: string[];
  references: Array<{ url: string; source?: string; tags?: string[] }>;
  epssScore: number | null;
  epssPercentile: number | null;
  inKev: boolean;
  kevDateAdded: string | null;
  kevDueDate: string | null;
  kevRansomwareUse: string | null;
  kevRequiredAction: string | null;
  pocCount: number;
  stackTags: string[];
}

export interface AdvisoryRecord {
  ghsaId: string;
  cveId: string | null;
  ecosystem: string;
  packageName: string;
  summary: string;
  severity: string | null;
  cvssScore: number | null;
  vulnerableRange: string | null;
  patchedVersions: string | null;
  publishedAt: string;
  updatedAt: string;
  htmlUrl: string;
  stackTags: string[];
}

export interface ExploitRecord {
  repoId: number;
  cveId: string;
  fullName: string;
  htmlUrl: string;
  description: string | null;
  stars: number;
  pushedAt: string | null;
  discoveredAt: string;
  cvssScore?: number | null;
  cvssSeverity?: string | null;
  epssScore?: number | null;
  inKev?: boolean;
  stackTags?: string[];
}

export interface IocRecord {
  id: string;
  source: string;
  iocType: string;
  iocValue: string;
  iocDefanged: string;
  threatType: string | null;
  malwareFamily: string | null;
  confidenceLevel: number | null;
  firstSeenAt: string;
  lastSeenAt: string | null;
  tags: string[];
  referenceUrl: string | null;
  stackTags: string[];
}

export interface BriefingRecord {
  id: string;
  sourceName: string;
  title: string;
  url: string;
  summary: string | null;
  publishedAt: string;
  extractedCves: string[];
  stackTags: string[];
}

function safeJsonArray<T = string>(raw: string | null | undefined): T[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function mapCveRow(row: Record<string, unknown>): CveRecord {
  return {
    id: String(row.id),
    description: String(row.description),
    publishedAt: String(row.published_at),
    lastModifiedAt: String(row.last_modified_at),
    vulnStatus: row.vuln_status ? String(row.vuln_status) : null,
    cvssVersion: row.cvss_version ? String(row.cvss_version) : null,
    cvssScore: typeof row.cvss_score === 'number' ? row.cvss_score : null,
    cvssSeverity: row.cvss_severity ? String(row.cvss_severity) : null,
    cvssVector: row.cvss_vector ? String(row.cvss_vector) : null,
    cweIds: safeJsonArray<string>(row.cwe_ids_json as string),
    cpeVendors: safeJsonArray<string>(row.cpe_vendors_json as string),
    cpeProducts: safeJsonArray<string>(row.cpe_products_json as string),
    references: safeJsonArray<{ url: string; source?: string; tags?: string[] }>(
      row.references_json as string
    ),
    epssScore: typeof row.epss_score === 'number' ? row.epss_score : null,
    epssPercentile: typeof row.epss_percentile === 'number' ? row.epss_percentile : null,
    inKev: Number(row.in_kev) === 1,
    kevDateAdded: row.kev_date_added ? String(row.kev_date_added) : null,
    kevDueDate: row.kev_due_date ? String(row.kev_due_date) : null,
    kevRansomwareUse: row.kev_ransomware_use ? String(row.kev_ransomware_use) : null,
    kevRequiredAction: row.kev_required_action ? String(row.kev_required_action) : null,
    pocCount: Number(row.poc_count ?? 0),
    stackTags: safeJsonArray<string>(row.stack_tags_json as string),
  };
}

export interface CveSearchParams {
  q?: string;
  severity?: string;
  kevOnly?: boolean;
  hasPoc?: boolean;
  ransomwareOnly?: boolean;
  minEpss?: number;
  stackIds?: string[];
  sort?: 'published' | 'modified' | 'cvss' | 'epss' | 'pocs';
  page?: number;
  pageSize?: number;
}

export function searchCves(
  params: CveSearchParams,
  dbOverride?: TiDatabase
): { items: CveRecord[]; total: number; page: number; pageSize: number } {
  const db = dbOverride ?? getDb();
  const page = Math.max(1, params.page ?? 1);
  const pageSize = Math.min(100, Math.max(1, params.pageSize ?? 25));
  const offset = (page - 1) * pageSize;

  const where: string[] = [];
  const bindings: unknown[] = [];

  if (params.q && params.q.trim()) {
    const trimmed = params.q.trim();
    if (/^CVE-\d{4}-\d{1,7}$/i.test(trimmed)) {
      where.push(`c.id LIKE ?`);
      bindings.push(`${trimmed.toUpperCase()}%`);
    } else {
      const ftsQuery = toSafeFtsQuery(trimmed);
      if (ftsQuery) {
        where.push(`c.rowid IN (SELECT rowid FROM cves_fts WHERE cves_fts MATCH ?)`);
        bindings.push(ftsQuery);
      }
    }
  }

  if (params.severity && ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(params.severity.toUpperCase())) {
    where.push(`c.cvss_severity = ?`);
    bindings.push(params.severity.toUpperCase());
  }

  if (params.kevOnly) {
    where.push(`c.in_kev = 1`);
  }

  if (params.hasPoc) {
    where.push(`c.poc_count > 0`);
  }

  if (params.ransomwareOnly) {
    where.push(`c.kev_ransomware_use = 'Known'`);
  }

  if (typeof params.minEpss === 'number' && !Number.isNaN(params.minEpss) && params.minEpss > 0) {
    where.push(`c.epss_score >= ?`);
    bindings.push(params.minEpss);
  }

  const stackClause = buildCveStackClause(params.stackIds);
  if (stackClause) {
    where.push(stackClause.sql);
    bindings.push(...stackClause.bindings);
  }

  const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';

  let orderBy = `c.published_at DESC`;
  switch (params.sort) {
    case 'modified':
      orderBy = `c.last_modified_at DESC`;
      break;
    case 'cvss':
      orderBy = `COALESCE(c.cvss_score, -1) DESC, c.published_at DESC`;
      break;
    case 'epss':
      orderBy = `COALESCE(c.epss_score, -1) DESC, c.published_at DESC`;
      break;
    case 'pocs':
      orderBy = `c.poc_count DESC, COALESCE(c.cvss_score, -1) DESC`;
      break;
    default:
      orderBy = `c.published_at DESC`;
  }

  const countRow = db
    .prepare(`SELECT COUNT(*) as cnt FROM cves c ${whereSql}`)
    .get(...bindings) as { cnt: number };

  const rows = db
    .prepare(`SELECT c.* FROM cves c ${whereSql} ORDER BY ${orderBy} LIMIT ? OFFSET ?`)
    .all(...bindings, pageSize, offset) as Array<Record<string, unknown>>;

  return {
    items: rows.map(mapCveRow),
    total: countRow.cnt,
    page,
    pageSize,
  };
}

export interface CveDossier {
  cve: CveRecord;
  advisories: AdvisoryRecord[];
  exploits: ExploitRecord[];
  briefings: BriefingRecord[];
}

export function getCveDossier(cveId: string, dbOverride?: TiDatabase): CveDossier | null {
  const db = dbOverride ?? getDb();
  const normalized = cveId.trim().toUpperCase();
  const row = db.prepare(`SELECT * FROM cves WHERE id = ?`).get(normalized) as
    | Record<string, unknown>
    | undefined;
  if (!row) return null;

  const advRows = db
    .prepare(`SELECT * FROM advisories WHERE cve_id = ? ORDER BY published_at DESC`)
    .all(normalized) as Array<Record<string, unknown>>;

  const expRows = db
    .prepare(`SELECT * FROM exploits WHERE cve_id = ? ORDER BY stars DESC, discovered_at DESC`)
    .all(normalized) as Array<Record<string, unknown>>;

  const briefRows = db
    .prepare(`SELECT * FROM briefings WHERE extracted_cves_json LIKE ? ORDER BY published_at DESC LIMIT 15`)
    .all(`%"${normalized}"%`) as Array<Record<string, unknown>>;

  return {
    cve: mapCveRow(row),
    advisories: advRows.map((r) => ({
      ghsaId: String(r.ghsa_id),
      cveId: r.cve_id ? String(r.cve_id) : null,
      ecosystem: String(r.ecosystem),
      packageName: String(r.package_name),
      summary: String(r.summary),
      severity: r.severity ? String(r.severity) : null,
      cvssScore: typeof r.cvss_score === 'number' ? r.cvss_score : null,
      vulnerableRange: r.vulnerable_range ? String(r.vulnerable_range) : null,
      patchedVersions: r.patched_versions ? String(r.patched_versions) : null,
      publishedAt: String(r.published_at),
      updatedAt: String(r.updated_at),
      htmlUrl: String(r.html_url),
      stackTags: safeJsonArray<string>(r.stack_tags_json as string),
    })),
    exploits: expRows.map((r) => ({
      repoId: Number(r.repo_id),
      cveId: String(r.cve_id),
      fullName: String(r.full_name),
      htmlUrl: String(r.html_url),
      description: r.description ? String(r.description) : null,
      stars: Number(r.stars ?? 0),
      pushedAt: r.pushed_at ? String(r.pushed_at) : null,
      discoveredAt: String(r.discovered_at),
    })),
    briefings: briefRows.map((r) => ({
      id: String(r.id),
      sourceName: String(r.source_name),
      title: String(r.title),
      url: String(r.url),
      summary: r.summary ? String(r.summary) : null,
      publishedAt: String(r.published_at),
      extractedCves: safeJsonArray<string>(r.extracted_cves_json as string),
      stackTags: safeJsonArray<string>(r.stack_tags_json as string),
    })),
  };
}

export function getPriorityWatchlist(
  stackIds?: string[],
  limit = 10,
  dbOverride?: TiDatabase,
  signalMode: SignalPriorityMode = 'all'
): CveRecord[] {
  const db = dbOverride ?? getDb();
  const stackClause = buildCveStackClause(stackIds);
  const where: string[] = [];
  const bindings: unknown[] = [];

  if (signalMode === 'kev') {
    where.push(`c.in_kev = 1`);
  } else if (signalMode === 'poc') {
    where.push(`c.poc_count > 0`);
  } else if (signalMode === 'critical_high') {
    where.push(`(c.cvss_severity IN ('CRITICAL', 'HIGH') OR COALESCE(c.cvss_score, 0) >= 7.0)`);
  } else if (signalMode === 'epss') {
    where.push(`COALESCE(c.epss_score, 0) >= 0.3`);
  } else if (!stackClause) {
    // Unscoped global overview focuses on actively exploited & high-risk CVEs;
    // when a curated stack IS active, show all matching stack CVEs ranked by risk.
    where.push(`(
      c.in_kev = 1
      OR c.poc_count > 0
      OR COALESCE(c.epss_score, 0) >= 0.35
      OR COALESCE(c.cvss_score, 0) >= 9.0
    )`);
  }

  if (stackClause) {
    where.push(stackClause.sql);
    bindings.push(...stackClause.bindings);
  }

  const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
  const orderSql =
    signalMode === 'epss'
      ? `COALESCE(c.epss_score, 0) DESC, c.published_at DESC`
      : `(CASE WHEN c.in_kev = 1 AND c.poc_count > 0 THEN 5
               WHEN c.in_kev = 1 THEN 4
               WHEN c.poc_count > 0 AND COALESCE(c.cvss_score, 0) >= 7.5 THEN 3
               WHEN c.poc_count > 0 OR COALESCE(c.cvss_score, 0) >= 9.0 THEN 2
               ELSE 1 END) DESC,
         COALESCE(c.kev_date_added, c.published_at) DESC,
         COALESCE(c.epss_score, 0) DESC`;

  const rows = db
    .prepare(`
      SELECT c.*
      FROM cves c
      ${whereSql}
      ORDER BY ${orderSql}
      LIMIT ?
    `)
    .all(...bindings, limit) as Array<Record<string, unknown>>;

  return rows.map(mapCveRow);
}

export function searchAdvisories(
  params: {
    q?: string;
    ecosystem?: string;
    stackIds?: string[];
    criticalHighOnly?: boolean;
    page?: number;
    pageSize?: number;
  },
  dbOverride?: TiDatabase
): { items: AdvisoryRecord[]; total: number } {
  const db = dbOverride ?? getDb();
  const page = Math.max(1, params.page ?? 1);
  const pageSize = Math.min(100, Math.max(1, params.pageSize ?? 25));
  const offset = (page - 1) * pageSize;

  const where: string[] = [];
  const bindings: unknown[] = [];

  if (params.q && params.q.trim()) {
    const like = `%${params.q.trim()}%`;
    where.push(`(a.ghsa_id LIKE ? OR a.cve_id LIKE ? OR a.package_name LIKE ? OR a.summary LIKE ?)`);
    bindings.push(like, like, like, like);
  }

  if (params.ecosystem && params.ecosystem.trim()) {
    where.push(`a.ecosystem = ?`);
    bindings.push(params.ecosystem.trim().toLowerCase());
  }

  if (params.criticalHighOnly) {
    where.push(`(a.severity IN ('CRITICAL', 'HIGH') OR COALESCE(a.cvss_score, 0) >= 7.0)`);
  }

  const stackClause = buildAdvisoryStackClause(params.stackIds);
  if (stackClause) {
    where.push(stackClause.sql);
    bindings.push(...stackClause.bindings);
  }

  const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
  const total = (
    db.prepare(`SELECT COUNT(*) as cnt FROM advisories a ${whereSql}`).get(...bindings) as {
      cnt: number;
    }
  ).cnt;

  const rows = db
    .prepare(`SELECT a.* FROM advisories a ${whereSql} ORDER BY a.published_at DESC LIMIT ? OFFSET ?`)
    .all(...bindings, pageSize, offset) as Array<Record<string, unknown>>;

  return {
    total,
    items: rows.map((r) => ({
      ghsaId: String(r.ghsa_id),
      cveId: r.cve_id ? String(r.cve_id) : null,
      ecosystem: String(r.ecosystem),
      packageName: String(r.package_name),
      summary: String(r.summary),
      severity: r.severity ? String(r.severity) : null,
      cvssScore: typeof r.cvss_score === 'number' ? r.cvss_score : null,
      vulnerableRange: r.vulnerable_range ? String(r.vulnerable_range) : null,
      patchedVersions: r.patched_versions ? String(r.patched_versions) : null,
      publishedAt: String(r.published_at),
      updatedAt: String(r.updated_at),
      htmlUrl: String(r.html_url),
      stackTags: safeJsonArray<string>(r.stack_tags_json as string),
    })),
  };
}

export function searchExploits(
  params: { q?: string; stackIds?: string[]; sort?: 'recent' | 'stars'; limit?: number },
  dbOverride?: TiDatabase
): ExploitRecord[] {
  const db = dbOverride ?? getDb();
  const limit = Math.min(100, Math.max(1, params.limit ?? 40));
  const where: string[] = [];
  const bindings: unknown[] = [];

  if (params.q && params.q.trim()) {
    const like = `%${params.q.trim()}%`;
    where.push(`(e.cve_id LIKE ? OR e.full_name LIKE ? OR e.description LIKE ?)`);
    bindings.push(like, like, like);
  }

  const stackClause = buildExploitStackClause(params.stackIds);
  if (stackClause) {
    where.push(stackClause.sql);
    bindings.push(...stackClause.bindings);
  }

  const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
  const orderSql =
    params.sort === 'stars'
      ? `e.stars DESC, COALESCE(e.pushed_at, e.discovered_at) DESC`
      : `COALESCE(e.pushed_at, e.discovered_at) DESC, e.stars DESC`;

  const rows = db
    .prepare(`
      SELECT e.*, c.cvss_score, c.cvss_severity, c.epss_score, c.in_kev, c.stack_tags_json
      FROM exploits e
      LEFT JOIN cves c ON c.id = e.cve_id
      ${whereSql}
      ORDER BY ${orderSql}
      LIMIT ?
    `)
    .all(...bindings, limit) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    repoId: Number(r.repo_id),
    cveId: String(r.cve_id),
    fullName: String(r.full_name),
    htmlUrl: String(r.html_url),
    description: r.description ? String(r.description) : null,
    stars: Number(r.stars ?? 0),
    pushedAt: r.pushed_at ? String(r.pushed_at) : null,
    discoveredAt: String(r.discovered_at),
    cvssScore: typeof r.cvss_score === 'number' ? r.cvss_score : null,
    cvssSeverity: r.cvss_severity ? String(r.cvss_severity) : null,
    epssScore: typeof r.epss_score === 'number' ? r.epss_score : null,
    inKev: Number(r.in_kev) === 1,
    stackTags: safeJsonArray<string>(r.stack_tags_json as string),
  }));
}

export function searchIocs(
  params: {
    q?: string;
    source?: string;
    iocType?: string;
    stackIds?: string[];
    includeUntagged?: boolean;
    limit?: number;
  },
  dbOverride?: TiDatabase
): { items: IocRecord[]; total: number } {
  const db = dbOverride ?? getDb();
  const limit = Math.min(150, Math.max(1, params.limit ?? 50));
  const where: string[] = [];
  const bindings: unknown[] = [];

  if (params.q && params.q.trim()) {
    const refanged = refangIndicator(params.q.trim());
    const ftsQuery = toSafeFtsQuery(refanged);
    if (ftsQuery) {
      where.push(`(i.ioc_value LIKE ? OR i.rowid IN (SELECT rowid FROM iocs_fts WHERE iocs_fts MATCH ?))`);
      bindings.push(`%${refanged}%`, ftsQuery);
    }
  }

  if (
    params.source &&
    ['threatfox', 'urlhaus', 'malwarebazaar', 'feodotracker', 'sslbl', 'c2intel'].includes(
      params.source
    )
  ) {
    where.push(`i.source = ?`);
    bindings.push(params.source);
  }

  if (params.iocType && params.iocType.trim()) {
    where.push(`i.ioc_type = ?`);
    bindings.push(params.iocType.trim());
  }

  const stackClause = buildIocStackClause(params.stackIds, params.includeUntagged);
  if (stackClause) {
    where.push(stackClause.sql);
    bindings.push(...stackClause.bindings);
  }

  const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
  const total = (
    db.prepare(`SELECT COUNT(*) as cnt FROM iocs i ${whereSql}`).get(...bindings) as { cnt: number }
  ).cnt;

  const rows = db
    .prepare(`SELECT i.* FROM iocs i ${whereSql} ORDER BY i.first_seen_at DESC LIMIT ?`)
    .all(...bindings, limit) as Array<Record<string, unknown>>;

  return {
    total,
    items: rows.map((r) => ({
      id: String(r.id),
      source: String(r.source),
      iocType: String(r.ioc_type),
      iocValue: String(r.ioc_value),
      iocDefanged: String(r.ioc_defanged),
      threatType: r.threat_type ? String(r.threat_type) : null,
      malwareFamily: r.malware_family ? String(r.malware_family) : null,
      confidenceLevel: typeof r.confidence_level === 'number' ? r.confidence_level : null,
      firstSeenAt: String(r.first_seen_at),
      lastSeenAt: r.last_seen_at ? String(r.last_seen_at) : null,
      tags: safeJsonArray<string>(r.tags_json as string),
      referenceUrl: r.reference_url ? String(r.reference_url) : null,
      stackTags: safeJsonArray<string>(r.stack_tags_json as string),
    })),
  };
}

export function searchBriefings(
  params: { q?: string; stackIds?: string[]; limit?: number },
  dbOverride?: TiDatabase
): BriefingRecord[] {
  const db = dbOverride ?? getDb();
  const limit = Math.min(100, Math.max(1, params.limit ?? 30));
  const where: string[] = [];
  const bindings: unknown[] = [];

  if (params.q && params.q.trim()) {
    const like = `%${params.q.trim()}%`;
    where.push(`(b.title LIKE ? OR b.summary LIKE ? OR b.extracted_cves_json LIKE ?)`);
    bindings.push(like, like, like);
  }

  const stackClause = buildBriefingStackClause(params.stackIds);
  if (stackClause) {
    where.push(stackClause.sql);
    bindings.push(...stackClause.bindings);
  }

  const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
  const rows = db
    .prepare(`SELECT b.* FROM briefings b ${whereSql} ORDER BY b.published_at DESC LIMIT ?`)
    .all(...bindings, limit) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    id: String(r.id),
    sourceName: String(r.source_name),
    title: String(r.title),
    url: String(r.url),
    summary: r.summary ? String(r.summary) : null,
    publishedAt: String(r.published_at),
    extractedCves: safeJsonArray<string>(r.extracted_cves_json as string),
    stackTags: safeJsonArray<string>(r.stack_tags_json as string),
  }));
}

export interface PlatformStats {
  totalCves: number;
  criticalCves: number;
  kevCount: number;
  highEpssCount: number;
  exploitsCount: number;
  advisoriesCount: number;
  iocsCount: number;
  briefingsCount: number;
  lastSyncAt: string | null;
  stackCounts: Record<string, number>;
}

export function getPlatformStats(
  stackIds?: string[],
  dbOverride?: TiDatabase
): PlatformStats {
  const db = dbOverride ?? getDb();
  const cveClause = buildCveStackClause(stackIds);
  const advClause = buildAdvisoryStackClause(stackIds);
  const expClause = buildExploitStackClause(stackIds);
  const iocClause = buildIocStackClause(stackIds, false);
  const briefClause = buildBriefingStackClause(stackIds);

  const cveAgg = db
    .prepare(`
      SELECT
        COUNT(*) as totalCves,
        SUM(CASE WHEN c.cvss_severity = 'CRITICAL' THEN 1 ELSE 0 END) as criticalCves,
        SUM(CASE WHEN c.in_kev = 1 THEN 1 ELSE 0 END) as kevCount,
        SUM(CASE WHEN COALESCE(c.epss_score, 0) >= 0.5 THEN 1 ELSE 0 END) as highEpssCount
      FROM cves c
      ${cveClause ? `WHERE ${cveClause.sql}` : ''}
    `)
    .get(...(cveClause?.bindings ?? [])) as {
    totalCves: number;
    criticalCves: number | null;
    kevCount: number | null;
    highEpssCount: number | null;
  };

  const exploitsCount = expClause
    ? (
        db
          .prepare(`SELECT COUNT(*) as cnt FROM exploits e WHERE ${expClause.sql}`)
          .get(...expClause.bindings) as { cnt: number }
      ).cnt
    : (db.prepare(`SELECT COUNT(*) as cnt FROM exploits`).get() as { cnt: number }).cnt;

  const advisoriesCount = advClause
    ? (
        db
          .prepare(`SELECT COUNT(*) as cnt FROM advisories a WHERE ${advClause.sql}`)
          .get(...advClause.bindings) as { cnt: number }
      ).cnt
    : (db.prepare(`SELECT COUNT(*) as cnt FROM advisories`).get() as { cnt: number }).cnt;

  const iocsCount = iocClause
    ? (
        db
          .prepare(`SELECT COUNT(*) as cnt FROM iocs i WHERE ${iocClause.sql}`)
          .get(...iocClause.bindings) as { cnt: number }
      ).cnt
    : (db.prepare(`SELECT COUNT(*) as cnt FROM iocs`).get() as { cnt: number }).cnt;

  const briefingsCount = briefClause
    ? (
        db
          .prepare(`SELECT COUNT(*) as cnt FROM briefings b WHERE ${briefClause.sql}`)
          .get(...briefClause.bindings) as { cnt: number }
      ).cnt
    : (db.prepare(`SELECT COUNT(*) as cnt FROM briefings`).get() as { cnt: number }).cnt;

  const lastSyncRow = db
    .prepare(`SELECT MAX(last_success_at) as ts FROM sync_state`)
    .get() as { ts: string | null };

  const stackRows = db
    .prepare(`SELECT stack_id, COUNT(*) as cnt FROM cve_stack_tags GROUP BY stack_id`)
    .all() as Array<{ stack_id: string; cnt: number }>;

  const stackCounts: Record<string, number> = {};
  for (const def of TECH_STACK_CATALOG) {
    stackCounts[def.id] = 0;
  }
  for (const row of stackRows) {
    stackCounts[row.stack_id] = row.cnt;
  }

  return {
    totalCves: cveAgg.totalCves ?? 0,
    criticalCves: cveAgg.criticalCves ?? 0,
    kevCount: cveAgg.kevCount ?? 0,
    highEpssCount: cveAgg.highEpssCount ?? 0,
    exploitsCount,
    advisoriesCount,
    iocsCount,
    briefingsCount,
    lastSyncAt: lastSyncRow?.ts ?? null,
    stackCounts,
  };
}

export function quickOmniboxSearch(
  query: string,
  stackIds?: string[],
  dbOverride?: TiDatabase
) {
  const db = dbOverride ?? getDb();
  const intent = detectOmniboxIntent(query);
  const stacks = (stackIds ?? []).filter(Boolean);

  let cves = searchCves({ q: query, stackIds: stacks, pageSize: 6 }, db).items;
  let advisories = searchAdvisories({ q: query, stackIds: stacks, pageSize: 4 }, db).items;
  const exploits = searchExploits({ q: query, stackIds: stacks, limit: 4 }, db);
  const briefings = searchBriefings({ q: query, stackIds: stacks, limit: 4 }, db);
  let iocs = searchIocs({ q: query, stackIds: stacks, limit: 5 }, db).items;

  let exactIdFallback = false;
  if (stacks.length > 0) {
    if (intent.kind === 'cve' && cves.length === 0) {
      cves = searchCves({ q: query, pageSize: 3 }, db).items;
      if (cves.length > 0) exactIdFallback = true;
    } else if (intent.kind === 'ghsa' && advisories.length === 0) {
      advisories = searchAdvisories({ q: query, pageSize: 3 }, db).items;
      if (advisories.length > 0) exactIdFallback = true;
    } else if ((intent.kind === 'hash' || intent.kind === 'ip') && iocs.length === 0) {
      iocs = searchIocs({ q: query, limit: 3 }, db).items;
      if (iocs.length > 0) exactIdFallback = true;
    }
  }

  return {
    intent,
    stackFilter: stacks,
    exactIdFallback,
    cves,
    advisories,
    exploits,
    briefings,
    iocs,
  };
}

export function getRunnerStatus(dbOverride?: TiDatabase) {
  const db = dbOverride ?? getDb();
  const states = db
    .prepare(`SELECT source, cursor_value, last_success_at FROM sync_state ORDER BY source ASC`)
    .all() as Array<{ source: string; cursor_value: string | null; last_success_at: string | null }>;

  const recentRuns = db
    .prepare(`
      SELECT id, source, started_at, finished_at, status, records_processed, error_message
      FROM sync_runs
      ORDER BY id DESC
      LIMIT 30
    `)
    .all() as Array<{
    id: number;
    source: string;
    started_at: string;
    finished_at: string | null;
    status: string;
    records_processed: number;
    error_message: string | null;
  }>;

  return { states, recentRuns };
}
