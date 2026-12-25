import type { TiDatabase } from './client';
import crypto from 'node:crypto';
import { defangIndicator, extractCveIds } from '../lib/defang';
import { matchIocTechStacks, matchTechStacks } from '../lib/tech-stacks';

export interface CveUpsertInput {
  id: string;
  description: string;
  publishedAt: string;
  lastModifiedAt: string;
  vulnStatus?: string | null;
  cvssVersion?: string | null;
  cvssScore?: number | null;
  cvssSeverity?: string | null;
  cvssVector?: string | null;
  cweIds?: string[];
  cpeVendors?: string[];
  cpeProducts?: string[];
  cpePairs?: Array<{ vendor: string; product: string }>;
  references?: Array<{ url: string; source?: string; tags?: string[] }>;
}

export interface KevUpsertInput {
  cveId: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
}

export interface AdvisoryUpsertInput {
  ghsaId: string;
  cveId?: string | null;
  ecosystem: string;
  packageName: string;
  summary: string;
  severity?: string | null;
  cvssScore?: number | null;
  vulnerableRange?: string | null;
  patchedVersions?: string | null;
  publishedAt: string;
  updatedAt: string;
  htmlUrl: string;
}

export interface ExploitUpsertInput {
  repoId: number;
  cveId: string;
  fullName: string;
  htmlUrl: string;
  description?: string | null;
  stars: number;
  pushedAt?: string | null;
  discoveredAt?: string;
}

export interface IocUpsertInput {
  source: 'threatfox' | 'urlhaus' | 'malwarebazaar' | 'feodotracker' | 'sslbl' | 'c2intel';
  iocType: string;
  iocValue: string;
  threatType?: string | null;
  malwareFamily?: string | null;
  confidenceLevel?: number | null;
  firstSeenAt: string;
  lastSeenAt?: string | null;
  tags?: string[];
  referenceUrl?: string | null;
}

export interface BriefingUpsertInput {
  sourceName: string;
  title: string;
  url: string;
  summary?: string | null;
  publishedAt: string;
}

export function upsertCveBatch(db: TiDatabase, items: CveUpsertInput[]): number {
  if (items.length === 0) return 0;
  const now = new Date().toISOString();

  const upsertCveStmt = db.prepare(`
    INSERT INTO cves (
      id, description, published_at, last_modified_at, vuln_status,
      cvss_version, cvss_score, cvss_severity, cvss_vector,
      cwe_ids_json, cpe_vendors_json, cpe_products_json, references_json,
      stack_tags_json, updated_at
    ) VALUES (
      @id, @description, @publishedAt, @lastModifiedAt, @vulnStatus,
      @cvssVersion, @cvssScore, @cvssSeverity, @cvssVector,
      @cweIdsJson, @cpeVendorsJson, @cpeProductsJson, @referencesJson,
      @stackTagsJson, @updatedAt
    )
    ON CONFLICT(id) DO UPDATE SET
      description = excluded.description,
      published_at = excluded.published_at,
      last_modified_at = excluded.last_modified_at,
      vuln_status = COALESCE(excluded.vuln_status, cves.vuln_status),
      cvss_version = COALESCE(excluded.cvss_version, cves.cvss_version),
      cvss_score = COALESCE(excluded.cvss_score, cves.cvss_score),
      cvss_severity = COALESCE(excluded.cvss_severity, cves.cvss_severity),
      cvss_vector = COALESCE(excluded.cvss_vector, cves.cvss_vector),
      cwe_ids_json = CASE WHEN excluded.cwe_ids_json != '[]' THEN excluded.cwe_ids_json ELSE cves.cwe_ids_json END,
      cpe_vendors_json = CASE WHEN excluded.cpe_vendors_json != '[]' THEN excluded.cpe_vendors_json ELSE cves.cpe_vendors_json END,
      cpe_products_json = CASE WHEN excluded.cpe_products_json != '[]' THEN excluded.cpe_products_json ELSE cves.cpe_products_json END,
      references_json = CASE WHEN excluded.references_json != '[]' THEN excluded.references_json ELSE cves.references_json END,
      stack_tags_json = excluded.stack_tags_json,
      updated_at = excluded.updated_at
  `);

  const insertStackStmt = db.prepare(`
    INSERT OR IGNORE INTO cve_stack_tags (stack_id, cve_id) VALUES (?, ?)
  `);
  const readExistingStacksStmt = db.prepare(`
    SELECT stack_id FROM cve_stack_tags WHERE cve_id = ?
  `);
  const insertProductStmt = db.prepare(`
    INSERT OR IGNORE INTO cve_products (vendor, product, cve_id) VALUES (?, ?, ?)
  `);

  const tx = db.transaction((batch: CveUpsertInput[]) => {
    for (const item of batch) {
      const cveId = item.id.toUpperCase();
      const vendors = Array.from(new Set((item.cpeVendors ?? []).map((v) => v.toLowerCase())));
      const products = Array.from(new Set((item.cpeProducts ?? []).map((p) => p.toLowerCase())));
      const computedStacks = matchTechStacks({
        description: item.description,
        cpeVendors: vendors,
        cpeProducts: products,
      });

      const existingRows = readExistingStacksStmt.all(cveId) as Array<{ stack_id: string }>;
      const mergedStacks = Array.from(
        new Set([...computedStacks, ...existingRows.map((r) => r.stack_id)])
      );

      upsertCveStmt.run({
        id: cveId,
        description: item.description,
        publishedAt: item.publishedAt,
        lastModifiedAt: item.lastModifiedAt,
        vulnStatus: item.vulnStatus ?? null,
        cvssVersion: item.cvssVersion ?? null,
        cvssScore: item.cvssScore ?? null,
        cvssSeverity: item.cvssSeverity ? item.cvssSeverity.toUpperCase() : null,
        cvssVector: item.cvssVector ?? null,
        cweIdsJson: JSON.stringify(item.cweIds ?? []),
        cpeVendorsJson: JSON.stringify(vendors),
        cpeProductsJson: JSON.stringify(products),
        referencesJson: JSON.stringify((item.references ?? []).slice(0, 25)),
        stackTagsJson: JSON.stringify(mergedStacks),
        updatedAt: now,
      });

      for (const stackId of mergedStacks) {
        insertStackStmt.run(stackId, cveId);
      }

      for (const pair of item.cpePairs ?? []) {
        insertProductStmt.run(pair.vendor.toLowerCase(), pair.product.toLowerCase(), cveId);
      }
    }
  });

  tx(items);
  return items.length;
}

export function upsertKevBatch(db: TiDatabase, items: KevUpsertInput[]): number {
  if (items.length === 0) return 0;
  const now = new Date().toISOString();

  const checkExisting = db.prepare(`SELECT id, stack_tags_json FROM cves WHERE id = ?`);
  const updateKev = db.prepare(`
    UPDATE cves
    SET in_kev = 1,
        kev_date_added = @dateAdded,
        kev_due_date = @dueDate,
        kev_ransomware_use = @ransomware,
        kev_required_action = @requiredAction,
        stack_tags_json = @stackTagsJson,
        updated_at = @updatedAt
    WHERE id = @cveId
  `);
  const insertStub = db.prepare(`
    INSERT INTO cves (
      id, description, published_at, last_modified_at, vuln_status,
      cvss_severity, cpe_vendors_json, cpe_products_json,
      in_kev, kev_date_added, kev_due_date, kev_ransomware_use, kev_required_action,
      stack_tags_json, updated_at
    ) VALUES (
      @cveId, @description, @publishedAt, @publishedAt, 'CISA KEV Listed',
      'HIGH', @vendorsJson, @productsJson,
      1, @dateAdded, @dueDate, @ransomware, @requiredAction,
      @stackTagsJson, @updatedAt
    )
  `);
  const insertStack = db.prepare(`
    INSERT OR IGNORE INTO cve_stack_tags (stack_id, cve_id) VALUES (?, ?)
  `);

  const tx = db.transaction((batch: KevUpsertInput[]) => {
    for (const item of batch) {
      const cveId = item.cveId.toUpperCase();
      const vendorSlug = item.vendorProject.toLowerCase().replace(/\s+/g, '_');
      const productSlug = item.product.toLowerCase().replace(/\s+/g, '_');
      const stacks = matchTechStacks({
        description: `${item.vendorProject} ${item.product} ${item.vulnerabilityName} ${item.shortDescription}`,
        cpeVendors: [vendorSlug],
        cpeProducts: [productSlug],
      });

      const existing = checkExisting.get(cveId) as { id: string; stack_tags_json: string } | undefined;
      if (existing) {
        let prevStacks: string[] = [];
        try {
          prevStacks = JSON.parse(existing.stack_tags_json);
        } catch {
          prevStacks = [];
        }
        const merged = Array.from(new Set([...prevStacks, ...stacks]));
        updateKev.run({
          cveId,
          dateAdded: item.dateAdded,
          dueDate: item.dueDate,
          ransomware: item.knownRansomwareCampaignUse,
          requiredAction: item.requiredAction,
          stackTagsJson: JSON.stringify(merged),
          updatedAt: now,
        });
        for (const s of merged) insertStack.run(s, cveId);
      } else {
        const publishedIso = `${item.dateAdded}T00:00:00.000Z`;
        insertStub.run({
          cveId,
          description: `${item.vulnerabilityName}: ${item.shortDescription}`,
          publishedAt: publishedIso,
          vendorsJson: JSON.stringify([vendorSlug]),
          productsJson: JSON.stringify([productSlug]),
          dateAdded: item.dateAdded,
          dueDate: item.dueDate,
          ransomware: item.knownRansomwareCampaignUse,
          requiredAction: item.requiredAction,
          stackTagsJson: JSON.stringify(stacks),
          updatedAt: now,
        });
        for (const s of stacks) insertStack.run(s, cveId);
      }
    }
  });

  tx(items);
  return items.length;
}

export function upsertEpssBatch(
  db: TiDatabase,
  rows: Array<{ cveId: string; epss: number; percentile: number }>
): number {
  if (rows.length === 0) return 0;
  const stmt = db.prepare(`
    UPDATE cves
    SET epss_score = ?, epss_percentile = ?
    WHERE id = ?
  `);
  let updated = 0;
  const tx = db.transaction((batch: Array<{ cveId: string; epss: number; percentile: number }>) => {
    for (const r of batch) {
      const info = stmt.run(r.epss, r.percentile, r.cveId.toUpperCase());
      updated += info.changes;
    }
  });
  tx(rows);
  return updated;
}

export function upsertAdvisoriesBatch(db: TiDatabase, items: AdvisoryUpsertInput[]): number {
  if (items.length === 0) return 0;

  const upsertAdv = db.prepare(`
    INSERT INTO advisories (
      ghsa_id, cve_id, ecosystem, package_name, summary,
      severity, cvss_score, vulnerable_range, patched_versions,
      published_at, updated_at, html_url, stack_tags_json
    ) VALUES (
      @ghsaId, @cveId, @ecosystem, @packageName, @summary,
      @severity, @cvssScore, @vulnerableRange, @patchedVersions,
      @publishedAt, @updatedAt, @htmlUrl, @stackTagsJson
    )
    ON CONFLICT(ghsa_id) DO UPDATE SET
      cve_id = COALESCE(excluded.cve_id, advisories.cve_id),
      ecosystem = excluded.ecosystem,
      package_name = excluded.package_name,
      summary = excluded.summary,
      severity = COALESCE(excluded.severity, advisories.severity),
      cvss_score = COALESCE(excluded.cvss_score, advisories.cvss_score),
      vulnerable_range = COALESCE(excluded.vulnerable_range, advisories.vulnerable_range),
      patched_versions = COALESCE(excluded.patched_versions, advisories.patched_versions),
      updated_at = excluded.updated_at,
      html_url = excluded.html_url,
      stack_tags_json = excluded.stack_tags_json
  `);

  const insertAdvStack = db.prepare(`
    INSERT OR IGNORE INTO advisory_stack_tags (stack_id, ghsa_id) VALUES (?, ?)
  `);
  const insertCveStack = db.prepare(`
    INSERT OR IGNORE INTO cve_stack_tags (stack_id, cve_id) VALUES (?, ?)
  `);
  const readCve = db.prepare(`SELECT stack_tags_json FROM cves WHERE id = ?`);
  const updateCveStacks = db.prepare(`UPDATE cves SET stack_tags_json = ? WHERE id = ?`);

  const tx = db.transaction((batch: AdvisoryUpsertInput[]) => {
    for (const item of batch) {
      const cveId = item.cveId ? item.cveId.toUpperCase() : null;
      const eco = item.ecosystem.toLowerCase();
      const stacks = matchTechStacks({
        description: `${item.packageName} ${item.summary}`,
        ghsaEcosystem: eco,
        ghsaPackage: item.packageName,
      });

      upsertAdv.run({
        ghsaId: item.ghsaId,
        cveId,
        ecosystem: eco,
        packageName: item.packageName,
        summary: item.summary,
        severity: item.severity ? item.severity.toUpperCase() : null,
        cvssScore: item.cvssScore ?? null,
        vulnerableRange: item.vulnerableRange ?? null,
        patchedVersions: item.patchedVersions ?? null,
        publishedAt: item.publishedAt,
        updatedAt: item.updatedAt,
        htmlUrl: item.htmlUrl,
        stackTagsJson: JSON.stringify(stacks),
      });

      for (const s of stacks) {
        insertAdvStack.run(s, item.ghsaId);
        if (cveId) {
          insertCveStack.run(s, cveId);
        }
      }

      if (cveId) {
        let existingCve = readCve.get(cveId) as { stack_tags_json: string } | undefined;
        if (!existingCve) {
          db.prepare(`
            INSERT OR IGNORE INTO cves (
              id, description, published_at, last_modified_at, vuln_status,
              cvss_score, cvss_severity, references_json, stack_tags_json, updated_at
            ) VALUES (?, ?, ?, ?, 'GitHub Advisory Indexed', ?, ?, ?, ?, ?)
          `).run(
            cveId,
            item.summary,
            item.publishedAt,
            item.updatedAt,
            item.cvssScore ?? null,
            item.severity ? item.severity.toUpperCase() : null,
            JSON.stringify([{ url: item.htmlUrl, tags: ['GitHub Advisory'] }]),
            JSON.stringify(stacks),
            new Date().toISOString()
          );
          existingCve = { stack_tags_json: JSON.stringify(stacks) };
        }
        if (stacks.length > 0 && existingCve) {
          let prev: string[] = [];
          try {
            prev = JSON.parse(existingCve.stack_tags_json);
          } catch {
            prev = [];
          }
          const merged = Array.from(new Set([...prev, ...stacks]));
          updateCveStacks.run(JSON.stringify(merged), cveId);
          for (const s of merged) {
            insertCveStack.run(s, cveId);
          }
        }
      }
    }
  });

  tx(items);
  return items.length;
}

export function upsertExploitsBatch(db: TiDatabase, items: ExploitUpsertInput[]): number {
  if (items.length === 0) return 0;
  const now = new Date().toISOString();

  const upsertStmt = db.prepare(`
    INSERT INTO exploits (
      repo_id, cve_id, full_name, html_url, description, stars, pushed_at, discovered_at
    ) VALUES (
      @repoId, @cveId, @fullName, @htmlUrl, @description, @stars, @pushedAt, @discoveredAt
    )
    ON CONFLICT(repo_id) DO UPDATE SET
      cve_id = excluded.cve_id,
      full_name = excluded.full_name,
      html_url = excluded.html_url,
      description = excluded.description,
      stars = excluded.stars,
      pushed_at = excluded.pushed_at
  `);

  const syncPocCountStmt = db.prepare(`
    UPDATE cves
    SET poc_count = (SELECT COUNT(*) FROM exploits WHERE exploits.cve_id = cves.id)
    WHERE id = ?
  `);

  const tx = db.transaction((batch: ExploitUpsertInput[]) => {
    const touchedCves = new Set<string>();
    for (const item of batch) {
      const cveId = item.cveId.toUpperCase();
      upsertStmt.run({
        repoId: item.repoId,
        cveId,
        fullName: item.fullName,
        htmlUrl: item.htmlUrl,
        description: item.description ?? null,
        stars: item.stars,
        pushedAt: item.pushedAt ?? null,
        discoveredAt: item.discoveredAt ?? now,
      });
      touchedCves.add(cveId);
    }
    const ensureCveStub = db.prepare(`
      INSERT OR IGNORE INTO cves (
        id, description, published_at, last_modified_at, vuln_status,
        references_json, stack_tags_json, updated_at
      ) VALUES (?, ?, ?, ?, 'Public PoC Indexed', ?, ?, ?)
    `);
    const insertCveStack = db.prepare(`
      INSERT OR IGNORE INTO cve_stack_tags (stack_id, cve_id) VALUES (?, ?)
    `);
    const readCveStacksJson = db.prepare(`SELECT stack_tags_json FROM cves WHERE id = ?`);
    const updateCveStacksJson = db.prepare(`UPDATE cves SET stack_tags_json = ? WHERE id = ?`);
    for (const item of batch) {
      const cveId = item.cveId.toUpperCase();
      const desc = item.description
        ? `${item.description} (PoC repository: ${item.fullName})`
        : `Public Proof-of-Concept repository published on GitHub (${item.fullName}).`;
      const stacks = matchTechStacks({ description: `${item.fullName} ${item.description ?? ''}` });
      const ts = item.pushedAt ?? item.discoveredAt ?? now;
      const stubInfo = ensureCveStub.run(
        cveId,
        desc,
        ts,
        ts,
        JSON.stringify([{ url: item.htmlUrl, tags: ['Exploit', 'GitHub PoC'] }]),
        JSON.stringify(stacks),
        now
      );
      if (stacks.length > 0 && stubInfo.changes === 0) {
        const existing = readCveStacksJson.get(cveId) as { stack_tags_json: string } | undefined;
        if (existing) {
          let prev: string[] = [];
          try {
            prev = JSON.parse(existing.stack_tags_json);
          } catch {
            prev = [];
          }
          const merged = Array.from(new Set([...prev, ...stacks]));
          updateCveStacksJson.run(JSON.stringify(merged), cveId);
        }
      }
      for (const s of stacks) {
        insertCveStack.run(s, cveId);
      }
    }
    for (const cveId of touchedCves) {
      syncPocCountStmt.run(cveId);
    }
  });

  tx(items);
  return items.length;
}

export function upsertIocsBatch(db: TiDatabase, items: IocUpsertInput[]): number {
  if (items.length === 0) return 0;

  const stmt = db.prepare(`
    INSERT INTO iocs (
      id, source, ioc_type, ioc_value, ioc_defanged,
      threat_type, malware_family, confidence_level,
      first_seen_at, last_seen_at, tags_json, reference_url, stack_tags_json
    ) VALUES (
      @id, @source, @iocType, @iocValue, @iocDefanged,
      @threatType, @malwareFamily, @confidenceLevel,
      @firstSeenAt, @lastSeenAt, @tagsJson, @referenceUrl, @stackTagsJson
    )
    ON CONFLICT(id) DO UPDATE SET
      last_seen_at = COALESCE(excluded.last_seen_at, iocs.last_seen_at),
      malware_family = COALESCE(excluded.malware_family, iocs.malware_family),
      confidence_level = COALESCE(excluded.confidence_level, iocs.confidence_level),
      tags_json = CASE WHEN excluded.tags_json != '[]' THEN excluded.tags_json ELSE iocs.tags_json END,
      reference_url = COALESCE(excluded.reference_url, iocs.reference_url),
      stack_tags_json = CASE WHEN excluded.stack_tags_json != '[]' THEN excluded.stack_tags_json ELSE iocs.stack_tags_json END
  `);

  const readCveStacks = db.prepare(`SELECT stack_id FROM cve_stack_tags WHERE cve_id = ?`);
  const insertIocStack = db.prepare(`
    INSERT OR IGNORE INTO ioc_stack_tags (stack_id, ioc_id) VALUES (?, ?)
  `);

  const tx = db.transaction((batch: IocUpsertInput[]) => {
    for (const item of batch) {
      const rawVal = item.iocValue.trim();
      if (!rawVal) continue;
      const id = crypto
        .createHash('sha256')
        .update(`${item.source}:${item.iocType}:${rawVal}`)
        .digest('hex')
        .slice(0, 24);

      const stackSet = new Set<string>(
        matchIocTechStacks({
          iocValue: rawVal,
          threatType: item.threatType,
          malwareFamily: item.malwareFamily,
          tags: item.tags,
          referenceUrl: item.referenceUrl,
        })
      );
      const referencedCves = extractCveIds(
        `${(item.tags ?? []).join(' ')} ${item.malwareFamily ?? ''} ${item.referenceUrl ?? ''}`
      );
      for (const cveId of referencedCves) {
        const rows = readCveStacks.all(cveId) as Array<{ stack_id: string }>;
        for (const r of rows) stackSet.add(r.stack_id);
      }
      const stackList = Array.from(stackSet);

      stmt.run({
        id,
        source: item.source,
        iocType: item.iocType,
        iocValue: rawVal,
        iocDefanged: defangIndicator(rawVal, item.iocType),
        threatType: item.threatType ?? null,
        malwareFamily: item.malwareFamily ?? null,
        confidenceLevel: item.confidenceLevel ?? null,
        firstSeenAt: item.firstSeenAt,
        lastSeenAt: item.lastSeenAt ?? null,
        tagsJson: JSON.stringify(item.tags ?? []),
        referenceUrl: item.referenceUrl ?? null,
        stackTagsJson: JSON.stringify(stackList),
      });

      for (const s of stackList) {
        insertIocStack.run(s, id);
      }
    }
  });

  tx(items);
  return items.length;
}

export function upsertBriefingsBatch(db: TiDatabase, items: BriefingUpsertInput[]): number {
  if (items.length === 0) return 0;

  const upsertStmt = db.prepare(`
    INSERT INTO briefings (
      id, source_name, title, url, summary, published_at, extracted_cves_json, stack_tags_json
    ) VALUES (
      @id, @sourceName, @title, @url, @summary, @publishedAt, @extractedCvesJson, @stackTagsJson
    )
    ON CONFLICT(url) DO UPDATE SET
      title = excluded.title,
      summary = COALESCE(excluded.summary, briefings.summary),
      extracted_cves_json = excluded.extracted_cves_json,
      stack_tags_json = excluded.stack_tags_json
  `);

  const getBriefingIdByUrl = db.prepare(`SELECT id FROM briefings WHERE url = ?`);
  const readCveStacks = db.prepare(`SELECT stack_id FROM cve_stack_tags WHERE cve_id = ?`);
  const insertBriefingStack = db.prepare(`
    INSERT OR IGNORE INTO briefing_stack_tags (stack_id, briefing_id) VALUES (?, ?)
  `);

  const tx = db.transaction((batch: BriefingUpsertInput[]) => {
    for (const item of batch) {
      const combinedText = `${item.title} ${item.summary ?? ''}`;
      const extractedCves = extractCveIds(combinedText);
      const textStacks = matchTechStacks({ description: combinedText });
      const stackSet = new Set<string>(textStacks);

      for (const cveId of extractedCves) {
        const cveStacks = readCveStacks.all(cveId) as Array<{ stack_id: string }>;
        for (const row of cveStacks) stackSet.add(row.stack_id);
      }

      const id = crypto.createHash('sha256').update(item.url).digest('hex').slice(0, 20);
      const stackList = Array.from(stackSet);

      upsertStmt.run({
        id,
        sourceName: item.sourceName,
        title: item.title.trim(),
        url: item.url.trim(),
        summary: item.summary ? item.summary.trim().slice(0, 800) : null,
        publishedAt: item.publishedAt,
        extractedCvesJson: JSON.stringify(extractedCves),
        stackTagsJson: JSON.stringify(stackList),
      });

      const saved = getBriefingIdByUrl.get(item.url.trim()) as { id: string } | undefined;
      const targetId = saved?.id ?? id;
      for (const s of stackList) {
        insertBriefingStack.run(s, targetId);
      }
    }
  });

  tx(items);
  return items.length;
}

export function startSyncRun(db: TiDatabase, source: string): number {
  const info = db
    .prepare(`INSERT INTO sync_runs (source, started_at, status) VALUES (?, ?, 'running')`)
    .run(source, new Date().toISOString());
  return Number(info.lastInsertRowid);
}

export function finishSyncRun(
  db: TiDatabase,
  runId: number,
  status: 'success' | 'skipped' | 'error',
  recordsProcessed: number,
  errorMessage?: string
): void {
  db.prepare(`
    UPDATE sync_runs
    SET finished_at = ?, status = ?, records_processed = ?, error_message = ?
    WHERE id = ?
  `).run(new Date().toISOString(), status, recordsProcessed, errorMessage ?? null, runId);
}

export function getSyncCursor(db: TiDatabase, source: string): string | null {
  const row = db
    .prepare(`SELECT cursor_value FROM sync_state WHERE source = ?`)
    .get(source) as { cursor_value: string | null } | undefined;
  return row?.cursor_value ?? null;
}

export function setSyncCursor(db: TiDatabase, source: string, cursorValue: string): void {
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO sync_state (source, cursor_value, last_success_at)
    VALUES (?, ?, ?)
    ON CONFLICT(source) DO UPDATE SET
      cursor_value = excluded.cursor_value,
      last_success_at = excluded.last_success_at
  `).run(source, cursorValue, now);
}
