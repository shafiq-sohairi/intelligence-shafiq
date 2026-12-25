-- Shafiq Threat Intelligence (intelligence.shafiq.my)
-- SQLite WAL + FTS5 Schema

CREATE TABLE IF NOT EXISTS cves (
  id TEXT PRIMARY KEY,
  description TEXT NOT NULL,
  published_at TEXT NOT NULL,
  last_modified_at TEXT NOT NULL,
  vuln_status TEXT,
  cvss_version TEXT,
  cvss_score REAL,
  cvss_severity TEXT,
  cvss_vector TEXT,
  cwe_ids_json TEXT NOT NULL DEFAULT '[]',
  cpe_vendors_json TEXT NOT NULL DEFAULT '[]',
  cpe_products_json TEXT NOT NULL DEFAULT '[]',
  references_json TEXT NOT NULL DEFAULT '[]',
  epss_score REAL,
  epss_percentile REAL,
  in_kev INTEGER NOT NULL DEFAULT 0,
  kev_date_added TEXT,
  kev_due_date TEXT,
  kev_ransomware_use TEXT,
  kev_required_action TEXT,
  poc_count INTEGER NOT NULL DEFAULT 0,
  stack_tags_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cves_published ON cves(published_at DESC);
CREATE INDEX IF NOT EXISTS idx_cves_modified ON cves(last_modified_at DESC);
CREATE INDEX IF NOT EXISTS idx_cves_cvss ON cves(cvss_score DESC);
CREATE INDEX IF NOT EXISTS idx_cves_epss ON cves(epss_score DESC);
CREATE INDEX IF NOT EXISTS idx_cves_kev ON cves(in_kev, kev_date_added DESC);
CREATE INDEX IF NOT EXISTS idx_cves_severity ON cves(cvss_severity, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_cves_poc ON cves(poc_count DESC, published_at DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS cves_fts USING fts5(
  id,
  description,
  cpe_vendors_json,
  cpe_products_json,
  cwe_ids_json,
  content='cves',
  content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS cves_ai AFTER INSERT ON cves BEGIN
  INSERT INTO cves_fts(rowid, id, description, cpe_vendors_json, cpe_products_json, cwe_ids_json)
  VALUES (new.rowid, new.id, new.description, new.cpe_vendors_json, new.cpe_products_json, new.cwe_ids_json);
END;

CREATE TRIGGER IF NOT EXISTS cves_ad AFTER DELETE ON cves BEGIN
  INSERT INTO cves_fts(cves_fts, rowid, id, description, cpe_vendors_json, cpe_products_json, cwe_ids_json)
  VALUES ('delete', old.rowid, old.id, old.description, old.cpe_vendors_json, old.cpe_products_json, old.cwe_ids_json);
END;

CREATE TRIGGER IF NOT EXISTS cves_au AFTER UPDATE ON cves BEGIN
  INSERT INTO cves_fts(cves_fts, rowid, id, description, cpe_vendors_json, cpe_products_json, cwe_ids_json)
  VALUES ('delete', old.rowid, old.id, old.description, old.cpe_vendors_json, old.cpe_products_json, old.cwe_ids_json);
  INSERT INTO cves_fts(rowid, id, description, cpe_vendors_json, cpe_products_json, cwe_ids_json)
  VALUES (new.rowid, new.id, new.description, new.cpe_vendors_json, new.cpe_products_json, new.cwe_ids_json);
END;

-- Fast indexed stack & CPE lookup tables for sub-5ms "My Tech Stack" filtering
CREATE TABLE IF NOT EXISTS cve_stack_tags (
  stack_id TEXT NOT NULL,
  cve_id TEXT NOT NULL,
  PRIMARY KEY (stack_id, cve_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_cve_stack_tags_cve ON cve_stack_tags(cve_id);

CREATE TABLE IF NOT EXISTS cve_products (
  vendor TEXT NOT NULL,
  product TEXT NOT NULL,
  cve_id TEXT NOT NULL,
  PRIMARY KEY (vendor, product, cve_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_cve_products_cve ON cve_products(cve_id);

-- GitHub Security Advisories (Supply Chain)
CREATE TABLE IF NOT EXISTS advisories (
  ghsa_id TEXT PRIMARY KEY,
  cve_id TEXT,
  ecosystem TEXT NOT NULL,
  package_name TEXT NOT NULL,
  summary TEXT NOT NULL,
  severity TEXT,
  cvss_score REAL,
  vulnerable_range TEXT,
  patched_versions TEXT,
  published_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  html_url TEXT NOT NULL,
  stack_tags_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_advisories_cve ON advisories(cve_id);
CREATE INDEX IF NOT EXISTS idx_advisories_eco ON advisories(ecosystem, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_advisories_published ON advisories(published_at DESC);

CREATE TABLE IF NOT EXISTS advisory_stack_tags (
  stack_id TEXT NOT NULL,
  ghsa_id TEXT NOT NULL,
  PRIMARY KEY (stack_id, ghsa_id)
) WITHOUT ROWID;

-- GitHub PoC & Exploit Repositories
CREATE TABLE IF NOT EXISTS exploits (
  repo_id INTEGER PRIMARY KEY,
  cve_id TEXT NOT NULL,
  full_name TEXT NOT NULL,
  html_url TEXT NOT NULL,
  description TEXT,
  stars INTEGER NOT NULL DEFAULT 0,
  pushed_at TEXT,
  discovered_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_exploits_cve ON exploits(cve_id);
CREATE INDEX IF NOT EXISTS idx_exploits_discovered ON exploits(discovered_at DESC);
CREATE INDEX IF NOT EXISTS idx_exploits_stars ON exploits(stars DESC);

-- abuse.ch ThreatFox, URLhaus & MalwareBazaar Indicators of Compromise
CREATE TABLE IF NOT EXISTS iocs (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  ioc_type TEXT NOT NULL,
  ioc_value TEXT NOT NULL,
  ioc_defanged TEXT NOT NULL,
  threat_type TEXT,
  malware_family TEXT,
  confidence_level INTEGER,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT,
  tags_json TEXT NOT NULL DEFAULT '[]',
  reference_url TEXT,
  stack_tags_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS ioc_stack_tags (
  stack_id TEXT NOT NULL,
  ioc_id TEXT NOT NULL,
  PRIMARY KEY (stack_id, ioc_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_ioc_stack_tags_ioc ON ioc_stack_tags(ioc_id);

CREATE INDEX IF NOT EXISTS idx_iocs_source ON iocs(source, first_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(ioc_type, first_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_iocs_seen ON iocs(first_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_iocs_family ON iocs(malware_family);

CREATE VIRTUAL TABLE IF NOT EXISTS iocs_fts USING fts5(
  ioc_value,
  malware_family,
  tags_json,
  source,
  content='iocs',
  content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS iocs_ai AFTER INSERT ON iocs BEGIN
  INSERT INTO iocs_fts(rowid, ioc_value, malware_family, tags_json, source)
  VALUES (new.rowid, new.ioc_value, COALESCE(new.malware_family, ''), new.tags_json, new.source);
END;

CREATE TRIGGER IF NOT EXISTS iocs_ad AFTER DELETE ON iocs BEGIN
  INSERT INTO iocs_fts(iocs_fts, rowid, ioc_value, malware_family, tags_json, source)
  VALUES ('delete', old.rowid, old.ioc_value, COALESCE(old.malware_family, ''), old.tags_json, old.source);
END;

CREATE TRIGGER IF NOT EXISTS iocs_au AFTER UPDATE ON iocs BEGIN
  INSERT INTO iocs_fts(iocs_fts, rowid, ioc_value, malware_family, tags_json, source)
  VALUES ('delete', old.rowid, old.ioc_value, COALESCE(old.malware_family, ''), old.tags_json, old.source);
  INSERT INTO iocs_fts(rowid, ioc_value, malware_family, tags_json, source)
  VALUES (new.rowid, new.ioc_value, COALESCE(new.malware_family, ''), new.tags_json, new.source);
END;

-- Security Vendor & CERT Briefings
CREATE TABLE IF NOT EXISTS briefings (
  id TEXT PRIMARY KEY,
  source_name TEXT NOT NULL,
  title TEXT NOT NULL,
  url TEXT NOT NULL UNIQUE,
  summary TEXT,
  published_at TEXT NOT NULL,
  extracted_cves_json TEXT NOT NULL DEFAULT '[]',
  stack_tags_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_briefings_published ON briefings(published_at DESC);

CREATE TABLE IF NOT EXISTS briefing_stack_tags (
  stack_id TEXT NOT NULL,
  briefing_id TEXT NOT NULL,
  PRIMARY KEY (stack_id, briefing_id)
) WITHOUT ROWID;

-- Runner Execution History & Incremental Cursors
CREATE TABLE IF NOT EXISTS sync_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL,
  records_processed INTEGER NOT NULL DEFAULT 0,
  error_message TEXT
);

CREATE INDEX IF NOT EXISTS idx_sync_runs_started ON sync_runs(started_at DESC);

CREATE TABLE IF NOT EXISTS sync_state (
  source TEXT PRIMARY KEY,
  cursor_value TEXT,
  last_success_at TEXT
);
