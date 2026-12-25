import React from 'react';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import { ArrowUpRight } from 'lucide-react';
import { resolveOrFetchCveDossier } from '@/lib/resolve-cve';
import { getSiteConfig } from '@/lib/site-config';
import { resolveServerStackContext } from '@/lib/stack-server';
import {
  EpssBadge,
  formatShortDate,
  KevBadge,
  PocBadge,
  SeverityBadge,
  StackTagChip,
} from '@/components/Badges';
import { CopyButton } from '@/components/CopyButton';

export const dynamic = 'force-dynamic';

export default async function CveDossierPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const [dossier, stackCtx] = await Promise.all([
    resolveOrFetchCveDossier(id),
    resolveServerStackContext(),
  ]);
  if (!dossier) {
    notFound();
  }

  const { cve, advisories, exploits, briefings } = dossier;
  const activeSet = new Set(stackCtx.effectiveStackIds);
  const matchingActiveStacks = cve.stackTags.filter((s) => activeSet.has(s));
  const { siteUrl } = getSiteConfig();

  const markdownSummary = [
    `## ${cve.id} (${cve.cvssSeverity ?? 'UNSCORED'}${cve.cvssScore ? ` ${cve.cvssScore.toFixed(1)}` : ''})`,
    `- Published: ${formatShortDate(cve.publishedAt)} | Modified: ${formatShortDate(cve.lastModifiedAt)}`,
    cve.epssScore !== null
      ? `- FIRST EPSS: ${(cve.epssScore * 100).toFixed(2)}% (${((cve.epssPercentile ?? 0) * 100).toFixed(1)}th percentile)`
      : null,
    cve.inKev
      ? `- CISA KEV: Yes (Added ${cve.kevDateAdded ?? 'N/A'}, Due ${cve.kevDueDate ?? 'N/A'}, Ransomware: ${cve.kevRansomwareUse ?? 'Unknown'})`
      : `- CISA KEV: Not listed`,
    `- Public PoCs: ${exploits.length}`,
    '',
    cve.description,
    '',
    `Source: ${siteUrl}/cve/${cve.id}`,
  ]
    .filter((l) => l !== null)
    .join('\n');

  const curlSnippet = `curl -s ${siteUrl}/api/v1/cves/${cve.id}`;

  return (
    <div className="space-y-6">
      {/* Top Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link href="/cves" className="ui-btn">
          ← All CVEs
        </Link>
        <div className="flex flex-wrap items-center gap-1.5">
          <CopyButton value={markdownSummary} label="Markdown" />
          <CopyButton value={JSON.stringify(dossier, null, 2)} label="JSON" />
          <CopyButton value={curlSnippet} label="cURL" />
          <a
            href={`https://nvd.nist.gov/vuln/detail/${cve.id}`}
            target="_blank"
            rel="noopener noreferrer"
            className="ui-btn ui-btn-sky"
          >
            <span>NIST NVD</span>
            <ArrowUpRight className="h-3 w-3 opacity-75" />
          </a>
        </div>
      </div>

      {/* Primary Specification Sheet */}
      <section className="ui-card p-6 sm:p-7">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="font-mono-code text-2xl font-bold tracking-tight sm:text-3xl">
            {cve.id}
          </h1>
          <SeverityBadge severity={cve.cvssSeverity} score={cve.cvssScore} />
          {cve.inKev && <KevBadge ransomware={cve.kevRansomwareUse} />}
          <PocBadge count={exploits.length} />
          {matchingActiveStacks.length > 0 && (
            <span
              className="inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-0.5 font-mono-code text-[11.5px] font-medium"
              style={{
                background: 'var(--accent-blue-bg)',
                borderColor: 'var(--accent-blue-border)',
                color: 'var(--accent-blue)',
              }}
            >
              ● Matches My Stack ({matchingActiveStacks.length})
            </span>
          )}
        </div>

        <p
          className="mt-4 text-[16.5px] leading-[1.68]"
          style={{ color: 'var(--ink-secondary)' }}
        >
          {cve.description}
        </p>

        {/* Structured Telemetry Grid */}
        <dl
          className="mt-6 grid grid-cols-2 gap-x-6 gap-y-5 border-t pt-5 sm:grid-cols-4"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          <div>
            <dt className="text-[13px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              Published
            </dt>
            <dd className="mt-1 font-mono-code text-[15px] font-semibold">
              {formatShortDate(cve.publishedAt)}
            </dd>
          </div>
          <div>
            <dt className="text-[13px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              Last Modified
            </dt>
            <dd className="mt-1 font-mono-code text-[15px] font-semibold">
              {formatShortDate(cve.lastModifiedAt)}
            </dd>
          </div>
          <div>
            <dt className="text-[13px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              CVSS {cve.cvssVersion ? `(v${cve.cvssVersion})` : ''}
            </dt>
            <dd className="mt-1 font-mono-code text-[15px] font-semibold">
              {cve.cvssScore !== null ? `${cve.cvssScore.toFixed(1)} / 10.0` : 'Unscored'}
            </dd>
          </div>
          <div>
            <dt className="text-[13px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              FIRST EPSS (30-day)
            </dt>
            <dd className="mt-1.5">
              <EpssBadge score={cve.epssScore} percentile={cve.epssPercentile} />
            </dd>
          </div>
          <div>
            <dt className="text-[13px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              Weakness (CWE)
            </dt>
            <dd className="mt-1 font-mono-code text-[14.5px]">
              {cve.cweIds.length > 0 ? cve.cweIds.join(', ') : '—'}
            </dd>
          </div>
          <div>
            <dt className="text-[13px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              NVD Status
            </dt>
            <dd className="mt-1 text-[14.5px]">{cve.vulnStatus ?? '—'}</dd>
          </div>
          <div className="col-span-2">
            <dt className="text-[13px] font-medium" style={{ color: 'var(--ink-muted)' }}>
              CVSS Vector
            </dt>
            <dd
              className="mt-1 break-all font-mono-code text-[13.5px]"
              style={{ color: 'var(--ink-secondary)' }}
            >
              {cve.cvssVector ?? '—'}
            </dd>
          </div>
        </dl>

        {(cve.stackTags.length > 0 || cve.cpeProducts.length > 0) && (
          <div
            className="mt-6 flex flex-wrap items-center gap-2 border-t pt-4 text-[13.5px]"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            <span className="mr-1 font-medium" style={{ color: 'var(--ink-muted)' }}>
              Affected stack &amp; CPEs:
            </span>
            {cve.stackTags.map((stackId) => (
              <StackTagChip
                key={stackId}
                stackId={stackId}
                highlighted={activeSet.size === 0 || activeSet.has(stackId)}
                href={`/cves?stack=${stackId}`}
              />
            ))}
            {cve.cpeProducts.map((p) => (
              <Link
                key={p}
                href={`/cves?q=${encodeURIComponent(p)}`}
                style={{
                  borderColor: 'var(--border-hairline)',
                  background: 'var(--bg-subtle)',
                }}
                className="rounded-[4px] border px-2 py-0.5 font-mono-code text-xs hover:border-[var(--accent-blue)]"
              >
                {p}
              </Link>
            ))}
          </div>
        )}
      </section>

      {/* CISA KEV Callout */}
      {cve.inKev && (
        <section
          className="rounded-[6px] border p-5"
          style={{
            background: 'var(--sev-crit-bg)',
            borderColor: 'var(--sev-crit-border)',
          }}
        >
          <div className="text-[15.5px] font-semibold" style={{ color: 'var(--sev-crit-ink)' }}>
            Confirmed Active Exploitation — CISA Known Exploited Vulnerabilities (KEV)
          </div>
          <div
            className="mt-2 flex flex-wrap gap-x-6 gap-y-1 text-[14px]"
            style={{ color: 'var(--ink-primary)' }}
          >
            <span>
              Added: <strong className="font-mono-code">{cve.kevDateAdded ?? '—'}</strong>
            </span>
            <span>
              Remediation due: <strong className="font-mono-code">{cve.kevDueDate ?? '—'}</strong>
            </span>
            <span>
              Ransomware use: <strong>{cve.kevRansomwareUse ?? 'Unknown'}</strong>
            </span>
          </div>
          {cve.kevRequiredAction && (
            <p
              className="mt-2.5 text-[14.5px] leading-relaxed"
              style={{ color: 'var(--ink-secondary)' }}
            >
              <strong>Required action:</strong> {cve.kevRequiredAction}
            </p>
          )}
        </section>
      )}

      {/* Public PoCs */}
      <section className="ui-card overflow-hidden">
        <div
          className="border-b px-5 py-4 text-[16px] font-semibold"
          style={{ borderColor: 'var(--border-hairline)' }}
        >
          Public Proof-of-Concept Repositories ({exploits.length})
        </div>
        {exploits.length === 0 ? (
          <p className="px-5 py-5 text-[14.5px]" style={{ color: 'var(--ink-muted)' }}>
            No public GitHub PoC repositories indexed for {cve.id}.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="ui-table">
              <thead>
                <tr>
                  <th>Repository</th>
                  <th>Description</th>
                  <th className="text-right">Stars</th>
                </tr>
              </thead>
              <tbody>
                {exploits.map((exp) => (
                  <tr key={exp.repoId}>
                    <td className="whitespace-nowrap">
                      <a
                        href={exp.htmlUrl}
                        target="_blank"
                        rel="noopener noreferrer nofollow"
                        className="font-mono-code font-semibold hover:underline"
                        style={{ color: 'var(--accent-blue)' }}
                      >
                        {exp.fullName}
                      </a>
                    </td>
                    <td>
                      <p className="cell-2row" style={{ color: 'var(--ink-secondary)' }}>
                        {exp.description ?? 'Public proof-of-concept repository'}
                      </p>
                    </td>
                    <td className="text-right font-mono-code whitespace-nowrap">★ {exp.stars}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Package Advisories */}
      {advisories.length > 0 && (
        <section className="ui-card overflow-hidden">
          <div
            className="border-b px-5 py-4 text-[16px] font-semibold"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            GitHub Package Advisories ({advisories.length})
          </div>
          <div className="overflow-x-auto">
            <table className="ui-table">
              <thead>
                <tr>
                  <th>GHSA</th>
                  <th>Package</th>
                  <th>Vulnerable</th>
                  <th>Patched</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {advisories.map((adv) => (
                  <tr key={adv.ghsaId}>
                    <td className="whitespace-nowrap">
                      <a
                        href={adv.htmlUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="font-mono-code font-semibold hover:underline"
                        style={{ color: 'var(--accent-blue)' }}
                      >
                        {adv.ghsaId}
                      </a>
                    </td>
                    <td className="font-mono-code whitespace-nowrap">
                      {adv.ecosystem}/{adv.packageName}
                    </td>
                    <td className="font-mono-code whitespace-nowrap">{adv.vulnerableRange ?? '—'}</td>
                    <td className="font-mono-code whitespace-nowrap" style={{ color: 'var(--ok-ink)' }}>
                      {adv.patchedVersions ?? '—'}
                    </td>
                    <td>
                      <p className="cell-2row">{adv.summary}</p>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Vendor Briefings */}
      {briefings.length > 0 && (
        <section className="ui-card overflow-hidden">
          <div
            className="border-b px-5 py-4 text-[16px] font-semibold"
            style={{ borderColor: 'var(--border-hairline)' }}
          >
            Referenced in Vendor &amp; CERT Bulletins ({briefings.length})
          </div>
          <div className="overflow-x-auto">
            <table className="ui-table">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Title</th>
                  <th>Date</th>
                </tr>
              </thead>
              <tbody>
                {briefings.map((b) => (
                  <tr key={b.id}>
                    <td className="font-semibold whitespace-nowrap">{b.sourceName}</td>
                    <td>
                      <a
                        href={b.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="cell-2row font-medium hover:text-[var(--accent-blue)] hover:underline"
                      >
                        {b.title}
                      </a>
                    </td>
                    <td className="font-mono-code whitespace-nowrap" style={{ color: 'var(--ink-muted)' }}>
                      {formatShortDate(b.publishedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* External References */}
      {cve.references.length > 0 && (
        <section className="ui-card p-6">
          <h2 className="text-[16px] font-semibold">
            External Advisories &amp; Patch Links ({cve.references.length})
          </h2>
          <ul className="mt-3.5 space-y-2 text-[14px]">
            {cve.references.map((ref, idx) => (
              <li key={`${ref.url}-${idx}`} className="flex flex-wrap items-baseline gap-2">
                <a
                  href={ref.url}
                  target="_blank"
                  rel="noopener noreferrer nofollow"
                  className="break-all font-mono-code text-[13.5px] hover:underline"
                  style={{ color: 'var(--accent-blue)' }}
                >
                  {ref.url}
                </a>
                {(ref.tags ?? []).length > 0 && (
                  <span className="text-xs" style={{ color: 'var(--ink-muted)' }}>
                    ({(ref.tags ?? []).join(', ')})
                  </span>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
