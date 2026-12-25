import type { Metadata } from 'next';
import {
  Inter,
  JetBrains_Mono,
  Plus_Jakarta_Sans,
} from 'next/font/google';
import React from 'react';
import Link from 'next/link';
import './globals.css';
import { Navbar } from '@/components/Navbar';
import { getPlatformStats } from '@/db/queries';
import { getSiteConfig } from '@/lib/site-config';
import { resolveServerStackContext } from '@/lib/stack-server';

const inter = Inter({
  variable: '--font-inter',
  subsets: ['latin'],
});

const plusJakarta = Plus_Jakarta_Sans({
  variable: '--font-plus-jakarta',
  subsets: ['latin'],
  weight: ['500', '600', '700'],
});

const jetbrainsMono = JetBrains_Mono({
  variable: '--font-jetbrains-mono',
  subsets: ['latin'],
});

export async function generateMetadata(): Promise<Metadata> {
  const site = getSiteConfig();
  return {
    title: `${site.siteName} — Open-Source CVE, Exploit & IOC Reference`,
    description:
      'Open-source vulnerability, exploit, and indicator index aggregating NIST NVD, CISA KEV, FIRST EPSS, GitHub Advisories, public PoCs, abuse.ch, and vendor CERT bulletins.',
    metadataBase: new URL(site.siteUrl),
    ...(site.maintainerName
      ? {
          authors: [
            {
              name: site.maintainerName,
              ...(site.maintainerUrl ? { url: site.maintainerUrl } : {}),
            },
          ],
        }
      : {}),
  };
}

export const dynamic = 'force-dynamic';

const THEME_INIT_SCRIPT = `
try {
  var pref = localStorage.getItem('ti_theme') || 'dark';
  var resolved = pref;
  if (pref === 'system') {
    resolved = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  document.documentElement.setAttribute('data-theme', resolved);
  document.documentElement.setAttribute('data-theme-pref', pref);
} catch (e) {}
`;

export default async function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  const site = getSiteConfig();
  const stackCtx = await resolveServerStackContext();
  const globalStats = getPlatformStats();
  const scopedStats =
    stackCtx.effectiveStackIds.length > 0
      ? getPlatformStats(stackCtx.effectiveStackIds)
      : globalStats;

  return (
    <html
      lang="en"
      data-theme="dark"
      className={`${inter.variable} ${plusJakarta.variable} ${jetbrainsMono.variable}`}
      suppressHydrationWarning
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body className="min-h-screen flex flex-col">
        <Navbar
          wordmarkPrimary={site.wordmarkPrimary}
          wordmarkAccent={site.wordmarkAccent}
          savedStackIds={stackCtx.savedStackIds}
          filterEnabled={stackCtx.filterEnabled}
          enabledStreams={stackCtx.enabledStreams}
          signalMode={stackCtx.signalMode}
          stackCounts={globalStats.stackCounts}
          scopedCounts={{
            totalCves: scopedStats.totalCves,
            criticalCves: scopedStats.criticalCves,
            kevCount: scopedStats.kevCount,
            highEpssCount: scopedStats.highEpssCount,
            advisoriesCount: scopedStats.advisoriesCount,
            exploitsCount: scopedStats.exploitsCount,
            iocsCount: scopedStats.iocsCount,
            briefingsCount: scopedStats.briefingsCount,
          }}
          lastSyncAt={globalStats.lastSyncAt}
        />

        <main className="mx-auto w-full max-w-7xl flex-1 px-3 py-4 sm:px-6 sm:py-7">
          {children}
        </main>

        <footer
          className="mt-16 border-t py-8 text-sm"
          style={{
            borderColor: 'var(--border-hairline)',
            background: 'var(--bg-surface)',
            color: 'var(--ink-muted)',
          }}
        >
          <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-4 px-4 sm:flex-row sm:items-center sm:px-6">
            <div>
              <div className="flex items-center gap-2 font-mono-code text-sm font-semibold" style={{ color: 'var(--ink-primary)' }}>
                <span>
                  {site.wordmarkPrimary}
                  {site.wordmarkAccent && (
                    <span style={{ color: 'var(--accent-blue)' }}>{site.wordmarkAccent}</span>
                  )}
                </span>
              </div>
              <p className="mt-1.5 text-[13.5px]">
                Open-source vulnerability &amp; threat index
                {site.maintainerName ? (
                  <>
                    {' '}
                    maintained by{' '}
                    {site.maintainerUrl ? (
                      <a
                        href={site.maintainerUrl}
                        className="underline underline-offset-3 hover:opacity-80"
                        style={{ color: 'var(--ink-secondary)' }}
                      >
                        {site.maintainerName}
                      </a>
                    ) : (
                      <span style={{ color: 'var(--ink-secondary)' }}>{site.maintainerName}</span>
                    )}
                  </>
                ) : null}
                . Aggregating NIST NVD, CISA KEV, FIRST EPSS, GitHub Advisory DB, abuse.ch, and vendor CERT bulletins.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-5 font-mono-code text-xs uppercase tracking-wider" style={{ color: 'var(--ink-secondary)' }}>
              {site.extraNavLabel && site.extraNavUrl && (
                <a href={site.extraNavUrl} className="hover:text-[var(--accent-blue)]">
                  {site.extraNavLabel}
                </a>
              )}
              <Link href="/api-docs#trust-anchor" className="hover:text-[var(--accent-blue)]">
                Zero-PII &amp; Encryption Proof
              </Link>
              <Link href="/api-docs" className="hover:text-[var(--accent-blue)]">
                API &amp; RSS
              </Link>
              <Link href="/status" className="hover:text-[var(--accent-blue)]">
                API Health
              </Link>
              {site.repoUrl && (
                <a
                  href={site.repoUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="hover:text-[var(--accent-blue)]"
                >
                  GitHub (MIT)
                </a>
              )}
            </div>
          </div>
        </footer>
      </body>
    </html>
  );
}
