import type { Metadata } from 'next';
import { Geist, Geist_Mono } from 'next/font/google';
import React from 'react';
import Link from 'next/link';
import './globals.css';
import { Navbar } from '@/components/Navbar';
import { getPlatformStats } from '@/db/queries';
import { resolveServerStackContext } from '@/lib/stack-server';

const geistSans = Geist({
  variable: '--font-geist-sans',
  subsets: ['latin'],
});

const geistMono = Geist_Mono({
  variable: '--font-geist-mono',
  subsets: ['latin'],
});

export const metadata: Metadata = {
  title: 'Shafiq Threat Intelligence — Open-Source CVE, Exploit & IOC Reference',
  description:
    'Open-source vulnerability, exploit, and indicator index maintained by Muhammad Shafiq—aggregating NIST NVD, CISA KEV, FIRST EPSS, GitHub Advisories, public PoCs, abuse.ch, and vendor bulletins.',
  authors: [{ name: 'Muhammad Shafiq bin Mohd Sohairi', url: 'https://shafiq.my' }],
};

export const dynamic = 'force-dynamic';

const THEME_INIT_SCRIPT = `
try {
  var t = localStorage.getItem('ti_theme');
  if (t === 'dark' || t === 'light') {
    document.documentElement.setAttribute('data-theme', t);
  }
} catch (e) {}
`;

export default async function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  const stackCtx = await resolveServerStackContext();
  const globalStats = getPlatformStats();

  return (
    <html
      lang="en"
      data-theme="light"
      className={`${geistSans.variable} ${geistMono.variable}`}
      suppressHydrationWarning
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body className="min-h-screen flex flex-col">
        <Navbar
          savedStackIds={stackCtx.savedStackIds}
          filterEnabled={stackCtx.filterEnabled}
          stackCounts={globalStats.stackCounts}
          lastSyncAt={globalStats.lastSyncAt}
        />

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-7 sm:px-6">
          {children}
        </main>

        <footer
          className="mt-14 border-t py-7 text-xs"
          style={{
            borderColor: 'var(--border-hairline)',
            background: 'var(--bg-surface)',
            color: 'var(--ink-muted)',
          }}
        >
          <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-4 px-4 sm:flex-row sm:items-center sm:px-6">
            <div>
              <div className="flex items-center gap-2 font-medium" style={{ color: 'var(--ink-primary)' }}>
                <span>intelligence.shafiq.my</span>
                <span style={{ color: 'var(--border-strong)' }}>·</span>
                <span className="font-normal" style={{ color: 'var(--ink-secondary)' }}>
                  Maintained by{' '}
                  <a href="https://shafiq.my" className="underline underline-offset-3 hover:opacity-80">
                    Muhammad Shafiq
                  </a>
                </span>
              </div>
              <p className="mt-1">
                Public feeds from NIST NVD, CISA KEV, FIRST EPSS, GitHub Advisory Database, abuse.ch, and vendor security bulletins.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-4 font-medium" style={{ color: 'var(--ink-secondary)' }}>
              <a href="https://cybersecurity.shafiq.my" className="hover:underline underline-offset-3">
                Cybersecurity Model
              </a>
              <Link href="/api-docs" className="hover:underline underline-offset-3">
                JSON API &amp; RSS
              </Link>
              <Link href="/status" className="hover:underline underline-offset-3">
                API Health
              </Link>
              <a
                href="https://github.com/shafiq-sohairi/intelligence-shafiq"
                target="_blank"
                rel="noopener noreferrer"
                className="hover:underline underline-offset-3"
              >
                GitHub (MIT)
              </a>
            </div>
          </div>
        </footer>
      </body>
    </html>
  );
}
