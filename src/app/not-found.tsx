import React from 'react';
import Link from 'next/link';

export default function NotFoundPage() {
  return (
    <div className="ui-card mx-auto my-12 max-w-lg p-8 text-center">
      <div
        className="mx-auto inline-block rounded-md border px-2.5 py-0.5 font-mono-code text-xs font-semibold"
        style={{
          borderColor: 'var(--border-hairline)',
          background: 'var(--bg-subtle)',
          color: 'var(--ink-muted)',
        }}
      >
        404
      </div>
      <h1 className="mt-3 text-lg font-semibold tracking-tight">Record or route not found</h1>
      <p className="mt-1.5 text-xs leading-relaxed" style={{ color: 'var(--ink-muted)' }}>
        The URL you requested does not match an indexed route. Use <kbd className="font-mono-code">⌘K</kbd> to search across CVEs, package advisories, and indicators.
      </p>
      <div className="mt-5 flex items-center justify-center gap-2.5">
        <Link href="/" className="ui-btn ui-btn-solid">
          Back to Overview
        </Link>
        <Link href="/cves" className="ui-btn">
          Browse CVEs
        </Link>
      </div>
    </div>
  );
}
