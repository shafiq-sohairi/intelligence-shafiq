'use client';

import React from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';

export const NAV_ITEMS = [
  { href: '/', label: 'Overview' },
  { href: '/cves', label: 'CVEs' },
  { href: '/advisories', label: 'Advisories' },
  { href: '/exploits', label: 'PoCs' },
  { href: '/iocs', label: 'IOCs' },
  { href: '/briefings', label: 'Bulletins' },
  { href: '/api-docs', label: 'API & RSS' },
];

export function NavLinks({ mobile = false }: { mobile?: boolean }) {
  const pathname = usePathname();

  function isActive(href: string) {
    if (href === '/') return pathname === '/';
    if (href === '/cves') return pathname.startsWith('/cves') || pathname.startsWith('/cve/');
    return pathname.startsWith(href);
  }

  return (
    <nav
      className={
        mobile
          ? 'flex items-center gap-1.5 overflow-x-auto'
          : 'hidden items-center gap-1 xl:flex'
      }
    >
      {NAV_ITEMS.map((item) => {
        const active = isActive(item.href);
        return (
          <Link
            key={item.href}
            href={item.href}
            style={
              active
                ? {
                    background: 'var(--accent-blue-bg)',
                    color: 'var(--accent-blue)',
                    borderColor: 'var(--accent-blue-border)',
                  }
                : {
                    color: 'var(--ink-muted)',
                    borderColor: 'transparent',
                  }
            }
            className="shrink-0 rounded-[4px] border px-2.5 py-1 font-mono-code text-[11.5px] font-medium uppercase tracking-wider transition hover:text-[var(--ink-primary)]"
          >
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}
