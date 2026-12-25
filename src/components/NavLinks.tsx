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
    <nav className={mobile ? 'flex items-center gap-1 overflow-x-auto' : 'hidden items-center gap-0.5 xl:flex'}>
      {NAV_ITEMS.map((item) => {
        const active = isActive(item.href);
        return (
          <Link
            key={item.href}
            href={item.href}
            style={
              active
                ? {
                    background: 'var(--bg-subtle)',
                    color: 'var(--ink-primary)',
                    fontWeight: 600,
                  }
                : {
                    color: 'var(--ink-muted)',
                  }
            }
            className="shrink-0 rounded-md px-2.5 py-1.5 text-[13px] font-medium transition hover:text-[var(--ink-primary)]"
          >
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}
