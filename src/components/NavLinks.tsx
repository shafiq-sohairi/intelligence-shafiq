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
          ? 'no-scrollbar flex items-center gap-4 overflow-x-auto sm:gap-5'
          : 'hidden items-center gap-5 xl:flex'
      }
    >
      {NAV_ITEMS.map((item) => {
        const active = isActive(item.href);
        return (
          <Link
            key={item.href}
            href={item.href}
            prefetch={false}
            style={
              active
                ? {
                    color: 'var(--ink-primary)',
                    boxShadow: 'inset 0 -2px 0 0 var(--accent-blue)',
                  }
                : {
                    color: 'var(--ink-muted)',
                  }
            }
            className={
              mobile
                ? 'shrink-0 py-2 text-[13px] font-medium transition hover:text-[var(--ink-primary)]'
                : 'shrink-0 py-3.5 text-[13.5px] font-medium transition hover:text-[var(--ink-primary)]'
            }
          >
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}
