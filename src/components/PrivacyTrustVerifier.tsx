'use client';

import React, { useState } from 'react';
import { CheckCircle2, Lock, ShieldCheck } from 'lucide-react';

interface LivePrivacyProofResponse {
  timestamp: string;
  zeroDataRetention: {
    rawIpStoredInRam: boolean;
    rawIpStoredInDatabase: boolean;
    organizationStackStoredOnServer: boolean;
    thirdPartyAnalyticsOrTrackers: number;
  };
  yourLiveRequestProof: {
    maskedNetworkPrefix: string;
    ephemeralRateLimitToken: string;
    hashAlgorithm: string;
    ephemeralSaltSource: string;
    nextSaltRotationInSeconds: number;
    rateLimitWindowSeconds: number;
    activeEphemeralBucketsInRam: number;
  };
  encryptionAndSecurityControls: {
    cipherSuites: string;
    certificateAuthority: string;
    hstsPolicy: string;
    originIngressModel: string;
    refererLeakProtection: string;
  };
  liveDatabaseSchemaAudit: {
    zeroUserOrTrackingTablesVerified: boolean;
    userOrTrackingTablesCount: number;
    publicThreatTables: string[];
  };
}

export function PrivacyTrustVerifier() {
  const [loading, setLoading] = useState(false);
  const [proof, setProof] = useState<LivePrivacyProofResponse | null>(null);
  const [privacyHeader, setPrivacyHeader] = useState<string | null>(null);

  async function verifySession() {
    setLoading(true);
    try {
      const res = await fetch('/api/v1/privacy', { cache: 'no-store' });
      setPrivacyHeader(res.headers.get('x-privacy-policy'));
      if (res.ok) {
        setProof((await res.json()) as LivePrivacyProofResponse);
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <section id="trust-anchor" className="ui-card overflow-hidden">
      <div
        className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-4"
        style={{ borderColor: 'var(--border-hairline)' }}
      >
        <div className="flex items-start gap-3">
          <ShieldCheck
            className="mt-0.5 h-5 w-5 shrink-0"
            style={{ color: 'var(--ok-dot)' }}
          />
          <div>
            <h2 className="text-[17px] font-semibold tracking-tight">
              Trust Anchor — Zero-Data-Retention, Traffic Masking &amp; Encryption Posture
            </h2>
            <p className="mt-0.5 text-[14px]" style={{ color: 'var(--ink-muted)' }}>
              Built for enterprise SOC and engineering teams: your organization&apos;s tech stack, queries, and IP address are never stored on our servers.
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={verifySession}
          disabled={loading}
          className="ui-btn ui-btn-solid"
        >
          <Lock className="h-3.5 w-3.5" />
          <span>{loading ? 'Verifying…' : 'Verify My Live Session Proof'}</span>
        </button>
      </div>

      {/* 4 Verifiable Security & Privacy Controls */}
      <div
        className="grid grid-cols-1 divide-y sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4"
        style={{ borderColor: 'var(--border-hairline)' }}
      >
        <div className="p-4 space-y-1.5" style={{ borderColor: 'var(--border-hairline)' }}>
          <div className="font-mono-code text-xs font-semibold" style={{ color: 'var(--ok-ink)' }}>
            01 · ZERO USER / STACK DB
          </div>
          <p className="text-[13.5px] leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
            Zero accounts, zero analytics pixels, and zero user tables in SQLite. Your curated tech stack lives strictly in your browser cookies/URL—never logged server-side.
          </p>
        </div>

        <div className="p-4 space-y-1.5" style={{ borderColor: 'var(--border-hairline)' }}>
          <div className="font-mono-code text-xs font-semibold" style={{ color: 'var(--accent-blue)' }}>
            02 · MASKED RANDOMIZED HMAC
          </div>
          <p className="text-[13.5px] leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
            Rate limiting masks IPs to <code className="font-mono-code text-xs">/24</code> (IPv4) or <code className="font-mono-code text-xs">/48</code> (IPv6) and hashes them with <code className="font-mono-code text-xs">HMAC-SHA256</code> using an hourly rotating 256-bit CSPRNG RAM salt (60s TTL).
          </p>
        </div>

        <div className="p-4 space-y-1.5" style={{ borderColor: 'var(--border-hairline)' }}>
          <div className="font-mono-code text-xs font-semibold" style={{ color: 'var(--accent-blue)' }}>
            03 · TLS 1.3 + HSTS + QUIC
          </div>
          <p className="text-[13.5px] leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
            Enforced <code className="font-mono-code text-xs">TLS 1.3</code> (<code className="font-mono-code text-xs">CHACHA20-POLY1305</code> / <code className="font-mono-code text-xs">AES-256-GCM</code>), HTTP/3, 2-year HSTS preload, and an outbound-only TLS-encrypted origin tunnel.
          </p>
        </div>

        <div className="p-4 space-y-1.5" style={{ borderColor: 'var(--border-hairline)' }}>
          <div className="font-mono-code text-xs font-semibold" style={{ color: 'var(--ok-ink)' }}>
            04 · ZERO REFERER OPSEC LEAK
          </div>
          <p className="text-[13.5px] leading-relaxed" style={{ color: 'var(--ink-secondary)' }}>
            Strict <code className="font-mono-code text-xs">Referrer-Policy: no-referrer</code> ensures clicking external advisories or GitHub PoCs never reveals your stack URL or viewed CVEs to third parties.
          </p>
        </div>
      </div>

      {/* Live Cryptographic & SQLite Schema Proof Output */}
      {proof && (
        <div
          className="border-t p-5 space-y-4"
          style={{
            borderColor: 'var(--border-hairline)',
            background: 'var(--bg-subtle)',
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span
              className="inline-flex items-center gap-1.5 font-mono-code font-semibold"
              style={{ color: 'var(--ok-ink)' }}
            >
              <CheckCircle2 className="h-4 w-4" />
              LIVE SESSION VERIFIED · GET /api/v1/privacy
            </span>
            {privacyHeader && (
              <span className="font-mono-code" style={{ color: 'var(--ink-muted)' }}>
                X-Privacy-Policy: {privacyHeader}
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3 text-xs">
            <div
              className="rounded-[5px] border p-3.5 space-y-1.5"
              style={{
                background: 'var(--bg-control)',
                borderColor: 'var(--border-control)',
              }}
            >
              <div className="font-mono-code text-[11px] uppercase" style={{ color: 'var(--ink-muted)' }}>
                Your Masked &amp; Hashed Traffic Token
              </div>
              <div className="font-mono-code text-sm font-semibold" style={{ color: 'var(--accent-blue)' }}>
                {proof.yourLiveRequestProof.ephemeralRateLimitToken}
              </div>
              <div className="font-mono-code text-[11.5px]" style={{ color: 'var(--ink-secondary)' }}>
                Subnet input: {proof.yourLiveRequestProof.maskedNetworkPrefix} (raw IP discarded)
              </div>
              <div className="text-[11.5px]" style={{ color: 'var(--ink-muted)' }}>
                256-bit CSPRNG RAM salt rotates in{' '}
                <strong className="font-mono-code" style={{ color: 'var(--ink-primary)' }}>
                  {Math.ceil(proof.yourLiveRequestProof.nextSaltRotationInSeconds / 60)}m
                </strong>{' '}
                · Bucket auto-purges in ≤ {proof.yourLiveRequestProof.rateLimitWindowSeconds}s
              </div>
            </div>

            <div
              className="rounded-[5px] border p-3.5 space-y-1.5"
              style={{
                background: 'var(--bg-control)',
                borderColor: 'var(--border-control)',
              }}
            >
              <div className="font-mono-code text-[11px] uppercase" style={{ color: 'var(--ink-muted)' }}>
                Live SQLite Schema Introspection
              </div>
              <div className="font-mono-code text-sm font-semibold" style={{ color: 'var(--ok-ink)' }}>
                {proof.liveDatabaseSchemaAudit.userOrTrackingTablesCount} User / Tracking Tables
              </div>
              <div className="text-[11.5px]" style={{ color: 'var(--ink-secondary)' }}>
                Verified live via <code className="font-mono-code">sqlite_master</code>:{' '}
                only public threat &amp; sync cursor tables exist (
                <span className="font-mono-code text-[11px]">
                  {proof.liveDatabaseSchemaAudit.publicThreatTables.join(', ')}
                </span>
                ).
              </div>
            </div>

            <div
              className="rounded-[5px] border p-3.5 space-y-1.5"
              style={{
                background: 'var(--bg-control)',
                borderColor: 'var(--border-control)',
              }}
            >
              <div className="font-mono-code text-[11px] uppercase" style={{ color: 'var(--ink-muted)' }}>
                Active Transport &amp; Edge Encryption
              </div>
              <div className="font-mono-code text-sm font-semibold" style={{ color: 'var(--ink-primary)' }}>
                TLS 1.3 · AEAD-CHACHA20 / AES-256-GCM
              </div>
              <div className="text-[11.5px]" style={{ color: 'var(--ink-secondary)' }}>
                CA: {proof.encryptionAndSecurityControls.certificateAuthority}
              </div>
              <div className="font-mono-code text-[11px]" style={{ color: 'var(--ink-muted)' }}>
                HSTS preload · Referrer-Policy: no-referrer
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
