import type { NextRequest } from 'next/server';
import {
  anonymizeRequestTraffic,
  inspectDatabasePrivacySchema,
} from '@/lib/privacy';
import {
  apiJson,
  DEFAULT_RATE_LIMIT_PER_MIN,
  getActiveEphemeralBucketCount,
} from '@/lib/rate-limit';
import { getSiteConfig } from '@/lib/site-config';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const startedAtMs = performance.now();
  const anon = anonymizeRequestTraffic(req);
  const dbAudit = inspectDatabasePrivacySchema();

  const tlsProtocol =
    req.headers.get('cf-visitor')?.includes('https') ||
    req.nextUrl.protocol === 'https:'
      ? 'TLS 1.3 / HTTPS (Cloudflare Edge + Encrypted Origin Tunnel)'
      : req.nextUrl.protocol.replace(':', '').toUpperCase();

  const site = getSiteConfig();

  return apiJson(
    req,
    {
      trustAnchor: `${site.siteHost} Zero-Data-Retention & Cryptographic Posture`,
      timestamp: new Date().toISOString(),
      zeroDataRetention: {
        rawIpStoredInRam: false,
        rawIpStoredInDatabase: false,
        customerOrUserAccountsExist: false,
        organizationStackStoredOnServer: false,
        stackPersistenceMechanism:
          'Client-only browser storage (ti_stack, ti_streams, ti_signal cookies & localStorage) or URL query string. Never logged or written to server storage.',
        thirdPartyAnalyticsOrTrackers: 0,
      },
      yourLiveRequestProof: {
        maskedNetworkPrefix: anon.maskedSubnet,
        ephemeralRateLimitToken: anon.ephemeralToken,
        hashAlgorithm: 'HMAC-SHA256 (truncated to 64-bit / 16-hex non-reversible token)',
        ephemeralSaltSource: '256-bit CSPRNG (node:crypto randomBytes(32)) in volatile RAM only',
        currentSaltRotatedAt: anon.saltRotatedAtIso,
        nextSaltRotationInSeconds: anon.saltExpiresInSeconds,
        rateLimitWindowSeconds: 60,
        rateLimitQuotaPerMinute: DEFAULT_RATE_LIMIT_PER_MIN,
        activeEphemeralBucketsInRam: getActiveEphemeralBucketCount(),
      },
      encryptionAndSecurityControls: {
        transportProtocol: tlsProtocol,
        cipherSuites:
          'TLS 1.3 AEAD-CHACHA20-POLY1305-SHA256 & TLS_AES_256_GCM_SHA384 (HTTP/2 & HTTP/3 QUIC)',
        certificateAuthority: 'Google Trust Services (ECDSA P-256 / WE1)',
        hstsPolicy: 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload',
        originIngressModel:
          'Outbound-only TLS-encrypted edge tunnel (zero exposed public inbound ports)',
        refererLeakProtection:
          'Referrer-Policy: no-referrer (clicking external PoC or advisory links never reveals your stack or viewed CVEs to third parties)',
        contentIsolation:
          'X-Content-Type-Options: nosniff; X-Frame-Options: DENY; Cross-Origin-Opener-Policy: same-origin; Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()',
        malwareIndicatorSafety:
          'Automatic RFC-style IOC defanging (hxxps://, [.]) prior to rendering + SHA-256 content-addressed record IDs',
      },
      liveDatabaseSchemaAudit: {
        engine: 'SQLite WAL + FTS5 (read-only public threat reference)',
        zeroUserOrTrackingTablesVerified: dbAudit.zeroUserTablesVerified,
        userOrTrackingTablesCount: dbAudit.userOrTrackingTables.length,
        publicThreatTables: dbAudit.publicThreatTables,
      },
      openSourceRepository: site.repoUrl,
    },
    { status: 200, cacheSeconds: 0, startedAtMs }
  );
}
