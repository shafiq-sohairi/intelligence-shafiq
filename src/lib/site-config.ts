export interface SiteConfig {
  /** Canonical public base URL without trailing slash (e.g. https://cti.example.org) */
  siteUrl: string;
  /** Hostname (+ optional port) extracted from siteUrl */
  siteHost: string;
  /** Primary & accent segments of the header/footer monospace wordmark */
  wordmarkPrimary: string;
  wordmarkAccent: string;
  /** Human-readable platform name used in <title>, metadata, and RSS 2.0 feeds */
  siteName: string;
  /** Source repository URL shown in footer & privacy proof */
  repoUrl: string;
  /** Optional maintainer name & link in footer */
  maintainerName: string | null;
  maintainerUrl: string | null;
  /** Optional secondary navigation link in footer */
  extraNavLabel: string | null;
  extraNavUrl: string | null;
  /** Outbound HTTP User-Agent sent to upstream threat feeds */
  userAgent: string;
}

function readRuntimeEnv(key: string): string | undefined {
  const val = process.env[key];
  return val && val.trim().length > 0 ? val.trim() : undefined;
}

function splitWordmark(hostOrLabel: string): { primary: string; accent: string } {
  const dotIdx = hostOrLabel.indexOf('.');
  if (dotIdx > 0) {
    return {
      primary: hostOrLabel.slice(0, dotIdx),
      accent: hostOrLabel.slice(dotIdx),
    };
  }
  const colonIdx = hostOrLabel.indexOf(':');
  if (colonIdx > 0) {
    return {
      primary: hostOrLabel.slice(0, colonIdx),
      accent: hostOrLabel.slice(colonIdx),
    };
  }
  return { primary: hostOrLabel, accent: '' };
}

/**
 * Resolves deployment URL, branding, and attribution from `.env` at runtime so
 * self-hosters can deploy on their own domain (`SITE_URL` / `NEXT_PUBLIC_SITE_URL`)
 * without editing source files, while preserving default `intelligence.shafiq.my` branding.
 */
export function getSiteConfig(envOverride?: Record<string, string | undefined>): SiteConfig {
  const env = (key: string) =>
    envOverride ? envOverride[key]?.trim() || undefined : readRuntimeEnv(key);

  const rawUrl = (
    env('SITE_URL') ??
    env('NEXT_PUBLIC_SITE_URL') ??
    'https://intelligence.shafiq.my'
  ).replace(/\/+$/, '');

  let siteHost = 'intelligence.shafiq.my';
  let siteUrl = rawUrl;
  try {
    const parsed = new URL(rawUrl.includes('://') ? rawUrl : `https://${rawUrl}`);
    siteHost = parsed.host;
    siteUrl = `${parsed.protocol}//${parsed.host}`;
  } catch {
    // fallback to default if malformed
  }

  const isDefaultInstance = siteHost.toLowerCase() === 'intelligence.shafiq.my';
  const customWordmark = env('SITE_WORDMARK') ?? env('NEXT_PUBLIC_SITE_WORDMARK');
  const { primary: wordmarkPrimary, accent: wordmarkAccent } = splitWordmark(
    customWordmark ?? siteHost
  );

  const siteName =
    env('SITE_NAME') ??
    env('NEXT_PUBLIC_SITE_NAME') ??
    (isDefaultInstance ? 'Shafiq Threat Intelligence' : `${siteHost} Threat Intelligence`);

  const repoUrl =
    env('REPO_URL') ??
    env('NEXT_PUBLIC_REPO_URL') ??
    'https://github.com/shafiq-sohairi/intelligence-shafiq';

  const maintainerName =
    env('MAINTAINER_NAME') ??
    env('NEXT_PUBLIC_MAINTAINER_NAME') ??
    (isDefaultInstance ? 'Muhammad Shafiq' : null);

  const maintainerUrl =
    env('MAINTAINER_URL') ??
    env('NEXT_PUBLIC_MAINTAINER_URL') ??
    (isDefaultInstance ? 'https://shafiq.my' : null);

  const extraNavLabel =
    env('EXTRA_NAV_LABEL') ??
    env('NEXT_PUBLIC_EXTRA_NAV_LABEL') ??
    (isDefaultInstance ? 'Cybersecurity Model' : null);

  const extraNavUrl =
    env('EXTRA_NAV_URL') ??
    env('NEXT_PUBLIC_EXTRA_NAV_URL') ??
    (isDefaultInstance ? 'https://cybersecurity.shafiq.my' : null);

  const userAgent =
    env('TI_USER_AGENT') ?? `${siteHost}/1.0 (+${siteUrl}; open-source-cti-reference)`;

  return {
    siteUrl,
    siteHost,
    wordmarkPrimary,
    wordmarkAccent,
    siteName,
    repoUrl,
    maintainerName,
    maintainerUrl,
    extraNavLabel,
    extraNavUrl,
    userAgent,
  };
}
