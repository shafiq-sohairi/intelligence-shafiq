import { getSiteConfig } from '../lib/site-config';

export function getTiUserAgent(): string {
  return getSiteConfig().userAgent;
}

export interface FetchRetryOptions extends RequestInit {
  timeoutMs?: number;
  retries?: number;
}

export async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

export async function fetchWithRetry(
  url: string,
  options: FetchRetryOptions = {}
): Promise<Response> {
  const { timeoutMs = 30000, retries = 2, headers, ...rest } = options;
  let lastError: unknown;

  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        ...rest,
        signal: controller.signal,
        headers: {
          'User-Agent': getTiUserAgent(),
          ...headers,
        },
      });
      clearTimeout(timer);

      if ((res.status === 429 || res.status >= 500) && attempt < retries) {
        const retryAfter = Number(res.headers.get('retry-after'));
        const delayMs =
          !Number.isNaN(retryAfter) && retryAfter > 0
            ? retryAfter * 1000
            : 1500 * Math.pow(2, attempt);
        await sleep(delayMs);
        continue;
      }

      return res;
    } catch (err) {
      clearTimeout(timer);
      lastError = err;
      if (attempt < retries) {
        await sleep(1500 * Math.pow(2, attempt));
        continue;
      }
    }
  }

  throw lastError instanceof Error ? lastError : new Error(`Failed fetching ${url}`);
}
