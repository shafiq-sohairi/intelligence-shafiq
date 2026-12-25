import { NextResponse, type NextRequest } from 'next/server';
import { parseStackSelection, STACK_COOKIE_NAME } from '@/lib/tech-stacks';

const STACK_MODE_COOKIE = 'ti_stack_mode';
const STACK_STREAMS_COOKIE = 'ti_streams';
const STACK_SIGNAL_COOKIE = 'ti_signal';
const ONE_YEAR_SECONDS = 365 * 24 * 60 * 60;

/**
 * Keeps `?stack=...`, `?streams=...`, and `?signal=...` Command Center URL parameters
 * synchronized with global cookies so RootLayout and subsequent tab navigations stay 100% in sync.
 */
export function middleware(req: NextRequest) {
  const sp = req.nextUrl.searchParams;
  const stackParam = sp.get('stack');
  const streamsParam = sp.get('streams');
  const signalParam = sp.get('signal');

  if (stackParam === null && streamsParam === null && signalParam === null) {
    return NextResponse.next();
  }

  let isGlobalReset = false;
  let serializedStack = '';
  let nextMode = 'active';

  if (stackParam !== null) {
    const lower = stackParam.trim().toLowerCase();
    isGlobalReset = lower === 'all' || lower === 'global' || lower === 'none';
    const parsedIds = isGlobalReset ? [] : parseStackSelection(stackParam);
    serializedStack = parsedIds.join(',');
    nextMode = !isGlobalReset && parsedIds.length > 0 ? 'active' : 'global';

    if (!isGlobalReset) {
      req.cookies.set(STACK_COOKIE_NAME, serializedStack);
    }
    req.cookies.set(STACK_MODE_COOKIE, nextMode);
  }

  if (streamsParam !== null) {
    req.cookies.set(STACK_STREAMS_COOKIE, streamsParam);
  }
  if (signalParam !== null) {
    req.cookies.set(STACK_SIGNAL_COOKIE, signalParam);
  }

  const requestHeaders = new Headers(req.headers);
  requestHeaders.set('cookie', req.cookies.toString());

  const res = NextResponse.next({
    request: {
      headers: requestHeaders,
    },
  });

  // Never emit Set-Cookie on background <Link> or browser speculation prefetches
  const isPrefetch =
    req.headers.get('next-router-prefetch') !== null ||
    req.headers.get('x-middleware-prefetch') !== null ||
    req.headers.get('purpose') === 'prefetch' ||
    (req.headers.get('sec-purpose') ?? '').toLowerCase().includes('prefetch');

  if (isPrefetch) {
    return res;
  }

  const cookieOpts = {
    path: '/',
    maxAge: ONE_YEAR_SECONDS,
    sameSite: 'lax' as const,
  };

  if (stackParam !== null) {
    if (!isGlobalReset) {
      res.cookies.set(STACK_COOKIE_NAME, serializedStack, cookieOpts);
    }
    res.cookies.set(STACK_MODE_COOKIE, nextMode, cookieOpts);
  }
  if (streamsParam !== null) {
    res.cookies.set(STACK_STREAMS_COOKIE, streamsParam, cookieOpts);
  }
  if (signalParam !== null) {
    res.cookies.set(STACK_SIGNAL_COOKIE, signalParam, cookieOpts);
  }

  return res;
}

export const config = {
  matcher: ['/((?!api|feed|_next/static|_next/image|favicon.ico).*)'],
};
