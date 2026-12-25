import { NextResponse, type NextRequest } from 'next/server';
import { parseStackSelection, STACK_COOKIE_NAME } from '@/lib/tech-stacks';

const STACK_MODE_COOKIE = 'ti_stack_mode';
const ONE_YEAR_SECONDS = 365 * 24 * 60 * 60;

/**
 * Keeps `?stack=...` URL overrides synchronized with global cookies (`ti_stack` + `ti_stack_mode`)
 * so RootLayout (Navbar, My Stack counter, StackContextBanner) and subsequent tab navigations
 * stay 100% consistent across the entire application.
 */
export function middleware(req: NextRequest) {
  const stackParam = req.nextUrl.searchParams.get('stack');
  if (stackParam === null) {
    return NextResponse.next();
  }

  const lower = stackParam.trim().toLowerCase();
  const isGlobalReset = lower === 'all' || lower === 'global' || lower === 'none';
  const parsedIds = isGlobalReset ? [] : parseStackSelection(stackParam);
  const serialized = parsedIds.join(',');
  const nextMode = !isGlobalReset && parsedIds.length > 0 ? 'active' : 'global';

  // Mutate forwarded request cookies so RootLayout & Server Components see the updated stack immediately on SSR
  if (!isGlobalReset) {
    req.cookies.set(STACK_COOKIE_NAME, serialized);
  }
  req.cookies.set(STACK_MODE_COOKIE, nextMode);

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

  if (!isGlobalReset) {
    res.cookies.set(STACK_COOKIE_NAME, serialized, {
      path: '/',
      maxAge: ONE_YEAR_SECONDS,
      sameSite: 'lax',
    });
  }
  res.cookies.set(STACK_MODE_COOKIE, nextMode, {
    path: '/',
    maxAge: ONE_YEAR_SECONDS,
    sameSite: 'lax',
  });

  return res;
}

export const config = {
  matcher: ['/((?!api|feed|_next/static|_next/image|favicon.ico).*)'],
};
