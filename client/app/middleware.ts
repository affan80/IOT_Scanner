import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

// Skip static generation for error pages
export function middleware(request: NextRequest) {
  const url = request.nextUrl.clone();
  
  // If it's an error-related path, we might want to handle it differently
  if (url.pathname.startsWith('/_error') || url.pathname.startsWith('/_global-error')) {
    // For now, just continue with normal processing
    return NextResponse.next();
  }
  
  return NextResponse.next();
}

// Configure which paths the middleware should run on
export const config = {
  matcher: [
    /*
     * Match all request paths except for the ones starting with:
     * - api (API routes)
     * - _next/static (static files)
     * - _next/image (image optimization files)
     * - favicon.ico (favicon file)
     */
    '/((?!api|_next/static|_next/image|favicon.ico).*)',
  ],
};