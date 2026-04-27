import type { NextRequest } from 'next/server'

export async function POST(request: NextRequest) {
  /**
   * By default, the Next.js rewrite proxy (next.config.ts) collects the full
   * Flask response into memory before forwarding it — and there's no way to
   * make rewrites stream.
   *
   * Therefore, this route handler takes precedence over the rewrite for that
   * path to support streaming.
   */

  const body = await request.json()
  const apiServer = process.env.NEXT_PUBLIC_API_SERVER ?? 'localhost'

  const upstream = await fetch(`http://${apiServer}:5000/api/ai/query`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })

  return new Response(upstream.body, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'X-Accel-Buffering': 'no',
      'Cache-Control': 'no-cache',
    },
  })
}
