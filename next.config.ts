import type { NextConfig } from 'next'

import { version } from './package.json'

const nextConfig: NextConfig = {
  /* config options here */
  reactCompiler: true,
  rewrites: async () => {
    return [
      {
        source: '/api/:path*',
        destination:
          process.env.NODE_ENV === 'development'
            ? `http://${process.env.NEXT_PUBLIC_API_SERVER}:8000/api/:path*`
            : '/api/',
      },
    ]
  },
  allowedDevOrigins: [`${process.env.NEXT_PUBLIC_API_SERVER}`],
  devIndicators: false,
  experimental: {
    proxyClientMaxBodySize: '100mb',
    proxyTimeout: 300_000,
  },
  env: {
    NEXT_PUBLIC_APP_VERSION: version,
  },
}

export default nextConfig
