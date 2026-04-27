import type { Metadata } from 'next'
import { Share_Tech_Mono, Rajdhani } from 'next/font/google'

import './globals.css'
import 'streamdown/styles.css'

const shareTechMono = Share_Tech_Mono({
  weight: '400',
  variable: '--font-share-tech-mono',
})

const rajdhani = Rajdhani({
  weight: ['400', '600', '700'],
  variable: '--font-rajdhani',
})

export const metadata: Metadata = {
  title: 'Celos - CLS(IoT) Auditor',
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode
}>) {
  return (
    <html
      lang="en"
      className={`${shareTechMono.variable} ${rajdhani.variable} h-full antialiased`}
    >
      <body className="bg-bg text-text flex min-h-full flex-col overflow-hidden font-sans">
        {children}
      </body>
    </html>
  )
}
