import type { Metadata, Viewport } from 'next'

import { Footer } from '@/components/footer'
import { ogShared, site, twitterShared } from '@/lib/site-metadata'

/* The tab and share title. The page's own h1 is site.headline. */
const title = `${site.name} · a headless application firewall for macOS`

/* metadataBase is inherited from the (site) root layout; openGraph/twitter
   are NOT (Next replaces them wholesale), hence the shared spreads. */
export const metadata: Metadata = {
  title,
  description: site.description,
  alternates: { canonical: '/' },
  openGraph: { type: 'website', url: '/', title, description: site.description, ...ogShared },
  twitter: { title, description: site.description, ...twitterShared },
}

export const viewport: Viewport = {
  themeColor: [
    { media: '(prefers-color-scheme: light)', color: '#ffffff' },
    { media: '(prefers-color-scheme: dark)', color: '#000000' },
  ],
}

export default function LandingLayout({ children }: { children: React.ReactNode }) {
  return (
    <>
      {children}
      <Footer />
    </>
  )
}
