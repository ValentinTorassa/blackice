import type { MetadataRoute } from 'next'

import { docsPages } from '@/lib/docs-nav'
import { canonicalSiteUrl } from '@/lib/site-metadata'

const publicPagePaths = ['/', ...docsPages.map((page) => page.href)]

/* lastmod is the day of the build, which next.config.ts writes into the
   bundle: every page is written again by each deploy, and the install
   version and the status line on them change with a release. */
export default function sitemap(): MetadataRoute.Sitemap {
  const lastModified = process.env.BUILD_DATE
  return publicPagePaths.map((path) => ({ url: new URL(path, canonicalSiteUrl).toString(), lastModified }))
}
