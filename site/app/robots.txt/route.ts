import { markdownResponse } from '@/lib/docs-markdown'
import { canonicalSiteUrl } from '@/lib/site-metadata'

/* Written by hand, not with Next's robots.ts: its rules have no place for the
   Content-Signal line, which says the pages may be used for search, as input
   to an AI answer and for training. */
const robots = `User-agent: *
Content-Signal: search=yes, ai-input=yes, ai-train=yes
Allow: /

Sitemap: ${canonicalSiteUrl}/sitemap.xml
`

export function GET() {
  return markdownResponse(robots, { contentType: 'text/plain; charset=utf-8' })
}
