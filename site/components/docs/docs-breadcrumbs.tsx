'use client'

import { usePathname } from 'next/navigation'

import { getDocsBreadcrumbs } from '@/lib/structured-data'

/* The page's BreadcrumbList, as JSON-LD. A client component only because the
   docs layout is shared and cannot read the path; the server renders it, so
   the block is in each page's static HTML. */
export function DocsBreadcrumbs() {
  const breadcrumbs = getDocsBreadcrumbs(usePathname())
  if (!breadcrumbs) return null

  return (
    <script
      type="application/ld+json"
      dangerouslySetInnerHTML={{ __html: JSON.stringify(breadcrumbs).replace(/</g, '\\u003c') }}
    />
  )
}
