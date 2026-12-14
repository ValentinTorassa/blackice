import { getDocsPage } from '@/lib/docs-nav'
import { faq } from '@/lib/landing-content'
import { canonicalSiteUrl, site } from '@/lib/site-metadata'

function authorId(index: number): string {
  const author = site.authors[index]
  return 'id' in author ? author.id : `${canonicalSiteUrl}/#author-${index + 1}`
}

/* JSON-LD identity for the homepage. Every value is already published in the
   repository: the name, license, platform, links, and author. */
export const homepageStructuredData = {
  '@context': 'https://schema.org',
  '@graph': [
    {
      '@type': 'SoftwareApplication',
      '@id': `${canonicalSiteUrl}/#software`,
      name: site.name,
      applicationCategory: 'DeveloperApplication',
      applicationSubCategory: 'Network Extension',
      description: site.description,
      url: canonicalSiteUrl,
      softwareHelp: `${canonicalSiteUrl}/docs`,
      codeRepository: site.repo,
      programmingLanguage: 'Swift',
      operatingSystem: 'macOS',
      license: 'https://www.apache.org/licenses/LICENSE-2.0',
      isAccessibleForFree: true,
      author: site.authors.map((_, index) => ({ '@id': authorId(index) })),
    },
    ...site.authors.map((author, index) => ({
      '@type': 'Person',
      '@id': authorId(index),
      name: author.name,
      url: author.url,
    })),
    {
      '@type': 'WebSite',
      '@id': `${canonicalSiteUrl}/#website`,
      name: site.name,
      url: canonicalSiteUrl,
      description: site.headline,
    },
    /* The questions at the end of the home, as the page shows them: the
       markdown's backticks become plain text. */
    {
      '@type': 'FAQPage',
      '@id': `${canonicalSiteUrl}/#faq`,
      isPartOf: { '@id': `${canonicalSiteUrl}/#website` },
      about: { '@id': `${canonicalSiteUrl}/#software` },
      mainEntity: faq.map((item) => ({
        '@type': 'Question',
        name: item.question,
        acceptedAnswer: { '@type': 'Answer', text: item.answer.replace(/`([^`]+)`/g, '$1') },
      })),
    },
  ],
}

/* The trail to a documentation page: the site, the docs, then the page. The
   introduction is the docs' own address, so its trail ends there. Returns
   nothing for a path that is not a documentation page. */
export function getDocsBreadcrumbs(pathname: string) {
  const href = pathname.length > 1 ? pathname.replace(/\/$/, '') : pathname
  const page = getDocsPage(href)
  if (!page) return null

  const trail = [
    { name: site.name, path: '/' },
    { name: 'Docs', path: '/docs' },
    ...(href === '/docs' ? [] : [{ name: page.title, path: href }]),
  ]
  return {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    '@id': `${canonicalSiteUrl}${href}#breadcrumb`,
    itemListElement: trail.map((item, index) => ({
      '@type': 'ListItem',
      position: index + 1,
      name: item.name,
      item: new URL(item.path, canonicalSiteUrl).toString(),
    })),
  }
}
