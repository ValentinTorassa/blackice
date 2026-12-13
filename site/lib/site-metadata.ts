import type { Metadata } from 'next'

/* The site's address, the same in production, previews and local builds.
   Canonical links, og:url, the sitemap, robots.txt, the JSON-LD ids, llms.txt,
   the markdown twins and the install command all read this one constant.
   lib/install.sh and the install docs spell it out; the build and
   tests/docs.test.mjs fail when they differ. */
export const canonicalSiteUrl = 'https://blackice.valentorassa.com'

export const site = {
  name: 'blackice',
  headline: 'A headless application firewall for macOS, operated through a CLI.',
  description:
    'blackice is a headless application firewall for macOS, operated through a CLI. New connections can wait for you, or an agent, to approve or deny them.',
  repo: 'https://github.com/ValentinTorassa/blackice',
  /* `id` is the JSON-LD identifier a person has outside this site, on their
     own address, so pages on other sites that name them mean the same
     person. Without it, the author gets an id on this site. */
  authors: [
    { name: 'Valen Torassa', url: 'https://valentorassa.com/', id: 'https://valentorassa.com/#person' },
    { name: 'Esteban Suárez', url: 'https://github.com/suarezesteban' },
  ],
} as const

/* The picture a shared link shows: public/og.png, drawn from lib/og.html. */
const shareImage = {
  url: '/og.png',
  type: 'image/png',
  width: 1200,
  height: 630,
  alt: `${site.name}. ${site.headline}`,
}

/* Next.js replaces (not deep-merges) a child layout's openGraph/twitter
   objects wholesale, so any layout that re-declares them must carry the
   shared fields itself: spread these in. */
export const ogShared = {
  siteName: site.name,
  locale: 'en_US',
  images: [shareImage],
} satisfies Metadata['openGraph']

export const twitterShared = {
  card: 'summary_large_image',
  images: [shareImage],
} satisfies Metadata['twitter']
