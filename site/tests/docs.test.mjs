import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import test from 'node:test'

// Run after `npm run build`; exercise Next's actual routing and metadata output.
test('production documentation metadata, Markdown exports and HTML 404s', { timeout: 30_000 }, async (t) => {
  const reservation = createServer()
  reservation.listen(0, '127.0.0.1')
  await once(reservation, 'listening')
  const { port } = reservation.address()
  await new Promise((resolve) => reservation.close(resolve))

  const server = spawn(process.execPath, [
    'node_modules/next/dist/bin/next', 'start', '--hostname', '127.0.0.1', '--port', String(port),
  ], { stdio: ['ignore', 'pipe', 'pipe'] })
  let logs = ''
  server.stdout.on('data', (chunk) => { logs += chunk })
  server.stderr.on('data', (chunk) => { logs += chunk })
  t.after(async () => {
    if (server.exitCode !== null || server.signalCode !== null) return
    const exited = once(server, 'exit')
    server.kill('SIGTERM')
    await exited
  })

  for (let i = 0; !logs.includes('Ready in'); i++) {
    assert.equal(server.exitCode, null, logs)
    assert.ok(i < 150, `Next did not start: ${logs}`)
    await new Promise((resolve) => setTimeout(resolve, 100))
  }

  async function request(path) {
    const response = await fetch(`http://127.0.0.1:${port}${path}`, {
      headers: { Accept: 'text/html' },
      signal: AbortSignal.timeout(5000),
    })
    return { response, body: await response.text() }
  }

  function meta(html, name) {
    const value = html.match(new RegExp(`<meta (?:property|name)="${name}" content="([^"]*)"`))?.[1]
    assert.ok(value, `Missing metadata: ${name}`)
    return value
  }

  function canonical(html) {
    return html.match(/<link rel="canonical" href="([^"]*)"/)?.[1]
  }

  function jsonLd(html) {
    return [...html.matchAll(/<script type="application\/ld\+json">(.*?)<\/script>/gs)].map((match) => JSON.parse(match[1]))
  }

  // The site's one address, which every absolute URL the pages write is on.
  const siteUrl = (await readFile('lib/site-metadata.ts', 'utf8')).match(/^export const canonicalSiteUrl = '([^']+)'$/m)?.[1]
  assert.ok(siteUrl, 'lib/site-metadata.ts sets no canonicalSiteUrl')

  const home = await request('/')
  assert.equal(home.response.status, 200)
  assert.match(home.body, /<title>blackice · a headless application firewall for macOS<\/title>/)
  assert.equal(new URL(canonical(home.body)).href, `${siteUrl}/`)
  assert.equal(meta(home.body, 'og:image'), `${siteUrl}/og.png`)
  const graph = jsonLd(home.body).flatMap((block) => block['@graph'] ?? [])
  const authors = graph.find((node) => node['@type'] === 'SoftwareApplication').author.map((author) => author['@id'])
  assert.deepEqual(authors, ['https://valentorassa.com/#person', `${siteUrl}/#author-2`])
  for (const id of authors) assert.ok(graph.some((node) => node['@type'] === 'Person' && node['@id'] === id), id)

  // The questions read the same on the page, in its FAQPage and in the markdown twin.
  const faqPage = graph.find((node) => node['@type'] === 'FAQPage')
  assert.equal(faqPage['@id'], `${siteUrl}/#faq`)
  const plain = (html) => html.replace(/<[^>]+>/g, '').replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
  const faqSection = home.body.match(/<section[^>]*aria-labelledby="faq"[^>]*>([\s\S]*?)<\/section>/)?.[1]
  assert.ok(faqSection, 'The home has no questions section')
  const shown = [...faqSection.matchAll(/<h3[^>]*>([\s\S]*?)<\/h3>\s*<p[^>]*>([\s\S]*?)<\/p>/g)].map(([, question, answer]) => [plain(question), plain(answer)])
  assert.ok(shown.length > 0)
  assert.deepEqual(faqPage.mainEntity.map((item) => [item.name, item.acceptedAnswer.text]), shown)
  const twin = await request('/index.md')
  const twinQuestions = [...twin.body.split('\n## Questions\n')[1].matchAll(/^### (.+)\n\n(.+)$/gm)].map(([, question, answer]) => [question, answer.replace(/`([^`]+)`/g, '$1')])
  assert.deepEqual(twinQuestions, shown)

  const image = await fetch(`http://127.0.0.1:${port}/og.png`, { signal: AbortSignal.timeout(5000) })
  assert.equal(image.status, 200)
  assert.match(image.headers.get('content-type'), /image\/png/)
  // A PNG's width and height are the two 4-byte numbers after its first chunk's name.
  const png = Buffer.from(await image.arrayBuffer())
  assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [1200, 630])

  const pages = [
    ['/docs', 'Introduction', '/docs.md'],
    ['/docs/install', 'Install', '/docs/install.md'],
    ['/docs/configuration', 'Configuration', '/docs/configuration.md'],
    ['/docs/cli', 'CLI', '/docs/cli.md'],
  ]
  for (const [path, title, markdownPath] of pages) {
    const { response, body } = await request(path)
    assert.equal(response.status, 200, path)
    assert.match(response.headers.get('content-type'), /text\/html/)
    assert.equal(meta(body, 'og:title'), title)
    assert.equal(meta(body, 'twitter:title'), title)
    assert.equal(canonical(body), `${siteUrl}${path}`)
    assert.equal(meta(body, 'og:url'), `${siteUrl}${path}`)
    assert.equal(meta(body, 'og:description'), meta(body, 'description'))
    assert.equal(meta(body, 'twitter:description'), meta(body, 'description'))
    assert.equal(meta(body, 'og:image'), `${siteUrl}/og.png`)
    assert.equal(meta(body, 'og:image:width'), '1200')
    assert.equal(meta(body, 'og:image:height'), '630')
    assert.ok(meta(body, 'og:image:alt'))
    assert.equal(meta(body, 'twitter:card'), 'summary_large_image')

    // The trail is in the HTML the server sends, and ends at this page.
    const trails = jsonLd(body).filter((block) => block['@type'] === 'BreadcrumbList')
    assert.equal(trails.length, 1, path)
    const items = trails[0].itemListElement
    assert.deepEqual(items.map((item) => item.position), items.map((_, index) => index + 1))
    assert.equal(items[0].item, `${siteUrl}/`)
    assert.equal(items.at(-1).item, `${siteUrl}${path}`)
    assert.equal(items.at(-1).name, path === '/docs' ? 'Docs' : title)

    const markdown = await request(markdownPath)
    assert.equal(markdown.response.status, 200, markdownPath)
    assert.match(markdown.response.headers.get('content-type'), /text\/markdown/)
    assert.ok(markdown.body.startsWith(`# ${title}\n`), markdownPath)
    assert.doesNotMatch(markdown.body, /getDocsMetadata|export const metadata|<Status\s*\/>/)
  }

  // Removed pages still lead somewhere.
  const changelog = 'https://github.com/ValentinTorassa/blackice/blob/main/CHANGELOG.md'
  for (const [path, location] of [
    ['/docs/how-it-works', '/docs'],
    ['/docs/how-it-works.md', '/docs.md'],
    ['/docs/changelog', changelog],
    ['/docs/changelog.md', changelog],
  ]) {
    const response = await fetch(`http://127.0.0.1:${port}${path}`, { redirect: 'manual', signal: AbortSignal.timeout(5000) })
    assert.equal(response.status, 307, path)
    assert.equal(new URL(response.headers.get('location'), `http://127.0.0.1:${port}`).href, new URL(location, `http://127.0.0.1:${port}`).href, path)
  }

  for (const path of ['/docs/missing', '/docs/missing/nested', '/missing']) {
    const { response, body } = await request(path)
    assert.equal(response.status, 404, path)
    assert.match(response.headers.get('content-type'), /text\/html/)
    assert.match(body, /Page not found/)
  }
  for (const path of ['/docs/missing.md', '/docs/missing/nested.md']) {
    const { response } = await request(path)
    assert.equal(response.status, 404, path)
    assert.match(response.headers.get('content-type'), /text\/markdown/)
  }

  const full = await request('/llms-full.txt')
  assert.equal(full.response.status, 200)
  assert.match(full.response.headers.get('content-type'), /text\/plain/)
  for (const [, title] of pages) assert.ok(full.body.includes(`# ${title}\n`))
  assert.doesNotMatch(full.body, /getDocsMetadata|export const metadata/)

  // The install commands the docs spell out are on the site's own address.
  const installUrls = full.body.match(/https:\/\/[^\s`)]+\/install\.sh/g).filter((url) => !/^https:\/\/(raw\.githubusercontent|github)\.com\//.test(url))
  assert.ok(installUrls.length > 0)
  for (const url of installUrls) assert.equal(url, `${siteUrl}/install.sh`)

  const robots = await request('/robots.txt')
  assert.equal(robots.response.status, 200)
  assert.match(robots.response.headers.get('content-type'), /text\/plain/)
  assert.equal(robots.body, `User-agent: *\nContent-Signal: search=yes, ai-input=yes, ai-train=yes\nAllow: /\n\nSitemap: ${siteUrl}/sitemap.xml\n`)

  const sitemap = await request('/sitemap.xml')
  assert.equal(sitemap.response.status, 200)
  const entries = [...sitemap.body.matchAll(/<url>\s*<loc>([^<]+)<\/loc>\s*<lastmod>(\d{4}-\d{2}-\d{2})[^<]*<\/lastmod>\s*<\/url>/g)]
  assert.deepEqual(entries.map((entry) => entry[1]), ['/', ...pages.map(([path]) => path)].map((path) => new URL(path, siteUrl).href))

  const manifest = JSON.parse(await readFile('.next/prerender-manifest.json', 'utf8'))
  for (const path of ['/docs.md', '/llms-full.txt', '/robots.txt', '/markdown/docs/cli', '/markdown/docs/configuration', '/markdown/docs/install']) {
    assert.ok(manifest.routes[path], `Not prerendered: ${path}`)
  }
})
