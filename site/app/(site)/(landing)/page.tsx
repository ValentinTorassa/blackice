import { CodeBlock } from '@/components/docs/code-block'
import { FigRun } from '@/components/docs/figures'
import { FastLink } from '@/components/fast-link'
import { DemoVideo } from '@/components/landing/demo-video'
import { FlowDiagram } from '@/components/landing/flow-diagram'
import { demo } from '@/lib/demo'
import { configExample, configIntro, details, faq, hero, install, modes, oneCommand, status, steps } from '@/lib/landing-content'
import { release } from '@/lib/release'
import { site } from '@/lib/site-metadata'
import { homepageStructuredData } from '@/lib/structured-data'

/* Renders `inline code` inside the shared plain-text copy. */
function Inline({ text }: { text: string }) {
  return text.split(/(`[^`]+`)/g).map((part, index) =>
    part.startsWith('`') ? (
      <code key={index} className="text-foreground">
        {part.slice(1, -1)}
      </code>
    ) : (
      part
    ),
  )
}

const textLink =
  'text-foreground underline decoration-border-strong underline-offset-4 transition-colors hover:decoration-foreground'
/* The links next to the one button of the first screen. */
const quietLink =
  'text-muted-foreground underline decoration-border-strong underline-offset-4 transition-colors hover:text-foreground hover:decoration-foreground'

function Section({ id, label, children }: { id: string; label: string; children: React.ReactNode }) {
  return (
    <section className="mt-20" aria-labelledby={id}>
      <h2 id={id} className="mb-6 border-t border-border pt-8 text-[26px] leading-[1.2] font-semibold tracking-[-0.035em]">
        {label}
      </h2>
      {children}
    </section>
  )
}

export default function Home() {
  return (
    <>
      {/* Identity for agents and crawlers, in the static HTML. */}
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(homepageStructuredData).replace(/</g, '\\u003c') }}
      />
      <main className="mx-auto w-full max-w-[768px] px-6">
        <section className="pt-10 text-center max-[640px]:pt-8">
          <h1 className="text-[clamp(30px,3.4vw,44px)] leading-[1.08] font-semibold tracking-[-0.045em] text-balance">
            {hero.headlineLines.map((line) => (
              <span key={line} className="min-[641px]:block">
                {line}{' '}
              </span>
            ))}
          </h1>
          <p className="mx-auto mt-4 max-w-[46ch] text-[17px] leading-[1.55] text-muted-foreground">{hero.lead}</p>
          <div className="mt-6 flex flex-wrap items-center justify-center gap-x-6 gap-y-3 text-sm">
            <a
              href="#install"
              className="inline-flex h-[38px] items-center rounded-md bg-foreground px-4 font-medium text-background transition-opacity hover:opacity-90"
            >
              Install
            </a>
            <FastLink href="/docs" className={quietLink}>
              Read the docs
            </FastLink>
            <a href={site.repo} className={quietLink} target="_blank" rel="noreferrer">
              GitHub
            </a>
          </div>
          <FlowDiagram />
        </section>

        <Section id="how-it-works" label="How it works">
          <ol className="border-t border-border">
            {steps.map((step) => (
              <li key={step} className="border-b border-border py-3.5 text-muted-foreground">
                <Inline text={step} />
              </li>
            ))}
          </ol>
        </Section>

        <Section id="modes" label="Modes">
          <dl className="border-t border-border">
            {modes.map((mode) => (
              <div
                key={mode.name}
                className="grid gap-x-6 gap-y-1 border-b border-border py-3.5 min-[641px]:grid-cols-[136px_minmax(0,1fr)]"
              >
                <dt>
                  <code className="text-foreground">{mode.name}</code>
                </dt>
                <dd className="text-muted-foreground">{mode.body}</dd>
              </div>
            ))}
          </dl>
        </Section>

        <Section id="details" label="Details">
          <div className="max-w-[600px] text-muted-foreground [&_p+p]:mt-4">
            {details.map((paragraph) => (
              <p key={paragraph}>
                <Inline text={paragraph} />
              </p>
            ))}
          </div>
        </Section>

        <Section id="one-command" label="One command">
          <p className="mb-4 max-w-[600px] text-muted-foreground">
            <Inline text={oneCommand.intro} /> The{' '}
            <FastLink href="/docs/cli#one-commands-connections" className={textLink}>
              CLI docs
            </FastLink>{' '}
            say what each line of the log holds.
          </p>
          <div className="mb-4">
            <FigRun caption={false} />
          </div>
          <CodeBlock code={oneCommand.command}>{oneCommand.example}</CodeBlock>
        </Section>

        <Section id="configuration" label="Configuration">
          <p className="mb-4 max-w-[600px] text-muted-foreground">
            <Inline text={configIntro} /> The{' '}
            <FastLink href="/docs/configuration" className={textLink}>
              configuration docs
            </FastLink>{' '}
            cover every key.
          </p>
          <CodeBlock code={configExample}>{configExample}</CodeBlock>
        </Section>

        <Section id="install" label={`Install ${release.version}`}>
          <p className="max-w-[600px] text-muted-foreground">
            <Inline text={status} />
          </p>
          <div className="mt-6">
            <CodeBlock code={install.curl}>{install.curl}</CodeBlock>
          </div>
          <p className="mt-4 max-w-[600px] text-muted-foreground">
            <Inline text={install.script} />
          </p>
          <div className="mt-4">
            <CodeBlock code={install.brew}>{install.brew}</CodeBlock>
          </div>
          <div className="mt-4 max-w-[600px] text-muted-foreground [&_p+p]:mt-4">
            <p>
              Or download <code className="text-foreground">{release.zip}</code> from the{' '}
              <a href={release.url} className={textLink} target="_blank" rel="noreferrer">
                GitHub release
              </a>{' '}
              and check it as the{' '}
              <FastLink href="/docs/install" className={textLink}>
                install docs
              </FastLink>{' '}
              describe.
            </p>
            <p>
              <Inline text={install.next} />
            </p>
          </div>
        </Section>

        {demo.src ? (
          <Section id="demo" label="Demo">
            <DemoVideo />
          </Section>
        ) : null}

        <Section id="faq" label="Questions">
          <div className="border-t border-border">
            {faq.map((item) => (
              <div key={item.question} className="border-b border-border py-3.5">
                <h3 className="font-medium">{item.question}</h3>
                <p className="mt-1 max-w-[600px] text-muted-foreground">
                  <Inline text={item.answer} />
                </p>
              </div>
            ))}
          </div>
        </Section>
      </main>
    </>
  )
}
