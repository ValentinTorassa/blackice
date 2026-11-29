import type { ReactNode } from 'react'

import { figureLabel, figureText } from '@/lib/figures'

/* Diagrams for the docs. Static SVG drawn with the f-* classes in
   globals.css; they show the design, not a recording of a run. */

type Tone = 'ok' | 'no' | 'mute' | 'warn'
const tones: Tone[] = ['ok', 'no', 'mute', 'warn']

function Defs({ p }: { p: string }) {
  return (
    <defs>
      {tones.map((t) => (
        <marker
          key={t}
          id={`${p}-${t}`}
          viewBox="0 0 10 10"
          refX="9"
          refY="5"
          markerWidth="7"
          markerHeight="7"
          orient="auto-start-reverse"
        >
          <path d="M0,0 L10,5 L0,10 z" className={`f-${t}-fill`} />
        </marker>
      ))}
    </defs>
  )
}

function Box({ x, y, w, h, title, sub, tone }: { x: number; y: number; w: number; h: number; title: string; sub?: string; tone?: 'key' | 'warn' }) {
  const ty = sub ? y + h / 2 - 3 : y + h / 2 + 4
  return (
    <g>
      <rect x={x} y={y} width={w} height={h} rx="8" className={tone ? `f-box f-box-${tone}` : 'f-box'} />
      <text x={x + 12} y={ty} className="f-t">
        {title}
      </text>
      {sub ? (
        <text x={x + 12} y={ty + 16} className="f-s">
          {sub}
        </text>
      ) : null}
    </g>
  )
}

function Line({ p, d, tone = 'mute', end = true }: { p: string; d: string; tone?: Tone; end?: boolean }) {
  return <path d={d} className={`f-line f-line-${tone}`} markerEnd={end ? `url(#${p}-${tone})` : undefined} />
}

function Cross({ x, y }: { x: number; y: number }) {
  return (
    <g className="f-cross">
      <circle cx={x} cy={y} r="7" />
      <path d={`M${x - 3} ${y - 3} L${x + 3} ${y + 3} M${x + 3} ${y - 3} L${x - 3} ${y + 3}`} />
    </g>
  )
}

function T({ x, y, c = 'f-lbl', anchor, children }: { x: number; y: number; c?: string; anchor?: 'middle' | 'end'; children: ReactNode }) {
  return (
    <text x={x} y={y} className={c} textAnchor={anchor}>
      {children}
    </text>
  )
}

/* `caption={false}` leaves the caption out where the text around the figure
   already says it, as on the landing page. */
function Fig({
  n,
  name,
  viewBox,
  caption = true,
  children,
}: {
  n?: number
  name: keyof typeof figureText
  viewBox: string
  caption?: boolean
  children: ReactNode
}) {
  return (
    <figure>
      <div className="overflow-x-auto rounded-xl border border-border bg-card p-5">
        <svg viewBox={viewBox} role="img" aria-label={figureLabel[name]} className="block h-auto w-full min-w-[600px] font-mono">
          {children}
        </svg>
      </div>
      {caption ? (
        <figcaption className="mt-3 text-sm text-muted-foreground">
          {n ? <b className="mr-2 font-mono text-xs font-normal text-foreground">Figure {n}</b> : null}
          {figureText[name]}
        </figcaption>
      ) : null}
    </figure>
  )
}

// One connection in ask mode, as a sequence diagram.
export function FigAsk({ n }: { n?: number }) {
  const p = 'fa'
  const lanes: [string, number][] = [
    ['app', 80],
    ['extension', 270],
    ['daemon', 450],
    ['hook: fx', 630],
  ]
  const msg = (y: number, x1: number, x2: number, label: string, tone: Tone = 'mute') => (
    <g key={`${y}-${label}`}>
      <Line p={p} tone={tone} d={`M${x1} ${y} L${x2 + (x2 > x1 ? -2 : 2)} ${y}`} />
      <T x={(x1 + x2) / 2} y={y - 7} anchor="middle" c={tone === 'mute' ? 'f-lbl' : `f-lbl f-txt-${tone}`}>
        {label}
      </T>
    </g>
  )
  const note = (x: number, y: number, w: number, text: string) => (
    <g key={`${y}-${text}`}>
      <rect x={x} y={y} width={w} height="24" rx="6" className="f-box" />
      <T x={x + 10} y={y + 16} c="f-s">
        {text}
      </T>
    </g>
  )
  return (
    <Fig n={n} name="FigAsk" viewBox="0 0 720 440">
      <Defs p={p} />
      {lanes.map(([name, x]) => (
        <g key={name}>
          <rect x={x - 60} y="10" width="120" height="32" rx="8" className={name === 'extension' ? 'f-box f-box-key' : 'f-box'} />
          <T x={x} y={31} c="f-t" anchor="middle">
            {name}
          </T>
          <line x1={x} y1="42" x2={x} y2="428" className="f-life" />
        </g>
      ))}
      {msg(74, 80, 270, 'connect example.com:443')}
      {note(280, 90, 170, 'no rule matches: pause')}
      {msg(146, 270, 450, 'event over XPC', 'warn')}
      {msg(186, 450, 630, 'run hook with the event')}
      {note(490, 202, 130, 'agent decides')}
      {msg(250, 630, 450, 'last line: approve 1h', 'ok')}
      {msg(282, 450, 270, 'answer + token', 'ok')}
      {note(280, 292, 150, 'resume: allow')}
      {msg(336, 270, 80, 'connection proceeds', 'ok')}
      <line x1="12" y1="352" x2="708" y2="352" className="f-life" />
      <T x={708} y={346} c="f-lbl f-txt-warn" anchor="end">
        or, with no answer in N seconds
      </T>
      <Line p={p} tone="no" d="M270 392 L100 392" end={false} />
      <Cross x={92} y={392} />
      <T x={185} y={385} c="f-lbl f-txt-no" anchor="middle">
        dropped
      </T>
    </Fig>
  )
}

// The parts and where each one runs.
export function FigArchitecture({ n }: { n?: number }) {
  const p = 'fr'
  return (
    <Fig n={n} name="FigArchitecture" viewBox="0 0 720 316">
      <Defs p={p} />
      <Box x={10} y={96} w={130} h={50} title="apps" sub="browsers, agents" />
      <rect x="196" y="30" width="270" height="262" rx="12" className="f-scope" />
      <T x={212} y={52} c="f-h">
        Blackice.app
      </T>
      <T x={212} y={70} c="f-s">
        menu bar, in /Applications
      </T>
      <Box x={216} y={88} w={230} h={64} title="network extension" sub="rules, approvals, paused flows" tone="key" />
      <Box x={216} y={212} w={230} h={56} title="blackice CLI" sub="start, mode, approve, pending" />
      <Line p={p} d="M140 121 L214 121" />
      <T x={168} y={113} anchor="middle">
        flows
      </T>

      <Box x={520} y={60} w={190} h={52} title="blackice daemon" sub="LaunchAgent, runs hooks" />
      <Box x={556} y={136} w={154} h={40} title="blackice.toml" sub="mode, hooks, rules" />
      <Box x={520} y={208} w={190} h={52} title="hook: fx" sub="the agent decides" tone="warn" />

      <Line p={p} tone="warn" d="M446 94 L518 94" />
      <T x={482} y={87} c="f-lbl f-txt-warn" anchor="middle">
        events
      </T>
      <Line p={p} tone="ok" d="M518 108 L448 108" />
      <T x={482} y={124} c="f-lbl f-txt-ok" anchor="middle">
        answer
      </T>
      <line x1="633" y1="136" x2="633" y2="112" className="f-life" />
      <Line p={p} d="M532 112 L532 206" />
      <Line p={p} tone="ok" d="M546 206 L546 114" />
      <T x={554} y={196} c="f-lbl f-txt-ok">
        last line
      </T>
      <Line p={p} tone="ok" d="M330 212 L330 154" />
      <T x={338} y={188} c="f-lbl f-txt-ok">
        XPC, Touch ID
      </T>
    </Fig>
  )
}

// One run of `blackice run --log`: whose connections are in the log, and who writes it.
export function FigRun({ n, caption }: { n?: number; caption?: boolean }) {
  const p = 'fn'
  return (
    <Fig n={n} name="FigRun" viewBox="0 0 720 332" caption={caption}>
      <Defs p={p} />
      <Box x={10} y={10} w={262} h={52} title="blackice run --log -- claude" sub="starts the command, writes the log" />
      <Box x={520} y={10} w={190} h={52} title="runs/…-claude.jsonl" sub="one JSON line each" />
      <Line p={p} tone="ok" d="M272 24 L518 24" />
      <T x={395} y={16} c="f-lbl f-txt-ok" anchor="middle">
        writes
      </T>

      <rect x="10" y="100" width="250" height="132" rx="12" className="f-scope" />
      <T x={26} y={122} c="f-h">
        the run
      </T>
      <T x={26} y={138} c="f-s">
        the command and all it starts
      </T>
      <Box x={26} y={166} w={78} h={30} title="claude" />
      <Box x={126} y={150} w={56} h={28} title="git" />
      <Box x={196} y={150} w={56} h={28} title="ssh" />
      <Box x={126} y={192} w={56} h={28} title="curl" />
      <Line p={p} d="M104 181 L115 181 L115 164 L124 164" />
      <Line p={p} d="M115 181 L115 206 L124 206" />
      <Line p={p} d="M182 164 L194 164" />
      <Line p={p} d="M60 62 L60 98" />
      <T x={68} y={84}>
        starts it
      </T>

      <Box x={350} y={134} w={180} h={64} title="network extension" sub="decides, as for any app" tone="key" />
      <Line p={p} d="M260 166 L348 166" />
      <T x={304} y={158} anchor="middle">
        connections
      </T>
      <Box x={590} y={140} w={120} h={52} title="the host" sub="when allowed" />
      <Line p={p} d="M530 166 L588 166" />

      <Line p={p} tone="ok" d="M410 134 L410 46 L274 46" />
      <T x={342} y={62} c="f-lbl f-txt-ok" anchor="middle">
        the run&apos;s records
      </T>

      <Box x={10} y={270} w={250} h={52} title="another app" sub="not started by the command" />
      <Line p={p} d="M260 296 L460 296 L460 200" />
      <T x={360} y={288} anchor="middle">
        not in the log
      </T>
    </Fig>
  )
}
