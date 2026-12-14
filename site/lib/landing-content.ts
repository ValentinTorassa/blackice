import { release } from './release'
import { site } from './site-metadata'

/* Landing copy, shared by the page and its markdown twin (/index.md). The
   vocabulary follows the project's own README and system map: an
   application firewall, requests you approve or deny from the CLI, and an
   agent as optional automation behind a hook. */

/* The project's one-line description, broken where it reads best on wide
   screens. */
const headlineLines = ['A headless application firewall', 'for macOS, operated through a CLI.']

export const hero = {
  headline: site.headline,
  headlineLines,
  /* The one sentence under the headline: steps 2 and 3 of "how it works". */
  lead: 'It lets each connection through, drops it, or holds it until you answer from the terminal.',
}

export const seeAlso = [
  { label: 'docs', href: '/docs' },
  { label: 'cli', href: '/docs/cli' },
  { label: 'github', href: site.repo },
] as const

export const steps = [
  'An app on your Mac opens a connection.',
  'blackice lets it through, drops it, or holds it, by the mode and your rules.',
  "A held connection waits for an answer: yours, with `blackice approve` or `blackice deny`, or an agent's, such as Claude Code or fx.",
  'With no answer in time, it is dropped.',
]

export type Mode = { name: string; body: string }

export const modes: Mode[] = [
  { name: 'accept-all', body: 'Allows every connection and logs it.' },
  { name: 'ask', body: 'Holds any connection that no rule or approval covers yet.' },
  { name: 'block-all', body: 'Allows only what your rules allow.' },
]

export const details = [
  'An approval covers one app and one host, and expires. Rules you want to keep go in `blackice.toml`.',
  'An agent sees where a connection goes, never what it sends, and does not run as root.',
  'There is no window: a menu bar icon shows the mode and what waits.',
]

/* `blackice run --log`, with what one run of Claude Code printed on the Mac
   1.2.0 was tested on (29 November 2026, build 67, accept-all). */
export const oneCommand = {
  intro:
    'In any mode, `blackice run --log -- COMMAND` runs a command in your terminal and logs every connection it opens, and those of every program it starts, with the host. It changes no verdict, and when the command ends, the hosts are summed up.',
  command: 'blackice run --log -- claude',
  example: `$ blackice run --log -- claude -p 'Reply with the single word: ok'
blackice: logging what claude, and every program it starts, connects to, in ~/Library/Logs/blackice/runs/20261129-001943-claude.jsonl. In accept-all mode, as always, every connection goes through and is logged.
ok
blackice: claude exited with status 0: 68 connections to 4 hosts
  mcp-proxy.anthropic.com               40  com.anthropic.claude-code
  api.anthropic.com                     24  com.anthropic.claude-code
  github.com:22                          2  com.apple.ssh
  http-intake.logs.us5.datadoghq.com     2  com.anthropic.claude-code
  Log: ~/Library/Logs/blackice/runs/20261129-001943-claude.jsonl`,
}

export const status = `${release.version} has run on one Mac, with macOS 27.0.1. It needs macOS 14.4 or later on Apple silicon.`

export const install = {
  curl: release.curl,
  script: 'The script checks the release and copies Blackice.app to `/Applications`. Or with Homebrew:',
  brew: release.brew,
  /* The page links "GitHub release" and "install docs"; the markdown twin
     appends the URLs. */
  zip: `Or download ${release.zip} from the GitHub release and check it as the install docs describe.`,
  next: 'Then run `blackice start`. It asks a few questions and opens System Settings so you can allow the extension.',
}

export const configIntro = '`blackice.toml` holds the mode and your rules. The first `blackice start` writes it.'

export const configExample = `mode = "ask"

[[allow]]
app = "com.apple.curl"
hosts = ["pypi.org"]`

export type Question = { question: string; answer: string }

/* The questions at the end of the home. The page, its JSON-LD (FAQPage) and
   the markdown twin read this one list; the JSON-LD drops the backticks.
   Every answer comes from the README or the docs. */
export const faq: Question[] = [
  {
    question: 'Is there a headless application firewall for macOS that works from the command line?',
    answer:
      'Yes, blackice is an application firewall for macOS that you run from the command line, with no window. It sees every new outbound connection, from any app, and lets it through, drops it or holds it until you answer, by the mode and your rules. A menu bar icon shows the mode and what waits.',
  },
  {
    question: 'How can an AI agent approve or deny outgoing connections on macOS?',
    answer:
      'With blackice in ask mode, a connection that no rule covers is held until an agent such as Claude Code, fx, Codex or opencode approves or denies it. `blackice agent connect claude-code` gives the agent a home and a sign-in of its own, tests it on a sample connection, and adds its hook and a rule that lets it reach its model. The agent answers `approve` with a duration, or `deny`, and with no answer in time the connection is dropped.',
  },
  {
    question: "Is it safe to let an AI agent decide my Mac's network access?",
    answer:
      "blackice limits what a wrong answer can allow, and it does not make the agent's judgment reliable. The agent sees where a connection goes, never what it sends, and it can approve or deny only the app and destination of the event it received, for at most 24 hours. Changing the saved rules or answering by hand takes Touch ID.",
  },
  {
    question: 'Is blackice a sandbox?',
    answer:
      'No, blackice controls new outbound connections, not file writes, local commands or the contents of a request to an allowed service. It cannot undo an action, and a harmful request to a destination that is already allowed can still pass.',
  },
  {
    question: 'What do I need to install blackice?',
    answer: `You need a Mac with Apple silicon, macOS 14.4 or later, and an admin account. Install it with \`${release.curl}\` or with Homebrew, then run \`blackice start\`, which asks a few questions and opens System Settings so you can allow the extension. So far it has run on one Mac, with macOS 27.0.1, and macOS 14 and 15 are not tested yet.`,
  },
  {
    question: 'Is blackice free?',
    answer:
      "Yes, blackice is free and open source, under the Apache-2.0 license. An agent that answers for you signs in with its own account. Claude Code's decisions count against your Claude account's usage, Codex needs a ChatGPT plan, and fx is billed to your Vercel team's AI Gateway.",
  },
  {
    question: 'Who makes blackice?',
    answer:
      'Valentín Torassa Colombero and Esteban Suárez make blackice. Agents run on our machines all day, and we want them to decide network access without anyone clicking Allow.',
  },
]
