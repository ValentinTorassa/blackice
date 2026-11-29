/* Figure captions, shared by the SVG diagrams and the markdown twins so the
   text an agent reads is the text a person reads under the drawing. */
export const figureText = {
  FigArchitecture:
    'The parts. The extension is the only part that allows or drops a connection. The daemon runs the hooks and passes their answers on. A person answers through the CLI or the menu bar, with Touch ID.',
  FigAsk:
    'Ask mode. A connection no rule covers waits while the hook asks an agent, which ends its reply with approve 1h or deny. With no answer before the timeout, the connection is dropped.',
  FigRun:
    'One run. blackice run starts the command, and the extension decides each connection as it does for any app. For every connection of the command, or of a program it started, the extension hands the CLI a record with the host, and the CLI writes it to the log. Another app is not in the log.',
} as const

export const figureLabel = {
  FigArchitecture:
    "Architecture: apps' connections go through the network extension inside Blackice.app. The extension sends events to the blackice daemon, which runs the hook from blackice.toml as blackice start saved it. The agent in the hook answers on its last line of output, and the daemon sends that answer to the extension with the event's token. A person answers through the blackice CLI, with Touch ID.",
  FigAsk:
    'Ask mode: an app opens a connection, the extension pauses it and sends an event to the daemon, the daemon runs the hook, the agent prints approve 1h as its last line, the daemon sends that answer with the event token, and the extension resumes the flow. With no answer in time, the flow is dropped.',
  FigRun:
    'One run: blackice run --log -- claude starts claude, and claude starts git, which starts ssh, and curl. Their connections go through the network extension, which decides each one as for any app, so it reaches its host when allowed. The extension sends the CLI a record of each of those connections, and the CLI writes the records to a JSONL file in ~/Library/Logs/blackice/runs. A connection of another app, one the command did not start, is decided the same way and is not in the log.',
} as const
