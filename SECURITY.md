# Security

## Reporting a vulnerability

Report it in private, with GitHub's
[Report a vulnerability](https://github.com/ValentinTorassa/blackice/security/advisories/new) form. Please do not open
a public issue for it.

Say what you can of:

- the version and build (`blackice version`) and the macOS version;
- the mode (accept-all, ask or block-all) and, when it matters, the rule or the hook involved;
- what you did, what happened and what you expected.

Logs help. They name the apps and hosts of your Mac, so take out what you do not want to share.

## Supported versions

The latest release. A fix ships as a new release; earlier ones are not patched.

## What counts

blackice decides new outbound connections. These are vulnerabilities:

- a connection that gets through when the mode, the rules or an answer should have stopped it;
- a change to the saved rules or the mode, or an answer by hand, without Touch ID;
- the extension taking a request from code that is not blackice's own;
- the install script or the Homebrew cask installing something that is not blackice's signed app.

What blackice does not claim to stop is in the README, under
[Evidence and limitations](README.md#evidence-and-limitations), and in the plan's
[Open problems](docs/plan.md#open-problems). Those are known. A report that one of them is worse than described is
still welcome.

## Checking a release

Each release is signed with a Developer ID (Team ID M294LK997M) and notarized by Apple.
[`docs/install.md`](docs/install.md#by-hand) has the lines that check the SHA-256, the signature, the Team ID and the
notarization, and the [install script](site/lib/install.sh) makes those checks before it installs.

## Reviews so far

- A [deepsec](https://github.com/vercel-labs/deepsec) run on 6 November 2026 gave 20 findings. Fixes shipped in 1.0.2
  ([#73](https://github.com/ValentinTorassa/blackice/pull/73)) and 1.0.3
  ([#74](https://github.com/ValentinTorassa/blackice/pull/74)).
- deepsec runs on 29 and 30 November 2026, on what 1.2.0 changed and then on the files the fixes touched, gave 11
  findings. Seven are fixed in 1.2.1 ([#95](https://github.com/ValentinTorassa/blackice/pull/95)). The other four
  are not changed, and the [changelog](CHANGELOG.md)'s 1.2.1 section says which.
- [`evidence/`](evidence/) records live runs made by the people building blackice. Nobody outside the project has
  audited it.
