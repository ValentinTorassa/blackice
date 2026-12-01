# P5-27: the 1.2.1 candidate still logs a run's connections, resumes kept UDP destinations only for processes that ran before it, and passes the fault test

**Claim.** Build 74, the 1.2.1 candidate, replaced the published 1.2.0 after Homebrew had removed the app and the
daemon's LaunchAgent, with the install script this release publishes and one `blackice start`, and no restart. The
new filter read back the 437 UDP destinations 1.2.0 had kept and, 120 s later, logged `flows_resumed 3 new_process
2`: three flows named by a kept destination and two left unnamed because their process started after the filter,
the count 1.2.1 adds. The eleven `blackice run --log` cases of P5-26 ran on build 74 and each run's log held its
command's connections, so the check 1.2.1 adds before a connection is counted in a run lost none of them. The
fault test's 29 checks pass. When the daemon started again in it, the filter sent it 45 waiting events and the
daemon skipped all 45 as already run; in the whole test no event's hook started twice. With the owner's file
loaded again, the daemon took the new configuration at its next event and fx answered three events in 3.2 to
6.9 s.
After the release, Homebrew's own upgrade from the published 1.2.0 to the published 1.2.1 took one `blackice
start` and no restart: the new filter started 253 ms after 1.2.0's had stopped and read back the same 437
destinations, and `blackice run --log` logged a command's connections on the Homebrew install.
None of the seven faults 1.2.1 fixes was produced in a step: the steps show that the fixed paths still do their
work, and unit tests have the faults themselves. Phase 5.

**Platform.** MacBook Air (Mac16,12), macOS 27.0.1 (26A434), arm64, System Integrity Protection on, FileVault on.
Wi-Fi, with Tailscale connected. The network's router does not resolve example.com or www.example.com, so for the
fault test the Wi-Fi service's DNS server was 1.1.1.1. The fault test does not start with Tailscale's DNS on, so
that was off for the test and on again after it.

**Builds.** Each signed with the Developer ID Application of team M294LK997M and notarized:

- 1.2.0 (build 71), as published: the Homebrew cask;
- build 74, Blackice.app 1.2.1 from b3feba5, the candidate: 1.2.0 with the seven fixes from deepsec's reviews of
  29 and 30 November 2026 (the changelog's 1.2.1 section). Its notarization was accepted, its ticket is stapled,
  and `spctl` accepted it as `source=Notarized Developer ID`. `Blackice-1.2.1.zip` SHA-256
  `e35c604f96e477936634ee0c3ce7db2f0566d09efe0b420a87a02c320e4f8dd2`. Builds 72 and 73, from earlier commits of
  the same branch, were never installed;
- 1.2.1 as published, for step 5: the cask at the tap's a8ebbf4, which has that zip and that SHA-256.

Build 74's tree differs from the one CI passed on (5ca467f, run 46415710497) only in the version of the two
Info.plist files. On this Mac, with Swift 6.4.2, b3feba5's `macos/` passed the steps of `.github/workflows/ci.yml`:
`swift build -Xswiftc -warnings-as-errors`, `macos/test.sh` (703 tests in 84 suites), `macos/smoke.sh`, and
`sign.sh`, `package.sh` and `fault-test.sh` with `DRY=1`. The install script of step 1 is `site/lib/install.sh`
as this release has it, with its pin of that zip; `site/tests/install.test.sh` passes on it (37 cases).

**Configuration.** The owner's file: ask mode, fx answering (Claude Code and Codex also connected), 60 s to answer,
25 rules, 1 hook. The owner had switched the filter to accept-all before step 1, and steps 1 and 2 ran in it. For
the fault test the script's own (ask mode, 1 rule, the `/bin/sh` test hook, 30 s to answer).

**Run.** 30 November 2026 (UTC−3). The owner ran the five steps in his own terminal, from scripts that run each
command and keep its output, and answered every Touch ID and Homebrew's password prompt. Claude Code sessions on
the Mac built and signed build 74, wrote the scripts and read the logs. A replacement with a build that is not
published is the install script with `BLACKICE_ZIP` and `--force`.

1. 15:38:17, on the published 1.2.0 installed with Homebrew, in accept-all: `brew uninstall --cask`, which runs
   the cask's `uninstall launchctl:` as `brew upgrade` does; build 74 from the install script; `blackice start`;
   `blackice status`; `curl https://www.ietf.org/`; 130 s later, the filter's control lines since the start.
2. 15:52:54 to 15:53:44, on 74, in accept-all: the eleven cases of P5-26's step 7. `status` during a run and
   after it; two runs at once; `sh` starting curl and git; a subshell whose parent exits first; a curl outside
   the run at the same time; exit statuses, a program that is not there, `true`, and two `nc` talking over
   127.0.0.1; traceroute and sudo; a ninth run; standard input from a pipe; a run inside a run; Claude Code.
3. 15:58:11, on 74: `macos/scripts/fault-test.sh` from b3feba5, under `script`, which kept everything it printed.
4. 16:00:13: `blackice start`, which loaded the owner's file again; the fault test leaves its own, in accept-all.
5. 19:03:50, with the release and the 1.2.1 cask published at 18:22, in two stages, with Homebrew
   7.0.17-50-g1e2cb9b. The first: `blackice stop` and build 74's app to the Trash; `brew install --cask
   valentintorassa/tap/blackice`, with Homebrew's copy of the tap at the commit of the 1.2.0 cask (b92b93c) and no
   `brew trust` before it; the tap back at its main; `blackice start`. The second, at 19:04:22: `blackice mode
   accept-all`, so that Homebrew's download would not wait for an answer; `brew upgrade --cask
   valentintorassa/tap/blackice`; `blackice status`; `blackice run --log -- /usr/bin/true`; `blackice start`;
   `blackice status`; `blackice run --log -- curl https://www.ietf.org/`; the filters' control lines; `blackice
   mode ask`.

**Results.**

1. Build 74 over the published 1.2.0. `brew uninstall` printed `Removing launchctl service
   com.valentorassa.blackice.daemon` and asked for the password. After it launchd no longer had the daemon, its
   LaunchAgent file was gone, and 1.2.0's extension (build 71) was still activated. The install script checked the
   zip against its pin, the signature, the notarization and the version (1.2.1, build 74). `blackice start`
   printed:

   ```text
   Keeping accept-all mode from blackice mode or the menu; the file says ask.
   Touch ID to start filtering in accept-all mode, 25 rules, 1 hook…
   ✓ blackice is on in accept-all mode
   ✓ The daemon runs your hooks, now and at each login (logs in ~/Library/Logs/blackice)
   ```

   launchd had the daemon again and its LaunchAgent file was back; `systemextensionsctl list` had the filter
   1.2.1/74 `[activated enabled]`; `status` said accept-all, 25 rules and 101 approvals. curl got HTTP 200 in
   0.13 s. When the 1.2.0 filter stopped was not read: `log show` has none of its lines after 15:22:52.

2. What the new filter read back, and what it resumed. Its control lines:

   ```text
   15:38:26.432  control identities_restored 88
   15:38:26.434  control approvals_restored 101
   15:38:26.437  control flows_restored 437
   15:38:26.442  control started mode accept-all, 25 allow rules, 1 hook, generation 6
   15:38:26.705  control xpc daemon_registered 6
   15:40:26.447  control flows_resumed 3 new_process 2
   ```

   The 437 are the UDP destinations 1.2.0 had kept. In the 120 s after the start, five UDP flows went to an
   address and port kept for their app. Three were of a process that was running before the filter started, and
   were given the kept host name. Two were of a process started after it and were not: up to 1.2.0 all five
   would have been named. In accept-all every flow goes through either way, so the line shows the count, not a
   verdict that depended on it.

3. `blackice run --log` on build 74 (step 2). Ten of the eleven cases gave what build 71 gave in P5-26; in the
   last, Claude Code could not sign in:

   - `status` listed a run while it was on (`logging    sh (pid 79589) since 15:52, 1 connection`), both of two
     runs at once, and none once they had ended.
   - `sh` starting curl and git: `2 connections to 2 hosts`, www.ietf.org by `com.apple.curl` and github.com by
     `git-remote-http`. The curl of a subshell whose parent had exited first was in its run's log. A curl to
     www.wikipedia.org started outside a run at the same moment was not in that run's log (0 lines).
   - The command's status was `run`'s: 7 for `sh -c 'exit 7'`, and 127 for a program that is not there
     (`blackice run: cannot run blackice-no-such-program: No such file or directory`). `true` gave `no
     connections`, and two `nc` over 127.0.0.1 `no connections to other hosts` and `1 connection to this Mac
     (loopback)`.
   - traceroute, which is setuid root, ran inside its run: `1 connection to 1 host`, 1.1.1.1 by
     `com.apple.traceroute`. `sudo -n true` ran inside its run, asked for a password it did not have, and
     exited 1.
   - With eight runs on, `status` had eight `logging` rows, and the ninth was refused with status 69
     (`blackice run: the filter refused the run (8 runs are on already; one must end first), so sh did not
     run.`). Its command was `touch` on a marker file, and no file was there. The filter logged `control run
     start too_many_runs runs 8`.
   - Two lines piped to `blackice run --log -- sh -c 'wc -l; …'` were counted by `wc` (`2`).
   - A run inside a run: the inner one's log had www.wikipedia.org and the outer one's www.ietf.org.
   - `blackice run --log -- claude -p 'Reply with the single word: ok'` ended with status 1: Claude Code's own
     sign-in had expired (`Failed to authenticate: OAuth session expired and could not be refreshed`). Its run
     logged `10 connections to 3 hosts`: api.anthropic.com 6 times and http-intake.logs.us5.datadoghq.com twice
     by `com.anthropic.claude-code`, and port 22 of a host of the owner's twice by the `ssh` it started.

   A connection now counts in a run only while the kernel still knows the audit token it came with. In these
   cases every process was running when its connection reached the filter, and no line is missing.

4. The fault test: 29 of 29 checks pass.

   - Daemon down: the connection to example.com waited in the pending list, the filter logged `control
     event_not_sent no_daemon` (18 times) and no event reached the event log; the flow was dropped at the
     deadline, 30 s in.
   - Hook hung: the daemon received the event, killed the hook at the deadline (`hook_killed`, `deadline`, after
     29718 ms) and the connection was dropped 30.1 s after the event; the hook's `sleep` was gone.
   - Burst: 70 connections to example.org shared one event, which held 64; the filter dropped the connections
     over 64 per event (`flow drop ask_capacity`, 200); 50 of 50 distinct hosts raised an event; at most 4 hooks
     ran at once; 46 hooks waited for a slot and 42 were dropped while waiting; every event has a record of its
     hook. curl reached pypi.org through its rule during the burst (HTTP 200), `blackice status` answered, and
     the daemon refused no hook.
   - Restart: `launchctl kill 9` on the daemon (pid 82613); launchd started pid 84007, which registered within
     1 s and ran the hook for the two events the test raised after it.
   - Configuration change: both connections were in the pending list; the switch to accept-all, 7 s in, let the
     paused connections go (`flow allow accept_all;configuration_changed`, 125) and cancelled the two events.
     On 29 November that Touch ID came 44 s in, past the test's 30 s, and this check failed (P5-26).

5. Events sent again to a daemon that registers. The test's configuration was generation 7 (`control
   configuration_installed mode ask, 1 allow rule, 1 hook, generation 7` at 15:58:17.476). When the daemon was
   installed again after the first case, the filter logged `control xpc daemon_registered 7` at 15:58:53.579 and
   `control events_sent_again 16 of 16` 2 ms later, and the daemon's first `event_received` is 80 ms after that.
   When launchd started the daemon again, at 16:00:01.624, the filter logged `control events_sent_again 45 of
   45`, and the new daemon wrote, for each of the 45, at 16:00:01.634 and 16:00:01.635:

   ```text
   {"event":"ev-…","reason":"already_ran","ts":"2026-11-30T19:00:01.634Z","type":"hooks_skipped"}
   ```

   In the whole test, 201 events and 131 hooks started, no event has two `hook_started`. Every one of those
   events was raised under generation 7 and sent again while it was the installed one. What 1.2.1 changes is an
   event raised under a configuration that another replaces before the daemon registers, and that did not
   happen here.

6. The owner's configuration again (step 4). `blackice start` printed:

   ```text
   In accept-all mode now, switched with blackice mode or the menu; blackice.toml has ask mode, and this start loads it.
   Touch ID to start filtering in ask mode, 25 rules, 1 hook, 60 s to answer…
   ✓ blackice is on in ask mode, fx answers
   ```

   The filter logged `control configuration_installed mode ask, 25 allow rules, 1 hook, generation 9` at
   16:00:15.096. The daemon still held the test's configuration. At the first event after that it was sent the
   installed one (`control xpc daemon_configuration_sent 9` at 16:00:26.738; `configuration_loaded`, generation
   9, 1 hook, 60 s, in the event log 4 ms later) and started fx for the event 10 ms after loading it. fx
   answered three events of other apps' connections in the next two minutes, each with a deny: 6.9 s, 3.2 s and
   4.1 s after its hook started. `status` then said ask mode, fx, 25 rules and 94 approvals.

7. Homebrew's own upgrade from the published 1.2.0 to the published 1.2.1 (step 5). The times are the system
   log's.

   Homebrew no longer trusted the cask: its `uninstall` takes a cask off its list of trusted ones, and step 1
   had run it. Before the first stage `brew info --cask valentintorassa/tap/blackice` answered `Refusing to load
   cask valentintorassa/tap/blackice from untrusted tap valentintorassa/tap`. `brew install --cask` with the
   cask's full name then printed `Trusted cask` for it and installed 1.2.0 (build 71). On 1.2.0, `start` printed
   `✓ blackice is on in ask mode, fx answers` and exited with 0.

   ```text
   19:03:54.725  build 74's filter, from the install script: control stopped reason_1
   19:04:19.214  build 71's filter: control started mode ask, 25 allow rules, 1 hook, generation 1
   19:04:24.650  build 71's filter: control configuration_installed mode accept-all, 25 allow rules, 1 hook, generation 2
   19:04:33.677  build 71's filter: control stopped reason_1
   19:04:33.921  build 74's filter: control identities_restored 87
   19:04:33.922                     control approvals_restored 87
   19:04:33.928                     control flows_restored 437
   19:04:33.930                     control started mode accept-all, 25 allow rules, 1 hook, generation 3
   19:04:34.198                     control xpc daemon_registered 3
   19:06:33.933                     control flows_resumed 2
   ```

   `brew upgrade` printed `1.2.0 -> 1.2.1` and `Removing launchctl service`; neither stage printed a password
   prompt. After it the app was 1.2.1 (build 74), launchd no longer had the daemon and its LaunchAgent file was
   gone. The first commands after the upgrade:

   ```text
   $ blackice status
   blackice is on in accept-all mode (switched with blackice mode or the menu; blackice.toml has ask)
     rules      25
     daemon     not running, so no hook runs: blackice agent install
     filter     still build 71, and this app is build 74: blackice start finishes the upgrade
   $ blackice run --log -- /usr/bin/true
   blackice run: cannot reach blackice's filter. blackice was upgraded to build 74, but macOS still runs build 71's network extension. blackice start finishes the upgrade.
   ```

   `run` exited with 69. `start` printed `Keeping accept-all mode from blackice mode or the menu; the file says
   ask`, `✓ blackice is on in accept-all mode` and `✓ The daemon runs your hooks, now and at each login`, and
   exited with 0: launchd had the daemon again, with its LaunchAgent file, and `systemextensionsctl list` had
   the filter 1.2.1/74 `[activated enabled]`. Build 74's filter started 253 ms after build 71's had stopped,
   the time step 1 could not read, and read back 437 kept destinations. 120 s later it logged `flows_resumed
   2`: two UDP flows were given a kept host name, both of a process that ran before the filter started. The line
   carries `new_process` only when a flow was left to a lookup, and none was.

   On that install, `blackice run --log -- curl https://www.ietf.org/` got HTTP 200 in 0.37 s and summed up `2
   connections to 1 host`: the log's two lines are www.ietf.org on port 443 by `com.apple.curl`, one over IPv6
   and one over IPv4. `blackice mode ask` printed `✓ Now in ask mode, fx answers` (`control
   configuration_installed mode ask, 25 allow rules, 1 hook, generation 4` at 19:04:43.460). The daemon was sent
   that configuration at its next event (`control xpc daemon_configuration_sent 4` at 19:04:56.631), and fx
   answered three events of other apps' connections in the next minute, each with a deny, after its hook had run
   3.9 s, 3.9 s and 4.1 s. The app Homebrew installed passes `codesign --verify --deep --strict`, and `spctl`
   accepts it as `source=Notarized Developer ID`.

**Limits.** One Mac, macOS 27.0.1. The seven faults were produced in no step. A run's log that cannot be written; a
connection that reaches the filter after its process ended, with its PID taken by a process of a run; a
configuration installed between the filter's reading of the generation and its collecting of the waiting events;
another install putting an app at `/Applications/Blackice.app` between the script's check and its move; `blackice
deny --script` after an approval of every script; and a run's connection approved before its TLS hello, which
`status` counted twice: unit tests and the installer's tests have each, and the race of the third was not produced
in a test either. Steps 1 and 2 ran in accept-all, where every flow goes through: a flow wrongly named or left
unnamed by a kept destination would not have shown as a drop, and no run was made in ask mode on build 74 (build
69 has one in P5-26). Which apps the five flows of `flows_resumed` belonged to is not in the public log, and
whether a VPN's tunnel was among them was not established; Tailscale's own flows are never kept, since its rule
covers any host. The time between the two filters in step 1 was not read: macOS kept none of the 1.2.0 filter's
lines from its last 15 minutes, on a data volume 97% full. The fault test's counts are from its own copy of the
log stream; the other lines of the filter quoted here were read with `log show`, which may lack lines of build 74
too. Claude Code could not sign in, so its
run shows the connections of a start that failed, not of a prompt answered. The menu bar was not looked at. With
the owner's configuration this file reads three events that fx answered on build 74, all denials; an approval by
fx on this build is in no step. The evals were not repeated: `integrations/` is the same as in 1.2.0.
In step 5 the published 1.2.0 had been on for 14.5 s, in ask mode for the first 5.4 s, when Homebrew replaced
it, and no connection is known to have been decided by it. The upgrade ran in accept-all; one in ask mode, where
Homebrew's download waits for an answer, is in no step. Homebrew already had the tap, and macOS had run both
extensions before: an install on a Mac that never had either was not made. That `brew install` trusts a cask
named in full on such a Mac too is read from Homebrew's source (`cmd/install.rb` of 7.0.0 and 7.0.17), not from a
run. Which apps the two flows of step 5's `flows_resumed` belonged to is not in the public log.
