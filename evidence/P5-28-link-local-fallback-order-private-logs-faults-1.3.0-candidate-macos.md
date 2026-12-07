# P5-28: the 1.3.0 candidate lets three of Apple's daemons reach link-local addresses unasked, says who answers when the agent fails, keeps the daemon's output private, and passes the fault test

**Claim.** Build 76, the 1.3.0 candidate, replaced the published 1.2.1 after Homebrew had removed the app and the
daemon's LaunchAgent, with the install script and one `blackice start`, in ask mode and with no restart. The new
filter started 454 ms after 1.2.1's had stopped and read back 516 kept UDP destinations and 39 approvals. On it,
identityservicesd and rapportd reached link-local addresses 22 times as `apple_service;link_local` and were asked
about or dropped for it no more; in the half hour before, 1.2.1 had dropped identityservicesd's flows 4,055 times.
`blackice status` named the two agents that answer when fx fails. The daemon's output files, 0644 until then, were
0600, and its first line named the event log. A command that opened no connection left no run log, and `blackice
report` counted the connections that sent nothing apart from the drops. The fault test's 29 checks pass.
Of what 1.3.0 adds, this run shows none of these: a denial on a later step, a `[[deny]]` rule, an answer by a
fallback agent, an event log set aside, a sleep, a failing hook's line from stdout. P5-29 records them on the same
build, later that day and through the night. Phase 5.

After the release, Homebrew's own upgrade from the published 1.2.1 to the published 1.3.0 took one `blackice
start` and no restart: the new filter started 335 ms after 1.2.1's had stopped and read back the same 518
destinations and 35 approvals, and `blackice run --log` logged a command's connection on the Homebrew install.
Nobody answered that `start`'s Touch ID the first time: until the second `start`, nearly four minutes after the
upgrade, the Mac ran 1.2.1's filter in accept-all with no daemon.

**Platform.** MacBook Air (Mac16,12), macOS 27.0.1 (26A434), arm64, System Integrity Protection on, FileVault on.
Wi-Fi, with Tailscale connected. For the fault test the Wi-Fi service's DNS server was 1.1.1.1 and Tailscale's DNS
was off, as in P5-27; both were put back after it.

**Builds.** Each signed with the Developer ID Application of team M294LK997M and notarized:

- 1.2.1 (build 74), as published: the Homebrew cask;
- build 76, Blackice.app 1.3.0 from b1b3255, the candidate: 1.2.1 with what the changelog's 1.3.0 section
  lists. Its notarization was accepted, its ticket is stapled, and `spctl` accepted it as `source=Notarized
  Developer ID`. `Blackice-1.3.0.zip` SHA-256 `de4ec0286333dc70c2210bfcacad531e12bdda07381d49de72efb6bba9334f6c`.
  Build 75, from ec981aa, the same branch before the Apple services gaps of #114, was never installed;
- 1.3.0 as published, for step 6: the cask at the tap's 2321686, which has that zip and that SHA-256.

CI passed on b1b3255 (run 47704577227). On this Mac, with Swift 6.4.2, `macos/test.sh` passed on it (794 tests in
97 suites), and so did `fault-test.sh` with `DRY=1`. The install script of step 1 is `site/lib/install.sh` of that
commit with its version and checksum set for this zip: the release's pin was not committed yet.

**Configuration.** The owner's file: ask mode, fx answering (Claude Code and Codex also connected), 60 s to answer,
25 rules, 1 hook, no `[[deny]]` rule, `fallback` not set. For the fault test the script's own (ask mode, 1 rule, the
`/bin/sh` test hook, 30 s to answer).

**Run.** 6 December 2026 (UTC−3), and 7 December for step 6. A Claude Code session on the Mac built and signed
build 76, wrote the scripts and, at the owner's request, ran them; the owner answered the Touch IDs and macOS's
dialogs. A replacement with a build that is not published is the install script with `BLACKICE_ZIP` and `--force`.

1. 18:42:13, on the published 1.2.1 installed with Homebrew, in ask mode: `brew uninstall --cask`, which runs the
   cask's `uninstall launchctl:` as `brew upgrade` does; build 76 from the install script; `blackice start`;
   `blackice status`; `curl https://www.ietf.org/`; 130 s later, the filter's control lines since the start.
2. 18:45:49, a script that changes no verdict: `blackice version` and `status`, the filter's flow lines,
   `blackice report --last 30m`, the modes of the log files, the event log's records, and `blackice run --log --
   true`.
3. 18:47:02: `macos/scripts/fault-test.sh` from b1b3255, under `script`, which kept everything it printed. Nobody
   answered its first Touch ID.
4. 19:07:11: the fault test again.
5. 19:09:34: `blackice start`, which loaded the owner's file again, then `blackice mode ask`.
6. 7 December, 08:50:43, with the release published at 08:44 and the 1.3.0 cask at 08:46, in two stages, with
   Homebrew 7.0.19-90-g56d6afe. The first: `blackice stop` and build 76's app to the Trash; `brew install --cask
   valentintorassa/tap/blackice`, with Homebrew's copy of the tap at the commit of the 1.2.1 cask (a8ebbf4) and no
   `brew trust` before it; the tap back at its main; `blackice start`. The second, at 08:51:13: `blackice mode
   accept-all`, so that Homebrew's download would not wait for an answer; `brew upgrade --cask
   valentintorassa/tap/blackice`; `blackice status`; `blackice run --log -- /usr/bin/true`; `blackice start`, whose
   Touch ID nobody answered. At 08:54:46: `blackice start` again; `blackice status`; `blackice run --log -- curl
   https://www.ietf.org/`; the filters' control lines; `blackice mode ask`.

**Results.**

1. Build 76 over the published 1.2.1, in ask mode. `brew uninstall` printed `Removing launchctl service
   com.valentorassa.blackice.daemon` and no password prompt. After it launchd no longer had the daemon, its
   LaunchAgent file was gone, and 1.2.1's extension (build 74) was still activated. The install script checked the
   zip's checksum, the signature, the notarization and the version (1.3.0, build 76). `blackice start` printed:

   ```text
   Touch ID to start filtering in ask mode, 25 rules, 1 hook, 60 s to answer…
   ✓ blackice is on in ask mode, fx answers
   ✓ The daemon runs your hooks, now and at each login (logs in ~/Library/Logs/blackice)
   ```

   The filters' control lines:

   ```text
   18:42:29.250  build 74's filter: control stopped reason_1
   18:42:29.696  build 76's filter: control identities_restored 99
   18:42:29.697                     control approvals_restored 39
   18:42:29.703                     control flows_restored 516
   18:42:29.704                     control started mode ask, 25 allow rules, 1 hook, generation 5
   18:42:29.898                     control xpc daemon_registered 5
   18:44:29.709                     control flows_resumed 1
   ```

   launchd had the daemon again and its LaunchAgent file was back; `systemextensionsctl list` had the filter
   1.3.0/76 `[activated enabled]`; `status` said ask mode, 25 rules and 39 approvals. curl got HTTP 200 in 3.3 s.
   In the next four minutes fx answered three events of other apps' connections, one with an approval and two
   with a denial.

2. Who answers when the agent fails. 1.2.1's `status` said `answers    fx; also connected: Claude Code and
   Codex`. Build 76's:

   ```text
   blackice is on in ask mode
     answers    fx; when it fails: Claude Code, then Codex
   ```

   fx answered every event of this run, so no event went to the next agent: the event log has no `hook_fallback`.

3. Link-local. In the 30 minutes before the start, build 74 dropped identityservicesd's flows 4,055 times (4,052
   as `denied;remembered`, 3 as `denied`), asked about 3 (`ask no_rule;address`), and dropped rapportd's 61 times
   as `no_host`. In the 38 minutes after it, for 16 of which the Mac was in accept-all, build 76 logged

   ```text
   flow allow apple_service;link_local app=apple/com.apple.identityservicesd    18 times
   flow allow apple_service;link_local app=apple/com.apple.rapportd              4 times
   ```

   and no `ask` and no denied drop for either. rapportd had two `drop no_host`. universalcontrol opened no
   connection.

4. The daemon's files. `daemon.err.log` and `daemon.out.log` were `-rw-r--r--` at 18:17, under build 74. After
   build 76's daemon had started they were `-rw-------`, as the event log was. Its first line:

   ```text
   2026-12-06T21:42:29.899Z [19307] blackice daemon: event log ~/Library/Logs/blackice/events.jsonl
   ```

   The event log was 10.2 MB, under the 20 MiB past which a starting daemon sets it aside, and was not set aside.

5. A command that opens no connection. `blackice run --log -- true` printed

   ```text
   blackice: true exited with status 0: no connections
     No log was kept: there was nothing to write in it.
   ```

   and the folder of run logs held 104 files before and after.

6. `blackice report --last 30m`, after the drops by reason and the apps asked about, ended with `Closed by the app
   before it sent anything, so nothing was cut: 120` and `Sent nothing for 2 minutes and were let go: 28`, the
   second by app. Those 30 minutes are 27 of build 74's filter and 3 of build 76's; the report is build 76's
   reading of both.

7. The fault test, first time (step 3). The test stopped the daemon and asked for the Touch ID of its `start`.
   Nobody answered: `No answer to Touch ID within 2 minutes, so nothing changed.` The test stopped there, having
   run no case. On its way out it switched to accept-all (answered at 18:50:51) and installed the daemon again,
   and the `blackice start` after it printed `Keeping accept-all mode from blackice mode or the menu; the file
   says ask`. So the Mac, in ask mode until then, was in accept-all until step 4. From 18:47 to 18:50:51 it was in
   ask mode with no daemon; the filter logged no `ask` and no `drop timeout` in that time, so no connection waited
   for one. What decided here was a person who was not at the Mac.

8. The fault test, second time (step 4): 29 of 29 checks pass.

   - Daemon down: the connection to example.com waited in the pending list, the filter logged `control
     event_not_sent no_daemon` (3 times) and no event reached the event log; the flow was dropped at the deadline,
     30 s in.
   - Hook hung: the daemon received the event, killed the hook at the deadline (`hook_killed`, `deadline`, after
     30018 ms) and the connection was dropped 30.7 s after the event; the hook's `sleep` was gone.
   - Burst: 70 connections to example.org shared one event, which held 64; the filter dropped the connections
     over 64 per event (`flow drop ask_capacity`, 157); 50 of 50 distinct hosts raised an event; at most 4 hooks
     ran at once; 46 hooks waited for a slot and 42 were dropped while waiting; every event has a record of its
     hook. curl reached pypi.org through its rule during the burst (HTTP 200), `blackice status` answered, and
     the daemon refused no hook.
   - Restart: `launchctl kill 9` on the daemon (pid 21834); launchd started pid 22427, which registered within
     1 s and ran the hook for the two events the test raised after it.
   - Configuration change: both connections were in the pending list; the switch to accept-all, 8 s in, let the
     paused connections go (`flow allow accept_all;configuration_changed`, 74) and cancelled the two events.

   The test's hook prints nothing, and the daemon wrote `hooks_failing` twice (`reason` `no_line`, after 3 and
   after 10 in a row).

9. The owner's configuration again (step 5). `blackice start` printed:

   ```text
   Touch ID to start filtering in ask mode, 25 rules, 1 hook, 60 s to answer…
   ✓ blackice is on in ask mode, fx answers
   ```

   The filter logged `control configuration_installed mode ask, 25 allow rules, 1 hook, generation 10` at
   19:09:37.365, and `blackice mode ask` then printed `Already in ask mode, fx answers.` and asked for nothing.
   Until fx had answered, `status` carried the test hook's failures as the current ones: `hooks      failing
   since 19:08 (23 in a row, the last at 19:09): it printed no answer`. The daemon was sent the installed
   configuration at its next event (`control xpc daemon_configuration_sent 10` at 19:09:53.316), fx answered that
   event 4 s later, the event log has `hooks_recovered` at 19:09:57.395, and the row was gone. fx answered two
   events in the next minutes, one with a denial and one with an approval.

10. Homebrew's own upgrade from the published 1.2.1 to the published 1.3.0 (step 6). The times are the system
    log's.

    Homebrew no longer trusted the cask, as in P5-27: step 1's `brew uninstall` had taken it off its list. Before
    the first stage `brew info --cask valentintorassa/tap/blackice` answered `Refusing to load cask
    valentintorassa/tap/blackice from untrusted tap valentintorassa/tap`. `brew install --cask` with the cask's
    full name then printed `Trusted cask` for it and installed 1.2.1 (build 74). `blackice stop` had removed the
    extension, so 1.2.1's `start` waited for the owner to allow the network extension in System Settings and the
    content filter in macOS's dialog, then printed `✓ blackice is on in ask mode, fx answers` and exited with 0.

    ```text
    08:50:45.988  build 76's filter, from the install script: control stopped reason_1
    08:51:13.289  build 74's filter: control started mode ask, 25 allow rules, 1 hook, generation 1
    08:51:16.066  build 74's filter: control configuration_installed mode accept-all, 25 allow rules, 1 hook, generation 2
    08:53:13.291  build 74's filter: control flows_resumed 8
    08:55:08.857  build 74's filter: control stopped reason_1
    08:55:09.185  build 76's filter: control identities_restored 97
    08:55:09.186                     control approvals_restored 35
    08:55:09.190                     control flows_restored 518
    08:55:09.192                     control started mode accept-all, 25 allow rules, 1 hook, generation 3
    08:55:09.456                     control xpc daemon_registered 3
    ```

    `brew upgrade` printed `1.2.1 -> 1.3.0` and `Removing launchctl service com.valentorassa.blackice.daemon`; no
    stage printed a password prompt. After it the app was 1.3.0 (build 76), launchd no longer had the daemon and
    its LaunchAgent file was gone. The first commands after the upgrade:

    ```text
    $ blackice status
    blackice is on in accept-all mode (switched with blackice mode or the menu; blackice.toml has ask)
      rules      25
      daemon     not running, so no hook runs: blackice agent install
      filter     still build 74, and this app is build 76: blackice start finishes the upgrade
    $ blackice run --log -- /usr/bin/true
    blackice run: cannot reach blackice's filter. blackice was upgraded to build 76, but macOS still runs build 74's network extension. blackice start finishes the upgrade.
    ```

    `run` exited with 69. `start` printed `Keeping accept-all mode from blackice mode or the menu; the file says
    ask` and asked for Touch ID. Nobody answered, and at 08:53:22 it printed `No answer to Touch ID within 2 minutes,
    so nothing changed` and exited with 77. The Mac stayed as the upgrade had left it, in accept-all on build 74's
    filter with no daemon, until the second `start`. That one printed `✓ blackice is on in accept-all mode` and `✓
    The daemon runs your hooks, now and at each login`, and exited with 0: launchd had the daemon again, with its
    LaunchAgent file, and `systemextensionsctl list` had the filter 1.3.0/76 `[activated enabled]`. Build 76's
    filter started 335 ms after build 74's had stopped, and read back the 518 kept destinations and the 35
    approvals that build 74's had read at its own start. What decided the wait was a person who was not at the Mac.

    On that install, `blackice run --log -- curl https://www.ietf.org/` got HTTP 200 in 0.15 s and summed up `1
    connection to 1 host`: the log's one line is www.ietf.org on port 443 by `apple/com.apple.curl`. `blackice mode
    ask` printed `✓ Now in ask mode, fx answers` (`control configuration_installed mode ask, 25 allow rules, 1 hook,
    generation 4` at 08:55:26.061). The daemon was sent that configuration at its next event, half a second later
    (`control xpc daemon_configuration_sent 4` at 08:55:26.562), and fx answered two events of other apps'
    connections in the next minute, each with a deny, after its hook had run 4.3 s and 3.2 s. `status` said
    `answers    fx; when it fails: Claude Code, then Codex`. The app Homebrew installed passes `codesign --verify
    --deep --strict`, and `spctl` accepts it as `source=Notarized Developer ID`.

**Limits.** One Mac, macOS 27.0.1. Of what 1.3.0 adds, the steps show the link-local pass, the answerer's row, the
files' modes, the daemon's line, the run with no log and the report's two counts. They do not show:

- a denial's steps: `blackice pending` listed one denied app and host with 8 minutes left, on its first step, and
  no pair was seen on a later one; a denial's clock through a sleep was not seen;
- a `[[deny]]` rule, or `blackice deny --save`: the owner's file has none;
- a fallback answer, the `hook_fallback` record or the run of failures that skips the answering agent: fx never
  failed. The `stdout_line` of a failing hook was not seen either: the test hook prints nothing;
- the event log set aside, and the fault test reading across it: the log was half the limit;
- sleep: the Mac did not sleep during the run, and there is no `system_power` record and no `control sleep` line;
- the Apple services added since 1.2.1: cloudd passed twice as `apple_service`, to hosts the public log does not
  name, and nothing shows the storage hosts, the third relay or accountsd's entry in use;
- a script read from an interpreter's arguments, and `closed_mid_hello`.

The filter logs each flow's host and address as private: that the 22 flows went to link-local addresses is what
their reason says, and the addresses were not read. The lines quoted here, apart from the fault test's own copy of
the log stream, were read with `log show`, which may lack lines. Step 1 ran in ask mode; which answer or approval
let curl through was not read. The menu bar was not looked at. Homebrew's own upgrade (step 6) ran once, in
accept-all; an upgrade in ask mode was not tried. The evals were not run on this build: the instructions are those
of main, where the 16 cases with notes passed for fx 0.0.18, Claude Code 2.1.337 and Codex 0.174.0 earlier the same
day.
