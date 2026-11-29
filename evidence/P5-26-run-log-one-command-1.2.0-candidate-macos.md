# P5-26: the 1.2.0 candidate logs one command's connections, and those of the programs it starts

**Claim.** On build 71, the 1.2.0 candidate, `blackice run --log -- COMMAND` ran the command in the terminal and
wrote every connection it opened, and those of the programs it started, with the host, one JSON line each, to a
file only the owner can read. The log held curl and git's helper under `sh`, a curl whose parent shell had exited
before it connected, and the `ssh` that Claude Code started; a curl started outside the run at the same moment was
not in it. Claude Code answering one prompt made 60 connections to 4 hosts. `run` exited with the command's status
(0, 7, 127, 130 after Control-C, 143 after a SIGTERM), the command had the terminal and its standard input,
`blackice status` listed the runs while they were on, a ninth run was refused and its command did not run, and
after the upgrade, until `blackice start`, `run` said that `start` finishes the upgrade and ran nothing.
Two candidates before it each showed a fault the next one fixed: build 68 refused a command that runs as another
user (`sudo`, `traceroute`) and asked whether blackice was on, and build 69, in ask mode, summed up four
connections that still waited for an answer as "4 connections to 1 host". On build 69 in ask mode a run changed no
verdict: a host a rule allows went through, hosts no rule covers waited, and one was dropped at its deadline.
After the release, the same day and on the same build, the owner looked at the menu bar: the Logging section
listed the run, choosing it showed the log in Finder, and the section was gone once the run had ended. In ask mode
the summary then said `4 connections to 1 host, 4 still waiting for an answer`. The fault test passed 28 of its 29
checks: the last one needs the person's Touch ID within the test's 30 s, and it came 44 s in. Homebrew's own
upgrade from the published 1.1.1 to the published 1.2.0 then ran: 1.1.1's menu bar app quit without opening the
new build, the first command after it was not killed, `run` said that `start` finishes the upgrade, and `start`
did, with no restart. Phase 5.

**Platform.** MacBook Air (Mac16,12), macOS 27.0.1 (26A434), arm64, System Integrity Protection on, FileVault on.
Wi-Fi.

**Builds.** Each is Blackice.app 1.2.0, signed with the Developer ID Application of team M294LK997M and
notarized, built from a commit of the `run-log` branch with the version set in the two Info.plist files:

| Build | From | What it adds to the one before | `Blackice-1.2.0.zip` SHA-256 |
|---|---|---|---|
| 67 | db9dbfa | `blackice run --log` | `4bf39dbb155b2f68778549966ff31e430c71e9a176f828cac336830a3fa8ae27` |
| 68 | b962acb | The runs in `status` and the menu bar, the Next lines of the first start, what `run` says before an upgrade's `start` | `24601f4f267c76e369da79b44528ee683b8d076440af9f570f2f3374cdc39f1e` |
| 69 | 38e941d | A root that runs as another user is taken; what a refusal says | `d714abba9a9b87e44a5ffd3703e85c6e572e16e7b8650f57ec4895b45f241a52` |
| 70 | 93ae2a8 | The summary counts the connections that still wait, and shows no port for a socket with none | `bce14f4f7d3aa32f9bde00065d8ef7322a8231fbd10684d4c80d9e444c28e2b6` |
| 71 | c2b8410 | "no connections" for a command that opened none | `3a3d3354a14fedd4a9289dfa23c2cd78b770d06b4a459dfa4cc8d061246c745e` |

Build 71 is the candidate, from 64a0d75; `spctl` accepted it as `source=Notarized Developer ID` and its ticket is
stapled. Builds 69 to 71 differ only in `macos/Sources/BlackiceCLI/Run.swift`, the summary `run` prints: the
extension and the daemon of build 71 are those of build 69. Build 70 was installed and never started: build 71
replaced it first. 1.2.0 as published is build 71: the release's zip, downloaded, has that SHA-256.

Build 71's tree differs from the one CI passed on (c2b8410, run 46259265274) only in the version of the two
Info.plist files. On this Mac, c2b8410 passed `swift build -Xswiftc -warnings-as-errors` and `macos/test.sh` (694
tests in 84 suites).

**Configuration.** The owner's file: 25 rules, 1 hook, 60 s to answer, ask mode in the file. The filter ran in
accept-all, switched with `blackice mode`, except in step 4, for the traceroute of step 5 and in step 11, in ask
mode with Claude Code set to answer. That agent's sign-in had expired, so its hook failed each time and no answer
came for any event. For the fault test the script's own: ask mode, 1 rule, the `/bin/sh` test hook, 30 s to answer.

**Run.** 29 November 2026 (UTC−3). The owner ran each `blackice start` and each `blackice mode` in his own
terminal and answered every Touch ID. A Claude Code session on the Mac built and signed the builds, installed
each with the install script (`BLACKICE_ZIP` and `--force`), ran the commands below from scripts that keep their
output, and read the logs. The terminal cases ran `blackice` on a new pty, as a shell runs a foreground command.

1. 00:19:31, on build 67, in accept-all: `run --log` around curl, around `sh` starting curl and git, around a
   subshell whose parent exits first, with a curl outside the run at the same time, and around
   `claude -p 'Reply with the single word: ok'`.
2. 08:10:36, with build 68 installed over 67 and no `start` yet: `status`, and `run --log -- /usr/bin/true`.
   08:15:22, after `start`: the cases of step 1, `status` during a run and during two. 08:19:46: the terminal
   cases, with `run --log -- sudo -n true` last.
3. 08:25:46, with build 69 installed and no `start` yet: as at 08:10:36.
4. 08:31:21, on build 69, in ask mode: `run --log` around curl to a host one of the file's rules allows curl to
   reach; around `curl -m 25` to www.ietf.org, with `status` 4 s in; and, at 08:32:33, around `curl -m 75` to
   www.rfc-editor.org. curl had no rule and no approval for those two hosts.
5. 08:34:25, on build 69, in ask mode: `run --log -- traceroute -n -m 2 -q 1 -w 1 1.1.1.1`. 08:43:58, back in
   accept-all: `run --log -- sudo -n true`, then eight runs of `sleep 6` at once and a ninth.
6. 08:52:50, with build 71 installed and no `start` yet: as at 08:10:36. 09:05:06: `blackice start`.
7. 09:05:20 to 09:06:09, on build 71, in accept-all: eleven cases. `status` during a run and after it; two runs
   at once; `sh` starting curl and git; the subshell; the curl outside the run; exit statuses, a program that is
   not there, `true`, and two `nc` talking over 127.0.0.1; traceroute and sudo; the ninth run; standard input
   from a pipe; a run inside a run; Claude Code.
8. 09:06:18 to 09:06:44, on build 71: the six terminal cases. Typed input; Control-C; Control-C twice at a
   command that traps the first; SIGTERM to `blackice`; a command that leaves the terminal raw; sudo.
9. 09:09:59, on build 71: the pty's settings, read before and after
   `blackice run --log -- sh -c 'stty -echo raw; exit 0'`, and before and after the same `sh` with no blackice.

Steps 10 to 13 came after the release (09:37). The owner ran them in his own terminal from scripts that kept
what they printed and his answers, steps 10 to 12 on the installed build 71.

10. 10:12:37: `blackice run --log -- sleep 600`, left on while the owner opened blackice's menu in the menu bar
    and answered the script's questions; the script then ended the run with a SIGTERM and asked once more.
11. 10:13:18: `blackice mode ask`; `blackice run --log -- curl -m 12` to www.ietf.org, which no rule covers;
    `blackice mode accept-all`.
12. 10:13:45: `macos/scripts/fault-test.sh` from 10cc742, with Tailscale's DNS off and 1.1.1.1 as the Wi-Fi
    service's DNS server for the run, under `script`; then `blackice start`, which loaded the owner's file again.
13. 10:53:03, with the 1.2.0 cask in the tap, in two stages. The first: `blackice stop` and the app to the Trash;
    `brew install --cask` of 1.1.1, with Homebrew's copy of the tap at the commit of the 1.1.1 cask (60a8636);
    the tap back at its main; `blackice start`; `blackice mode accept-all`. The second:
    `brew upgrade --cask valentintorassa/tap/blackice`; `blackice status`; `blackice run --log -- /usr/bin/true`;
    `blackice start`; `blackice status`; `blackice run --log -- curl https://www.ietf.org/`. The second stage was
    started at 10:53:27, while the first one's `start` still waited for the extension to be allowed.

**Results.**

1. An upgrade that `start` has not finished (step 6; the same lines, with their build numbers, in steps 2 and 3).
   macOS still ran build 69's extension, and each build has its own Mach service:

   ```text
   $ blackice status
   blackice is on in accept-all mode (switched with blackice mode or the menu; blackice.toml has ask)
     rules      25
     filter     still build 69, and this app is build 71: blackice start finishes the upgrade
   $ blackice run --log -- /usr/bin/true
   blackice run: cannot reach blackice's filter. blackice was upgraded to build 71, but macOS still runs build 69's network extension. blackice start finishes the upgrade.
   ```

   `run` exited with 69 and `true` did not run. `start` kept accept-all mode, and `systemextensionsctl list` then
   had the filter 1.2.0/71 `[activated enabled]`.

2. A tree (step 7). `sh -c 'curl … https://www.ietf.org/ && git ls-remote https://github.com/… HEAD'`:

   ```text
   blackice: logging what sh, and every program it starts, connects to, in ~/Library/Logs/blackice/runs/20261129-090532-sh.jsonl. In accept-all mode, as always, every connection goes through and is logged.
   blackice: sh exited with status 0: 2 connections to 2 hosts
     github.com       1  git-remote-http
     www.ietf.org     1  com.apple.curl
     Log: ~/Library/Logs/blackice/runs/20261129-090532-sh.jsonl
   ```

   The log's two lines, the second for the helper git started, not for a child of the root:

   ```text
   {"app":"apple/com.apple.curl","flow":"D89B5B5D-793C-4940-E687-038C5A9C3600","host":"www.ietf.org","ip":"104.16.44.99","loopback":false,"mode":"accept-all","names":["www.ietf.org"],"pid":27370,"port":443,"process":"/usr/bin/curl","proto":"tcp","reason":"accept_all","seq":1,"time":1795953932.903144,"ts":"2026-11-29T12:05:32.903Z","verdict":"allow"}
   {"app":"cdhash/05eada650a222dbd2f4679b108e4bc935f1fc2ef","flow":"D89B5B5D-793C-4940-4914-E8AC6F9C3600","host":"github.com","ip":"4.228.31.150","loopback":false,"mode":"accept-all","names":["github.com"],"pid":27373,"port":443,"process":"/opt/homebrew/Cellar/git/2.56.1/libexec/git-core/git-remote-http","proto":"tcp","reason":"accept_all","seq":2,"time":1795953933.149128,"ts":"2026-11-29T12:05:33.149Z","verdict":"allow"}
   ```

   Both connections were made by address, and both lines carry the name: in accept-all the filter read the
   resolver's answers while the run was on. The folder is `drwx------` and each log `-rw-------`.

3. A program whose parent exits first stays in the run (step 7). In `sh -c '(sleep 1.5; curl …) & sleep 1.2'`
   the root exits 0.3 s before curl starts. The log has curl's connection to www.ietf.org (pid 27402). The
   filter scans the run's processes once a second while a run is on, which is how it knows a subshell that has
   opened nothing; the CLI keeps reading for 1.5 s after the command ends, and curl's connection came within it.

4. What is outside a run is not in it (step 7). A curl to www.wikipedia.org, started by the same script
   outside the run about half a second before the run's own curl, left no line in the run's log, which had the
   one line of its own curl. With a run
   inside a run, `sh -c 'curl … www.ietf.org; blackice run --log -- curl … www.wikipedia.org'`, the inner log
   had www.wikipedia.org alone and the outer one www.ietf.org alone.

5. Claude Code (step 7), `blackice run --log -- claude -p 'Reply with the single word: ok'`:

   ```text
   ok
   blackice: claude exited with status 0: 60 connections to 4 hosts
     mcp-proxy.anthropic.com               32  com.anthropic.claude-code
     api.anthropic.com                     24  com.anthropic.claude-code
     github.com:22                          2  com.apple.ssh
     http-intake.logs.us5.datadoghq.com     2  com.anthropic.claude-code
     Log: ~/Library/Logs/blackice/runs/20261129-090603-claude.jsonl
   ```

   The log has 60 lines for 60 connections of 3 processes: claude itself (`Q6L2SF6YDW/com.anthropic.claude-code`)
   and two `/usr/bin/ssh` started under it, to github.com on port 22. On build 67 the same command made 68
   connections and on build 68, 70, to the same four hosts each time, ssh's two among them.

6. `status` while runs are on (step 7), and none once they ended:

   ```text
     logging    sh (pid 27321) since 09:05, no connections: tail -f ~/Library/Logs/blackice/runs/20261129-090527-sh.jsonl
     logging    sh (pid 27331) since 09:05, 1 connection: tail -f ~/Library/Logs/blackice/runs/20261129-090527-sh-2.jsonl
   ```

7. The command's status is `run`'s (steps 7 and 8): 7 for `sh -c 'exit 7'`; 127 for a program that is not there
   (`blackice run: cannot run blackice-no-such-program: No such file or directory`); 130 after Control-C at the
   terminal, which went to the command (`sh was ended by signal 2: 1 connection to 1 host`); 143 after a SIGTERM
   to `blackice`, which passed it on (`sleep was ended by signal 15`). A command that traps Control-C printed
   `caught-int`, went on, and ended at the second. A command that opened nothing:

   ```text
   blackice: true exited with status 0: no connections
     Log: ~/Library/Logs/blackice/runs/20261129-090542-true.jsonl
   ```

   and two `nc` over 127.0.0.1: `no connections to other hosts`, then `1 connection to this Mac (loopback)`.
   Builds 67 to 70 said `no connections to no hosts`.

8. The command has the terminal and its input (steps 7 to 9). On a pty, `tty` printed `/dev/ttys004`, and a
   name typed 2 s in reached `read` (`got:valen`). Two lines piped to `blackice run --log -- sh -c 'wc -l; …'`
   were counted by `wc` (`2`). After a command that set the terminal raw and without echo, `run` left it as it
   had found it: echo, line input, output processing and signals were on before and on after, and the summary's
   lines ended in a carriage return and a line feed. The same `sh` with no blackice left all four off.

9. A command that runs as another user. On build 68 (step 2):

   ```text
   $ blackice run --log -- sudo -n true
   blackice run: the filter did not start the run (process 5569 runs as another user), so sudo did not run. Is blackice on? blackice status
   ```

   with status 69, and the same line for traceroute (process 5958), which is setuid root as sudo is. By the
   code, that build would have taken `sh -c 'sudo …'`, since a run follows parents whatever the user; that was
   not tried. On build 71 (step 7), the hop past the router left out:

   ```text
   $ blackice run --log -- traceroute -n -m 2 -q 1 -w 1 1.1.1.1
   traceroute to 1.1.1.1 (1.1.1.1), 2 hops max, 40 byte packets
    1  192.168.1.1  25.868 ms
    …
   blackice: traceroute exited with status 0: 1 connection to 1 host
     1.1.1.1     1  com.apple.traceroute
   ```

   and `sudo -n true` ran inside its run, asked for a password it did not have, and exited 1. Build 69 printed
   traceroute's raw socket as `1.1.1.1:0`.

10. A ninth run (step 7). With eight on, `status` had eight `logging` rows, and:

    ```text
    blackice run: the filter refused the run (8 runs are on already; one must end first), so sh did not run.
    ```

    with status 69. The ninth command was `touch` on a marker file, and no file was there. The filter logged
    `control run start too_many_runs runs 8`.

11. Ask mode changes nothing for a run, and a run changes no verdict (step 4, build 69). To the host a rule
    allows, HTTP 200 and one line, `allow`, `rule_line_85;server_name`. To www.ietf.org, four connections
    waited (`ask`, `no_rule`); 4 s in, `status` had `waiting 2 apps and hosts` and the run's `logging` row with
    `no connections`; curl gave up after 25 s (status 28). To www.rfc-editor.org with 75 s, the log's five lines:

    ```text
    11:32:34.227Z ask   no_rule       104.18.21.81
    11:32:34.422Z ask   no_rule       2606:4700::6812:1551
    11:32:35.435Z ask   no_rule       2606:4700::6812:1451
    11:33:12.544Z ask   no_rule       104.18.20.81
    11:33:21.189Z drop  hold_expired  104.18.20.81
    ```

    curl gave up after 47 s (status 7), and the summary said `4 connections to 1 host, 1 dropped`. The summary
    of the www.ietf.org run said `4 connections to 1 host` though none had gone through: 70f4826 makes it
    `4 connections to 1 host, 4 still waiting for an answer`.

12. traceroute in ask mode (step 5, build 69) printed ` 1  *` and hung. Its socket is neither TCP nor UDP, and
    in ask mode the filter drops such a socket (`unsupported_socket`), with or without a run. After nine minutes
    the session ended it with a SIGTERM: `traceroute was ended by signal 15: 1 connection to 1 host, 1 dropped`,
    status 143.

13. The menu bar's Logging section (step 10). With the run on, `status` had
    `logging    sleep (pid 45368) since 10:12, no connections`. The owner answered yes to each question: the menu
    had a Logging section with a row for sleep, which he read as sleep with no connections; choosing the row
    opened Finder with the log file selected; and with the run ended (`sleep was ended by signal 15: no
    connections`) the Logging section was gone.

14. The connections that still wait are said to wait (step 11), on the build that has 70f4826:

    ```text
    curl: (28) Connection timed out after 12006 milliseconds
    blackice: curl exited with status 28: 4 connections to 1 host, 4 still waiting for an answer
      www.ietf.org     4  com.apple.curl  (4 waiting)
    ```

    The log's four lines are `ask`, `no_rule`, as in result 11, where build 69 said `4 connections to 1 host`.

15. The fault test (step 12): 28 of 29 checks pass, and the one that fails is the test's own timing.

    - Daemon down: the connection to example.com waited in the pending list, the filter logged `control
      event_not_sent no_daemon` (20 times) and no event reached the event log; the flow was dropped at the
      deadline, 30 s in.
    - Hook hung: the daemon received the event, killed the hook at the deadline (`hook_killed`, `deadline`, after
      29847 ms) and the connection was dropped 30.9 s after the event; the hook's `sleep` was gone.
    - Burst: 70 connections to example.org shared one event, which held 64; the filter dropped the connections
      over 64 per event (`flow drop ask_capacity`, 192); 50 of 50 distinct hosts raised an event; at most 4 hooks
      ran at once, the limit; 46 hooks waited for a slot and 42 were dropped while waiting; every event has a
      record of its hook. curl reached pypi.org through its rule during the burst (HTTP 200), `blackice status`
      answered, and the daemon refused no hook.
    - Restart: `launchctl kill 9` on the daemon (pid 45931); launchd started pid 46895, which registered within
      1 s and ran the hook for the two events the test raised after it.
    - Configuration change: both connections were in the pending list, and the switch to accept-all let the
      connections paused then go (`flow allow accept_all;configuration_changed`, 40). The check that fails is
      `their events were cancelled (0 of 2: www.example.com:timed_out www.example.net:timed_out)`. The two events
      were received at 10:15:37.2 with a deadline 30 s later and were dropped at it, at 10:16:08.036
      (`timed_out`); the owner's Touch ID for the switch came after that, and the filter installed the change at
      10:16:21.520, 44 s in. So the two connections met their deadline, as with no answer they should, and the
      run does not show a change that cancels events still open. On 16 November the same check passed on the
      1.1.1 candidate with the change 8 s in (P5-25).

16. Homebrew's own upgrade from the published 1.1.1 to the published 1.2.0 (step 13). The times are the system
    log's and the files'.

    ```text
    10:53:10      the app of build 71 to the Trash; its menu bar app quit at 10:53:18
    10:53:44.942  build 66's filter: control started mode ask, 25 allow rules, 1 hook
    10:53:45.092  1.1.1's start opens its menu bar app (pid 53820)
    10:53:47.826  build 66's filter: control configuration_installed mode accept-all (the first stage's last step)
    10:53:55      Homebrew has 1.2.0 in /Applications (1.1.1 -> 1.2.0), in quarantine, and has removed the daemon
    10:53:56.277  1.1.1's menu bar app quits; the log has no launch request from its pid
    10:53:56.952  Gatekeeper evaluates the new app for the first command, blackice status
    10:54:03.688  after start: build 71's filter, control xpc daemon_registered
    ```

    So 1.1.1's menu bar app, 1 s after the new build was on disk, quit and did not open it, as 1.1.1 changed
    it to do for a build in quarantine; P5-25 could not show that, since the check acts in the build an upgrade
    replaces. The first command after the upgrade was not killed, where 1.1.0's menu bar app had got one
    killed (P5-24, result 11):

    ```text
    $ blackice status
    blackice is on in accept-all mode (switched with blackice mode or the menu; blackice.toml has ask)
      rules      25
      daemon     not running, so no hook runs: blackice agent install
      filter     still build 66, and this app is build 71: blackice start finishes the upgrade
    $ blackice run --log -- /usr/bin/true
    blackice run: cannot reach blackice's filter. blackice was upgraded to build 71, but macOS still runs build 66's network extension. blackice start finishes the upgrade.
    ```

    `run` exited with 69. `start` printed `Keeping accept-all mode from blackice mode or the menu; the file says
    ask`, `✓ blackice is on in accept-all mode` and `✓ The daemon runs your hooks, now and at each login`, and
    exited with 0: launchd had the daemon again, with its LaunchAgent file, and `systemextensionsctl list` had
    the filter 1.2.0/71 `[activated enabled]`. On that install,
    `blackice run --log -- curl https://www.ietf.org/` got HTTP 200 in 0.27 s and summed up `1 connection to 1
    host`. Homebrew's caveats after the upgrade had the line for `blackice run --log -- claude`. A third
    start of the second stage, at 10:54:31, stopped at its own check, the app no longer being 1.1.1, and
    changed nothing.

**Limits.**

- The menu's row was read by the owner and not recorded: the script's question for its text was left empty,
  and he said what it read afterwards.
- The fault test's last check, a configuration change that cancels events still open, did not pass on 1.2.0:
  the Touch ID came after the events' deadline. The test was not run a second time.
- No hook answered in ask mode, so no run's log has a connection that waited and then went through.
- The Next lines of the first start, which offer `blackice run --log -- claude`, were printed by no first start
  here: every start in these runs was an upgrade's.
- In step 13 the published 1.1.1 had been on for 10 s, in ask mode for the first 2.9 s, when Homebrew
  replaced it, and no connection is known to have been decided by it. The second stage took its snapshot of the state
  before the upgrade at 10:53:27, when 1.1.1's extension still waited to be allowed.
- That 1.1.1's menu bar app quit because it found the new build in quarantine is read from the times and from
  the missing launch request, not from a line of its own: it logs none.
- One Mac, one network, one day. The longest run whose connections went through was Claude Code's, 4.5 s.
  Nothing here shows a run of hours, the 20,000 records a run keeps unread, or work a command hands to launchd
  or an XPC service, which the docs say is not in a run.
- The runs were made by the session that wrote the code, on the owner's Mac. Nobody else has used the command.
