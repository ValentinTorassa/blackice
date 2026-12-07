# P5-29: on the 1.3.0 candidate a `[[deny]]` rule drops with no question and refuses its approval, the next agent answers when the answering one fails, a large event log is set aside, and a denial keeps its time through a night asleep

**Claim.** On build 76, the 1.3.0 candidate of P5-28, with a copy of the owner's file loaded: the rule that
`blackice deny --save` wrote dropped curl's connections to its host as `deny_rule_line_219`, with no event, and the
filter refused an approval for the same app and host. With a stand-in that fails as the answering agent, fx, the
next one, answered each connection about 4 s after the event, and after three failures in a row the daemon went to
fx without running the stand-in. A daemon that started with an event log of 30.9 MB set it aside whole and began
a new one. An app and host denied again after its first denial had ended was denied for 1 hour. The Mac then slept
for 12 hours with 64 dark wakes: that denial lost 14 minutes, a denial that lasted 10 minutes was still there 37
minutes after the Mac went to sleep, and macOS named blackice in no delay to a sleep. Of 5 events raised in dark wakes
the agent answered 2 and the Mac was asleep again before an answer to the other 3. Phase 5.

**Platform.** MacBook Air (Mac16,12), macOS 27.0.1 (26A434), arm64, System Integrity Protection on, FileVault on.
Wi-Fi, with Tailscale connected. Through the night the Mac was on battery (30% to 25%) with its lid open.

**Build.** Build 76, Blackice.app 1.3.0 from b1b3255, as in P5-28: signed with the Developer ID Application of team
M294LK997M, notarized, installed since step 1 of P5-28.

**Configuration.** The owner's file: ask mode, fx answering (Claude Code and Codex also connected), 60 s to answer,
25 rules, 1 hook, no `[[deny]]` rule. For steps 1 to 3 a copy of it, which the owner's file was not changed for,
with `answers = "opencode"`, a hook that stands for that agent and fails by itself, and at its end the rule that
step 1 wrote:

```toml
[[hook]]
on = "connection"
program = "/usr/bin/awk"
app = "com.apple.awk"
args = ["BEGIN { print \"live-76: the answering agent fails\"; exit 1 }"]
instructions = "opencode"

# Added by blackice deny --save for com.apple.curl.
[[deny]]
app = "com.apple.curl"
hosts = ["example.org"]
```

**Run.** 6 and 7 December 2026 (UTC−3). A Claude Code session on the Mac wrote the scripts and, at the owner's
request, ran them; the owner answered the four Touch IDs of steps 1 and 4 and woke the Mac in step 5.

1. 19:39:54: `blackice deny --app com.apple.curl --host example.org --save --config <copy>`; `blackice start
   --config <copy>`; `curl https://example.org/`; `blackice approve --app com.apple.curl --host example.org --for
   10m`; curl again.
2. 19:40:21: curl, one run after the other, to example.com, example.net, www.example.com and www.example.net, which
   no rule names.
3. 19:40:37: `blackice agent uninstall`; the owner's event log (10,291,826 bytes) moved out of the folder and, in its
   place, one file made of three copies of it; `blackice agent install`; curl to www.example.org; `agent uninstall`,
   the owner's log put back with the records written meanwhile added to it, `agent install`.
4. 19:41:48: `blackice start`, which loaded the owner's file again.
5. 20:20:37: curl to example.com, which fx denied; `blackice pending` at 20:20:46; `pmset sleepnow` at 20:20:56.
   Nobody touched the Mac. `blackice pending` at 20:58:26, at the end of a dark wake in which the session ran again.
   The owner woke the Mac at 08:26:23. `blackice pending` at 08:31:36, then the filter's lines, the event log and
   `pmset -g log` since 20:20:40, and `blackice report --last 12h`.

**Results.**

1. The `[[deny]]` rule (step 1). `deny --save` printed:

   ```text
   ✓ Denied com.apple.curl → example.org for 10m; nothing was waiting
   ✓ Saved a deny rule for com.apple.curl → example.org in <copy>; it counts from the next blackice start, which also loads the file's own mode and answerer
   ```

   `blackice validate` read the copy as `ask mode, 25 rules, 1 deny rule, 1 hook, 60 s to answer`. The filter logged
   `control configuration_installed mode ask, 25 allow rules, 1 deny rule, 1 hook, generation 11` at 19:40:09.239 and
   `status` had the row `rules      25, and 1 deny rule`. curl failed after 166 ms (`Failed to connect to example.org
   port 443`). Of curl's flows since the start the filter logged `flow drop deny_rule_line_219` 4 times and `flow
   allow system_resolver` once, and the event log got no `event_received` in that time: the rule decided, and no hook
   ran. The approval, after its Touch ID, ended with status 77:

   ```text
   blackice approve: line 219 of blackice.toml denies com.apple.curl → example.org: take that [[deny]] rule out and run blackice start
   ```

   and curl failed again, after 35 ms.

2. The next agent answers (step 2). `status` said `answers    opencode; when it fails: fx, then Claude Code, then
   Codex`. The first three curls failed to connect after 3.8, 3.9 and 4.1 s, each denied by fx; the fourth got HTTP
   200 after 4.4 s, approved by fx. The event log's records of the first event, line 211 being the stand-in and
   line 141 fx (times in UTC):

   ```text
   22:40:21.476 event_received   host example.com
   22:40:21.495 hook_started     hook_line 211
   22:40:21.496 hook_exited      hook_line 211, status 1
   22:40:21.496 hook_no_answer   hook_line 211, reason exit_status, status 1, stdout_line "live-76: the answering agent fails"
   22:40:21.496 hook_fallback    hook_line 211, to_hook_line 141, reason exit_status
   22:40:21.505 hook_started     hook_line 141
   22:40:25.189 hook_exited      hook_line 141, status 0
   22:40:25.189 hook_answer      hook_line 141, answer deny, fallback true
   22:40:25.191 verdict          denied
   ```

   The second and third events have the same records. With the third failure the daemon wrote `hooks_failing`
   (`reason` `exit_status`, the same `stdout_line`, `count` 3, `fallback_answered` 2), and the fourth event went to fx
   without a run of the stand-in:

   ```text
   22:40:33.344 event_received   host www.example.net
   22:40:33.344 hook_fallback    hook_line 211, to_hook_line 141, reason failing
   22:40:33.357 hook_started     hook_line 141
   22:40:37.579 hook_answer      hook_line 141, answer approve, fallback true
   22:40:37.581 verdict          approved
   ```

   `status` then had `hooks      failing since 19:40 (3 in a row, the last at 19:40): live-76: the answering agent
   fails; fx answered 4 in its place`. What decided each connection was fx.

3. The event log set aside (step 3). The file in the log's place was 30,875,478 bytes, past the 20 MiB
   (20,971,520 bytes) at which a starting daemon sets the log aside. The daemon that `agent install` started wrote:

   ```text
   2026-12-06T22:40:38.145Z [30777] blackice daemon: the event log was set aside as events.1.jsonl, and a new one starts
   2026-12-06T22:40:38.145Z [30777] blackice daemon: event log ~/Library/Logs/blackice/events.jsonl
   ```

   After curl's event the folder held `events.1.jsonl`, `-rw-------`, 30,875,478 bytes, with the SHA-256 of the three
   copies, and `events.jsonl`, `-rw-------`, 1,344 bytes: one `configuration_loaded` record and the nine of that
   event, which fx denied after the stand-in had failed again (a daemon that starts does not know of the failures
   before it). The owner's log went back as 10,293,170 bytes, and every line of it still parsed.

4. The owner's file again (step 4). The filter logged `control configuration_installed mode ask, 25 allow rules, 1
   hook, generation 12` at 19:41:48.458, and `status` said `answers    fx; when it fails: Claude Code, then Codex` and
   `rules      25`. Until fx's next answer, 19 s later, it kept the stand-in's failures as the current ones: `hooks
   failing since 19:40 (5 in a row, the last at 19:41): live-76: the answering agent fails; another agent answered
   6 in its place`. The event log has `hooks_recovered` at 19:42:07.

5. A denial's second step. fx denied one app and host of another app at 19:09:53. The pair was asked about again at
   19:23:06, 13 minutes later, and denied. The configurations of steps 1 and 4 started it over, as a new
   configuration does: it was asked about, and denied, at 19:41:18 and at 19:42:04. It was asked about again at
   20:03:51, 22 minutes later, fx denied it, and `blackice pending` at 20:20:46 listed it with 43 minutes left: the
   1-hour step. In the 12 hours to 08:27 the filter dropped 31 flows as `denied;remembered`.

6. Denials through the sleep (step 5). `blackice pending` listed curl's denial of 20:20:41, on its first step, and
   the pair of result 5:

   | Read at | Since the first reading | curl → example.com | The other pair |
   |---|---|---|---|
   | 20:20:46 | | 9 min left | 43 min left |
   | 20:58:26 | 37 min 40 s | 8 min left | 42 min left |
   | 08:31:36 | 12 h 10 min 50 s | gone | 29 min left |

   Between the first two readings the Mac was up for 16 s and then in three dark wakes. Between the first and the
   last, by the filter's own lines, it was awake for 10 min 43 s: 16 s before the sleep, 5 min 14 s in 64 dark wakes
   and 5 min 13 s after the wake. The second pair lost 14 minutes in that time. Up to 1.2.1 a denial lasted 10
   minutes of the clock, asleep or not: curl's would have ended at 20:30:41, ten minutes into the sleep.

7. What was told of the sleep. macOS logged `Entering Sleep state due to 'Software Sleep'` at 20:21:01, then 64
   dark wakes, each followed by a sleep, and `Wake from Deep Idle` at 08:26:23. The filter wrote 65 `control sleep`
   and 65 `control wake` lines, the first two:

   ```text
   20:21:01.892 control sleep pending=0 flows=0 held=0
   20:30:56.486 control wake pending=0 flows=0 held=0
   ```

   The dark wakes lasted 21 s at most between those lines. The daemon wrote three `system_power` records, each with
   no hook running or waiting: `will_sleep` at 20:20:56.944 (capabilities 15), and `will_power_on` (capabilities 9)
   and `has_powered_on` (capabilities 15) at 08:26:23. The event log has no record for a dark wake or for the
   sleep after one. `pmset -g log` named blackice in none of its lines of that time; the delays to a sleep it listed
   were Bluetooth's (65, up to 1.5 s) and mDNSResponder's (32, up to 2.8 s). The daemon wrote no line in its output
   files during the night.

8. Events raised in dark wakes. Five events, of two other apps' connections, came while the Mac was up without its
   display, each with a `hook_outside_full_wake` record (capabilities 9). fx answered two, with an approval, 7.4 s
   and 4.7 s after it started. For the other three the Mac went back to sleep first:

   | Hook started | Ran awake | Asleep | Ended |
   |---|---|---|---|
   | 22:39:29.403 | 4.6 s | 98 s | 22:41:12.232 |
   | 07:12:50.268 | 2.9 s | 998 s | 07:29:30.799 |
   | 07:29:32.869 | 3.1 s | 546 s | 07:38:41.449 |

   Each ended as `hook_killed` with reason `deadline` and its `slept_ms`, at the next wake, and its event as
   `timed_out`. The filter wrote `control sleep pending=1 flows=2 held=2` at 22:39:30 for the first, dropped 8 flows
   as `timeout;asleep` in the night, and `blackice report --last 12h` counted them as `8  the Mac slept through the
   wait`. This is what 1.3.0 measures and does not change. What decided here was the sleep.

9. Link-local, over the night. In the 12 hours to 08:27 the filter logged `flow allow apple_service;link_local` 45
   times for identityservicesd and twice for rapportd, and no `ask` and no drop for either or for universalcontrol.

**Limits.** One Mac, one night, on battery with the lid open; a lid that closes was not tried. Not shown:

- the 6-hour and the 24-hour step, a person's denial climbing the steps, and a pair started over by an approval;
- a `[[deny]]` rule in block-all, one that names a cdhash or a script, and one in the owner's own file: the rule was
  in a copy, loaded for under two minutes;
- an agent that fails by timing out or by printing a wrong line, and Claude Code or Codex as the one that answers
  in its place: the stand-in is Apple's awk, which exits at once, and fx was next;
- the fault test reading across a log that was set aside, and a second log set aside over the first;
- `can_sleep` and `will_not_sleep`: the sleep was asked for, and no idle sleep of a Mac in use was seen;
- the menu bar, and the Apple services added since 1.2.1 in use.

The second pair of result 6 lost 14 minutes while the filter's lines put the Mac awake for 10 min 43 s. The rest may
be the seconds each of the 65 sleeps took after the filter's line; this run does not measure it. `blackice pending`
prints whole minutes. The reading at 20:58:26 was made as the Mac went back to sleep. The filter logs each flow's
host as private: that the four drops of result 1 were to example.org is what curl's signing ID, the rule's line and
the times say. The lines quoted were read with `log show`, up to 12 hours after they were written, and it may lack
lines. The three events of result 8 that timed out were one app's, to one host.
