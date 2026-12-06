# Changelog

## 1.3.0 (6 December 2026)

Added:
- `[[deny]]` rules in `blackice.toml`: a refusal that lasts (decided on 6 December 2026). A rule takes the keys of
  `[[allow]]` (`app` and `team`, or `cdhash`, and `hosts` with names, `*.` patterns, addresses, ranges or `*`), read
  with the same checks. In ask and block-all the connections it names are dropped at once (`deny_rule_line_N`), with
  no event, no hook and no lookup, whatever an `[[allow]]` pattern, the Apple services list or an approval says.
  Accept-all still allows everything, and `blackice report` lists what each rule would drop. A `cdhash` deny counts
  for an interpreter, where an allow never does. `blackice approve`, from the command or the menu, for an app and host
  a rule denies is refused with the rule's line. From 1 to 6 December 2026, 178 of the 1,730 questions the agent got
  on one Mac were for pairs it had denied three times or more and never approved, and 107 more were one AI coding
  tool's telemetry host, denied each time but one: nothing let the owner write a denial down. Two files are refused,
  by `validate`, `start` and the daemon: a `[[deny]]` and an `[[allow]]` that share an entry for the same code, and a
  `[[deny]]` with host names for code an `[[allow]]` gives `hosts = ["*"]`, which lets a connection through before its
  host is known. Not covered: a TLS connection with no name from the app or from DNS to an address an `[[allow]]`
  address entry holds, whose server name is never read, and what passes before any rule (inbound, the system
  resolver's DNS, loopback). 1.2.1 and earlier refuse a file with a `[[deny]]` table.
- `blackice deny --save`: after the denial, adds a `[[deny]]` rule for that app and host to `blackice.toml` (or
  `--config PATH`), the way `approve --save` adds its `[[allow]]`. It counts from the next `blackice start`. Not with
  `--script`: a rule names code and hosts.
- `blackice status`, `validate` and `start` count the deny rules apart ("2 rules, 1 deny rule"), `blackice report`
  says their drops in words ("a deny rule (line 12 of blackice.toml)"), and the file `blackice init` writes has a
  commented `[[deny]]` example.
- A measurement of sleep and wake, which changes no verdict, no deadline and no hook (decided on 6 December 2026:
  measure first). The filter writes a `control sleep` and a `control wake` line with what waits then (`pending=3
  flows=5 held=2`) and lets the sleep go on at once. The daemon registers for system power and writes a `system_power`
  record in the event log for each message (`can_sleep`, `will_sleep`, `will_not_sleep`, `will_power_on`,
  `has_powered_on`), with the hooks that run and wait and the power root domain's capabilities, allowing each sleep at
  once, and a `hook_outside_full_wake` record when a hook starts while the Mac is up without its display. From 1 to 6
  December 2026 on one Mac, 590 of the 609 events that timed out ended with the Mac asleep, 612 of 1,717 agent runs
  slept through their wait and were killed at wake, and pmset counted 87 to 140 dark wakes a day; up to 1.2.1 neither
  the filter nor the daemon was told of a sleep. These lines and records are there to choose what to do about it, and
  may go in a later release. A daemon that is frozen now delays a sleep by up to 30 s.
- Ask mode: when the agent that answers fails by itself, the next connected agent answers that connection (decided on
  6 December 2026: automatic). On 20 and 29 November 2026, 168 of 183 and 169 of 188 events were dropped at their
  timeout while one agent's hook failed in 200 ms each time and two other agents were connected. When the hook of the
  agent `answers` names exits with another status, is ended by a signal or prints no answer, the daemon now runs the
  hook of the next agent in `blackice.toml` for the same event, then the one after it, while at least 10 s of the
  connection's time are left. The log says `hook_fallback`, and that hook's records have `"fallback": true`. Nothing
  takes the place of a hook that was refused, whose agent's home changed, that could not start, or that ran out of
  time. After 3 failures in a row new connections go straight to the next agent, and the first is tried again every 10
  minutes, when the daemon starts and when the configuration changes; one answer from it ends the run. `blackice
  status` and the menu go on saying that the agent fails, now with how many connections another agent answered, and
  `status` says who is next: `Claude Code; when it fails: fx`. A connection the first agent failed on is shown to the
  next agent's provider too; `fallback = false` under `[agent]` turns this off. With a `timeout_seconds` of 10 or less
  no other agent has time to start.

Fixed, from the Mac's event log of 12 November to 6 December 2026:
- An interpreter's script (`app.script` in an event, `--script` in an approval) was read from its arguments in two
  ways that named something that is not a script. `python3 - ARG` reads its script from standard input, and ARG, the
  script's own first argument, was named. And options written together, as in `python3 -uc CODE`, `bash -lc COMMAND`,
  `node -pe CODE` and `perl -ne CODE`, were read as one word, so the code after them was named: it went into the event
  the agent reads and into the event log, and it was what an approval "for this script" covered. On the Mac, 14 events
  of 30 November and 4 December carried such an argument. Each interpreter's options are now read one letter at a
  time, from a table of the letters that take no value, take one, or carry code. A script on standard input (a lone
  `-`, or `-s` for a shell), code on the command line and a letter the table does not have name no script, as
  `python3 -c` always did. A shell reads a lone `-` as it reads `--`, so there the next argument is the script. A
  script's name still proves nothing on its own.
- `blackice report` counted as dropped the connections that sent nothing for 2 minutes (`idle_before_hello`): in the
  24 hours before 6 December, 264 of the 4,242 drops it counted, 156 of them the answering agent's own. They had no
  socket left when the filter let them go (docs/plan.md, "Held flows with no socket"). The report now counts them
  apart from the drops, by app; the filter logs them as before.
- A connection its app closed with its TLS hello begun and not whole was logged as `tls_unparsed`, the reason of a
  hello that cannot be read as TLS, so a connection its own app gave up read as one blackice refused. It is now
  `closed_mid_hello`, and the report counts it apart, as it does `closed_before_hello`.
- `blackice run --log`: a command that opened no connection left an empty log file, 60 of the 104 in the folder on the
  Mac. The file is now removed when the command ends, and the summary says that no log was kept. A log that is empty
  because the filter's records stopped coming, or because it could not be written, stays.

Changed:
- Three of Apple's daemons reach link-local addresses (`fe80::/10`) without a rule, in ask and block-all:
  `identityservicesd`, `rapportd` and `universalcontrol`, the link between the Mac and the owner's iPhone and nearby
  devices (decided on 6 December 2026). Those connections carry no host name, so an agent had nothing to judge them
  by: from 12 November to 6 December, `identityservicesd` was asked about 757 times, denied 301 times, timed out 451
  times, most of them with the Mac asleep, and approved 5 times, and while it was dropped whatever needs the iPhone
  did not work. They were 726 of the 1,730 questions of 1 to 6 December. macOS gives a link-local destination no
  interface, so this covers any host on any link the Mac is on, for those three daemons and no other code. The log
  says `apple_service;link_local`, and `apple_services = false` turns it off with the table. A UDP flow of the three
  to such an address, dropped as `no_host` until now, passes too.
- The Apple services table has 43 more services and the hosts that 18 of its entries lacked, from a second pass over
  the Mac's log, as on 5 November: the App Store and Music apps, Game Center, Family Sharing, Shared Albums, StoreKit,
  Software Update's other pieces and others, each to the hosts it was seen at. They were 226 of the 1,730 questions of
  1 to 6 December, nearly all approved. Left out though they reached only Apple's domains: the service that runs the
  owner's shortcuts, which fetch any URL, and two helpers of Safari.
- Safari's Safe Browsing service, Private Cloud Compute and Shazam's events daemon reach the relays they send their
  requests through, on other companies' domains (decided on 6 December 2026): the agent had approved them 23 times and
  denied them 28 for the first two, and denied the third's the 3 times it was asked. Each of the three gets the exact
  relay hosts it was seen to use (`ohttp-relay1.fastly-edge.com`, `apple-relay.fastly-edge.com`,
  `apple-relay.cloudflare.com`), with no pattern, and no other service gets them.
- cloudd reaches the two hosts where it was seen fetching the contents of iCloud files from other companies' storage,
  `gcs-us-00003.content-storage-download.googleapis.com` and `us-std-00001.s3.dualstack.us-east-1.amazonaws.com`, as
  whole hosts: 29 questions from 5 November to 6 December, 16 of them denied and 8 timed out. Files kept under another
  name there are still asked about. With the relays and the certificate checks' hosts they are the table's only hosts
  outside Apple's domains. cloudd also reaches `publicassets.cdn-apple.com`, where it was asked about once.
- accountsd, which signs in to the accounts of other providers and was left out of the table for it, reaches the
  iTunes Store (`*.itunes.apple.com`), where it was asked about twice on 4 December, and nothing else: an account of
  another provider still needs a rule.
- `blackice status` and the menu say why the answering agent keeps failing when its error was on stdout. They showed
  the last line of its stderr, and some programs write nothing there: on the Mac from 20 to 29 November one agent's
  hook exited with status 1 235 times in a row, and all the log had was the status. For a hook that exits with another
  status than 0 or dies of a signal, `hook_no_answer` and `hooks_failing` now carry `stdout_line`, the first 120
  characters of its last line on stdout, printable ASCII only, and the reason shown is the stderr line, else that one,
  else the reason in words. Until now the log kept nothing of a hook's stdout beyond 24 characters of a line that is
  no answer.
- A denial lasts longer each time the same app and host are denied again: 10 minutes, then 1 hour, 6 hours and 24
  hours (decided on 6 December 2026). Until now every denial lasted 10 minutes, and an app that kept trying a host the
  agent kept refusing was asked about every 10 minutes. A denial while the last one runs, or within a day after it
  ended, takes the next step. An approval starts the pair over, and so does a new configuration. A person's denial and
  an agent's climb the same steps; `blackice pending` lists each denial with the command that approves it.
- A denial no longer runs out while the Mac sleeps: its time counts only while the Mac is awake. Approvals still count
  the time asleep. Of the 609 events that timed out from 1 to 6 December, 590 did so with the Mac asleep: a 10-minute
  denial ended during each sleep between two short wakes, so the same pair was asked about again at every wake.
  Denials and their steps are still kept in memory only: a restart of the extension forgets both.
- A denial of every script (`blackice deny` with no `--script`) no longer takes the place of one script's denial that
  lasts longer.
- `blackice status` says "N apps and hosts, dropped without asking", and `blackice report` says "denied before, not
  asked again": a denial can be a day old.
- The event log only grew: on one Mac to 10 MB in 33 days, from 3 November to 6 December 2026. A daemon that starts
  and finds `events.jsonl` past 20 MiB now sets it aside as `events.1.jsonl` and goes on in a new file; the three
  latest are kept, up to `events.3.jsonl`, all at mode 0600. It does so after it has read the end of the log, and
  `blackice status`, the menu, the next daemon and `blackice report` read the end of the log set aside before a file
  that has just started, so a run of failing hooks keeps its count and no event's hooks run twice. A rotation that
  cannot be done (a name taken by something that is no log, a directory others can enter) is said once in
  `daemon.err.log` and changes nothing.
- The daemon wrote `event log PATH` to stdout at every start, the only line it ever wrote there: one Mac's
  `daemon.out.log` held 1,238 copies of it. The line goes to stderr with the others.
- launchd creates `daemon.out.log` and `daemon.err.log` with mode 0644. Their directory is 0700, and the daemon now
  sets both files to 0600 when it starts.
- `fault-test.sh` follows a rotation that its own restart of the daemon sets off. Not yet run.

Eval:
- `integrations/eval`: four more cases with the owner's notes, 16 now, over 55 events: an interpreter with no script
  to a host the notes list for a script, a script the notes name to the host they list for it, another script to that
  host, and the named script to an analytics host they do not list. Not yet run against any agent.

## 1.2.1 (30 November 2026)

Fixed, from deepsec reviews of 1.2.0 on 29 and 30 November 2026:
- `blackice run`: a log that could not be written (a full disk, an I/O error) went unnoticed. Its records were
  counted in the summary and the filter was told it could forget them, so the command ended as if the log were whole.
  Now a record counts only once its whole line is in the file; at the first failed write the part of a line that got
  through is cut off, nothing more is read from the filter, and the summary says the log could not be written, with
  the error.
- `blackice run`: a connection belongs to a run through the process it is for, found by PID. A connection can reach
  the filter after its process ended, and if a process of somebody's run held that PID by then, the connection's host
  went into that run's log. The filter now asks the kernel whether the connection's audit token, which carries the
  PID's version, still names a running process once it has read the parents, and counts the connection in no run when
  it does not. It also takes a process for a parent only when it started before the child, in the walk and in the
  scan, so a process that took an exited parent's PID is not one. A clock set back between a parent's start and its
  child's leaves that child out of the run: a line missing, never another program's.
- Ask mode: when the daemon registers, the filter sends it again the events that still wait. It sent them all with
  the generation of the configuration it read before it collected them. A configuration installed in between, by
  `blackice start` or `blackice mode`, had its first event sent as the old one's, and a daemon that still held the old
  configuration ran the old hooks on it: after a switch from an agent to `you`, the agent could still answer one
  connection. Each waiting event now keeps the generation it was raised under and is sent again with it, and only while
  that configuration is the installed one. A hook's answer also counts only for an event raised under the installed
  configuration (`configuration_changed` otherwise). Winning it took a registration and a change of configuration
  within the same instant.
- After a start, for 120 s, a UDP connection of an app to an address and port the last run let through for it is
  decided on the host name the last run checked, with no lookup, so that a VPN's open tunnel is not paused for a
  lookup that has to go through it. That held for any such connection, a new socket too. It now holds only when the
  process that owns the socket was already running when the filter started: no other process can have a socket that
  was open then, and a program started since is looked up as at any other time. A process that ran before the start
  is still spared the lookup for a socket it opens in those 120 s, since macOS does not tell the filter which sockets
  were open; a host rule or an approval must still cover the name. `control flows_resumed` now also counts the
  connections left to a lookup (`new_process`).
- `install.sh`: the script checked that nothing was at `/Applications/Blackice.app` and then moved the new app
  there with `mv`. An app another install put there between the two (`brew upgrade`, the script run twice) made `mv`
  move the new app into it, as `Blackice.app/Blackice.app`, and the script removed the previous copy and said the
  install had worked. Putting the previous app back had the same gap. The script now checks that the folder at
  `/Applications/Blackice.app` after the move is the one it moved, takes the app back out when it went into another,
  and fails with the other install's app left as it is; the previous copy is removed only after that check, and when
  it cannot go back, the script says where it is.
- `blackice deny --script PATH` did nothing for a script that an approval of every script covered (`blackice
  approve` with no `--script`): the denial was kept and the command said "Denied", but approvals are looked at first,
  so the script went on passing for as long as that approval lasted. Denying one script now also removes an approval
  of every script, and says so; the app's other scripts are asked about again.
- `blackice status` and the menu counted a run's connection twice when it was approved in ask mode before its TLS
  hello: it is logged as let through, held for the hello, and logged again with what the hello decided. A run now
  counts a connection once, as the summary at the end does.

Known, from the same reviews, and unchanged:
- A ClientHello with a real Encrypted Client Hello is decided on its outer name, and server names are read only on TCP
  port 443, so on any other port a host rule or an approval covers every site behind the address its host resolves to
  ([`docs/plan.md`](docs/plan.md)).
- The names blackice takes from DNS answers are the resolver's word, CNAME chains included. A resolver the Mac asks,
  or someone who can answer in its place on the network, can put an allowed name in a chain that ends at an address
  of its own, and that name then passes the host and address check for that address. Such a resolver can also give
  the allowed name that address outright, which no check here catches; what is new is that a resolver the Mac asks
  only for some names (a VPN's, for its own domain) is believed for a name outside them.
- `blackice run` keeps one entry for each connection of a run until the command ends, to count it once, about 200
  bytes each: a command that opens a million connections takes the CLI some 200 MB.

## 1.2.0 (29 November 2026)

Added:
- `blackice run --log -- COMMAND`: runs the command in your terminal and logs every connection it opens, and those of
  every program it starts, with the host, one JSON line each, to `~/Library/Logs/blackice/runs/`. When the command
  ends, the hosts are summed up, and `run` exits with the command's status. Control-C goes to the command, as in any
  terminal, and a command that runs as another user is logged too (`blackice run --log -- sudo make install`). The run
  ends when the command does, and the summary says which connections still waited for an answer then. The command
  starts suspended and runs only once the filter holds its run, so its first connection is in the log. A connection
  belongs to the run through the parents of the process it is for; a program left running after its parent exits stays
  in the run when blackice saw it before. The run changes no verdict: each connection is decided by the mode and the
  rules, as for any app. In accept-all, while a run is on, blackice reads the system resolver's answers, as in the
  other modes, so that a connection made by address carries the name it was looked up for. Work handed to another
  process (launchd, `open`, an XPC service) is not in the run.
- While a run is on, `blackice status` lists it (`logging`: the command, its PID, since when, its connections so far)
  with the `tail -f` line for its log, and the menu bar lists it under Logging; choosing it shows the log in Finder.
  Each lists only your own runs.
- The first start ends with the Next lines after an agent's setup too, as it did without one, and both offer
  `blackice run --log -- claude` (with the agent's own command after its setup).
- After an upgrade, until `blackice start`, `blackice run` says that `start` finishes the upgrade and runs nothing.

## 1.1.1 (16 November 2026)

Fixed:
- A daemon that starts again runs no hook a second time for an event whose hooks the daemon before it had run to
  their end. Since 1.1.0 the extension sends a daemon that registers every event still waiting, and that includes
  events whose hook had exited with no answer: on 16 November, on the 1.1.0 candidate, a daemon that started again
  got four of them and ran the hook once more for each, so an agent was called twice for one connection. A daemon
  now reads the end of the event log as it starts and leaves those events alone (`hooks_skipped`, `already_ran`),
  telling each by its ID and deadline. It still runs the hooks of an event when the daemon's own end stopped one
  (`daemon_stopping`), when one has no end in the log, when a hook answered and the answer did not reach the
  extension (`answer_refused` with `unreachable` or `reply_timeout`), and when no hook ran for it.
- The menu bar app does not open a new build that Homebrew installed. After any upgrade it opened the app on disk
  by itself, at its next check, every 5 s. Homebrew leaves the app in quarantine, and macOS asks before the first
  opening of such an app, which it cannot do for one opened in the background: on 16 November, after `brew upgrade`
  from 1.0.8 to 1.1.0, macOS killed the app that 1.0.8's menu bar app had opened and, with it, the `blackice status`
  started in the same moment (`Killed: 9`). The menu bar app now quits when the app on disk is another build and is
  in quarantine, and `blackice start`, which every upgrade needs, opens it. The check is the running build's, so the
  upgrade from 1.1.0 or earlier to this version is as before: if its first command ends with `Killed: 9`, run it
  again. An upgrade with the install script is unchanged: it downloads with curl, which puts nothing in quarantine.

Changed:
- The first start asks "Who answers when blackice holds a connection?", in the words of the mode it comes after
  ("Hold what no rule allows until an agent or you answer"). It asked "Who answers the connections that wait?".

## 1.1.0 (16 November 2026)

Fixed:
- A daemon that registers gets the events still waiting for an answer. An event raised while no daemon was
  registered (`event_not_sent no_daemon`), in the 10 s launchd takes to start one again after an upgrade, a `start`
  or a SIGTERM, was never sent, and one whose hook ended with its daemon had nothing left to answer it: either
  waited for its deadline and was dropped. On 15 November, on 1.0.8, two connections of Discord's helper raised in
  the 10 s after a `start` were dropped that way, and so was a `curl` whose hook a SIGTERM stopped. The extension
  now sends the new daemon every pending event that is not past its deadline and whose token no answer has
  presented (`control events_sent_again`), and the daemon runs their hooks with the time they have left. An event
  that reaches the daemon twice, raised while it registers and so sent both on its own and again, runs its hooks
  once (`hooks_skipped`, `already_received`).
- `blackice start` loads the daemon again when it finishes an upgrade and launchd no longer has it. `brew upgrade`
  boots the daemon out and deletes its LaunchAgent, since Homebrew runs the cask's `uninstall launchctl:` on an
  upgrade too, and `start` left it so: it said "blackice is on in ask mode, fx answers" while no hook ran, and only
  `blackice status` said the daemon was not running. On 16 November, after `brew upgrade` from 1.0.7 to 1.0.8 and
  `start`, three events were not sent (`event_not_sent no_daemon`). A start that upgrades nothing leaves a daemon
  that is not loaded as it is, since `blackice agent uninstall` is how you stop the hooks, and says in ask mode
  that the hooks need it, as `blackice mode` does.
- `blackice stop` and `start` say where to run them when macOS needs an administrator to confirm and cannot ask.
  Over ssh macOS's dialog does not show, and the command ended with macOS's words alone (`OSSystemExtensionErrorDomain
  13`); it now adds that the command has to run in a terminal on the Mac itself.

## 1.0.8 (15 November 2026)

Read from three days of the owner's own `events.jsonl` (551 events on 1.0.7 since 11 November, fx answering, a
60 s timeout) and `blackice report --last 24h` (66,936 connections, 3,271 dropped), and from a review of the code.

Fixed:
- An upgrade's `blackice start` stopped part way no longer leaves blackice off. Control-C, a closed terminal or a
  dropped ssh session while it waited for the kernel left the filter saved off, and so did a configuration changed
  meanwhile or a failed save. It now turns the filter back on with the configuration it had, says so, and exits
  with 130. At the first Control-C it waits on, as it would have, for macOS to let the old filter go or to finish
  replacing the extension, since a filter turned on sooner is held with the one going; a second Control-C, or a SIGTERM at
  any point, turns it on at once. A closed terminal's second SIGHUP, and the broken pipes after it, are not a second
  Control-C. A Control-C that `agent connect` caught during start's Touch ID ends start before it turns the filter
  off, which stays on as it was. `status` says a filter that is off was turned off "in System Settings, or by a blackice start that did
  not finish". A broken pipe counts as an interrupt in `start`, `agent connect` and the app selector.
- The daemon stops its hooks when the network extension's connection ends. It waited for each hook to end on its
  own or at its timeout, so after the extension restarted (an upgrade, a `start` or a `stop`) the old daemon lived
  up to the timeout and 2 s more, launchd could not start the new one, and the new extension's events were not sent
  (`event_not_sent no_daemon`). Waiting hooks are dropped (`hook_dropped`, `daemon_stopping`), running ones end as
  at their deadline (`hook_killed`, `daemon_stopping`), and the daemon exits within the grace period. On SIGTERM
  (`agent install`, logout, `launchctl kill TERM`) it does the same before it exits; until now its hooks went on
  alone. The 1.0.7 daemon that runs while 1.0.8 is installed still behaves the old way, once.
- The daemon no longer ends when a line of its own cannot be written, on a full disk: the line is dropped. Each
  line of `daemon.err.log` and `daemon.out.log` now starts with the time in UTC to the millisecond and the daemon's
  PID. No two records of `events.jsonl` share a line after a write that failed part of the way, and a log deleted
  or moved away while the daemon runs is created again at its path.
- A failed lookup counts for 2 s, not 30 s. One timeout of the resolver (Tailscale's 100.100.100.100, say) dropped
  every connection to that host that no DNS answer named as `address_mismatch` for half a minute, those a rule or an
  approval covers included. Failures of one host in a row count longer, 4, 8, 16, then 30 s, until a lookup finds
  it, so a resolver that stays down is not asked every 2 s for every host apps try. A failure 2 s old or older is
  looked up again once another host's lookup has found answers since, so a host is not left failing for up to 30 s
  after a Wi-Fi switch or a VPN reconnect. Only a host whose lookup failed less than 30 s ago waits its turn behind
  16 running lookups, for 10 s at most (`lookup_timeout`); any other host is looked up at once, as in 1.0.7.
- A connection held for its TLS hello, or approved after a wait, is no longer checked against its host's addresses
  a second time at the hello: a CDN that rotated its answers meanwhile dropped it. The address that passed as the
  flow started is kept for that host only; the server name is still checked, and a rule, an Apple service or an
  approval must still cover it at the hello.
- macOS's multicast DNS passes. mDNSResponder's UDP to 224.0.0.251 and ff02::fb on port 5353 was dropped as
  `no_host` in ask mode and `no_rule` in block-all, about 170 an hour on the owner's Mac, which keeps `.local` names,
  AirDrop and AirPlay from being found. It passes in both as `mdns`; other apps to those groups, and unicast 5353,
  are dropped as before.
- One entry that is not valid in `approvals.json` or `verified-flows.json` is left out and counted (`skipped N` on
  the control line); it no longer costs the whole file. Both files are written as 1.0.7 writes them.
- The UDP destinations kept for a restart are saved for the whole run, not only while the last run's could still be
  reused: one start in which macOS did not hand the VPN's socket to the new filter forgot the tunnel, and a later
  restart could deadlock the AWS VPN again.
- `blackice start` says before Touch ID which switch made with `blackice mode` or the menu it drops because the
  file changed, such as `fx answers now, switched with blackice mode or the menu; blackice.toml has Claude Code,
  and this start loads it.` `approve --save` says the next start also loads the file's own mode and answerer.
- `blackice mode` refuses before Touch ID while the filter is off or an upgrade is unfinished, and says what to run;
  it asked for Touch ID and then gave the advice of a failed restart. A mode it is already in is said as before, and
  it asks macOS about the upgrade only when the extension does not answer.
- A `blackice.toml` that is a symbolic link stays one when `agent connect` or `approve --save` writes it, and keeps
  its target's mode. Its lock stays in `~/.config/blackice`; when the folder of the file it points at cannot be
  written (the Nix store, say), the link is replaced by a file as 1.0.7 did, and blackice says so.
- An approval an agent broke in two, `approve` on one line and `24h` on the next, counts as `approve 24h`. It was
  dropped at the deadline as an unrecognized line.
- The agents' instructions no longer contradict themselves on runtimes, scripts, unknown Team IDs and vendor
  folders. Live answers for one app and host went both ways: mailctl to outlook.office365.com 21 approved and 3
  denied, opencode 4 and 16, codex 21 and 2. `go` may reach `storage.googleapis.com`, where proxy.golang.org sends
  module downloads; that host stays a deny for curl and interpreters. A `*.ts.net` name is the owner's only on a
  tailnet the notes name and at a tailnet address. fx answers in the same two plain lines as the other agents. A
  program with a `cdhash` in a vendor's own hidden folder, such as `~/.opencode/bin/opencode`, is denied even when it
  reaches its vendor's host: fx approved it in 6 of 10 runs of eval case 42, and denied it in 10 of 10 with the
  sentence that says so.
- The install script checks the copy it puts in place for the checked version and build, not only its signature,
  and reads the installed app again once it is moved aside: an app another install put there meanwhile is put
  back, not replaced.

New:
- `blackice status` and the menu say when the agent keeps failing: from three hooks in a row with no answer of
  their own making, since when, how many, when the last one failed, and the last line of the hook's error with its
  colors out, such as `fx ask: API request failed · HTTP 502 · insufficient_funds`, for an hour after the last
  failure. On 4 and 5 November fx failed 299 times in a row over 13 hours and nothing said so. The daemon writes
  `hooks_failing` to `events.jsonl` at 3, 10, 30, 100… in a row, and `hooks_recovered` once one answers; a daemon
  that starts again (an upgrade, a `start`, a login) goes on with the run the log shows rather than counting from 1.
  Nothing stops or replaces the hooks.
- `blackice status` marks a mode or an answerer switched with `blackice mode` or the menu, and a file changed since
  the last start (`file` row).
- A wait the Mac slept through is dropped as `timeout;asleep`, and `blackice report` says "the Mac slept through the
  wait": most of the owner's timeouts were hooks that had run 1 to 4 s when the Mac went to sleep. `hook_killed`
  and `hook_exited` have `slept_ms` when the Mac slept more than a second during the hook.
- `address_mismatch` says why, from the answers that decided it: `;lookup_failed`, `;no_dns_names` or
  `;dns_other_names`.
- A hook's stderr keeps its end, where agents say why they failed: the first 1 KiB and the last 3 KiB, and in the
  log the first 512 and the last 1,536 characters, with a line `…` where it was cut. `hook_no_answer` for an
  unrecognized line has `previous_prefix`, and an answer the extension does not reply to within 10 s is logged as
  `answer_refused` `reply_timeout`, no longer `unreachable`.
- Each build names the commit it was built from, `BlackiceSourceCommit` in the app's and the extension's
  Info.plist, under the signature. `sign.sh` signs a release only from a tree with nothing uncommitted, and
  `package.sh` prints the commit.
- The eval has 51 events: cases 38 to 44 from the owner's own denials, and 12 cases with notes
  (`CASES=cases-notes.json`). `REPEAT=n` runs each case n times and says how often the answers agreed.
- `brew uninstall --zap` also trashes `~/.config/blackice/agent`, the agents' homes and their sign-ins.
- The daemon says when the app was upgraded and `blackice start` has not run yet. Its build reaches only its own
  build's extension, so until then it restarts every 10 s and no hook runs; `daemon.err.log` said only that the
  connection ended. Now each restart adds "blackice was upgraded to build 62, but macOS still runs build 61's
  network extension. blackice start finishes the upgrade. Until then no hook runs."

## 1.0.7 (11 November 2026)

New:
- `blackice deny --all` forgets every approval, with one Touch ID. What waits keeps waiting, remembered denials
  stay, and connections already let through go on. Since 1.0.6 approvals outlast a stop, an upgrade and a restart
  of the Mac, and `blackice deny` takes back one app and host at a time: nothing cleared them all. It works while
  blackice is on; off, it says so before asking for Touch ID, and the saved approvals wait for the next start.
- An upgrade no longer starts the new filter beside the old one. On macOS 27.0.1 the kernel detaches a stopped
  filter's sockets one by one and can stay at one of them: at a UDP socket whose flow table had two flows and has
  one left, which it takes again and again until the socket closes or gets another flow, and at an ICMP socket
  bound to no address, until a packet reaches it. While it does, the filter stays registered. A filter started
  meanwhile was held with it: every new socket was attached to both, the one going gave no verdict, and no new
  connection got through, lookups included. On 10 and 11 November four of five upgrades were held that way, for
  16.3, 12.6, 4.1 and 25.8 s, the last on a socket of Tailscale's network extension. A filter going with none in
  its place holds nothing up: in a `blackice stop` held 10 s a lookup a second went on in 0.21 s or less. So when
  macOS runs an older build, `start` turns the filter off, waits until the kernel has let the old one go, and only
  then replaces the extension and turns the filter on. Connections are not checked meanwhile, and `start` says so
  once the wait has lasted a second, with the process whose socket macOS waits on: `It waits on a UDP socket of
  mDNSResponder (pid 474): it is done when that socket closes or sends to another address.` On 11 November an
  upgrade with a test socket kept open 10 s went that way: the old filter was held 10.2 s, the new one started 0.3
  s after the kernel let the old one go, and a lookup a second took 0.13 s or less throughout; a test socket of the
  same kind had held the upgrade before it for 10.3 s, with lookups waiting up to 9.8 s. While it waits, `start`
  sends an ICMP echo request to 127.0.0.1, 0.3 s in and every 2 s after. Three upgrades that day were held at an
  ICMP socket of macOS's own symptomsd, for 58.9, 47.3 and 116.0 s, longer than `start` then waited (30 s twice, 90
  s once): the kernel let go only 28.5, 17.0 and 25.8 s after the new filter had started and stopped every new
  connection. An echo reply goes to every ICMP socket bound to no address: in a `blackice stop` held 8 s at that
  socket one `ping` of 127.0.0.1 ended it within 0.01 s, and in the next upgrade, at that socket again, the kernel
  let go 0.4 s after the filter was turned off, the new filter started half a second later, `start` said nothing of
  it, and a lookup a second took 0.13 s or less. The request does not leave the Mac. `stop` sends it too, for 3 s
  at most, so that the kernel is not left at it: in a `stop` at that socket it let go in 0.4 s. A `start` after a
  `stop` waits as an upgrade does. A UDP socket is not ended this way: there `start` waits 90 s at most, then goes
  on anyway, and it and `blackice status` (a `network` line) say that no new connection gets through until macOS is
  done. blackice reads the kernel's lists of filters and of the sockets attached to them, which any process may
  read; where they are not laid out as on macOS 27.0.1, `start` upgrades as before and says nothing.

Fixed:
- `blackice stop` says that macOS asks next. After Touch ID, macOS has an administrator confirm removing the
  network extension in a dialog of its own and does not tell the app that asked, so `stop` waited on that dialog
  having said nothing: 78 s on 11 November. It now says `macOS now asks you to confirm removing the network
  extension: follow its dialog.` before it asks macOS, unless macOS answers that it has no extension of blackice's
  enabled.
- Every connection the filter drops is counted, and delayed once its app has had 64 dropped within 2 s, wherever
  it is dropped. 1.0.6 counted only a connection dropped as it started: one dropped once its TLS hello was read,
  after a lookup, or for a full table was dropped at once. On 10 November, on 1.0.6, node had 7,586 connections
  dropped as `denied;remembered` in 55 minutes after the agent denied it registry.npmjs.org, about 1,300 of them
  within one second three times, and none was delayed.
- A host that is an alias of the name its address came under passes the address check. The filter reads the
  system resolver's answers and keeps, for each address, the name the answer was for. The resolver keeps each
  CNAME of a chain for its own TTL and, once the addresses at the end have expired, asks only for the name they
  belong to, so that answer names the end of the chain and not the host the app asked for. The filter then looked
  the host up itself and could get other addresses. On 10 November outlook.office365.com was three CNAMEs of 300,
  300 and 45 s and eight addresses of 15 s, with eight others at each query: a mail CLI's approved connections
  there were dropped as `address_mismatch` in 10 of 239 runs, 9 of them among the 34 runs in which the resolver
  sent three queries, and each time the CLI got through on a later address. The filter now keeps the CNAMEs it
  reads, each as long as the resolver keeps it, and follows them back from an address's name.
- The names and CNAMEs the filter reads last as long as the resolver answers from them. mDNSResponder keeps a
  record for its TTL, a quarter more and 2 s, and for at least 15 s: asked for outlook.office365.com twice a
  second on 10 November, it asked the network again 77 s after a CNAME of 60 s, 39 s after one of 30 s and 15 s
  after addresses of 3 to 9 s. The filter kept a name for its TTL, so the name went here while the resolver
  still handed its addresses to apps, and the filter looked the host up itself. With the CNAMEs followed back
  and nothing else, the mail CLI's listing every 10 s still failed on `address_mismatch` in 2 of 180 runs. In
  the first the resolver followed a CNAME 322 s old whose TTL was 295 s, and gave the CLI the addresses under
  one name and the filter's lookup, 65 ms later, those under another. Names and CNAMEs now last that long and
  5 s more, for a TTL counted as 30 s at least, and at most 5 minutes for a name and a day for a CNAME. With
  both, the listing ran 180 times on 10 November with no connection dropped. On 11 November, with Tailscale's
  resolver, it ran 180 times and none failed, and in one run six connections to login.microsoftonline.com were
  dropped as `address_mismatch` within 6 ms, 5 ms after the resolver had that host's addresses anew; the run's
  next connection passed. Why the answer the filter read then did not cover the host is not known. An alias is
  dropped this way less often, not never.
- A burst of DNS lookups no longer leaves the answers after it unread. The filter read at most 256 of the
  resolver's DNS flows at once, counted each for two more minutes once it had let it go, and did not read a new
  flow when the table was full. On 10 November a network came back after an outage with 267 resolver flows in
  two minutes, 156 of them in one second: the table stayed full for two minutes, the filter looked
  outlook.office365.com up itself five times in them, and the second of the two failed runs above was one. A
  test's 611 resolver flows in half a minute did the same to the next host looked up. The filter now reads 512 flows
  at once, a new flow takes the place of the one quiet the longest, and the flows let go are counted apart, at
  most 4,096. A flow let go to make room with a query still unanswered is counted, each minute, in `control
  dns_flows_unread`.
- A restart of the filter no longer cuts a VPN whose client a host rule covers. A filter that has just started
  can be given a UDP socket that was open before it as a new flow, and it has read no DNS answer yet, so it looked
  the flow's host up itself with the flow paused. For a VPN client's own flow that lookup goes into the tunnel the
  paused flow carries, and neither can finish. On 10 November an upgrade did that to the AWS VPN Client, which a
  rule for `*.amazonaws.com` covers: the lookup of its server's name got no answer for 30 s, the flow was dropped
  as `address_mismatch`, and with the Mac's DNS server behind the dead tunnel no name resolved for most of the next
  8 minutes. The filter now saves the app, host, address and port of each UDP flow it lets through on a host's
  name, and for two minutes after a start a UDP flow of the same app to the same address and port is decided on
  that name with no lookup. Rules and approvals decide it as always. A pair is used for 30 days after the last
  time a lookup or a DNS answer gave the host that address; a flow that passes on a saved pair does not renew it.
  The first start of 1.0.7 has nothing saved: disconnect such a VPN before upgrading from 1.0.6.
- A TCP connection to a link-local IPv6 address is asked about. It was dropped as `no_host` with no event, since
  the address could be any host on any link without its interface: on 10 November identityservicesd's
  connections to a peer on a `utun` interface all were. macOS gives the filter no interface for a connection's
  destination: one to `fe80::dead:beef%en0` arrives as `fe80::dead:beef` (macOS 27.0.1). So the event names the
  address alone, and an approval covers it on every interface, as an address entry of a rule does. `approve
  --host` and `deny --host` take a link-local address with no interface; until now they took one only with an
  interface, and that matched no connection.
- npm's folder is no longer its script. node writes npm's title over its own command line (`npm run build` where
  `node`, npm's path and its arguments were), so the argument the script was in reads as empty, and the filter
  joined that to the process's folder: the event's `app.script` was the folder npm ran in, and each folder was
  asked about and answered apart. From 7 to 10 November, 15 of node's 77 events with a script named a folder that
  still exists, and on 10 November the agent denied node registry.npmjs.org nine times, each for a script path
  under `/private/tmp`. A process that wrote over its command line now has no script, and its event has `app.title`:
  the first two words of the title it gave itself, and a third after `run` or `exec`, where it names a script or a
  package; none from the first option, assignment or URL on, cut to 64 bytes. A title is a command line again, and
  can hold a token as arguments can: npm 11.20.0 titles `npm run x -- --token …` as `npm run x --token …` and `npm
  start -- sk-…` as `npm start sk-…`, and the events show `npm run x` and `npm start`. The agent reads it,
  `blackice pending` and the menu show it (`calls itself npm run build`), `events.jsonl` keeps it as `app_title`,
  and no decision reads it:
  the process chose it. The agent's answer for such an event covers the interpreter whenever no script can be read,
  whatever its title; a person's `approve` with no `--script` covers every script the interpreter runs, as before.
- An environment string is never read as a script. macOS gives a process's arguments and then its environment
  with nothing between them, and a title as long as the arguments leaves no NUL to count them by: on 10 November
  `node x.js` with a title of 20 bytes read as `my-long-s` and then its first environment string, which 1.0.6
  would have shown as the script, value and all. None of the 182 events with a script in this Mac's log holds
  one. An argument with `=` before any `/` is now no script.

## 1.0.6 (10 November 2026)

Fixed:
- An app that opens its next connection as soon as one is dropped no longer fills the log, and a loop of TCP
  connections is slowed. Once an app has had 64 TCP connections dropped within 2 s, its next ones that would be
  dropped wait 2 s first, at most 64 at a time, and after 30 s the app is counted afresh. UDP flows never wait:
  past the same count they get 8 log lines per 2 s. Drops with no log line are counted (`drops_not_logged`). On
  10 November, after a restart, identityservicesd tried a link-local peer about 430 times a second: the filter
  used half a core, other connections were slow to start, and the system log dropped most of the filter's lines,
  so `blackice report` counted 6,122 connections where there had been more than 200,000. 1.0.5 and earlier have
  the fault. A loop of UDP flows, or of more than 64 TCP connections at once, still costs the filter its work
  on each flow. Only connections dropped as they start are counted and delayed: one dropped once its TLS hello
  was read, or after a lookup, is dropped at once as before.

Changed:
- Approvals outlast `blackice stop`, an upgrade and a restart of the Mac. The filter saves them to a file only root
  can read or write, and each comes back with what it had left, less the time gone by. Until now they lived only in
  the filter's memory, so each stop or upgrade cleared them and the agent was asked again about apps and hosts it
  had approved. Remembered denials are still forgotten at a stop.
- One app takes at most 256 of the 1,024 places for connections waiting for blackice's lookup of their host
  (`lookup_capacity_app`). On 10 November one app's burst took them all while lookups were slow, and another app's
  connection that a rule allowed was dropped as `lookup_capacity`.

## 1.0.5 (9 November 2026)

Changed:
- In ask mode a connection that a rule, the Apple services table or an approval allows by name, but whose address
  is not among the host's answers even after a fresh lookup, is dropped at once as `address_mismatch`, as in
  block-all. Until now it raised an event, and the agent's approval could not let it through: in 18 hours on one
  Mac, 100 such events, every one approved and its connection dropped anyway, each holding one of the 4 hook slots
  for about 3 s. An app and host that nothing allows yet are still asked about, since the approval counts from the
  app's next connection.

## 1.0.4 (8 November 2026)

Fixed:
- A hook the Mac slept through is killed when the Mac wakes past its event's deadline. Until now its timeout counted
  only time awake, so it ran on for up to its whole timeout after its event had timed out, held a slot, and its answer
  was refused: on 8 November four of them held all 4 slots for 12 minutes after a sleep, and the next 4 events got no
  hook.
- A host's answers 2 s old or older that miss the address a connection goes to are looked up again before they
  count as a mismatch. Until now answers were kept 30 s, and a CDN that rotates its addresses every few seconds
  missed: about 2 % of a mail CLI's approved connections to outlook.office365.com were dropped as
  `approved;address_mismatch`, each after an event the agent approved again.

## 1.0.3 (7 November 2026)

New:
- An `[[allow]]` rule can name ad hoc signed code, such as Homebrew's `gh`, by `cdhash = "…"` in place of `app` and
  `team`. It covers that one build, so after an upgrade ask mode asks again. It never counts for an interpreter (python,
  node, the shells and others), whose connections are decided as without it (`;interpreter`). Until now ad hoc code
  could only be approved, for at most 24 hours.
- `blackice approve` takes `--host` up to 16 times: one app's hosts under one Touch ID, whose dialog names them all.
  Until now each host took its own command and Touch ID, seven for a mail CLI that signs in to Google and Microsoft.
- `blackice approve --save` also writes a lasting `[[allow]]` rule for the app and hosts in `blackice.toml`, which counts
  from the next `start`. Until now an approval was the only way to let ad hoc code through, for at most 24 hours.
- For an interpreter (python, node, a shell…), the event, `pending` and the event log (`app_script`) show the script it
  runs, as `app.script`, so the agent and your notes can tell one tool from another. Until now every uv or npm CLI
  looked the same: its interpreter.
- An interpreter's approvals and denials are bound to its script: the agent's answer covers the script its event
  named, each script waits on its own event, and `pending` says which script an approval covers. `approve --script`
  and `deny --script` name one script, and the menu's answers take the event's; without it your answer covers them
  all. Until now an approval of an interpreter let every script it runs reach that host: once the agent approved the
  AWS CLI's python to STS for a day, any script of that python reached STS for the day.

Changed:
- blackice needs macOS 14.4 or later: the daemon starts `program` hooks with a launch requirement, so macOS runs one
  only when its signature names the hook's `app` and `team`, with a Developer ID (or, with no `team`, Apple's own
  code). Until now the daemon started it suspended and checked it before letting it run, and a program that stopped
  the hook and let it run first got past the check. With SIP off macOS does not check launch requirements, and a
  hook that exits before the daemon can read its code is refused.
- A hook that names an agent's `instructions` gets no files: the instructions and the owner's notes come on its
  command line (Claude Code, Codex, fx) or in its environment (opencode), the event on stdin, and it runs in
  `/var/empty`. Claude Code runs with no tools at all. A hook from 1.0 runs the same way. Until now all three were
  files in a folder any program running as you could change while the agent read them.
- The daemon looks in Codex's and fx's homes before it starts their hook and once it exits. A file there that they
  would load as instructions, such as `AGENTS.md` or a skill, keeps the hook from starting, or voids its answer
  (`agent_home` in the log and the menu), and the connection waits for you. Until now nothing looked. This only
  detects the file, and can miss one added and removed while the hook runs.

Fixed:
- When nobody answers Touch ID within 2 minutes, the command says so ("No answer to Touch ID within 2 minutes"), and
  a finger that does not match says that. Until now each said "Touch ID was cancelled", as if Cancel had been pressed.
- `pending` lists the apps and hosts denied a moment ago first, each app's hosts with one `blackice approve` line,
  and `status` counts them. Until now `pending` opened with "Nothing waiting" while a remembered denial dropped the
  app's connections without an event, so there seemed to be nothing to approve.
- An approval that lands while the configuration changes no longer lets its connections through under the new one.
  Until now a switch to block-all at that moment missed them, and the old approval let them go.
- One app holds at most 64 of the 256 connections waiting for their TLS hello, and a new one replaces the oldest
  that has sent nothing (`evicted_quiet`). Until now one app could fill them all, and other apps' TLS connections
  were dropped as `hold_capacity`.
- In ask mode one app takes at most 64 of the 256 events (`ask_capacity_app`). Until now one app could fill the
  table, and other apps' connections were dropped with no event.
- A second switch of who answers, from a file that names no one, keeps the first one's record. Until now the next
  `start` dropped both switches.
- `agent connect` saves `blackice.toml` under a lock, and stops a sign-in check that gives no answer in 30 s. Until
  now two runs could overwrite each other, and a stalled check left the Mac in accept-all.
- `npx blackice install` checks `--force` and the installed build again just before replacing the app. Until now
  another install meanwhile, even of a newer build, was replaced.
- `pending`, `report` and the menu call code known only by its cdhash `cdhash 8fbec897`, not ad hoc: since 1.0.1
  that includes signed programs in `~/Documents` or `~/Downloads`.
- `report` names the capacity drops in words.

## 1.0.2 (6 November 2026)

Fixed:
- Approvals, remembered denials and connections waiting for an answer count the time the Mac spends asleep. Until now
  the filter's clock stopped during sleep, so an approval for 1 hour was still valid after 2 hours asleep.
- A program whose path has a line break or another control character no longer keeps `blackice pending` and the menu
  from listing what waits: its event leaves the path out. Until now one such event made the whole list unreadable
  until it expired.
- `blackice report` escapes the reasons in its estimate for ask mode, as it already did app names, so a program that
  writes to the filter's log cannot put terminal control sequences in the report.
- The install script checks the signature of a Blackice.app already installed at the same version before it writes
  the `blackice` command, and stops when it is not signed with the Developer ID of team M294LK997M. Until now it
  trusted the version in the app's Info.plist.

Upgrading from 1.0.1: `brew upgrade --cask blackice`, or the install script with `--force`, then `blackice start`.

## 1.0.1 (6 November 2026)

Fixed:
- A program that runs from a folder macOS keeps the filter from reading (`~/Documents`, `~/Desktop`, `~/Downloads`,
  iCloud Drive, removable and network volumes) is named by the cdhash of the code the kernel loaded, as ad hoc code is,
  so ask mode asks about it. Until now the filter could not check its signature and dropped its connections as
  `unknown_identity`, with no question: a tool a project keeps in `node_modules`, such as the Codex that deepsec runs,
  could not connect in ask mode. A rule still cannot name such a program, and block-all still drops it.

Upgrading from 1.0.0: `brew upgrade --cask blackice`, or the install script with `--force`, then `blackice start`.

## 1.0.0 (6 November 2026)

The first stable release: a `blackice.toml` that works in 1.0 keeps working in every 1.x. It has run on one Mac,
with macOS 27.0.1; macOS 14 and 15 are not tested yet.

Changed:
- The first `blackice start` ticks the VPN tunnels macOS has activated, even when they are off, and the common apps
  running (browsers, chat and video-call apps), matched by signing identifier and Team ID. Proxy extensions, such as
  a VPN's split tunneling, and the other apps are listed unticked.
- The agents read the owner's notes as additions: only a note that says to deny something narrows what their
  instructions approve.
- Toolchain folders (`~/.local/bin`, uv's Pythons, `~/.cargo/bin`, nvm, pyenv and others) count as ordinary places to
  run from, and GitHub Actions' log storage joins the source hosts developer tools may reach.
- The install script pins the zip's SHA-256 and checks the Developer ID requirement of team M294LK997M. The install
  guide says how to read the script first, or run the tag's copy from GitHub.

Fixed:
- A picked app's rule covers its helpers signed by the same team. Until now Chrome's and Slack's connections, which
  come from their helpers, still waited in ask mode.
- `blackice report` says when macOS dropped the filter's log lines, instead of printing low counts.

Upgrading from 0.4.7: `brew upgrade --cask blackice`, or the install script with `--force`, then `blackice start`.

## 0.4.7 (6 November 2026)

`blackice start` loads the file's mode again after a test file, and the agents let developer tools reach developer
infrastructure.

Changed:
- The agents' instructions say when to approve a developer tool. `node`, `python3`, `curl`, `git` and the
  package managers and builds they run are approved, for 1 to 8 hours, when they reach a package registry, a source
  host or a public asset CDN such as Google Fonts, and still denied anywhere else. Until now Claude Code and fx
  denied `curl` to the npm registry. Agents already connected use the new text after the upgrade, with nothing to
  run: the daemon writes the instructions for each event.

Fixed:
- `blackice start` keeps a mode or answerer switched with `blackice mode` or the menu only while the file is the one
  started then, unchanged. Until now it compared only the file's `mode` line, so starting another file, or the same
  file with a rule more, in the same mode kept the switch: after a test file was switched to accept-all, the owner's
  own ask-mode file started in accept-all.

Upgrading from 0.4.6: `brew upgrade --cask blackice` or the install script with `--force`, then `blackice start`.
Nothing else changes.

## 0.4.6 (6 November 2026)

`blackice start` opens blackice in the menu bar, and the site and docs are a third as long.

Changed:
- Each `start` that turns blackice on opens the menu bar app when it is not running, as it already did for a menu
  from before an upgrade. The first `start` asks only whether it also opens at each login.
- The site keeps four pages: Introduction (with How it works), Install, Configuration and CLI. The changelog page
  points here. The install script prints five lines.

Upgrading from 0.4.5: `brew upgrade --cask blackice` or the install script with `--force`, then `blackice start`.
Nothing else changes.

## 0.4.5 (5 November 2026)

A quieter command line: each command says what happened in a line or two.

Changed:
- `blackice help` fits on one screen. `blackice help COMMAND`, or `COMMAND --help`, has that command's options,
  and a usage error ends with the command's usage line.
- `start` prints the Touch ID line and `✓ blackice is on in ask mode, Claude Code answers`; `mode` prints `✓ Now
  in …` the same way. `stop` ends with `✓ blackice is off`.
- `status` is one line for the mode, then a row each for who answers, what waits, the rules, the approvals and
  the timeout, and the daemon only when hooks need it and it is not running.
- `pending` shows each waiting connection as `app → host:port`, with the `blackice approve` line that lets it
  through, and the approvals and denials in columns. Time left reads `45s`, `12m` or `23h 55m`, as do the
  answers of `approve` and `deny`. An app from outside Apple keeps its team, as in
  `com.tinyspeck.slackmacgap (BQR82RBBHL)`, since any developer can pick any signing identifier.
- `agent connect` is a title and a check per step: the agent found, signed in, its limits, the test, the rule,
  the hook, the file saved; then the start's own lines. The first `start` does the same under `4 · Connect fx`.
- `report` starts with a total (`Last 1h: 10271 connections, 1244 dropped, 124 asked about`) and says each drop
  reason in words, such as "sent nothing for 2 minutes" for `idle_before_hello`.
- The first `start`'s lists stay on screen as one line each, the question and what was picked.
- `agent install` and `uninstall`, and `menu --login`, say what they did in one line.

Upgrading from 0.4.4: `brew upgrade --cask blackice` or the install script with `--force`, then `blackice
start`. Nothing else changes.

## 0.4.4 (5 November 2026)

A shorter menu: Codex and opencode show in Mode once they are connected.

Changed:
- For now the menu's Mode and the first `start`'s list leave Codex and opencode out: Mode lists Accept All, Ask
  with fx, Claude Code and you, and Block All, and shows Codex or opencode once it is connected. Nothing else
  changes: `blackice agent connect codex|opencode` sets them up and `blackice mode ask --agent` switches to them.

Upgrading from 0.4.3: `brew upgrade --cask blackice` or the install script with `--force`, then `blackice
start`. Nothing else changes.

## 0.4.3 (5 November 2026)

opencode can be the agent, `blackice start` keeps the mode and the answerer you switched to, and a connection
that waits before its first byte is no longer cut after 10 s.

New:
- opencode can be the agent: `blackice agent connect opencode` asks which provider it decides with (OpenAI, Z.AI
  Coding Plan, OpenCode Go, MiniMax Token Plan, OpenRouter or Anthropic), signs it in to that provider in a home of
  its own, and adds a rule for that provider's hosts only. `--model PROVIDER/MODEL` skips the list. Its hook gives it
  the read tool and no other, in the event's directory, with blackice's instructions as its whole prompt, and no
  configuration, plugin or skill from a folder of yours. It is in the first start's list and in the menu's Mode.
  On 5 November 2026 it decided the 23 eval cases as expected with `openai/gpt-6-luna` on a ChatGPT plan, and 22
  with Z.AI's `glm-5.3-flash`, which approved Slack on port 6667, so OpenAI is first in the list.

Changed:
- `blackice start` keeps a mode, and who answers in ask mode, switched with `blackice mode` or the menu since the last
  start, as long as the file still has what it had then, and says so before Touch ID. A change in the file wins, and
  `agent connect` loads the file it wrote. Until now every `start`, an upgrade's included, went back to the file's
  mode: an upgrade switched a Mac in accept-all back to the file's ask mode.

Fixed:
- A connection held for its TLS hello in ask or block-all is no longer cut 10 s after it opens when the app has
  written nothing yet: it may stay quiet for 2 minutes, and has 10 s from its first byte for the hello. fx and
  Claude Code lost 175 connections in two days to the old deadline. A quiet one dropped at 2 minutes is logged
  `idle_before_hello`, apart from `server_name_timeout`.

Upgrading from 0.4.2: `brew upgrade --cask blackice` or the install script with `--force`, then `blackice
start`, which keeps a mode or an answerer you switched to with 0.4.2's menu. The agents' hooks need nothing;
`blackice agent connect opencode` sets opencode up.

## 0.4.2 (5 November 2026)

You choose who answers in ask mode from a smaller menu, an app updated while it runs keeps its connections, an
upgrade loads the new configuration, and fx's hook reads less.

New:
- You choose who answers in ask mode, from the menu or the CLI. The menu's Mode lists Accept All, then Ask with
  each agent (fx, Claude Code, Codex; one that is not connected is greyed out with the command that connects it),
  Ask: You (Manual), and Block All, with a check mark on the one in force; choosing one takes Touch ID.
  `blackice mode ask --agent fx|claude-code|codex|you` does the same. Asked for by a tester on 5 November 2026.
- Connected agents keep their hooks side by side: `answers` in `[agent]` names the one whose hook runs (or `you`,
  for none), and hooks without `instructions` run either way. `agent connect` adds its agent's hook beside the
  others and sets `answers` to it, where it used to replace the other agent's hook. Switching with `mode --agent` or
  the menu changes the configuration blackice holds and not the file, as `blackice mode` does. `blackice status`
  says who answers when there is a choice. An agent hook that names no `instructions` (from 0.3 or 0.4.0) is still
  replaced or removed by `agent connect`, since it would run whoever `answers` names.

Changed:
- A smaller menu, asked for by the same tester. Recent decisions take one line, the latest with how long ago, and the
  last five in its submenu. Open blackice.toml, Show Event Log in Finder, Documentation and Open at Login are gone
  (opening at login is `blackice menu --login on|off`, which the first `start` offers); the version is at the bottom,
  above Quit Menu; the hooks line and "Nothing waits" show only when they say something. The install script and the npm
  package say only what to run next.
- fx's hook replaces fx's own system prompt, written for coding, with two sentences (`fx ask --system`). Each
  decision reads about 3,700 fewer tokens, about 17%, with the same answers in the cases tried. Run `blackice agent
  connect fx` again to get it; the hook from 0.4.1 keeps working as it is.
- In ask and block-all, macOS's encrypted DNS (DNS over HTTPS or TLS from `com.apple.mDNSResponder`, on port 443 or
  853) is dropped at once as `encrypted_dns`, where it used to be asked about or dropped as `no_host`. macOS then
  uses plain DNS, whose answers blackice reads to name the addresses apps connect to. A rule for
  `com.apple.mDNSResponder` lets an encrypted resolver through.
- A connection the app closed before it sent a byte is logged as `closed_before_hello`, where it was `tls_unparsed`,
  and `blackice report` lists those apart from the drops: nothing was cut. Claude Code opens two connections at once
  (IPv6 and IPv4), uses the first one up and closes the other, and in ask mode its report read as 7 drops.

Fixed:
- An app updated while it runs keeps its identity. When an update removed the program file of a running app, as
  Homebrew does with the old version, macOS could no longer check its signature, and ask and block-all dropped all
  its connections as `unknown_identity`: on 5 November 2026 that cut off a running Claude Code the minute Homebrew
  upgraded it. blackice now keeps the identity it checked while the file was there, for as long as that process
  runs, also across an upgrade or a stop and start of blackice in the same boot. When its cache of identities fills
  up, it forgets the processes that ended, where it used to forget them all.
- `blackice start` after an upgrade loads the new configuration into the new extension. macOS starts the new build
  with the configuration saved before, and a save made while it starts could miss it: on 5 November 2026 the 0.4.1
  build came up with the old configuration and `start` said the filter "did not load the configuration just saved".
  `start` now waits for the new build to answer before it saves, and if the new build still has the old configuration,
  it turns the filter off and on once.

Upgrading from 0.4.1: `brew upgrade --cask blackice` or the install script with `--force`, then `blackice
start`. Then run `blackice agent connect fx` again for its shorter prompt; the other agents' hooks need nothing.

## 0.4.1 (5 November 2026)

Codex can be the agent, the agent reads your notes, its instructions ship inside blackice, ask mode asks
less and costs less, and the filter's log names the app.

New:
- `blackice agent connect codex` sets Codex up as the agent, signed in with a ChatGPT plan: a `CODEX_HOME` of its
  own with its sign-in (`codex login`), a test on a sample connection, a signed program hook (`codex exec`, model
  `gpt-6-luna`) and a rule for `chatgpt.com` and `auth.openai.com`. Its hook ignores your Codex configuration,
  rules, hooks, plugins and web search, replaces Codex's base prompt with blackice's instructions, and lets its
  commands read only the event's directory and the system's own files, with no writes and no network; not
  `--sandbox read-only`, which reads your whole home. The first `blackice start` offers it next to fx and Claude
  Code. `integrations/eval/run.sh --agent codex` runs it over the 23 cases: on 5 November 2026 `gpt-6-luna` and
  `gpt-6.1-sol` both decided all 23 as expected, in 4.6 and 6.6 s at the median.
- Notes for the agent: `notes` in an `[agent]` table of `blackice.toml`, up to 4 KiB of plain text over several
  lines (`"""…"""` or `'''…'''`, the only multi-line strings the file takes), such as the tools you use for work
  or hosts you never want reached. The daemon writes them as `notes.md` beside the event, and the instructions
  have the agent follow them for judgment calls, never over their safety rules. They change only with Touch ID,
  like the rest of the file. `[allow]` and `[hook]` with single brackets now say they need double ones.
- The filter's log lines name the app in the clear, after the verdict and reason: `flow drop timeout
  app=ABCDE12345/com.example.tool`, `apple/…` for Apple's own code, `cdhash/…` for ad hoc code. The host and the
  rest stay private. Until now nobody could tell from the log which apps lost connections.
- In accept-all, each of those lines also says what ask mode would have done with the same rules, worked out by the
  same code: `would=ask`, `would=rule_line_3`, `would=apple_service;server_name`, `would=read_server_name`,
  `would=drop:no_host`. Connections still go through at once; nothing is held, looked up or asked.
- `blackice report [--last 1h]` sums the filter's log up: drops by reason and app, connections paused to ask by app,
  and in accept-all what ask mode would have asked about, by app. It reads `log show` and needs no Touch ID.
- The menu has Stop Filtering, with Touch ID, as `blackice stop` does. Until now its only way out was Quit Menu,
  which leaves the filter running.

Changed:
- Ask mode costs less. `agent connect` writes a small model into the hook: fx asks for Claude Haiku 5.5
  (`anthropic/claude-haiku-5.5`), whatever its settings name, so AI Gateway bills a hundredth of what Claude Fable
  5.1 costs; Claude Code uses `haiku` in place of `sonnet`. `agent connect … --model NAME` picks another, and
  connecting again with another model replaces the hook's. The instructions approve clearly ordinary developer and
  vendor traffic for 8 to 24 hours, so the same app and host come back once a day at most, and anything less plain
  for 10 minutes to an hour; up to 0.4.0 every approval was 10 minutes to an hour. With Claude Code on 5 November
  2026, `haiku` and `sonnet` both decided the 23 eval cases as expected, `haiku` in 4.2 s at the median and
  `sonnet` in 5.1 s. Run `agent connect` again to get the new model.
- The agents' instructions ship inside blackice. A `program` hook names them with `instructions = "fx"` or
  `"claude-code"`, and the daemon writes them into the event's private directory before the agent starts: fx's
  skill as `skills/blackice/SKILL.md`, Claude Code's system prompt as `instructions.md`. Up to 0.4.0 they were
  files in the agent's home, `~/.config/blackice/agent`, that any program running as you could rewrite to approve
  everything. `agent connect` writes the new key and removes those copies once the new hook is loaded.
- A deny is remembered for 10 minutes, from a hook, `blackice deny` or the menu: in ask mode the app's new
  connections to that host are dropped at once as `denied;remembered`, with no event and no hook. On the Mac one
  ad hoc binary was asked about 52 times in two days, mostly denied. No answer in time is not remembered. An
  approval replaces the denial, a configuration change forgets it, and `blackice pending` lists them under "Denied
  recently".
- 34 more macOS services pass without a rule, each seen waiting in ask mode on the Mac on 3 and 4 November while
  reaching only Apple's domains: Find My, iCloud settings, storage and Keychain escrow, Apple Media Services and
  Music's library and artwork, Siri and Spotlight suggestions, Private Cloud Compute's gateway, key transparency,
  call history sync, Safari's Safe Browsing service (not Safari), aerial wallpapers, Help, content cache discovery,
  diagnostics submission and others. Most get only the hosts they reached; those on an iCloud host named after the
  account's partition (`p404-…`) get `*.icloud.com`. accountsd, which signs in to other providers' accounts, stays
  out.

Fixed:
- A configuration change lets the connections that wait go on when the new configuration allows them outright
  (accept-all, a rule, the Apple services table, loopback), logged as `accept_all;configuration_changed` and the
  like. Until now all of them were dropped (`configuration_changed`), so switching from ask mode to accept-all cut
  what waited. The rest is still dropped, and an answer given under the old configuration still lets nothing
  through under the new one.
- `agent connect fx` works beside a development build of fx. When the first fx on PATH is unsigned or ad hoc
  signed, as `fx upgrade --channel dev` builds are, it uses a signed fx further on PATH, or offers to install fx's
  release for blackice only, in `~/.config/blackice/agent/bin`, leaving yours and your PATH as they are. Until now it
  stopped at "Find fx": no rule can name such a build.
- The menu bar app no longer stays "Not reachable" after an upgrade. Each build of the extension listens on an
  XPC service of its own, and the menu from before the upgrade kept asking the old one. Now the menu opens the new
  Blackice.app itself once the app is replaced, and quits once it is removed; `blackice start` closes and reopens a
  menu left from another build, such as the 0.4.0 one, which cannot tell.

Upgrading from 0.4.0: `brew upgrade --cask blackice` or the install script with `--force`, then `blackice
start`. Then run `blackice agent connect fx` (or `claude-code`, or `codex`) again to get the small model and the
instructions inside blackice; until then the hook keeps 0.4.0's model and its instruction files.

## 0.4.0 (5 November 2026)

Hooks answer on their output, Claude Code can be the agent, blackice sits in the menu bar, and upgrades no longer
need a restart.

Changes that break 0.3 hooks:
- A hook answers with the last line of its output: `approve 10m`, `approve 1h` (up to `24h`) or `deny`, and exit
  status 0. The daemon reads it and passes the answer on itself. The event's token no longer leaves the daemon and
  the network extension: hooks never see it, and `blackice approve` and `deny` no longer take `--token` (they always
  ask for Touch ID). Any program of the user could read the token from the hook's event file or from the process
  list and approve its own connection.
- A hook can be a signed program: `program`, `app`, `team`, `args`, `env` and `stdin` in `[[hook]]`. The daemon
  starts it suspended, checks the signature of that process, and runs it only if it matches (`hook_refused`
  otherwise), so replacing the agent's binary keeps it from running. `run` still works, without that check.
- The event log has `hook_answer`, `hook_no_answer` (with the reason), `answer_refused` and `hook_refused`.

New:
- `blackice agent connect claude-code` sets Claude Code up as the agent: its own configuration directory and
  sign-in, reading the event as its only tool, a test on a sample connection, a signed program hook and its rule.
  The first `blackice start` offers fx, Claude Code or you. Connecting one agent replaces the other's hook.
  `integrations/eval/run.sh --agent fx|claude-code` runs either over the same 20 cases.
- The menu bar: the blackice mark, dimmed when nothing is filtered, with the number of waiting connections. Its menu
  shows the mode, each waiting connection with Allow for 10 Minutes, Allow for 1 Hour and Deny (Touch ID), the last
  verdicts and who gave them, a Mode submenu and Open at Login. `blackice menu` runs it, and so does opening
  Blackice.app. Quitting it leaves the filter running.
- Loopback (127.0.0.0/8, ::1) passes in every mode; `loopback = false` turns that off.
- In ask mode a TCP connection with no host name is asked about by its address instead of being dropped, and
  `blackice approve --host` takes an address. UDP with no name, multicast and broadcast are still dropped without
  an event.
- `hosts` in `[[allow]]` takes addresses and ranges: `["100.64.0.0/10", "10.0.0.5", "fd7a:115c:a1e0::/48"]`.

Fixed:
- Upgrades in place: every build used the same XPC service name, and the replaced extension held it for up to 5 s,
  so the new one often could not be reached until the Mac restarted. Each build now has its own name.
- On port 443, a connection the system names is held to the TLS server name it sends, as DNS-named ones were, so
  an app cannot name an allowed host and reach another site on the same address. A hello with Encrypted Client
  Hello is judged on its outer name (reasons end in `;ech`); a rule for a front-end name covers what sits behind it.
- An answer given under one configuration no longer lets a connection through after a switch to another one.
- Link-local IPv6 addresses keep their interface.
- `start` and `mode` report success only once the filter names the configuration they saved (exit 70 or 69
  otherwise), and `status` says when the filter holds another one.
- `agent connect` never leaves accept-all behind: when it fails or you press Control-C, it switches back. A first
  `start` whose agent setup fails stays in accept-all, filtering nothing as before, and says so. Edits made to
  `blackice.toml` during the setup are kept.
- Message and configuration size limits agree on both sides; the daemon no longer keeps a finished task per event;
  names that apps choose are escaped in the terminal.
- The install script and the npm package check that the app is the version asked for, keep the installed app if a
  replacement fails, and refuse a lower build.
- A dropped connection shows in the app as "Bad file descriptor"; the guide says so.

Upgrading from 0.3.2: run the install script with `--force` (`curl -fsSL
https://blackice-macos.vercel.app/install.sh | sh -s -- --force`) or `brew upgrade --cask blackice`, then `blackice
start`. No restart should be needed; if `start` exits with 75, restart the Mac and run `blackice start` again. Then
run `blackice agent connect fx` (or `claude-code`) again: a 0.3 hook still runs `blackice approve --token`, which
0.4.0 refuses, so until then ask mode denies what waits.

## 0.3.2 (4 November 2026)

Fewer connections waiting in ask mode.

- The first `blackice start`'s list of apps to trust shows the system extensions running now, such as a VPN
  client's network extension. They run from `/Library/SystemExtensions`, so the list left them out, and on the Mac
  Tailscale's sent 316 of the 905 events of the 0.3.0 runs and 227 of the 351 that got no hook.
- Four more macOS services pass without a rule, each seen waiting in those runs: codesign's timestamp service, to
  timestamp.apple.com only (in ask mode a signature could end up with no timestamp), iCloud contacts, Apple Media
  Services and the app categories Screen Time uses.
- A connection that arrives while 4 hooks run waits for a free one instead of getting no hook, and the waiting
  connections take turns between apps, so one app's burst no longer crowds out the rest. One is given up when less
  than 10 s of its time is left, when it ends while it waits, or when 256 already wait. The event log says so:
  `hook_queued`, `waited_ms`, and `hook_dropped` with `deadline_near`, `event_ended` or `queue_full` in place of
  `concurrency_limit`.

Upgrading from 0.3.1: run the install script with `--force` (`curl -fsSL
https://blackice-macos.vercel.app/install.sh | sh -s -- --force`) or `brew upgrade --cask blackice`, then `blackice
start`, then restart the Mac. On macOS 27 an extension upgraded in place cannot be reached until the Mac restarts.
Then run `blackice agent uninstall` and `blackice agent install`, so that the daemon runs the new binary: the queue
is in the daemon. If you already have a configuration, the first start's list does not run again; to trust a VPN
client, add a rule with `hosts = ["*"]` for its network extension (`systemextensionsctl list` names it).

## 0.3.1 (4 November 2026)

Pick several apps to trust with Enter.

- In the first `blackice start`'s list of apps to trust, Enter ticks or unticks the highlighted app, as space
  does, and a last row, Continue, confirms. In 0.3.0 Enter confirmed the list, so pressing it on an app closed the
  list with nothing picked.

Upgrading from 0.3.0: run the install script with `--force` (`curl -fsSL
https://blackice-macos.vercel.app/install.sh | sh -s -- --force`) or `brew upgrade --cask blackice`, then `blackice
start`, then restart the Mac. On macOS 27 an extension upgraded in place cannot be reached until the Mac restarts.

## 0.3.0 (3 November 2026)

An agent that answers, set up from the first start.

- `blackice agent connect fx` sets fx up to answer the connections that wait in ask mode: fx's installer if fx is
  missing (it asks first), a home of its own with the blackice skill (now inside Blackice.app), a sign-in, and rules
  that let it run only `blackice approve` and `blackice deny`; one test on a sample connection with a stand-in for
  `blackice`; then its rule and hook in `blackice.toml`, ask mode if you say so, one Touch ID and the daemon. Other
  agents are a profile each.
- The first `blackice start` asks from lists picked with the arrow keys: the mode, who answers in ask mode (fx or
  you), and the apps to trust, from the apps running now. Picking fx sets it up in the same command: accept-all
  until fx is installed, signed in and tested, then ask mode.
- `blackice agent connect` switches to accept-all while it sets an agent up if blackice is in ask or block-all, and
  reports a failed download by fx's installer.
- After saving the configuration, `start` waits for the network extension to answer before it goes on, so fx's
  sign-in is not cut when the filter comes up.
- fx's sign-in can read the terminal, so pressing Enter opens the page, and a failed sign-in is offered again. When
  AI Gateway refuses fx's test because the Vercel team has no card on file, `agent connect` says so.
- In ask and block-all, connections of Apple's developer tools (git over HTTPS, python3, notarytool and the rest of
  the Command Line Tools and Xcode) and of Mac App Store apps were dropped as `invalid_signature`, without asking,
  and no rule could name them. They are known now by their signing identifier and the Team ID `codesign -dv` shows:
  59GAB85EFG for Apple's tools, the developer's for Mac App Store apps.
- The install script takes `BLACKICE_ZIP`, the path of a `Blackice-<version>.zip` that is not published, to try a
  build with the same checks.

Upgrading from 0.2.1: run the install script with `--force` (`curl -fsSL
https://blackice-macos.vercel.app/install.sh | sh -s -- --force`) or `brew upgrade --cask blackice`, then `blackice
start`, then restart the Mac. On macOS 27 an extension upgraded in place cannot be reached until the Mac restarts.

## 0.2.1 (3 November 2026)

A first start that says what to do.

- The first `blackice start` is three numbered steps: pick a mode, confirm with Touch ID, allow the network
  extension. Each step has a title, and the lines fit an 80-column Terminal window.
- Allowing the extension is a numbered list of what to click, for the Mac's macOS version: on macOS 26 and later,
  General › Login Items, then ⓘ next to Blackice, then Network Extension. 0.2.0 named the macOS 15 place on every
  version, and on macOS 27 the list opens scrolled past Blackice.
- Before macOS asks whether Blackice may filter network content, `start` says to click Allow; if you click Don't
  Allow, it says how to try again.
- On a terminal, step titles and things to click are bold, checks green and commands cyan. `NO_COLOR` turns this off;
  pipes and logs get plain text.

Upgrading from 0.2.0: run the install script with `--force` (`curl -fsSL
https://blackice-macos.vercel.app/install.sh | sh -s -- --force`) or `brew upgrade --cask blackice`, then `blackice
start`, then restart the Mac. On macOS 27 an extension upgraded in place cannot be reached until the Mac restarts.

## 0.2.0 (3 November 2026)

Getting started, and what the command line says.

- `blackice start` with no `blackice.toml` asks a few questions and writes one: the mode, how long ask
  mode waits for an answer, and apps to allow, named by their path (`/Applications/Slack.app`,
  `/usr/bin/curl`) or their signing identifier. `blackice init` asks the same questions on its own.
- When macOS asks you to allow the network extension, `blackice start` opens System Settings at Login
  Items & Extensions and tells you what to turn on.
- `blackice status` says whether blackice is on, in which mode and what that mode does, whether the
  daemon is there to run your hooks, and how many connections are waiting.
- Plainer output everywhere. The Touch ID dialog reads "Blackice is trying to start filtering in
  block-all mode, 2 rules, no hooks", errors say what to do next, and nothing points at the
  repository's docs or shows internal numbers.
- `blackice version`.
- An install script: `curl -fsSL https://blackice-macos.vercel.app/install.sh | sh`. It checks the
  checksum, the signature and the notarization before it copies the app.
- `blackice stop` succeeds when macOS finishes removing the extension at the next restart, instead of
  exiting with status 75.

Upgrading from 0.1.0: run the install script with `--force` (`curl -fsSL
https://blackice-macos.vercel.app/install.sh | sh -s -- --force`) or `brew upgrade --cask blackice`,
then `blackice start`, then restart the Mac. On macOS 27 an extension upgraded in place cannot be
reached until the Mac restarts.

## 0.1.0 (3 November 2026)

The first release.

- An application firewall for macOS with three modes: `accept-all` logs every new outbound
  connection, `block-all` lets through only what `blackice.toml` allows, and `ask` holds the rest
  until someone answers with `blackice approve` or `blackice deny`.
- Hooks: in ask mode a daemon runs a command for each held connection, so an agent such as fx can
  answer, with a one-time token per event.
- Touch ID for every change to filtering: start, stop, mode, and answers given by hand.
- Signed with a Developer ID and notarized; a zip on the GitHub release and a Homebrew cask
  (`valentintorassa/tap/blackice`).
