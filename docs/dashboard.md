# The dashboard

`einheit-f-ui` is the web dashboard of a firewall box. It reads everything from `fd` over the control socket, and it changes one thing, the policy, in one way: a candidate that is checked, tested, applied with a confirm window and reverted by the box if nobody confirms it. This page says what each screen answers, how a change is made, how to move around, and what the history can and cannot tell you.

How to reach it (loopback, a login, TLS or an SSH tunnel) is in [install.md](install.md) and [host-firewall.md](host-firewall.md); accounts are made with `einheit-f set ui user <name> role <viewer|operator|admin>`.

## The frame around every page

- **Top bar.** The node (its hostname, with a dot: green when `fd` answers and every port the policy names is filtered, amber when something is unconfirmed or the policy file differs from what is loaded, red when `fd` does not answer or a port is not filtered), where you are, a field that finds pages, and your account: the theme switch (dark and light) and logout.
- **Rail.** Five sections. The numbers beside the entries are live: the drop rate, tracked connections, active translations, zones with rules, declared counters.
- **Status bar.** Whether `fd` is connected, and if not, why, in `fd`'s or the kernel's own words; how many of the policy's ports are filtered; which policy file and digest is loaded and whether the file on disk still is that text; `fd`'s version and uptime; how often the dashboard samples and how much history it holds; the time.
- **A bar under the top bar** while a policy is live but unconfirmed: whose change it is, the time left until it reverts, and Confirm, Revert now and Extend for those who may change things.

## What each page answers

| Page | Answers |
|---|---|
| **Overview** | Is it working, and what is it doing? Seven cells (datapath, policy, received, dropped, connections, learned tables, pending change), packets received and dropped over time, which rules dropped, which sources were dropped, each port's link and rate, and the reloads the dashboard saw. |
| **Traffic › Drops** | What was dropped, and why? Every drop the policy recorded, newest first, with the rule and line that decided it. Select a row for the explanation: the verdict in words, the packet, the deciding rule shown in its place in the policy, and the CLI command for the obvious next step. |
| **Traffic › Connections** | What is `fd` tracking now? Protocol, both ends, state, packets, how long idle. |
| **Traffic › NAT** | What is being translated now, and to what. |
| **Policy › Rules** | The builder: each zone's rules in policy order as rows, a form that adds, changes, moves and removes them, and the FWL each row is. |
| **Policy › Editor** | The same policy as FWL source, with the compiler's diagnostics in place, completion, the tests and an outline. |
| **Policy › Changes** | Who changed what, from where, and how it ended. One page per change: its diff, its tests, and what the box has measured since. |
| **Policy › Loaded** | What `fd` has in the packet path: zones, their rules in order, the policy-wide settings. Not the file on disk. |
| **Policy › Counters** | The policy's own `count` statements, by name. |
| **Network › Zones, Interfaces** | Which ports are in which zone and how the program is attached; the box's interfaces and addresses. |
| **System** | `fd`'s version, process and bundle state; the dashboard's sampling and history; who you are logged in as. |

## What is measured, and what is not

Nothing is shown that nothing measured. That has consequences worth knowing before you read a number:

- **Allowed** and **Dropped** are what the zones' own programs returned, per second, wherever a zone says `stats = on` (`zone wan = [wan0] { stats = on }`, or on an `endpoints` zone; [fwl/05-observability.md](fwl/05-observability.md)). Allowed is what a program passed or forwarded; Dropped is everything it dropped, whoever decided. The counters start again at each policy load, which shows as a gap in the plot and never as a negative rate.
- **Received** takes Allowed's place when no zone counts: the kernel's interface counters, summed over the ports the policy filters, under that name. It is what arrived, including what was then dropped. A zone that does not count shows a dash or "not counting" on the Overview's ports table and on Network, Zones, never a zero.
- The drop table and the "by rule" and "by source" panels come from **drop events**, which a zone records only when its declaration says `drop_events = on` (a number is a rate, `on` is 100 a second for the box, and every zone that records names the same one). A firewall zone's records carry the interface and the TCP flags, which the table shows as a column when they are there. When no zone records, the Drops page says so with the line to add for each zone of the box, and Policy, Rules has a button per zone, "Turn on drop events for this zone" (and one for `stats`), that writes the declaration into your candidate: it goes through review, apply and confirm like any other change.
- Past the drop-event rate, drops are still counted (the drop rate includes them) and not listed. The line under the table says how many were recorded, how many were past the rate and how many were lost.

An empty table says which kind of empty it is. "No drops", "drop events are off" (with how to turn them on) and "`fd` is not answering" (with the reason) are three different pages.

## Changing the policy

Every change, from one rule in the builder to a rewrite in the editor, takes the same five steps.

1. **Candidate.** Your edits go into a working copy of the policy file (and of its tests), one per account, kept in the dashboard's state directory (`--state-dir`, `/var/lib/f/ui`). The policy file is not touched and nothing is locked while you edit. The toolbar says how many edits the candidate holds; Discard throws it away.
2. **Check.** `fwl check` runs on the candidate. What is shown is the compiler's own message with its line and column.
3. **Test.** `fwl test` runs the candidate against the policy's tests: the `.pkt` files in `tests/` beside the policy file ([fwl/10-testing.md](fwl/10-testing.md)). A policy with no tests says so; that is not a failure, and it is not a reason for confidence either.
4. **Apply, confirmed.** *Review change* shows the diff, the check and the tests, and Apply only when the candidate compiles and no test fails; the server refuses anything else whatever a page sends. Applying takes the same lock `einheit-f configure` takes, puts the candidate in place of the policy file and asks `fd` for a confirmed reload with the window you chose (1 to 30 minutes, 5 by default).
5. **Confirm, or it reverts.** Until somebody confirms, the bar counts down and the change's page shows what the box has measured since: ports armed, connections tracked, drops recorded, the policy's counters, and that the page you are reading was just served to you. Confirm keeps the change. Revert now, or the window running out, puts the previous bundle back in the packet path and the previous text back in the file; the candidate stays, so its author can see what it was and try again.

**Who may.** Operators and admins change things; a viewer sees every page and no control, and the server refuses a viewer's request whatever it is. Every step is written to the dashboard's change log (`changes.jsonl` in the state directory) and to its journal with the account, its role and the address it came from.

**The dashboard and the CLI.** They share the lock and the file. While a dashboard change is unconfirmed, `einheit-f configure` is refused and `einheit-f show configure lock` names the holder as `ui:<account>`; while somebody is in `configure`, Apply is refused and says so. `einheit-f confirm firewall` confirms a dashboard change, and the dashboard records that it was confirmed outside. A candidate started before somebody changed the policy elsewhere is not applied until it is rebased (*Review change* offers it), so one change never silently undoes another.

**What is immediate.** Lifting a ban from a drop's inspector (`table forget`) is not a policy change: `fd` does it at once, there is no window and nothing to revert, and the dashboard says so before it asks. It is on the change log like everything else. "Allow this" from a drop is not immediate: it opens the builder with the rule filled in, as a candidate.

**What the box needs.** The dashboard writes the policy file itself, as the user it runs as. Where that user may not write the file (or the state directory), every policy page is read-only and says why; the policy is then changed with `einheit-f`.

### The builder

Each `@xdp` zone is a tab; its statements are rows in policy order, and the first rule that decides a packet decides it. Selecting a row puts it in the form. The form holds an action (`allow`, `drop`, `count`), a protocol, a source (any, an address or prefix, or a table), a destination address, one or several destination ports, a rate limit per source and a comment; under it is the FWL the rule writes, as you type.

- What `einheit-f set rule` can say, the builder writes with the same code, in the same words and at the same place: after the last rule that carries an `if`.
- A statement the form cannot hold (a conntrack match, `remember`, a redirect, anything with `or`) is shown as highlighted FWL, read-only. It can be moved or removed whole, and opened in the editor; the builder never rewrites what it cannot read back exactly.
- **Reordering.** Drag a rule by the grip at the start of its row (mouse, pen or touch): the row dims, a line shows where it will land, and the list scrolls when you reach its edge. Esc cancels. From the keyboard, focus the grip, press Space to pick the rule up, the arrows to move it, Space to drop it, Esc to cancel; each step is announced to a screen reader. Move up and Move down (Alt+Up, Alt+Down) still move one place. A move is one edit: the statement and the comment directly above it, and nothing else; the review shows it as a move, not as a removal and an addition. The zone's `default` has no grip and nothing moves below it: nothing after it would ever be reached.
- **After a move the row says what the tests make of it.** The first rule that matches decides, so an order is a meaning. The policy's `.pkt` tests are run on the new order at once and the result is under the list: "3 of 3 pass", or which tests fail now. A candidate with a failing test cannot be applied.
- **Observing a zone.** Under the list, each zone says whether it records drop events and whether it counts allowed and dropped, with a button for whichever is off. The button writes `drop_events` or `stats = on` into the zone's declaration in your candidate.
- The **Hits** column has a number only for `count` statements: `fd` reports the policy's counters and no hit count per rule.
- Blocks of an `endpoints` zone (`@tc_ingress`, `@tc_egress`) and zone declarations are edited in the editor; tables have a page of their own (below), and the form's "in a table" list ends with *new table…*, which declares one in the same candidate and comes back to the rule with it chosen. So is a port forward: `einheit-f set forward` writes its two statements as one edit, and the builder has no form for that yet.

### Tables

Policy › Tables lists every table the loaded policy and your candidate declare: kind, size, where its entries come from (a file, by hand, or `remember` rules), how many it holds, and which rules read and write it, each a link to the rule. The kinds offered are the compiler's own list.

Two different things can be changed here, and the page says which is which every time:

- **A table's declaration is a policy change.** *New table*, *Change* and *Delete table* edit your candidate, and nothing happens on the box until it is reviewed, applied and confirmed. A new declaration is written after the last table, before the first block, where the compiler wants it. Deleting is refused while a rule still names the table, and the refusal lists the rules. A table "by hand" is declared `writable = true` with a file under `/etc/f/tables/`, which `fd` then keeps.
- **A table's entries are immediate.** *Add entries* (one per line, pasted or filled from a file), *Remove*, *Replace all*, *Reload from source* and *Forget* are table writes `fd` does at once on the running policy, as `einheit-f table add` and its siblings do. Nothing is recompiled, there is no confirm window and nothing to revert. Each dialog says so, and each write is in the change log with who did it. A pasted list is read by the table's kind: what is not an entry is left out and listed with its line and the reason (*Replace all* refuses the whole list instead, because replacing with part of a list deletes what the rest was meant to keep).

A learned table (written by `remember`) shows each entry's age and the time it has left; an entry can be forgotten before its time, and the rule writes it again if the same thing happens again. A table fed from a file that is not `writable` can be reloaded and nothing else. Entries are those of the running policy: a table that exists only in your candidate has none yet.

Operators and admins may do both; a viewer reads.

### The editor

The candidate's source in CodeMirror 6 (MIT; the bundle is built by einheit-ui's `tools/build-cm6.sh` and served by the dashboard, as everything is: nothing is fetched from another host).

- **Highlighting** by the same tokens as the documentation and the rest of the dashboard.
- **Completion** (as you type, or Ctrl+Space): keywords, the packet fields with their type and a line of documentation, protocols, conntrack states, the builtins, and the zones, tables and counters this policy declares. The list is generated at build time from `fwl` itself (`adapters/ui/tools/fwl_vocab.py` reads `fwl/ast.py` and `grammar.lark`), so it is the compiler's list.
- **Diagnostics**: a moment after you stop typing, the text is checked by `fwl check` on the box and its message appears on its line and in the panel beside the source. Where the compiler says "did you mean", that is offered as a fix.
- **Tests**: each `.pkt` file is a tab. *Run tests* saves and runs them against the candidate and lists each case with the failing oracle's message. *New test* starts one from a template.
- **Outline**: tables, zones and blocks; click to go there.
- Ctrl+S saves into the candidate. *Review change* is the way on.

## Keyboard

| Key | Does |
|---|---|
| `Ctrl K` | Focus the page finder. Type, arrows, `Enter`. |
| `g o`, `g t`, `g p`, `g n`, `g s` | Go to Overview, Traffic, Policy, Network, System. |
| `/` | Focus the page's filter. |
| `j`, `k` (or the arrows) | Move the selection in a table. |
| `Enter` | Open the inspector on the selected row. |
| `Esc` | Close a menu, leave a field, close the inspector. |
| `Space` | Pause and resume a live table. |
| `Alt ↑`, `Alt ↓` | In the builder: move the selected rule. |
| `Ctrl S`, `Ctrl F`, `Ctrl Space` | In the editor: save into the candidate, search, complete. |

A filter is free text (every word must appear in the row), or `key=value` followed by `Enter`, which becomes a chip: `zone=`, `src=`, `dst=`, `port=`, `rule=` (a line number or text of the rule), `proto=`, and on Connections and NAT `state=`. Filters and the time range are in the address, so a filtered view can be bookmarked or sent to someone.

## History, and its limits

`fd` keeps no history. The dashboard samples it every `--sample-ms` (one second by default) and keeps what it saw **in memory**:

| Range | Resolution |
|---|---|
| 15 minutes | every sample |
| 6 hours | 10 second means |
| 24 hours | 60 second means |

- It starts when the dashboard starts and is **lost when the dashboard restarts**. The status bar says how much there is.
- A stretch in which `fd` did not answer is a gap in the plot, not a zero.
- When a counter starts again (a reload restarts the policy's counters and the drop tally), that sample has no rate: a gap, not a spike.
- Drop counts by rule and by source are kept per minute for a day. A single minute keeps at most 512 distinct sources; the rest are counted together as `(other)`.
- The Drops table holds the most recent 4,096 events and shows the newest 200 that match the filter.
- "Recent reloads" lists what the dashboard itself saw happen, plus `fd`'s start and last reload as `fd` reported them when the dashboard started. `fd` keeps no log of changes and none of who made them.

For anything longer, or across restarts, scrape `fd`'s metrics with Prometheus ([observability.md](observability.md)).

## Dialogs

The console never opens the browser's own `confirm`, `prompt` or `alert`. Whatever it asks, it asks in its own dialog: focus stays inside, Esc closes it, Enter presses its primary button, and focus returns to what opened it. A dialog for something destructive or immediate says what will happen before the button that does it (discarding a candidate, removing a rule, reverting now, lifting a ban, any table write). A field is checked where it is typed: a new test's name takes letters, digits, `-` and `_`, gets its `.pkt` once, and is refused if a test of that name exists. Leaving the editor with unsaved text is asked about when you follow a link of the page (*Save and leave*, *Leave without saving*, *Stay*); closing the tab is not, because the only way to ask then is the browser's dialog.

## Requests that change something

Logging in and out, and everything under *Changing the policy*. All carry a CSRF token: a request with a session that is not a `GET` is refused with 403 unless it carries the session's token. The login form is read as `application/x-www-form-urlencoded` or `multipart/form-data`; anything else is answered 415. A path nothing serves sends an anonymous caller to the login page like any other path, so only a logged-in caller is told that a page does not exist.

## Known limits

- One policy file. `fd` compiles the file it watches; a policy split over several files is edited with `einheit-f`.
- A window is at least a minute: that is `fd`'s minimum.
- `fd` has no "revert now" of its own. The dashboard disarms `fd`'s timer, loads the bundle the timer would have gone back to and restores the file, in that order; if the dashboard died between the first and the second step, the change would stay.
- With `fd`'s file watcher on (`watch.enabled` in `fd.yaml`), `fd` also notices the file the dashboard has just written and loads it a second time; that is harmless. If it noticed first, the window would have nothing to revert to: the dashboard detects that, puts the previous policy back and asks you to apply again.
- A candidate belongs to an account, not to a browser session: the same account in two browsers edits the same candidate.

## Testing it

**Run it when nobody else is changing the box, and give it an account of its own.** A pending change belongs to the box, not to a session: every operator's page shows its bar and can confirm or revert it, and a candidate belongs to an account. `--policy-user` and `--policy-password-file` run the steps that change the policy as a separate operator, so the run does not discard the candidate of whoever is logged in as `--user`. If somebody confirms or reverts the change the test is waiting on, the run stops and says who did it; that is not a fault of the dashboard.

**The browser test runs under a memory cap and a timeout that are part of the test.** `console_e2e.py` re-executes itself in a systemd scope with `MemoryMax` (6 GiB unless `--memory-mb` says otherwise, no swap) that holds the script and the browsers it starts, and ends after `--timeout-s` (50 minutes). Every read from a browser has a deadline and a size limit (`tests/ui/bounded.py`, tested by `tests/ui/test_bounded.py`, ctest `UiE2eBounds`). This is not caution for its own sake: an earlier version with an endless recursion in a helper grew to 46 GB three times and took the machine down. A run that dies with status 137 hit the cap; find out why before running it again.

`tests/ui/console_e2e.py` drives a headless Chromium against a running dashboard: it logs in, loads every page in both themes, measures the layout at seven window sizes (and again in Firefox), fails on any JavaScript error or failed request, and exercises the keyboard, the filter and the inspector. With `--policy` it also changes the policy of the box it is pointed at: it adds a rule in the builder, applies it with a one minute window and confirms it, applies a second and lets it expire, and checks that an error typed into the editor is diagnosed and cannot be applied. It needs Python's `websockets`, a Chromium and, for the second browser, a Firefox.
