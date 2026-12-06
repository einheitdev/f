# The dashboard

`einheit-f-ui` is the web dashboard of a firewall box. It reads everything from `fd` over the control socket and changes nothing: in this release every page is read-only for every role. This page says what each screen answers, how to move around it, and what its history can and cannot tell you.

How to reach it (loopback, a login, TLS or an SSH tunnel) is in [install.md](install.md) and [host-firewall.md](host-firewall.md); accounts are made with `einheit-f set ui user <name> role <viewer|operator|admin>`.

## The frame around every page

- **Top bar.** The node (its hostname, with a dot: green when `fd` answers and every port the policy names is filtered, amber when something is unconfirmed or the policy file differs from what is loaded, red when `fd` does not answer or a port is not filtered), where you are, a field that finds pages, and your account: the theme switch (dark and light) and logout.
- **Rail.** Five sections. The numbers beside the entries are live: the drop rate, tracked connections, active translations, zones with rules, declared counters.
- **Status bar.** Whether `fd` is connected, and if not, why, in `fd`'s or the kernel's own words; how many of the policy's ports are filtered; which policy file and digest is loaded and whether the file on disk still is that text; `fd`'s version and uptime; how often the dashboard samples and how much history it holds; the time.
- **A bar under the top bar** while a policy is live but unconfirmed, with the time left until it reverts. Confirming is done on the CLI.

## What each page answers

| Page | Answers |
|---|---|
| **Overview** | Is it working, and what is it doing? Seven cells (datapath, policy, received, dropped, connections, learned tables, pending change), packets received and dropped over time, which rules dropped, which sources were dropped, each port's link and rate, and the reloads the dashboard saw. |
| **Traffic › Drops** | What was dropped, and why? Every drop the policy recorded, newest first, with the rule and line that decided it. Select a row for the explanation: the verdict in words, the packet, the deciding rule shown in its place in the policy, and the CLI command for the obvious next step. |
| **Traffic › Connections** | What is `fd` tracking now? Protocol, both ends, state, packets, how long idle. |
| **Traffic › NAT** | What is being translated now, and to what. |
| **Policy › Rules** | What is loaded: zones, their rules in order, the policy-wide settings. Not the file on disk. |
| **Policy › Counters** | The policy's own `count` statements, by name. |
| **Network › Zones, Interfaces** | Which ports are in which zone and how the program is attached; the box's interfaces and addresses. |
| **System** | `fd`'s version, process and bundle state; the dashboard's sampling and history; who you are logged in as. |

## What is measured, and what is not

Nothing is shown that nothing measured. That has consequences worth knowing before you read a number:

- **Received** is the kernel's interface counters, summed over the ports the policy filters. It is what arrived, including what was then dropped.
- **Dropped**, the drop table and the "by rule" and "by source" panels come from **drop events**, which only an `endpoints` zone records, and only when the policy says `drop_events = on` (a number is a rate, `on` is 100 a second; [FWL_V04_SPEC.md](FWL_V04_SPEC.md) § Drop events). A zone attached with XDP records none in this release. On a box whose zones are all XDP zones the Drops page says so, and the Overview shows the policy's counters in place of drops by rule: `count` is how such a policy measures a rule ([fwl/05-observability.md](fwl/05-observability.md)).
- There is no "allowed" rate and no per-port drop rate: `fd` reports no count of verdicts per zone or port.
- Past the drop-event rate, drops are still counted (the drop rate includes them) and not listed. The line under the table says how many were recorded, how many were past the rate and how many were lost.

An empty table says which kind of empty it is. "No drops", "drop events are off" (with how to turn them on) and "`fd` is not answering" (with the reason) are three different pages.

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

## Requests that change something

Logging in and out are the only two. Both carry a CSRF token, and so will every later one: a request with a session that is not a `GET` is refused with 403 unless it carries the session's token. The login form is read as `application/x-www-form-urlencoded` or `multipart/form-data`; anything else is answered 415. A path nothing serves sends an anonymous caller to the login page like any other path, so only a logged-in caller is told that a page does not exist.

## Testing it

`tests/ui/console_e2e.py` drives a headless Chromium against a running dashboard: it logs in, loads every page in both themes at a desktop and a phone width, fails on any JavaScript error or failed request, and exercises the keyboard, the filter and the inspector. It needs Python's `websockets` and a Chromium.
