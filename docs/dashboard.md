# The dashboard

`einheit-f-ui` is the web dashboard of a firewall box. It reads everything from `fd` over the control socket, and it changes one thing, the policy, in one way: a candidate that is checked, tested, applied with a confirm window and reverted by the box if nobody confirms it. This page says what each screen answers, how a change is made, how to move around, and what the history can and cannot tell you.

How to reach it is in [install.md](install.md#5-reaching-the-console): HTTPS on the LAN's address, with a certificate the box made and a first account made from the setup page with the box's one-time code. On a host firewall it stays on loopback ([host-firewall.md](host-firewall.md)). Further accounts are made with `einheit-f set ui user <name> role <viewer|operator|admin>`. What the console's process may do on the box, and what stands in front of it, is [security.md § The web console](security.md#the-web-console).

## The frame around every page

- **Top bar.** The node (its hostname, with a dot: green when `fd` answers and every port the policy names is filtered, amber when something is unconfirmed or the policy file differs from what is loaded, red when `fd` does not answer or a port is not filtered), where you are, a field that finds pages, and your account: the theme switch (dark and light) and logout.
- **Rail.** Six sections. The numbers beside the entries are live: the drop rate, tracked connections, active translations, zones with rules, declared counters.
- **Status bar.** Whether `fd` is connected, and if not, why, in `fd`'s or the kernel's own words; how many of the policy's ports are filtered; which policy file and digest is loaded and whether the file on disk still is that text; `fd`'s version and uptime; how often the dashboard samples and how much history it keeps on disk; the time.
- **A bar under the top bar** while a change is live but unconfirmed: the time left until it reverts first, whose change it is and what it touched, and Confirm, Revert now and Extend for those who may change things ([Live](#live)).

## What each page answers

| Page | Answers |
|---|---|
| **Overview** | Is it working, and what is it doing? Seven cells (datapath, policy, received, dropped, connections, learned tables, pending change), packets received and dropped over time, which rules dropped, which sources were dropped, each port's link and rate, and the reloads the dashboard saw. |
| **Traffic › Drops** | What was dropped, and why? Every drop the policy recorded, newest first, with the rule and line that decided it. Select a row for the explanation: the verdict in words, the packet, the deciding rule shown in its place in the policy, and the CLI command for the obvious next step. |
| **Traffic › Connections** | What is `fd` tracking now, and for how long? Protocol, both ends, state, the kind of flow, packets, how long idle and the idle time after which it is forgotten; how full the table is. An admin sets the idle timeouts and forgets flows from here ([Connections](#connections)). |
| **Traffic › NAT** | What is being translated now, and to what. |
| **Policy › Rules** | The builder: each zone's rules in policy order as rows, a form that adds, changes, moves and removes them, and the FWL each row is. |
| **Policy › Forwards** | Which ports are sent on to a machine inside, from which zone, to where and for whom. A forward is added, changed and removed here ([Port forwards](#port-forwards)). |
| **Policy › Editor** | The same policy as FWL source, with the compiler's diagnostics in place, completion, the tests and an outline; a policy in several files has a tab per file. |
| **Policy › Loaded** | What `fd` has in the packet path: zones, their rules in order, the policy-wide settings. Not the file on disk. |
| **Policy › Counters** | The policy's own `count` statements, by name. |
| **Network › Interfaces** | Every port: its link and speed, the addresses on it, what the system configuration gives it, the zone its packets are filtered in, the zone whose services it carries, and whether your session arrives on it. A port's zone, address, service zone and VLANs are changed from here (below). |
| **Network › DHCP** | Which zones hand out addresses and what a device is handed with one, which addresses are kept for which device, who holds a lease now, and what this box was itself leased on a port where it is the client. A server and a reservation are changed from here; a lease is made static from here. |
| **Network › DNS** | Which zones this box answers DNS for and whom it asks, and the names it answers itself ([DNS](#dns)). |
| **Network › NTP** | Where the box learns the time, which zones it serves it to, and whether the clock can be believed now ([NTP](#ntp)). |
| **Network › Routes** | The static routes, the default gateways, and the routing table the kernel has now ([Routes](#routes)). |
| **Network › Logging** | Where the box's log is copied to, and a test line for it ([Logging](#logging)). |
| **Network › Diagnostics** | Can the box reach it, by which way, what does each resolver say, what does it answer on? Ping, a live trace, DNS (and resolvers compared), a port scan and an HTTP check run from the box, each drawn as it runs beside its raw output, and the neighbour table ([Diagnostics](#diagnostics)). |
| **Terminal** (top bar, Ctrl `) | The box's CLI as you, in a drawer on every page or a page of its own ([Terminal](#terminal)). |
| **Network › Zones** | Which ports are in which zone and how the program is attached. |
| **Changes › Pending** | What your candidates change, group by group (a policy file, a test, a part of the system configuration), each diff with what the checks say on its lines, and the one Apply ([Changes](#changes)). |
| **Changes › Live** | The change that waits for its confirmation: whose, how long, and what the box says of each part since. |
| **Changes › History** | Every change that ended and how, every commit of the configuration's history, a version restored into your candidates, the change log and the history's remote. |
| **Settings › Backup** | The backups the box keeps by itself, with their schedule; the box's whole configuration as one file to download; and a backup, stored or uploaded, restored into your candidates ([Backup](#backup)). |
| **Settings** | The box's change rules, and what the System page showed: `fd`'s version, process and bundle state, the dashboard's sampling and history. See [Settings](#settings). |
| **Settings › Access** | Who may reach the box and how: the console's accounts and their roles, the console's certificate and where it listens, the SSH server, the zones that reach it, its host keys and everybody's keys. See [Access](#access). |
| **My account** | Yours, in the account menu: who you are, your password, your SSH keys and where they reach, what you chose for yourself (theme, rows, times, numbers, the start page, the editor), and your sessions. See [My account](#my-account). |
| **Settings › Monitoring** | The box's Prometheus endpoint: on or off, its port, HTTPS and its account, where it listens and why, a scrape configuration to copy, and one scrape to look at. See [observability.md § On an appliance](observability.md#on-an-appliance). |
| **Settings › Logs** | The journal of the box's own services (fd, f-confd, f-update, dnsmasq, chrony, the console, f-metrics, firstboot, sshd, rsyslog), filtered by unit, priority, range and text, new lines arriving while it is open, and an export of what is filtered. See [Logs](#logs). |

## What is measured, and what is not

Nothing is shown that nothing measured. That has consequences worth knowing before you read a number:

- **Allowed** and **Dropped** are what the zones' own programs returned, per second, wherever a zone says `stats = on` (`zone wan = [wan0] { stats = on }`, or on an `endpoints` zone; [fwl/05-observability.md](fwl/05-observability.md)). Allowed is what a program passed or forwarded; Dropped is everything it dropped, whoever decided. The counters start again at each policy load, which shows as a gap in the plot and never as a negative rate.
- **Received** takes Allowed's place when no zone counts: the kernel's interface counters, summed over the ports the policy filters, under that name. It is what arrived, including what was then dropped. A zone that does not count shows a dash or "not counting" on the Overview's ports table and on Network, Zones, never a zero.
- The drop table and the "by rule" and "by source" panels come from **drop events**, which a zone records only when its declaration says `drop_events = on` (a number is a rate, `on` is 100 a second for the box, and every zone that records names the same one). A firewall zone's records carry the interface and the TCP flags, which the table shows as a column when they are there. When no zone records, the Drops page says so with the line to add for each zone of the box, and Policy, Rules has a button per zone, *Enable drop events* (and *Enable stats*), that writes the declaration into your candidate: it goes through review, apply and confirm like any other change.
- Past the drop-event rate, drops are still counted (the drop rate includes them) and not listed. The line under the table says how many were recorded, how many were past the rate and how many were lost.

An empty table says which kind of empty it is. "No drops", "drop events are off" (with how to turn them on) and "`fd` is not answering" (with the reason) are three different pages.

## Changing the policy

Every change, from one rule in the builder to a rewrite in the editor, takes the same five steps.

1. **Candidate.** Your edits go into a working copy of the policy file (and of its tests), one per account, kept in the dashboard's state directory (`--state-dir`, `/var/lib/f/ui`). The policy file is not touched and nothing is locked while you edit. The toolbar says how many edits the candidate holds; Discard throws it away.
2. **Check.** `fwl check` runs on the candidate. What is shown is the compiler's own message with its line and column.
3. **Test.** `fwl test` runs the candidate against the policy's tests: the `.pkt` files in `tests/` beside the policy file ([fwl/10-testing.md](fwl/10-testing.md)). A policy with no tests says so; that is not a failure, and it is not a reason for confidence either.
4. **Apply, confirmed.** Changes › Pending shows the diff, the check and the tests, and applies only when the candidate compiles and no test fails (or the change rules let a failing test be overridden); the server refuses anything else whatever a page sends. Applying takes the same lock `einheit-f configure` takes, puts the candidate in place of the policy file and asks `fd` for a confirmed reload with the window you chose (5 minutes by default; the box's [change rules](reference/change-rules.md) set the default and the range, and may ask for a comment, every group ticked viewed, or a reason).
5. **Confirm, or it reverts.** Until somebody confirms, the bar counts down and Changes › Live shows what the box has measured since: ports armed, connections tracked, drops recorded, the policy's counters, and that the page you are reading was just served to you. Confirm keeps the change. Revert now, or the window running out, puts the previous bundle back in the packet path and the previous text back in the file; the candidate stays, so its author can see what it was and try again.

**Who may.** Operators and admins change things; a viewer sees every page and no control, and the server refuses a viewer's request whatever it is. Every step is written to the dashboard's change log (`changes.jsonl` in the state directory) and to its journal with the account, its role and the address it came from.

**The dashboard and the CLI.** They share the lock, the file and the pending change: the confirm window is `fd`'s, and `fd` says whose it is. While a dashboard change is unconfirmed, `einheit-f show status` names it with its account and the time left, `einheit-f configure` and every changing verb are refused and say what is waiting, and `einheit-f confirm`, `rollback now` and `extend` end or lengthen it; the dashboard records who did. The other way round, a change applied with `einheit-f commit confirmed` or a single `set rule` appears in the bar here as the pending change and is confirmed, reverted or extended from it. While somebody is in `configure`, Apply is refused and says so. A candidate started before somebody changed the policy elsewhere is not applied until it is rebased (Changes › Pending offers *Rebase*), so one change never silently undoes another.

**What is immediate.** Lifting a ban from a drop's inspector (`table forget`), forgetting tracked flows and setting an idle timeout on Traffic › Connections are not policy changes: `fd` does each at once, there is no window and nothing to revert, and the dashboard says so before it asks. It is on the change log like everything else. "Allow this" from a drop is not immediate: it opens the builder with the rule filled in, as a candidate.

**What the box needs.** `fd` writes the policy file: an apply hands it the candidate as text (a policy directory's changed files, and those that are gone), and `fd` keeps what the files held and puts them back on a failed compile, a revert and the deadline. The dashboard writes only its own state directory (`/var/lib/f/ui`, which its unit creates); where it cannot write that, every policy page is read-only and says why. *Through 0.18* the dashboard wrote the policy file itself, which the packaged unit (`www-data`, a read-only file system) never allowed, so on an installed box these pages were read-only.

### A policy in several files

The policy may be one file (`/etc/f/rules.fw`) or a policy directory (`/etc/f/policy`: `main.fw` and the files its `import "<path>.fw"` lines name, `zones/<zone>.fw` for each zone after a split, renamed and reorganised as you like; [FWL_V04_SPEC.md § Policy directories](FWL_V04_SPEC.md#policy-directories-a-unit-in-several-files)). An appliance starts with the directory.

- **The Editor** has a tab per file, by its path: `main.fw` first, then the files it imports in the order of its import lines, then the tests. An import line in `main.fw` is a link: click the file's name, or press Ctrl+Enter on the line, and its tab opens. The files are checked together, as `fd` compiles them: a problem is listed as `servers/web.fw:12:9` and marked in its file, and a click opens that file at that line. *New file* (`+`) makes a file by the path you give (`office.fw`, `servers/web.fw`) and an import line for it at the end of `main.fw`; *Rename* gives the open file another name and changes its import line with it; *Delete* takes the file away with its import line. Each is one edit of your candidate, and `main.fw` keeps its name. A file saved empty is taken away with its import line. A `main.fw` that imports nothing (the older form, `zones/<zone>.fw` in the order of the declarations) is given its zone files' import lines by the first new file, which changes nothing in the text. A link to a line of the policy from elsewhere (a rule, a table, a forward) opens the file that line is in.
- **The builder** edits the whole policy and every edit lands in the file it belongs in: each line in the file of the lines around it, so a rule in the file that holds its zone's block and a declaration where the declarations are; a new zone's declaration in `main.fw` and its blocks in a file of their own, `zones/<zone>.fw`, imported by `main.fw`. Nothing else is touched: a file the edit did not reach keeps its text byte for byte. A row's line is its line in its file, and the page's *Editor* opens the file that holds the zone's blocks. An edit the files cannot hold (a zone's block moved above another zone's whose declaration comes first) is refused and says why.
- **Split by zone** and **One file** (the Editor's toolbar) turn your candidate into the other form: the same text, comments and order kept exactly, so the same program. The review says that only the form changes; applying it hands `fd` the new files, takes the old ones away and switches `fd`'s policy source with them, all of it inside the one confirm window, and a revert or the deadline puts all of it back.
- **The review and a change's page** show the diff file by file: each changed, added or removed file with its own diff, and the files that did not change named in a line.
- **Drops** name the deciding rule by file and line (`zones/wan.fw:17`), and the code around it is that file's; Policy › Loaded shows a rule's file and line.

### Feature switches

The console obeys `/etc/f/features.yaml` ([reference/features.md](reference/features.md)), the file `f-confd` and the CLI obey. A feature that is off is not in the console at all: its navigation entry and its entry in *Go to a page* are gone, its forms, panels and CLI lines are not rendered, a GET of one of its pages is the console's own 404, and a POST to one of its routes is refused with 403 and the reason. That is decided on the server before a handler runs (`GateRoute` in `adapters/ui/src/views.cc`, from `ConsoleSurfaces()`), not by hiding anything in the page. With `policy-edit` off the policy is read and not changed: Loaded, Counters and a table's entries stay; the builder, Forwards, the editor, the policy's groups in Changes, its record pages and the change log go. `dns`, `ntp` and `log-forwarding` each take their page of Network with them, `forwards` takes Policy › Forwards, and Network › Routes goes with `interfaces`. The download and the restore of a file on Settings › Backup have no switch; the backups the box keeps by itself go with the `backups` feature. The review of a system change is `ValidateOnBox`, so it says what `f-confd` will say. The System page names the active profile. The file is read again whenever it changes.

### The builder

The builder is one column: the rules of one zone, in policy order, the first rule that decides a packet deciding it. The zone is chosen in the toolbar's picker (press `z`, type a few letters of its name or of one of its ports, Enter): each zone is listed with its ports, how many statements its block has and, where it counts its verdicts, what it drops per second now, so thirty zones are as easy to reach as two. A rule is always read in full: its parts in columns, a statement the form cannot hold as FWL across them and wrapped, its comment on a line of its own under it. The action is its keyword in the colour the editor gives it, with an edge of that colour on the row. Below 640 px of width a rule is a card with one line that says it (`tcp  any → any :443`) and buttons to move it up, down and to open it. *Add rule* (in the toolbar and under the list, or `n`) opens the form as a sheet over the list, the whole screen on a phone; a click on a rule, its edit button or Enter on the selected rule opens it on that rule, and Esc closes it. The form holds an action (`allow`, `drop`, `reject`, `count`), a protocol, a source and a destination (each any, an address or prefix, or a table), one or several destination ports, a rate limit per source and a comment; under it is the FWL the rule writes, as you type.

- **`reject` is drawn beside `drop`, never as it.** A reject is a drop that answers the sender, so it stays in the warm colours: its word is orange where `drop` is red, and the edge of its row is drawn twice where a drop's is drawn once, so the two are told apart without their colours. The same holds wherever an action is shown: the builder, Policy › Loaded (a rule and `default reject`), the source in the editor, and the inspector of a drop, which says *Rejected by a rule* and what a reject does when the rule that decided was one. A reject is counted and recorded as the drop it is; the rule's own word is what says which of the two a packet met.
- What `einheit-f set rule` can say, the builder writes with the same code, in the same words and at the same place: after the last rule that carries an `if`.
- A statement the form cannot hold (a conntrack match, `remember`, a redirect, anything with `or`) is shown as highlighted FWL. It can be moved or removed whole, opened in the editor, or edited in place as FWL; the builder never rewrites what it cannot read back exactly.
- **FWL as written.** The Add-rule sheet has a second mode, *FWL*: one or more statements of the zone's block, typed or pasted into a small FWL editor (the Editor's highlighting and diagnostics), with a position. Every row has *Insert FWL above* for the same at that place. *Check* and *Add FWL* compile the candidate with the text in it first; a problem is marked on the line and column of what was pasted, and nothing enters the candidate until it compiles. The text goes in as written: its comments, its continuation lines and its order, with only a common indentation and empty lines at either end taken off. A pasted statement the form cannot hold becomes a read-only row as above; opening it shows its FWL as written (with its comment), to change and save in place. The CLI's `insert rule <zone> [at <n> | replace <n>] <fwl>` does the same, the FWL as words or on stdin.
- **Reordering.** Drag a rule by the grip at the start of its row (mouse, pen or touch): the row dims, a line shows where it will land, and the list scrolls when you reach its edge. Esc cancels. From the keyboard, focus the grip, press Space to pick the rule up, the arrows to move it, Space to drop it, Esc to cancel; each step is announced to a screen reader. Move up and Move down in the sheet, and Alt+Up and Alt+Down on the selected rule, still move one place; where there is neither a mouse nor an Alt key (a phone, a tablet) each rule has its own up and down buttons. A move is one edit: the statement and the comment directly above it, and nothing else; the review shows it as a move, not as a removal and an addition. The zone's `default` has no grip and nothing moves below it: nothing after it would ever be reached.
- **After a move the row says what the tests make of it.** The first rule that matches decides, so an order is a meaning. The policy's `.pkt` tests are run on the new order at once and the result is under the list: "3 of 3 pass", or which tests fail now. A candidate with a failing test cannot be applied.
- **Proxies.** Under the rules, *Proxies* lists the proxies the policy declares (`upstream <name> { address = ... port = ... }`), each with its address, its port, how f connects to it (*Connects*: a PROXY v2 header, or from the client's address for a `mode = transparent` one) and the lines of the rules that hand it connections. *Declare a proxy* adds one (a name, an IPv4 or IPv6 address, a port, and *Connects*), its edit button changes where an existing one is (a proxy keeps its name), and its delete button takes it out, which is refused while a rule still hands it connections. These are `einheit-f set upstream` and `no upstream`, written with the same code into your candidate; a proxy declared with a `mode` the form does not write is opened in the editor instead. A transparent proxy's route to the clients must go through the box ([the howto](howto/hand-connections-to-your-proxy.md#a-proxy-that-reads-no-header-mode--transparent)). The rule form's *hand to proxy* picks from these, and says to declare one below while there is none.
- **Observing a zone.** Under the list, each zone says whether it records drop events and whether it counts allowed and dropped, with a button for whichever is off. The button writes `drop_events` or `stats = on` into the zone's declaration in your candidate.
- The **Hits** column has a number only for `count` statements: `fd` reports the policy's counters and no hit count per rule.
- Blocks of an `endpoints` zone (`@tc_ingress`, `@tc_egress`) and zone declarations are edited in the editor; tables have a page of their own (below), and the form's "in a table" list ends with *new table…*, which declares one in the same candidate and comes back to the rule with it chosen. A port forward has a page of its own, Policy › Forwards (below): in the builder its two statements are rows that can be moved or removed whole and are not rewritten.

### Port forwards

Policy › Forwards lists the port forwards of your candidate, by the zone they arrive on: the port, the machine and port it goes to, the zone that machine is in, and the source it is restricted to or *anyone*. A row your candidate adds or changes is marked `candidate`, and a forward the loaded policy has and your candidate does not is named in a line over the list.

A forward is two rules with one guard, a `dnat` that rewrites the destination and a `redirect` that emits the frame into the target's zone ([howto/forward-a-port.md](howto/forward-a-port.md)). The page writes the pair as one edit of the policy candidate with the function `einheit-f set forward` uses, at the place that verb puts it, so both halves always carry the same guard and what the console wrote is what `einheit-f no forward` finds. Nothing changes on the box until the candidate is reviewed, applied and confirmed, as for a rule.

| Change | In the sheet | The same from the CLI |
|---|---|---|
| A new forward | **Add forward**: the zone it arrives on, `tcp` or `udp`, the port, the target's address, the target's port (empty: the same port), a source (empty: anyone) | `set forward <zone> <proto> <port> <address>:<port> [from <prefix>]` |
| Another target, port or source for one | the pencil on its row; the pair is replaced in one edit, so no candidate holds neither or both | `no forward` and `set forward` |
| A forward removed | the bin on its row; it asks first and says that both rules go | `no forward <zone> <proto> <port>` |

- **Also from inside.** A forward's sheet has *Also from inside*: the target's own zone then reaches it by the public address too (a hairpin, `set forward ... hairpin`), with an optional public address for a zone whose address is not static. Its row says so (`lan reaches it by 198.51.100.9 too (the server sees that address)`), and removing the forward removes it.
- **The zone of the target is not asked.** It is read from the system configuration: the zone of the port whose static network holds the address. A target that is in no zone of the box, or in two, is refused in the sheet with that said, and the sheet names the zones a target can be in.
- **One port to one port.** FWL's `dnat to <address>:<port>` names a single target port, so a range cannot be forwarded port for port: `8000-8010` is refused in the sheet with that reason. Add a forward for each port. IPv4 only.
- **What is refused where it is typed**: a port outside 1 to 65535, a target that is not an IPv4 address, a source that is not an address or prefix, a second forward of the same protocol and port on a zone, a target in the zone the traffic arrives on.
- **A `dnat` the form cannot hold is shown, not rewritten.** One whose guard is more than a protocol, a port and a source, one with no `redirect` after it, and one whose `redirect` carries another guard are listed as the FWL they are with what is wrong, and a link to that line in the editor. The last two are the half forwards the how-to warns about.

A viewer sees the list and no button. With `forwards` or `policy-edit` off ([reference/features.md](reference/features.md)) the page is not in the navigation, its address is the console's own 404 and its edits are refused by the server.

### Tables

Policy › Tables lists every table the loaded policy and your candidate declare: kind, size, where its entries come from (a file, by hand, or `remember` rules), how many it holds, and which rules read and write it, each a link to the rule. The kinds offered are the compiler's own list.

Two different things can be changed here, and the page says which is which every time:

- **A table's declaration is a policy change.** *New table*, *Change* and *Delete table* edit your candidate, and nothing happens on the box until it is reviewed, applied and confirmed. A new declaration is written after the last table, before the first block, where the compiler wants it. Deleting is refused while a rule still names the table, and the refusal lists the rules. A table "by hand" is declared `writable = true` with a file under `/etc/f/tables/`, which `fd` then keeps.
- **A table's entries are immediate.** One entry typed into the field above the list and Enter, *Paste a list*, *From a file*, *Remove*, *Replace all*, *Reload* and *Forget* are table writes `fd` does at once on the running policy, as `einheit-f table add` and its siblings do. Nothing is recompiled, there is no confirm window and nothing to revert. Each dialog says so, and each write is in the change log with who did it. A pasted list is read by the table's kind: what is not an entry is left out and listed with its line and the reason (*Replace all* refuses the whole list instead, because replacing with part of a list deletes what the rest was meant to keep).

**Filling a table.** Every row of the list says what can be done with the table's entries: *Add entries* for one you can fill, which lands in the field an entry is typed into; *Entries* for one you can only read; *Review* for one that is only in your candidate. The field says what an entry of the table's kind looks like, judges what is typed as it is typed in the words the write itself would use ("203.0.113.0/33: the prefix length is at most 32"), and Enter adds it; the focus stays in the field for the next one. The paste box counts its lines the same way before anything is sent, and a file is read in the page and shown in the paste box first.

**A table that cannot be filled says exactly why, and offers the step that changes it.** One that is only in your candidate: apply the candidate (*Review*). One that `fd` fills from a file and nothing else: *Make writable* puts `writable = true` into its declaration in your candidate, and after that is applied it can be filled here and with `einheit-f table add`. One that rules write (`remember`): entries can be forgotten, none can be added, and *New table* declares one that is kept by hand.

A learned table (written by `remember`) shows each entry's age and the time it has left; an entry can be forgotten before its time, and the rule writes it again if the same thing happens again. A table fed from a file that is not `writable` can be reloaded and nothing else. Entries are those of the running policy: a table that exists only in your candidate has none yet.

Operators and admins may do both; a viewer reads.

### The editor

The candidate's source in CodeMirror 6 (MIT; the bundle is built by einheit-ui's `tools/build-cm6.sh` and served by the dashboard, as everything is: nothing is fetched from another host).

- **Highlighting** by the same tokens as the documentation and the rest of the dashboard.
- **Completion** (as you type, or Ctrl+Space): keywords, the packet fields with their type and a line of documentation, protocols, conntrack states, the builtins, and the zones, tables and counters this policy declares. The list is generated at build time from `fwl` itself (`adapters/ui/tools/fwl_vocab.py` reads `fwl/ast.py` and `grammar.lark`), so it is the compiler's list.
- **Diagnostics**: a moment after you stop typing, the text is checked by `fwl check` on the box and its message appears on its line and in the panel beside the source. Where the compiler says "did you mean", that is offered as a fix.
- **Tests**: each `.pkt` file is a tab. *Run tests* saves and runs them against the candidate and lists each case with the failing oracle's message. *New test* starts one from a template.
- **Outline**: tables, zones and blocks; click to go there.
- Ctrl+S saves into the candidate. *Review* is the way on.

## Changes

*Changes* is a section of its own in the navigation (`g c`), between Network and Settings. Whatever a change touches (a rule, a zone's file, a test, an address, a DHCP server, the time service, SSH) it is read, applied, watched and kept here, as one change. Its entry in the rail carries how many groups your candidates hold, or, while a change waits for its confirmation, its countdown.

### Pending

Your candidates (the policy's, the system configuration's) as a list of **groups** on the left and the picked group's diff on the right, the way a code review tool shows a pull request.

- **Groups.** Under *Policy*, one per changed file of the policy (`main.fw`, `zones/wan.fw`, or the one file `rules.fw`) and one per changed test (`tests/guest-ntp.pkt`). Under *Network*, *Interfaces* (zones, ports, addresses, VLANs) and *Routes* (static routes and a port's gateway). Under *Services*, DHCP, DNS (forwarders and host records), NTP, SSH, Logging, and what a later f adds. Under *Settings*, the host name and the time zone. A line of `system.yaml` belongs to the group its keys put it in (`services.dhcp` is DHCP, `interfaces.eth0.gateway` is Routes). Each group says how many lines it adds and takes out, and marks one a check has something to say about.
- **The diff, three ways.** Side by side (what runs, the candidate), in one column, or in words. FWL opens side by side, a test in one column, a part of `system.yaml` in words: `lan: range 10.9.0.100-10.9.0.150 → 10.9.0.0/24`, `nas.lab.example → 10.9.0.7`, `password login on → off`, read from both documents as the model reads them, so a reordered list says nothing changed. What the model has no words for is said key by key. The choice is kept per kind of file in this browser. FWL is highlighted as in the editor.
- **Viewed.** Each group has a tick. With the change rule `review` on, Apply is refused until every group is ticked; the server keeps a tick for the group's content as it was shown to you, so a group edited afterwards is unread again (`6/12` in the toolbar and under the list). Ticks are yours: another account's are not counted.
- **The checks, as one strip:** *Compile* (`fwl check`), *Tests* (`fwl test`, passed of all), *System* (the validator, `einheit-f check system`, as `f-confd` will judge it on this box), *Services* (the services the change touches; their own checkers, `dnsmasq --test`, `chronyd -p`, `rsyslogd -N1`, `sshd -t`, are run by `f-confd` at the apply, before anything is written), and *Base* (what your candidate was started from: the change it goes onto, `after #43` while another waits, or *Rebase* when the policy changed underneath it). Each opens what it found. What a check says about a line is also under that line, in its group: a compile error under its line, a failing test under the line that made it fail (`fwl test` names the line that decided, and the note goes under the line the change put in before it), a validator's warning under its key.
- **Discard** a group (its file, or its part of `system.yaml`, goes back to what runs) or all of it, after a dialog.
- **Apply…** opens a sheet: what goes, section by section; the checks; what the box's [change rules](reference/change-rules.md) ask of this apply (every group viewed for `review`; with `tests: override-reason` an override of the failing test and a reason; a comment for `comment`); and the window, with only the windows the rules allow. Apply puts the policy part to `fd` and the system part to `f-confd`, with one window: when `f-confd` refuses its part, the policy part is put back at once, so nothing of the change runs.
- **On a phone** the list comes first and a group is a screen of its own with Back. Apply is in a footer under the list (`12 groups · 1 test fails · Apply…`) that opens, on a tap, into the same fields.

### Live

The change that waits for its confirmation, as one change with a number (`#42`).

- **The bar on every page** leads with the countdown, says *UNCONFIRMED*, whose change it is (you, or the account with its avatar, and where it came from: the console, the CLI, the terminal), what it is for and what it touched, and offers *Confirm*, *Revert now* and *Extend* (+5 min, +15 min, or the longest window the rules allow), each for those who may change things. A thin line under it runs out with the window.
- **On Live** the bar keeps its countdown and drops its buttons: they are on the page, over the list. Each group says what the box has measured of it since the apply (the policy armed on its ports and the drops since, a service's unit running, a port up) with a mark in the list.
- **Somebody else's change** is amber like any: the bar names them, *Confirm* and *Revert now* ask first in a dialog that names them, and the history records who ended it. Your Apply waits (*Waits for #43*) and the strip's Base says *after #43*. When their change was kept and your policy candidate was started before it, *Rebase* makes what runs now its base; read the diff again.
- **What is not offered, and why.** `f-confd` has no verb that lengthens a window, so a change with a part of `system.yaml` has no *Extend*. A system candidate started before the configuration changed underneath it cannot be rebased: discard its groups and make them again. A change made with `einheit-f` is taken up as the live change with whose it is and what it touched; the console holds no diff of it.

### History

Every change that ended (*confirmed*, *reverted*, *expired*), newest first, with the one that waits on top, and every commit of the configuration's history in git that is not one of them (an import, a change made while the console was not running). A row says who, from where, when, what for, what it touched and how it ended; the filter takes any of them. The picked change shows its commit (when the box keeps a history in git: [howto/keep-the-configuration-in-git.md](howto/keep-the-configuration-in-git.md)), who and from where, the window, how it ended and by whom, the checks at its apply and an override's reason, and its groups' diffs. *Restore this version*, on a commit that is not what runs, asks first and puts that version's system configuration and policy into your candidates, checked against this box as a backup is; nothing is applied, and Pending shows what was staged. *Log* is the console's change log (every apply, confirm, revert, table write, backup and terminal session, with who and from where), *Remote* is where the history is pushed and the box's deploy key. Everybody reads the history; a restore, the remote and a push are an admin's, and the server refuses everybody else.

**Remote** says where the history is pushed, to which branch, how the last push went (*up to date*, *behind*, or *failed*, with why and when it is tried again behind *more*), and the server's host key, pinned at the first push. The box's **deploy key** is shown to copy into the server. On *Remote*, an admin sets the remote (an SSH address; HTTPS is refused with the reason) and the branch, stops pushing, and pushes now. Everybody reads the history; the remote, a push and a restore are an admin's, and the server refuses everybody else.

The history and its routes go with the `history` feature; the console's own record of changes stays without it.

### Where the old pages went

Policy › Changes, the policy review, Network › Change and Settings › History are this area now, and their addresses lead here: `/policy/review` and `/network/review` to Pending (or Live), `/policy/changes` and `/settings/history` to History, a change's page (`/policy/changes/<id>`, with what the box measured since its apply) to `/changes/record/<id>`. A page's *Review* button leads to Pending.

## My account

*My account* is the first entry of the account menu (the initials at the top right), and *Go to a page* (Ctrl K) finds it. It is every signed-in user's own, a viewer's included, and holds nothing that is the box's: the box's settings are under [Settings](#settings).

**Who you are**: your name, your role and what it may change. Your role is an admin's to set, under [Settings › Access](#access).

**Password** (with the `console-users` feature on): your current one, and the new one twice, 10 characters or more. The current one is checked by the console against the accounts file, the new one is hashed there and handed to `f-confd`, which writes the file. A new password ends every session of your account, the one you changed it from included: the next page is the login. Five wrong current passwords in a row and the form waits fifteen minutes.

### SSH keys

Yours, for an admin and an operator; a viewer has no SSH and has no such part. Paste the line of a `.pub` file, or choose or drop the file, and *Add*. The field judges a key where it is pasted, with the same words the box uses: ed25519, ECDSA (P-256, P-384, P-521), RSA of 3072 bits or more and the two security key types are taken; options before the key (`command=`, `from=`), certificates, DSA and short RSA keys are refused, and a private key is named as one and never sent (a private key file that is chosen is not even read into the page). Each key is listed with its fingerprint, comment, type and size, and when and by whom it was added; the bin takes it away at once.

With a key you sign in as `ssh <you>@<box>`, into `einheit-f` with your console role, once the box runs SSH (Settings › Access › SSH). The word beside *SSH keys* says where you stand: *active*, *kept* (the box does not run SSH yet), *no key*. [security.md § SSH on an appliance](security.md#ssh-on-an-appliance) has what that account is.

Beside the keys, **Where they reach**: the name you sign in as, into what, whether the box runs SSH with f and on which port, and the zones whose policy admits it. These are the box's to set (Settings › Access › SSH); here they are only said.

### My preferences

They are yours alone. They are kept on the box with your account (one small file per user under `prefs/` in the dashboard's state directory), not in the browser, so the console looks the same from every machine you sign in from. Every role sets its own; nobody needs to be an admin for it.

| Preference | Choices | Default |
|---|---|---|
| **Theme** | Dark, Light, or System: whichever of the two this browser's system is set to, followed live. | Dark |
| **Rows** | Comfortable, or Compact: smaller rows, text and spacing, for more on one screen. | Comfortable |
| **Start page** | The page a login lands on. A link to a page still opens that page. | Overview |
| **Times** | Absolute (a date and a 24 hour clock) or Relative ("5 min ago", with the exact moment in the tip). | Absolute |
| **Time zone** | This browser's, or UTC, which is marked as UTC. The clock in the status bar follows. | Browser |
| **Numbers: Style** | Grouped (the whole number, its thousands apart: `100,000`) or Compact (`100.0k`, `1.2M`, `3.4G`). | Grouped |
| **Numbers: Separator** | What stands between the thousands: Browser (what this browser's language writes), `1.000`, `1,000`, `1 000` (a narrow space) or `1000`. | Browser |
| **Numbers: Bytes** | Binary (KiB, MiB) or decimal (kB, MB). | Binary |
| **Editor theme** | The console's own, or always Dark, always Light, or Contrast. | Console |
| **Vim keys** | Modal editing in the policy editor: normal, insert and visual mode, motions, `:w` to save into your candidate. The mode is shown under the text. | Off |
| **Font size** | The editor's text, 11 to 22 pixels. | 14 |
| **Wrap lines** | A long line continues on the next row instead of scrolling sideways. | Off |
| **Tab width** | 2, 4 or 8: the columns a tab is drawn as and the spaces the Tab key indents by. | 2 |
| **Spelling** | The browser's own spellcheck in FWL comments, in the editor and in the Rules page's FWL sheet, and nowhere else. Off: nothing there is spellchecked. | On |

Code is never spellchecked. The editor, the Rules page's FWL sheet, the editor's find field, the terminal, every typed field (an address, a prefix, a port, a name, a key) and every field marked as not prose say so to the browser (`spellcheck=false`), to a phone's keyboard (no autocorrect, no capitals) and to Grammarly and LanguageTool, which read attributes of their own (`data-gramm`, `data-enable-grammarly`, `data-lt-active`). An extension works on the whole editable element, so it is kept out of comments too; only the browser's spellcheck can be limited to them (`adapters/ui/assets/fwl-code.js`, `adapters/ui/assets/codefields.js`). Chromium underlines a misspelt word of a comment once something is typed in a comment, and never a word of the code. A rule's comment in the rule form is prose and is left to the browser. `console_e2e.py --only spelling` checks all of it.

The theme and the density are written into the page by the server, so a page is drawn the right way the first time and nothing flashes. The theme button in the account menu sets the same preference.

Times are written your way where the console lists moments (the change log, a change's events, the overview's record). A drop's time stays the box's own clock with milliseconds.

[Numbers](#numbers) are written your way everywhere the console shows one. Times and numbers are chosen together, under *Formats*.

A start page you can no longer open (its feature was turned off, or your role changed) is treated as the Overview.

### Sessions

**This browser**: who it is signed in as, and how long a session lasts unused and at most. *Log out* in the account menu ends it; a new password ends every browser's. The console does not list your browsers one by one, so it cannot sign out one other browser alone.

**Your terminals** (an admin's and an operator's, with the `web-terminal` feature on): each terminal the console keeps for you, when it started, how long it has been idle, whether a page shows it, and why one ended. The bin ends an open one at once.

### Where the old addresses went

Settings used to hold the preferences, the keys, the certificate and SSH on one page. `/settings/prefs` (a page address; posting a preference to it still works) leads to My account › My preferences, `/settings/ssh/keys` to My account › SSH keys, `/settings/ssh` and `/settings/certificate` to Settings › Access, and a bookmark of the old page's sections (`/settings#my-preferences`, `#my-account`, `#ssh`, `#console-certificate` and the rest) is sent on to the same places.

## Settings

*Settings* is the last entry of the navigation (`g s`), and the second of the account menu. It is the box's: an admin changes it, everybody else reads what their role may read. The page itself has the change rules and what the box is; under it are [Access](#access), [Backup](#backup), [Updates](#updates), Monitoring and [Logs](#logs). The configuration's history is in [Changes › History](#history). Nothing of yours is here: that is [My account](#my-account).

Every control saves when it is changed; there is no Save button. The word "saved", or why not, appears beside it. What a setting does is behind the *i* next to its name.

### Change rules

What a change must have gone through before the box applies it: [reference/change-rules.md](reference/change-rules.md). Every role sees them. An admin has controls; `einheit-f set change-rule` sets the same rules, and a rule set in either place is in force in both at once.

In Changes the rules show as what they ask for: the windows offered are the ones inside the allowed range with the box's default selected, *Comment* is marked required when `comment` is on, every group has a *Viewed* tick that `review` asks for, and with `tests: override-reason` a failing candidate can be applied by ticking *Override the failing test* and giving the *Reason*. A refusal names the rule and where it is set.

A rule about something this box does not do is not shown and cannot be set from the console: with `policy-edit` off there is no `tests` rule and no editor preferences, and with nothing changeable from the box there is no *Change rules* section at all.

### This box

What the System page showed. `/system` still leads here. Three panels of key/value rows: the firewall daemon (its version and commit, its process and how long it has run, its memory, log level, autoreload, the bundle it runs and the last good one, what it does when a load fails, and whether the box forwards), this dashboard (how often it samples, how much history it keeps, since when, its series and the drop events it holds). Who is signed in is under [My account](#my-account). A label is a word or two; a value is short, a state is a word in its colour, a moment is written your way (the bundles' names are moments too), and what is long (why the box forwards, what the history keeps, what a role may change) is behind *more*.

### Access

Settings › Access is who may reach the box and how.

**Console users** (an admin's, with the `console-users` feature on): every account of the console and its role. An admin adds one (a name, a role, a password twice), gives one another role, sets another account's password, or removes one after the console's own dialog. These are `einheit-f set ui user`, `no ui user` and `show ui users`, asked of `f-confd`, which alone writes `/etc/f/ui-users`: the console may not write `/etc/f`. A removed account and an account with a new password have their open sessions ended at their next request; one whose role changed has the new role at its next request. Your own row has no control: your password is changed under My account, your role and your removal by another admin. The box always keeps an admin: removing or demoting the last one is refused.

**Console**: the console's certificate (its fingerprint, how long it is valid, whether the box made it or an admin installed it, and for an admin the form that replaces it, as `einheit-f set ui certificate` does), and where the console listens: its address, whether the policy chose it (`--bind management`: the first zone that admits the port and that no zone leaves through, with `console-lan` on) or it was given, and why. On loopback the page says how to reach it through SSH.

#### SSH

With the `ssh` feature on; an admin's to change, an operator's to read, a viewer has no SSH.

The box's SSH server, for admins to change and operators to read. **Server**: whether f runs sshd and whether it is up, the port, passwords (by default off once anybody has a key) and root's login (a break-glass key only, or not at all). A change is staged in your network candidate and applied from Changes with a confirm window, as `einheit-f set ssh` does; *Run SSH with f* is the first one, *To the system* gives sshd back. **Reached from**: each zone of the policy and whether it admits the port. The page never opens a port: *Admit* puts `allow if pkt.proto == tcp and pkt.dst_port == <port>` in your policy candidate, which goes through Changes like any rule, and a port no zone admits is refused. **Host keys**: the fingerprint of each of the box's host keys, to compare with what `ssh` shows on a first connection; the box's local console prints them too.

An admin also sees **everybody's keys**, with each account's state, and may take any away, and **root, break-glass**: keys that sign in as root, into a shell, meant to be kept offline. root also reads its own `.ssh/authorized_keys` (what provisioning wrote); the page counts those and leaves them alone.

## Interfaces

Network › Interfaces has one row per port, and a VLAN sub-interface under the port it rides on. Three sources answer three different questions and the columns keep them apart: the **kernel** says what exists, whether its link is up and which addresses are on it; the **system configuration** (`/etc/f/system.yaml`) says what address f gives it and which zone's DHCP, DNS and NTP it carries; the **policy** says in which zone its packets are filtered. Where they disagree the row says so: an address that is configured and not on the link, a port that is declared and that the kernel does not have. A port's panel says whether `fd` has its program on the port; when `fd` did not answer the page's question (it is not running, or it is busy loading a large policy) the panel says *not known: fd is not answering*, with the reason, and never leaves the line out.

A row opens the port beside the list. What can be changed there is exactly what `einheit-f` and `f-confd` can do, each through a candidate and a confirmed apply, each with the command that does the same:

| Change | Document | Applied by |
|---|---|---|
| The zone a port is **filtered in** | the policy (`zone lan = [...]`) | the policy pipeline: candidate, `fwl check`, tests, `reload firewall confirmed`, confirm or revert |
| Its **address**: static (IPv4 or IPv6, with its prefix length), DHCP client, or none | `system.yaml` | `f-confd`: `apply system confirmed`, confirm or revert |
| Its **default gateway**, for a static IPv4 address | `system.yaml` | the same |
| The zone whose **services** it carries | `system.yaml` | the same |
| A new **VLAN sub-interface** on it | `system.yaml` | the same |

Moving a port between policy zones changes which rules its packets meet, so it is a policy change and goes the way a rule does. A move that would leave a zone with no port is refused (FWL has no empty zone), with what to do instead. A VLAN sub-interface cannot be put in a policy zone: the firewall filters on the port, before the kernel strips the tag, so its parent goes in the zone and the rules match `pkt.vlan_id`.

**The gateway of a static uplink.** The address form has a *Gateway* field while the port's address is static: the port's IPv4 default route, `gateway:` in `system.yaml`, what `einheit-f set gateway <port> <address>` writes. The list shows it with the configured address (`192.0.2.2/24, gateway 192.0.2.1`). A save changes only what differs: another gateway with the address left alone is one edit, `set gateway`; an emptied field is `no gateway`; a port changed to DHCP or to no address loses its gateway with its static address, because a lease names the router. What cannot be a gateway is refused in the form, in the edit's own words: an address that is not a neighbour on the port's own subnet, the port's own address, an IPv6 address, and a second default route beside another port's gateway. There is no gateway field on a DHCP port, and none for IPv6: the box has no `gateway6`.

**The network pipeline.** An address, a gateway, a service zone or a VLAN goes into your candidate of `system.yaml`, written by the same functions `einheit-f set address`, `set gateway`, `set interface zone` and `set vlan` use, so it is the line the CLI would have written. *Review* leads to Changes › Pending, which shows each part as a group with its diff and the validator's verdict (`einheit-f check system`, with its SC codes) under the line it is about. *Apply* writes the file and has `f-confd` apply it with a confirm window: the countdown runs in `f-confd`, which survives your session, and if nobody confirms it puts the previous configuration back by itself. While the change is live the bar on every page counts down and offers *Confirm* and *Revert now*; the three ways it can end (confirmed, reverted, expired) are in the change log, as is a confirm made with `einheit-f confirm system`. One change waits at a time: a candidate that changes both the policy and the network is applied as one change with one window, and nothing else is applied while a change is unconfirmed.

**Where your session arrives.** The page says on which port the browser's session arrives (the port whose network holds the browser's address), marks that row, and warns in the port's panel and on the review when a change is about it. When the dashboard is reached through something on the box itself (an SSH tunnel, a reverse proxy: the browser's address is then `127.0.0.1`), it cannot tell, says so, and treats every network change as one that could cut you off.

**What is not offered, and why.** The system configuration has no MTU, no administrative state and no description for an interface. `einheit-f set mtu` and `einheit-f set link` change the live link at once, outside `f-confd`, with no confirm window and nothing that survives a reboot; a port switched off from a browser with nothing to switch it on again is not something this page does. A port whose addresses are the host's (`addressing: external`) has no address form. A VLAN sub-interface can be declared and not deleted: no verb does that. `f-confd` has no verb that lengthens a confirm window, so there is no *Extend* for a network change. `f-confd` writes `system.yaml`: an apply hands it the candidate as text (`stage_system`), which it validates before keeping, and the dashboard writes nothing under `/etc/f`. `f-confd` holds the box's change rules against the apply itself, and refuses a candidate whose base is no longer the configuration that runs. *Through 0.18* the dashboard wrote the file, which the packaged unit never allowed, and the first revision a box ever recorded could be reverted only by its deadline.

## DHCP

Network › DHCP is the configuration of the box's DHCP servers: the **servers** and the **reservations**, both your candidate of `/etc/f/system.yaml`. What the page shows is what the file would say if your candidate were applied, and a row your candidate adds or changes is marked `candidate`. Who holds a lease now is [Traffic › Leases](#leases), a page of its own; the toolbar's count of leases leads there.

A server's row says what a client is handed, with the defaults filled in and named: `gateway 10.9.0.1 (this box), no DNS server, NTP 10.9.0.7, domain lab.example, 1 option`. "No DNS server" is the case to notice: the box is handed out as resolver only on a zone where it forwards DNS.

| Change | In the sheet | The same from the CLI |
|---|---|---|
| A server for a zone, or other settings for one | **Add server**, or **Change** on its row: ranges (first-last or a prefix, several separated by commas; the row's *Hands out* says the addresses a prefix stands for), lease time, any device or reserved devices only, gateway, DNS servers, NTP servers, domain, search list, and further options by number | `set dhcp`, `set dhcp gateway`, `dns`, `ntp`, `domain`, `search`, `static-only`, `option` |
| No server on a zone any more | **Remove server** in its sheet; it asks first and says its reservations go with it | `no dhcp <zone>` |
| An address kept for a device | **Add reservation**, the pencil on a row, or **make static** on a lease on Traffic › Leases, which opens this page's sheet with the lease's MAC, address and name | `set reservation <mac> <address> [<hostname>]` |
| A reservation removed | the bin on its row; it asks first | `no reservation <mac>` |

An empty field in a server's sheet is its default, and the sheet opens with what the file says, so a field left alone changes nothing: only what differs becomes an edit, each one listed on the review with its CLI command. A sheet refuses what it can judge on the spot (a range that is not two addresses, an address no server here serves, a MAC that is not one); what needs the whole document (a gateway off the segment, overlapping pools, an option the model has a key for) is the validator's, on the review, with its SC code, and a candidate it refuses cannot be applied.

Nothing on this page writes to the box. A save is an edit of your candidate through the same route an address takes (`POST /network/edit`), and it is applied from Changes by `f-confd` with a confirm window: check that a device gets its lease, then confirm. A reservation takes effect when the device next asks; until then its row says `holds 10.9.0.117 until it renews`.

**Uplink lease.** Where a port's address is `dhcp`, the bottom of the page shows, under that heading, what systemd-networkd holds for it: the address, the gateway, the DNS servers, who leased it and when, when it runs out and when networkd will renew it (`networkctl status <port> --json=short`, asked at most every five seconds). A zone that masquerades to that port leaves with that address and follows it when it changes.

**What is not offered, and why.** A lease cannot be released from here: dnsmasq has no command that takes one back, and the device would go on using the address. There is no renew button for the uplink: networkd renews by itself, and asking it to takes privileges the dashboard does not have (`networkctl renew <port>` on the box does it). DHCPv6 has no page because the box serves none.

A viewer sees both lists and is offered no button and no sheet. With the `dhcp` feature off ([reference/features.md](reference/features.md)) DHCP and Leases are not in the navigation, their addresses (the lease stream's included) are the console's own 404, and their edits are refused by the server.

## Leases

Traffic › Leases is who holds an address from this box's DHCP server, as it happens. It sits under Traffic beside Drops and Connections because it is looked at the same way, every day, to find a device; the servers it comes from are configured on Network › DHCP. The uplink's own lease stays on DHCP, with the configuration it belongs to.

**As it happens.** dnsmasq keeps its lease file open and writes it in place. The console, which already reads that file as itself, watches its directory with inotify (`LeaseWatch`, `adapters/ui/src/lease_watch.cc`), reads the file again the moment it is written, and tells every open Leases page over a WebSocket of its own (`/traffic/leases/events`, the framework's `EventStream` on its own route). What the socket carries is only a version: each page then fetches its rows with its own session, role and filter. Measured on `dhcpbox.py`, the page is told within tens of milliseconds of dnsmasq writing the file (`console_e2e.py --only dhcp` prints it). The page also fetches its rows every five seconds, and once a second the console looks at the clock for leases that ran out, which dnsmasq only takes out of its file when it next writes it. Nothing here needed a privilege the console did not have: no hook script, no change to how dnsmasq runs. Where the kernel gives no inotify, the console reads the file every second instead, and the page's *live* says which.

| Column | From |
|---|---|
| Address, MAC, Hostname, Expires in | dnsmasq's lease file; *Expires in* counts down every second |
| Maker | the first half of the MAC in the IEEE's list, where the box has it (Debian's `ieee-data`, which the package recommends, `/usr/share/ieee-data/oui.txt`); nothing is fetched. Without the list every row's maker would be empty, so the column is not drawn and the page's info says why |
| Zone | the statically addressed interface whose subnet holds the address, and the port the neighbour table last saw it on |
| Online | the neighbour table (`ip -j neigh show`, at most every three seconds): *yes* when the address answered a moment ago, *idle* when it is known and has not been asked lately, *no* otherwise |
| First seen, Renewed | the console's lease history, and the device journal `einheit-f show leases` keeps |

One search box (`/` goes there) matches address, MAC, host name, maker and zone as it is typed. The zone picker, *all, held, offline, static, gone* and *new, 1h* narrow the list; they are in the address bar, so a filtered list can be sent to somebody. Columns sort. A row whose content changed lights up for a moment. j and k move through the rows and Enter shows the device in the dock with its events. A row's actions: **make static** (the reservation sheet on DHCP, with the lease's values), **copy** (address, MAC and name), **ping** (Diagnostics with the address in its form), and the address's **connections** and **drops**. On a phone each lease is a card rather than a table to scroll sideways. A viewer sees every lease and no action.

**History.** Every lease event the console sees is kept, one JSON line each, in `/var/lib/f/ui/leases/events.jsonl` (the console's state directory): a device took an address, renewed it, let it go, let it run out, or took one another device held a moment ago (*conflict*). Thirty days and at most 20,000 events are kept. The Events panel lists the box's newest 40, read like a log: the newest at the bottom, where the panel stays unless you scroll up (as Settings › Logs does). The dock lists one device's, newest first. A device that let its address go stays on the page as *gone* for as long as the history remembers it. What happens while the console is not running is not in the history.

## DNS, NTP, Routes and Logging

Four pages of Network, each modelled on DHCP. Their rows are your candidate of `/etc/f/system.yaml`, a row your candidate adds or changes is marked `candidate`, and what the candidate drops is named in a line over the list. Nothing on them writes to the box: a save is an edit of your candidate (`POST /network/edit`), written by the function the CLI verb of the same name uses and listed on the review with that verb, and it is applied from Changes by `f-confd` with a confirm window. A sheet refuses what it can judge where it is typed (an address that is not one, a port out of range, a name with a space); what needs the whole document is the validator's, on the review, with its SC code. A save that would change nothing says so. What each page shows of the box itself (the clock, the kernel's routes) is read and never written. A viewer sees every list and no button or sheet. Each page goes with its feature ([reference/features.md](reference/features.md)): `dns`, `ntp`, `interfaces` for Routes, `log-forwarding`.

### DNS

| Change | In the sheet | The same from the CLI |
|---|---|---|
| A forwarder for a zone, or other resolvers for one | **Add forwarder**, or the pencil on its row: the zone, and the upstream resolvers by address (empty: the system resolver, which on a DHCP uplink is what the provider handed out) | `set dns <zone> [<upstream>...]` |
| No forwarder on a zone any more | **Remove forwarder** in its sheet | `no dns <zone>` |
| A name the box answers itself | **Add record** under Host records, or the pencil on a row: a name and its IPv4 or IPv6 address | `set dns host <name> <address>` |
| A host record removed | the bin on its row; every record of the name goes | `no dns host <name>` |

A forwarder's row says where it answers (the box's own address on the zone), whom it asks, and `nowhere` where the zone has no port with a static address. A forwarder that names resolvers and is saved with none is taken out and declared again, as it has to be at the CLI. Rebind protection (`stop_dns_rebind`) is shown where the file sets it; no verb sets it and neither does the page.

**Host records** are the box's and not a zone's: a name is the same answer on every zone the box forwards DNS for. The name is answered exactly (not what is under it), never asked upstream, and the address resolves back to it; a name has at most one IPv4 and one IPv6 address ([reference/system-yaml.md](reference/system-yaml.md#dns_hosts)). Renaming a record in its sheet removes the old name in the same edit. With records kept and no forwarder the page says that nothing answers with them.

### NTP

The **time service** is one row per zone: the upstream servers the box learns the time from (host names or addresses) and whether it answers NTP on that zone, which is a box to tick and never follows from naming an upstream (`set ntp <zone> [serve] [<upstream>...]`, `no ntp <zone>`).

**Clock** is what the kernel and chronyd say, asked again every five seconds: synchronised and within what error, not synchronised yet, no time source, or unknown, with the reason, chronyd's reference, the time the box believes and whether it has a battery clock. The four states are four different words, and only the first is drawn as good. It is about the configuration that is applied, not about your candidate; `einheit-f show time` says the same.

### Routes

**Static routes** are the `routes:` of the candidate: a destination prefix, the next hop, the port (named, or *worked out*: the port whose own network holds the next hop, as the box derives it) and a metric. A route is added and changed in a sheet and removed from its row (`set route <prefix> via <address> [interface <port>] [metric <n>]`, `no route <prefix>`). The default gateway of a static uplink is a route too and is listed with them; it is changed on its port, in Network › Interfaces, and its row links there.

**Kernel routes** is the routing table the kernel uses, IPv4 and IPv6, read from `/proc/net/route` and `/proc/net/ipv6_route` every five seconds and never written: the box's own networks, what a DHCP lease added, and the static routes and gateways once they are applied. A route that is configured and missing there has not been applied, or its port is down. A table that could not be read says so and is not shown as empty.

### Logging

The **collectors** the box's log is copied to as syslog: a host by address or name, a port (514) and a transport (`udp`, or `tcp`, which does not lose lines silently). `set log remote <host> [port <n>] [protocol udp|tcp]`, `no log remote <host>`. A row says whether the collector is applied (*copied to*) or only in your candidate.

**Send test** writes one line with a token into the box's own log (`einheit-f log forwarding test 7f3a9c21, asked by ada`) and tells you the token and where the applied configuration copies the log. The line takes the path every log line takes, so finding the token at the collector proves that path. The console opens no connection to the collector itself and cannot say whether the line arrived. It is an operator's or an admin's, at most one every five seconds, and there is none to send while no collector is applied.

## Backup

Settings › Backup has the backups the box keeps by itself, and does what `einheit-f save config` and `load config` do, with one difference on the way back.

**On this box** lists the backups in `/var/lib/f/backups` ([install.md § Backups](install.md#backups)), newest first: when, what took it (by hand and by whom, scheduled, or after a change), its size, the version of f that took it and the start of its digest. Each row downloads the backup, restores it and deletes it. *Back up now*, in the toolbar, takes one. The console never opens the store: it asks `f-confd`, which runs `f-backup`, and every download is on the change log. The *i* says what a backup holds and what it does not: no console accounts, no password hashes, no private key, and no encryption.

**Schedule** is *Off*, *Daily* or *Weekly* at a time of the box's clock (and a day), or *After a change*: after every applied change once its confirm window is closed, when the configuration differs from the newest backup. *Keep last* and *Keep days* are typed fields, 0 for no limit and never both 0; a backup goes when either says so, and the newest stays. *Save* sets both, and the panel says when the timer fires next.

Taking a backup and downloading one are an operator's or an admin's, as the download of the configuration always was; the schedule, a restore and a delete are an admin's, as restoring a file always was. A viewer reads the list. The server refuses what the page does not offer, and `f-confd` refuses it again for a client that says its role.

*Restore* on a stored backup does what a chosen file does below: the box checks it against this box and the page shows what it would mean, and *Stage* puts it into your candidates. Nothing is applied.

**Download** takes a backup: one file, named after the box and the moment (`fw-edge-01-20261208T120311Z.f-backup`): the system configuration, the policy and the daemon's own settings as they are on the box now, with a digest over them. Candidates that are not applied are not in it, and neither are the console's accounts. An operator or an admin takes one; it is on the change log.

**Restore** never writes onto the box. *Choose file* (or a file dropped on it) is read in the page and sent to the box, which refuses it before parsing when it is larger than 1 MiB or is not text, and after parsing when it is not a backup, was written in a format this build cannot read, or its digest does not match (a file that was edited or cut off). A backup that passes is joined to this box: the page says which box and version it came from and when, what it carries, each port it names with whether that port's hardware is here, and what the validator makes of its system configuration.

A backup that fits is then put into **your candidates** when you press *Stage*: its system configuration becomes your network candidate and its policy your policy candidate, replacing what they held, and the dialog says that first. Each candidate goes on through its own review, its own diff against what runs and its own confirm window, like any change; the page links both reviews. Nothing is applied from this page, by anybody. A backup whose ports are pinned to hardware that is not on this box, or whose system configuration has errors here, is not staged and the page says which; there is no "force" in the console (`einheit-f load config <file> force` exists for that). The daemon's settings in a backup are shown and not restored, as with `load config`. Restoring a backup is an admin's; the server refuses everybody else.

## Updates

Settings › Updates is the console's face of `einheit-f show update` and the `update` verbs ([install.md § Updating](install.md#updating)). Everybody reads it; only an admin changes anything, and the server refuses everybody else.

**This box** says the version installed, the channel, when the box last looked and whether that worked (why not is behind *more*), the repository's host (the whole address in its tip), and whether the repository's key is there. Under it an admin has the channel, *Stable* or *Testing*, and *Check*, which looks again. **Available** is the newest version in the channel with its size and what it changes, from the repository's signed index. *Download* fetches it; *Install* asks first, says what it costs (the console, `f-confd` and `fd` restart, and for a few seconds the firewall is off the ports and the box does not forward) and takes *Confirm within* in minutes, a typed field, 2 to 60.

While an update is in hand the page shows its steps (Download, Backup, Install, Restart, Check, Confirm) and asks for them again every two seconds. The update restarts the console itself: the page says so while it does not answer, and once the console answers again it offers to sign in again, because sessions are held in memory. f-update's state is on disk, so what the page shows afterwards is where the update is.

When the update is installed and checked, the page and the bar of every page say it waits to be confirmed, with a countdown and *Confirm* and *Roll back*, as for a policy or network change. Afterwards the outcome stays on the page (confirmed, rolled back and why, or a rollback that did not end healthy), with the **History** of every check, download, install, confirm and rollback: a table with one row each and fixed columns (when, in your time; what, with its icon; the outcome as a word in its colour; the version; who asked, or the box itself; the details on one line, with *more* for the rest). A moment inside a message is written your way too, and code in it is set as code.

**Debian security** says whether `unattended-upgrades` installs Debian's security updates on this box, how many were waiting at the last check, when it last ran, and that f's own packages are held and excluded from it.

The page and its routes go with the `updates` feature: a host or a Kubernetes node has neither.

## Diagnostics

Network › Diagnostics runs five tools on the box, from the box: what they reach is what the box reaches, through its own routes and resolver, which is the question when a zone says it has no internet. Each run shows two things side by side, a click apart: **View**, what the output means, drawn live as it arrives, and **Raw**, the program's own lines, with a button that copies them. Raw reads like a terminal: it opens at the newest line and stays there while you are at the bottom; scrolled up it stays where you are, and *jump to latest* (or End) goes back.

| Tool | Asks | The view | The program |
|---|---|---|---|
| **Ping** | target, count (1 to 100), every (0.2 to 5 s), size (0 to 9000 bytes), IPv4/IPv6, from a zone, don't fragment | sent, received, loss, min, avg, max and mdev, updated with every reply; a chart of each reply's round trip with lost probes marked; the errors (unreachable, and the MTU a "frag needed" or a too-long probe names, which with DF and a growing size finds the path MTU) | `ping -n -O` (iputils) |
| **Trace** | target, rounds (1 to 30), hops (1 to 30), IPv4/IPv6, from a zone, names or addresses | a hop table updated each round, mtr's columns: hop, address, reverse name, loss, sent, last, avg, best, worst and jitter (the mean change between two replies in a row) | `f-probe trace`, else `tracepath` |
| **DNS** | a name (or an address, looked up backwards), the type (A, AAAA, MX, TXT, NS, SOA, PTR, CAA, SRV, CNAME; no ANY), the server (the box's resolver, its forwarder, an upstream of it, another address), DNSSEC | one card per server: the rcode, the flags (`aa`, `ad`, `rd`, `ra`, each explained), whether the answer was validated, the query time, and the answer, authority and additional sections as tables with their TTLs; **Compare resolvers** asks the box's forwarder and each of its upstreams the same question and marks each card the same answer or a different one | `dig` (bind9-dnsutils) |
| **Scan** (admin) | target (an address, a network of at most 256 addresses, or a host name), the profile: the top 100 TCP ports, given ports, or services and versions | a progress bar from nmap's own reports, then each host with its state, its open ports with service and version, and how many were closed | `nmap -sT` |
| **HTTP** | a URL, http or https | the status, the address and HTTP version, a waterfall of the time it took (name lookup, connect, TLS, waiting, transfer), whether the certificate verifies and why not, and each certificate of the chain with its names and the days it has left | `curl` |

The trace is mtr's question. mtr itself cannot run under the console's unit: its prober `mtr-packet` carries a file capability, and the kernel refuses to execute such a file in a process with `NoNewPrivileges` and no capability to give it. f ships `f-probe` instead: an ICMP echo per hop over the kernel's unprivileged ICMP sockets, the router that dropped it read from the socket's error queue, and mtr's own `--raw` lines as its output, so the view reads either. Without `f-probe` the trace is `tracepath`'s, one answer per hop and no loss or jitter. For the same reason there is no arping: it needs a raw socket.

A tool whose program is not on the box says so in its form, with the package that holds it (the package recommends all of them), and its Run is off.

**A scan** covers the box's own addresses and its own networks, as the kernel has them. Anything else is asked about first, in the console's dialog; confirmed, it runs and is marked outside your networks in your history, the change log and the journal. It connects to ports (no raw packets, no OS detection, no scripts beyond the version probes `-sV` brings), gently (`-T3`, at most 300 packets a second), and UDP is not offered. It is an admin's.

**What a form may say.** The server turns each form into an argument vector and starts the program itself (`posix_spawn`, a full path from a fixed list of directories, an environment of three fixed variables, nothing on standard input). The page shows the vector it ran. A target is an IPv4 or IPv6 address as the C library reads one, a host name of letters, digits and hyphens joined by dots, a network where a scan takes one, or a plain http or https URL; it cannot begin with a hyphen, and it is passed after `--` where the program reads one. A name beyond ASCII is asked for in its `xn--` form. Every number has a range and every choice is one of a list; what is not is refused in the form, in the server's words, before anything runs. [security.md](security.md#network-tools-network--diagnostics) has the whole of what each tool may and may not do.

**Limits.** Two runs at a time on the box, one of them yours, and three seconds between two of your runs. Every run has a deadline (a ping's count times its interval and a little, ten minutes for a scan). A run that prints more than 1 MiB is ended and says so, a line is cut at 2000 bytes (an HTTP check's JSON line at 64 KiB), and the box keeps the last 5000 lines of a run. *Stop* ends the run you started, and whatever it started: each run is a process group of its own. Each run is on the change log with who started it, and in the journal with the address it came from.

**The stream.** The page follows a run over a WebSocket of its own (`/network/diagnostics/stream`): each line comes with a number, and what a tool's output means (a reply, a hop, a port) comes as an event beside the line it was read from. The socket is opened with your session, from this console's own origin, by an operator or an admin, and does nothing until the page has sent the session's CSRF token over it; every message after that asks the session again, so logging out or losing the role ends what the socket may do. When it drops, the page opens it again and asks for the run from the line after the last one it showed: nothing twice, and a note where the box no longer holds what it missed. A run started with a POST (`/network/diagnostics/run`) is the same run. Only the user who started a run may follow it, read it or stop it.

**Your runs.** A finished run is kept in the console's state directory (`/var/lib/f/ui/tools`, one file per run, readable by the console alone), the last 40 of each user for at most 30 days, with what it printed up to its last 3000 lines. The page lists yours: open one to see its view and its lines again, or fill its form with the same fields to run it again. `/network/diagnostics/runs` lists them and `?id=` reads one back.

**No privilege.** The programs run as the console's own service user (`www-data` under `NoNewPrivileges`, with no capability a diagnostic could use): ping and f-probe through the kernel's unprivileged ICMP sockets (`net.ipv4.ping_group_range`, which systemd opens to every group on Debian), tracepath with UDP probes, nmap with ordinary connections, dig and curl as any program. There is no helper, no sudo rule and no new capability for this page. On a box whose `ping_group_range` was narrowed, ping says `Operation not permitted` on the page, in its own words.

**From other pages.** Wherever a row shows an address there is a way here with the tool and the target filled in, nothing run until you press Run: a neighbour's ping, trace and (admin) scan; a lease's ping (Traffic, Leases); a flow's source ping and destination trace (Traffic, Connections); a drop's source, from its inspector (Traffic, Drops); an interface's gateway (Network, Interfaces). The address bar carries them (`?tool=trace&target=10.9.0.2`), so a link can be sent to somebody.

**Neighbours** is the kernel's ARP and IPv6 neighbour table (`ip -j neigh show`, or `/proc/net/arp` on a box without `ip`), read every three seconds and never written: each address the box has talked to directly, the MAC that answered, the port, its zone, and what the kernel last learned (`reachable`, `stale`, `failed`). An entry with no MAC was asked for and did not answer, which is what one looks here for.

Running a program is an operator's or an admin's, and a scan an admin's; the server refuses everybody else, and a viewer reads the neighbour table. The page has no feature switch.

## Terminal

The console has the box's CLI, `einheit-f`, in a terminal. The button in the top bar (the `>_` icon, on every page) or **Ctrl `** opens it as a drawer docked at the bottom of the page; the page stays usable above it. Drag its top edge to make it taller or shorter (or focus the edge and use the arrow keys), minimise it to its title bar, maximise it to the whole height under the top bar, open it on a page of its own (`/terminal`), restart its session, or close it. Its height and whether it was open are kept for you on the box with your other preferences, so they follow you from page to page and to another browser; whether it is minimised or maximised is remembered by this browser only.

**It is `einheit-f` as you.** The prompt is `<you>@f`, a command's role is yours (an operator's terminal refuses an admin's verb, as the CLI does at the box), and a change made in it is yours: the pending change and its commit say your name, as they do for a change you make with `einheit-f` over SSH (`confirm` answers `system change by <you>`; the console's bar says `<you>'s network change is live`). Every session is on the change log (`terminal opened`, `terminal ended` with how long and why) and in the journal of `f-terminal`.

**It follows you from page to page.** The session is the box's, not the page's: going to another page, the drawer opens there again on the same session and is given what it printed (its last 512 KiB) before anything new, so it is the same terminal. A dropped connection is taken up again where it left off. The page of its own is the same session too.

**Pages suggest, they never type.** A page may suggest a command (Rules suggests `show policy <zone>`, Drops `show drops`, Interfaces `show interfaces`, Diagnostics `show routes`): it is shown in the drawer's bar, and pressing it puts it at the prompt. A row may offer one (a lease's `show device <mac>` on Traffic, Leases). Neither presses Enter: that is yours.

**On a phone** the terminal is a sheet over the whole screen, with a bar of the keys a phone keyboard lacks: Tab, Esc, Ctrl C, Ctrl D, Ctrl R and the arrows. **Copy and paste**: select to copy with Ctrl Shift C, paste with Ctrl Shift V (or the browser's own paste). The terminal draws in the console's theme and follows a change of it; compact density draws it a size smaller. `einheit-f` there is mono with signals: text, labels and rules in the page's ink and greys, colour only for state (green for healthy, amber for unconfirmed, red for a failure), and f's red on the prompt's `>`. It writes them as the terminal's sixteen colours, and the drawer takes those from the page, so its output is the page's colours, dark or light. `theme list` has the others and `theme use psychotropic` (or any of them) switches for the session.

**What it may not do.** It runs `einheit-f --locked`: no shell (`shell` is refused), no `$PAGER` (long output, and `| less`, open the CLI's own pager, which runs nothing), no file named on the command line (`load config`, `set ui certificate`; a policy file is named, never given as a path), no macro or alias file, history in memory only. Ctrl-Z and Ctrl-\ do not stop it. [security.md](security.md#the-terminal) has how it is run and why it cannot be used to be somebody else.

**The editor.** `edit` (in a `configure` session) opens a file of the policy in the editor the box's configuration names: `set editor vim`, or `nano`, `vi`, `nvim`, `emacs`, `mg` or `zile`, set by an operator or an admin and applied like any system edit; `show editor` lists them and which are installed. vim and nvim work full-screen in the drawer, as do emacs and the others. An editor is a shell to whoever knows its escape, so here it runs in a sandbox on the sudoedit model: on a copy, as a user that exists only while it runs, with no network and nothing it can read of the box's or write but that copy, and in its restricted mode where it has one (`vim -Z`, `nano -R`). When it closes, the copy is checked with `fwl`, the change is shown, and `commit confirmed` installs it; a copy that does not compile is never written, and you are asked whether to edit it again or discard it. Your own `$EDITOR` plays no part. [security.md](security.md#the-terminal) has the sandbox in full.

**Limits.** Two terminals per user and eight on the box. A terminal ends when you close it, when the CLI ends (`exit`), after 15 minutes without a key typed, or after 8 hours. Ended, the drawer says why and offers a new one.

**Who has one.** An operator or an admin, on a box with the `web-terminal` feature (on for an appliance, off for the `host` and `kubernetes` profiles; [features.md](reference/features.md)). A viewer has no terminal at all: the console's pages are a viewer's way to look, and a read-only `einheit-f` limited to `show` would still be a root process taking typed input, for nothing the pages do not already show. With the feature off there is no button, `/terminal` and its socket do not exist, and `f-terminal` refuses.

## Connections

Traffic › Connections lists what `fd` tracks, newest traffic first, read again every two seconds: `einheit-f show conntrack` with a filter. Three columns say why a flow is still there. **Kind** is what its idle timeout is chosen by (`tcp-established`, `tcp-opening`, `tcp-closing`, `tcp-closed`, `udp`, `udp-stream`, `icmp`, `other`), **Idle** how long since its last packet, and **Timeout** the idle time after which the sweep forgets it, as `fd` applies it now. A flow listed by an `fd` older than the kinds has a dash in all three.

**How full the table is** is in the line under the list: `438 tracked · table: 436 of 65,536 flows (0.67%)`, with the IPv6 table beside it where the policy tracks IPv6. Above 60% full `fd` gives idle flows up early, and a line over the list says so with the share of every timeout it applies; a full table says that new flows are not tracked. The list itself shows at most 200 flows of at most 4,096 that `fd` lists, so the count of rows says nothing about the table.

**Timeouts** opens a sheet with the eight idle timeouts in seconds, each with what a flow of that kind is and the value in words (`86400`, a day), the fill level and how often the table is swept. An admin changes them there; *Apply now* sets only those that differ, with `fd`'s opcode 16, as `einheit-f set conntrack <kind> <seconds>` does. It is in force at once and `fd` writes it to `fd.yaml`: this is a setting of the running daemon, not a change that waits for a confirmation, and the sheet says so. A value that is not 1 to 2592000 seconds (thirty days) is refused in the sheet and nothing is set. Where the table is under pressure a kind also says the timeout that applies now. Everybody else opens the same sheet and reads the values.

**Forgetting flows** is an admin's, as `einheit-f clear conntrack` is. The bin on a row forgets that flow, in either direction, after a dialog that names it and says that it is immediate: its next packet is judged as one of a flow nobody tracked, so under a stateful policy the connection is cut. *Forget all* forgets every flow, yours to the console included, and its dialog does nothing until the words `forget all` are typed into it; the server checks for the words as well, so a request made without the page is refused the same way. Both are in the change log with who did it and, for all, how many flows went.

A viewer and an operator see the list, the fill level and the timeouts, and no button that changes anything; the server answers their requests with 403.

## Long lists

A box with dozens of ports, tens of zones and hundreds of VLAN sub-interfaces is the case these are built for.

- **Choosing a zone** is a picker wherever one is chosen: type any part of its name or of a port in it, move with the arrows, Enter. Each option says its ports, how many, and its rules; what you chose last is listed first. Traffic › Drops has one in its toolbar: the zone it picks is the page's zone filter, a chip like the others.
- **The interfaces** filter as you type (a name, an address, a MAC, a zone, `vlan 120`), sort by any column (a third click gives the grouped order back), fold a port's VLANs under it, and page by a hundred.
- **Selecting many ports**: tick rows, shift-click to tick the rows between, tick the heading's box for every row the filter shows, or type names and ranges into the select field (`eth1-eth24, eth30, wan*`). The bar that appears moves all of them to one zone as one edit of the policy candidate, declares a new zone for them (with a block that drops everything until it has rules), or takes them out of the policy.
- **The change log** filters by who, what or any word of the change, sorts by column and pages by a hundred.
- **Live tables** (connections, NAT, the Overview's ports) sort by a column and stay sorted while they refresh; drops, connections and NAT are filtered on the box and show at most 200 rows of what matches, with the count of the rest.

## Keyboard

| Key | Does |
|---|---|
| `Ctrl K` | Focus the page finder. Type, arrows, `Enter`. |
| `g o`, `g t`, `g p`, `g n`, `g c`, `g s` | Go to Overview, Traffic, Policy, Network, Changes, Settings. |
| `/` | Focus the page's filter. |
| `j`, `k` (or the arrows) | Move the selection in a table. |
| `Enter` | Open the inspector on the selected row. |
| `Esc` | Close a menu, leave a field, close the inspector. |
| `Space` | Pause and resume a live table. |
| `Alt ↑`, `Alt ↓` | In the builder: move the selected rule. |
| `Ctrl S`, `Ctrl F`, `Ctrl Space` | In the editor: save into the candidate, search, complete. |

A filter is free text (every word must appear in the row), or `key=value` followed by `Enter`, which becomes a chip: `zone=`, `src=`, `dst=`, `port=`, `rule=` (a line number or text of the rule), `proto=`, and on Connections and NAT `state=`. Filters and the time range are in the address, so a filtered view can be bookmarked or sent to someone.

### Time ranges

Every page that shows a period (the Overview, Traffic › Drops, Settings › Logs) has one time range picker: the period in words (*Last 1 hour*, *Today*, *9 Dec 10:00 to 14:30*) and its time zone, which is the zone of every other time of the console (the browser's, with its own summer time rules, or UTC where you chose it, named as the status bar's clock names it), a step back and a step forward by the period's own length, and **Now** while it is not live. It opens on recently used ranges (kept in this browser, per account), quick ranges (5m to 30d, Today, Yesterday, This week), a relative field (`last 3h`, `2d`, `90 min`, `1h30m`, or a start: `today`, `yesterday`, `14:30`) and a month calendar with **From** and **To**: a click on a first and a last day (the days between are shown as the pointer moves), or the arrows, `Page Up` and `Page Down` for the month, and `Enter`; the times are 24-hour, and the end of a day is `24:00`. Days the page has no data of are greyed out: before the journal's retention on Logs, before the console's history on the plots, after today everywhere. On a phone it is a sheet from the bottom of the screen.

The period is in the address as `from` and `to`: `now`, `now-1h` (any of s, m, h, d, w, mo, y), or an ISO time with its zone (`2026-12-09T10:00:00Z`; the picker writes UTC); `today`, `yesterday` and a time of day are read too, in UTC; an older link's `range=1h` still works. The grammar is one, in `adapters/common/include/adapters/fw/time_range.h`, for the CLI to read the same words. A period that has ended is read from the journal between its two ends, drawn where it was on the plots, and lists only its drops on Drops; on Logs it turns **Live** off. An end in the future is now; an address the box cannot read shows the default period and says why on the picker.

## Logs

Settings › Logs, for an operator or an admin (the lines carry addresses and user names, so a viewer is not offered the page and its routes refuse one; Settings › Monitoring stays every role's), shows the journal of the box's own services, up to 500 lines of the range (15m, 1h, 24h, 7d), read like a terminal: the oldest at the top, the newest at the bottom, and the list opens scrolled to the bottom. **Unit** chooses one of them, **Priority** the least urgent shown (*info or worse* by default; *debug* shows everything), **Text** what a line must contain, in any case and as written: it is never read as a pattern. The filter is in the address. While **Live** is on, a line a service writes is at the bottom within two seconds, and the list stays at the bottom while you are there; scrolled up, it stays on what you read (the oldest of the 1,000 lines a page keeps go from the top without moving it), and *N new lines, jump to latest* at the bottom, or End, goes back to the newest and follows again. *Live* off keeps the page still. **Text** and **JSON** export what the filter selects, up to 5,000 lines (and a mebibyte), as one line each or one JSON object each, oldest first as the page is.

The console reads no journal file and is in no group that may (`systemd-journal` would let it read every unit's log, sshd's failed logins with the names tried among them). It asks `f-confd`, whose socket it already reaches, and `f-confd` runs `journalctl` for the units of one list in its code (f-backup and f-history by their identifier when asked for alone, since a backup taken now runs inside f-confd's own unit) with an argument vector it builds: no unit, pattern or path the browser sends is ever passed on. While a page is open the console asks for new lines every two seconds and tells the page on its own WebSocket, `/settings/logs/events`, as Traffic › Leases is told; nobody watching, nothing is asked. It is not the Diagnostics run stream: that one carries one user's run, line by line, and a version on a topic is all a page of the journal needs.

## History, and its limits

`fd` keeps no history. The dashboard samples it every `--sample-ms` (one second by default) and keeps what it saw, *since 0.17* **on disk**, in its state directory (`/var/lib/f/ui/history/`), so a restart of the console, an update or a reboot keeps it:

| Kept for | Resolution | Ranges read from it |
|---|---|---|
| a day | every sample | 1h |
| 30 days | one-minute means | 24h, 7d |
| a year | one-hour means | 30d, 1y |

The Overview's time range picker chooses the period, a year at most ([Time ranges](#time-ranges)), and beside it what the plot is of: the box, one zone that counts its verdicts (`stats = on`), or one port. A plot is sent at most 1,000 points; a longer range is averaged down to that, and every number on it is written as you chose under [Numbers](#numbers).

- **On disk.** One file per series of a fixed size, about 550 KiB (a day of seconds, thirty days of minutes and a year of hours as 32-bit floats), written in place: a sample is four bytes written where its slot is, so the files never grow and the oldest point is overwritten when a ring goes round. The series of the box come first, then each zone's and each port's (`rx`, `tx`, allowed, dropped) and the policy's counters. Together they may take at most `--history-mb` (64 MiB by default: about 115 series; a box with four ports, four zones and five counters keeps 35 series in about 19 MiB). A series past that is kept for a day in memory only, as all of it was before 0.17, and Settings says how much is on disk and of how much. Files of series that are no longer recorded are removed, the least recently written first, when the files are over the budget as the console starts.
- **Across a restart.** What the open minute and the open hour held is written once a minute, so a restart loses at most a minute of the coarse tiers; the time the console was not running is a gap.
- A stretch in which `fd` did not answer is a gap in the plot, not a zero.
- When a counter starts again (a reload restarts the policy's counters and the drop tally), that sample has no rate: a gap, not a spike.
- Drop counts by rule and by source are kept per minute for a day. A single minute keeps at most 512 distinct sources; the rest are counted together as `(other)`.
- The Drops table holds the most recent 4,096 events and shows the newest 200 that match the filter.
- "Recent reloads" lists what the dashboard itself saw happen, plus `fd`'s start and last reload as `fd` reported them when the dashboard started. `fd` keeps no log of changes and none of who made them.

For more than a year, more series, or the box's history somewhere else, scrape it with Prometheus ([observability.md § On an appliance](observability.md#on-an-appliance)).

## Labels and alignment

A label is a word or two: *Address type*, *Restore*, *Choose file*, *Comment*, *Count*. What a label cannot say is behind the *i* of its panel or sheet, in the placeholder of its field, or in the qualifier beside its name (`VLAN ID · 1 to 4094`, `Gateway · optional`); a range that is refused is named in the refusal as well. A field's name never wraps: in a row of a form the names stand on one line and the controls on one line with one height, at every width.

A button looks the same wherever it stands and whatever element it is: its icon and its words are in its middle and in its own colour. The buttons in a panel's title bar have one size on every page, and so has a sheet's footer. A row of buttons keeps the standard inset from the border of what holds it, and a panel that is a form (an apply, with its buttons) is never squeezed: its column scrolls instead. A file is chosen with *Choose file*, the console's own button with the chosen file's name beside it, or by dropping the file on it.

`console_e2e.py --only polish` measures all of this on every page, sheet and dialog in Chromium and Firefox, in both themes and both densities, at 1440 and 390 pixels, and every other browser check measures it on the pages it draws.

## Numbers

Every count, rate and size the console shows is written the way you chose in *Settings*, *Formats*, by one formatter that the server and the page share (einheit-ui's `numbers.h` and `numbers.js`, held to the same output by `tests/number_vectors.json`): the server writes a page in your format before it is sent, and the page writes again what changes while it is open, so nothing flashes and a live value never changes its look.

- **Grouped** writes the whole number: `18,691` hits, `48,213/s`. **Compact** writes it short with one decimal: `18.7k`, `48.2k/s`, `1.0M` (999,950 is rounded up to the next letter, never written `1000.0k`). Under a thousand both write the number itself; a rate under ten a second has one decimal (`7.1/s`).
- **Packets and counts** take k, M, G (and T, P, E). **Bytes** are always written with their unit, as KiB and MiB or as kB and MB as you chose: `12.3 MiB`. **A link's rate** stays in bits a second (`412 Mb/s`), and **a duration** as the console writes it (`30m`, `24h`).
- **The separator** follows the language your browser asks pages in (its `Accept-Language`) until you choose one: `1,000` for English, `1.000` for German, a narrow space for French. Where it is a dot, the decimal mark is a comma (`1,2M`); otherwise a dot.
- **The exact value** of a number written short is in its tip (hover, focus, or a long press on a phone), and copying it gives the exact value. A table sorts such a column by the number, not by its text.

Where: the Overview's cells, its ports table, drops by rule and top sources; Policy, Rules (hits); Policy, Counters; Policy, Tables (entries and the maximum); Traffic, Connections (packets, and the fill level under the list); Traffic, Drops (the counts under the list); Traffic, Leases (held and gone); Network, Zones (allowed and dropped); the numbers in the rail (the drop rate, connections, translations, tables, counters, zones, ports, leases); and the box's memory on Settings, *This box*. The plots keep their own axis, which is always short.

## Typed fields

A field that takes an address, a prefix, a port, a number or a name says so in its markup (`data-w`, einheit-ui's `widgets.js`), and the same field is drawn the same way on every page: its name first, the control second, its refusal last, under the control. A value that is not one is refused when the field is left and before anything is sent, with `aria-invalid` and the refusal named by `aria-describedby`; the refusal is the server's own sentence wherever the server has one (`data-w-msg`, where `{}` is the value refused). What is pasted is tidied: spaces trimmed, a MAC written in colons, a list's spaces, commas, semicolons and line breaks made one separator. A number field that says what it takes beside digits (`data-w-units`) reads what a person writes: `100000`, `100,000`, `100.000` or `100 000` (`group`); that and `100k`, `1.5M`, `2G` (`si`); that and `64KiB`, `64kB` (`bytes`, where a bare `64k` is KiB or kB as you chose). A dot or a comma followed by three digits is your thousands separator when it is yours and the decimal mark otherwise (`1.500k` is 1,500,000 with dots between thousands and 1,500 with commas); without a letter after it, it can only be thousands. Such a field shows its number your way when it is not focused and the plain number while it is edited, and the server is sent the plain integer. A port, a VLAN ID, a prefix length, an option number, a count of probes take digits alone. A phone is offered the keyboard the field needs. Without the script every field is a plain input and the form posts as it always did: the server stays the authority, and a field never refuses what the server takes.

| Page | Field | Takes | Widget |
| --- | --- | --- | --- |
| Rules | Counter | a counter's name | `ident` |
| Rules | Destination port | ports and ranges | `port-range`, a list |
| Rules | Source address, Destination address | an address or a prefix | `ip-or-cidr` |
| Rules | Rate limit | packets per second, 1 or more: `1500`, `1,500`, `1.5k` | `int`, `si` |
| Rules | Comment | one line | `comment` |
| Interfaces | Address | an address with its prefix | `cidr` |
| Interfaces | Gateway | an IPv4 address | `ipv4` |
| Interfaces | VLAN name, VLAN ID | an interface name; 1 to 4094 | `ifname`; `int` |
| DNS | Upstreams | IPv4 or IPv6 addresses | `ip`, a list |
| DNS | Host record: Name, Address | a domain name; an address | `hostname`; `ip` |
| NTP | Upstreams | host names or addresses | `host`, a list |
| Logging | Host, Port | a host name or an address; a port | `host`; `port` |
| Routes | Destination, Next hop, Metric | a prefix; an address; a number, `1,000` too | `cidr`; `ip`; `int`, `group` |
| DHCP | Ranges | first-last pairs of IPv4 addresses, or prefixes (a /30 or wider, host bits clear) | `ip4-range`, a list |
| DHCP | Lease time | 600s, 30m, 12h, 2d | `duration` |
| DHCP | Gateway; DNS servers, NTP servers | an IPv4 address; several | `ipv4`; `ipv4`, a list |
| DHCP | Domain; Search domains | a domain name; several | `hostname`; `hostname`, a list |
| DHCP | Option number | 1 to 254 | `int` |
| DHCP | Reservation: MAC, Address, Hostname | a MAC; an IPv4 address; one name | `mac`; `ipv4`; `label` |
| Forwards | Port, Target port | one port | `port` |
| Forwards | Source | an IPv4 address or prefix | `ip4-or-cidr4` |
| Diagnostics | Target (ping, trace); Count; Size; Rounds; Hops; Ports; Address (DNS server) | an address or a host name; 1 to 100; 0 to 9000; 1 to 30; 1 to 30; ports and ranges; an address | `host`; `int`; `int`; `int`; `int`; `port-range` list; `ip` |
| Connections | the eight timeouts | seconds, 1 to 2592000: `86400`, `86,400` | `int`, `group` |
| Settings | Certificate, Private key | PEM text | `pem` |

Left as they are, and why: the DHCP option's value (an address, a text or several: the server reads it by the option's number); a forward's target address (it may carry its port, `10.10.0.20:8080`, which no type takes); a table's entry (its kind is the table's, and fd judges each entry as it is written); the review's comment and reason (an empty one is refused by the server in words that name the change rule asking for it); the numbers of Settings (native number fields that save as they change, bounded by the browser); filters and searches; the editor; and the setup and login pages, which load no script of the console. Every choice (zone, protocol, action, transport, confirm window) is a native select, and a file is chosen with the console's own button with the file's name beside it.

`/dev/widgets` in a development build shows every type in every state (empty, filled, focused, refused, disabled, read-only); `console_e2e.py --only widgets` checks it in Chromium and Firefox against the vectors einheit-ui's C++ validators are tested with.

## Dialogs

The console never opens the browser's own `confirm`, `prompt` or `alert`. Whatever it asks, it asks in its own dialog: focus stays inside, Esc closes it, Enter presses its primary button, and focus returns to what opened it. A dialog for something destructive or immediate says what will happen before the button that does it (discarding a candidate, removing a rule, reverting now, lifting a ban, any table write). A field is checked where it is typed: a new test's name takes letters, digits, `-` and `_`, gets its `.pkt` once, and is refused if a test of that name exists. Leaving the editor with unsaved text is asked about when you follow a link of the page (*Save and leave*, *Leave without saving*, *Stay*); closing the tab is not, because the only way to ask then is the browser's dialog.

## Requests that change something

Logging in and out, and everything under *Changing the policy*. All carry a CSRF token: a request with a session that is not a `GET` is refused with 403 unless it carries the session's token. The login form is read as `application/x-www-form-urlencoded` or `multipart/form-data`; anything else is answered 415. A path nothing serves sends an anonymous caller to the login page like any other path, so only a logged-in caller is told that a page does not exist.

## Known limits

- `fd` answers one request at a time. While it compiles and loads a large policy (a few seconds at thirty zones) a page may say that `fd` is not answering; a Confirm, Revert or Apply pressed then is still sent and waits for it.

- A window is at least a minute: that is `fd`'s minimum.
- With `fd`'s file watcher on (`watch.enabled` in `fd.yaml`), `fd` also notices the file the dashboard has just written and loads it a second time; that is harmless. If it noticed first, the window would have nothing to revert to: the dashboard detects that, puts the previous policy back and asks you to apply again.
- A candidate belongs to an account, not to a browser session: the same account in two browsers edits the same candidate.

## Testing it

**Run it when nobody else is changing the box, and give it an account of its own.** A pending change belongs to the box, not to a session: every operator's page shows its bar and can confirm or revert it, and a candidate belongs to an account. `--policy-user` and `--policy-password-file` run the steps that change the policy as a separate operator, so the run does not discard the candidate of whoever is logged in as `--user`. If somebody confirms or reverts the change the test is waiting on, the run stops and says who did it; that is not a fault of the dashboard.

**The browser test runs under a memory cap and a timeout that are part of the test.** `console_e2e.py` re-executes itself in a systemd scope with `MemoryMax` (6 GiB unless `--memory-mb` says otherwise, no swap) that holds the script and the browsers it starts, and ends after `--timeout-s` (50 minutes). Every read from a browser has a deadline and a size limit (`tests/ui/bounded.py`, tested by `tests/ui/test_bounded.py`, ctest `UiE2eBounds`). This is not caution for its own sake: an earlier version with an endless recursion in a helper grew to 46 GB three times and took the machine down. A run that dies with status 137 hit the cap; find out why before running it again.

**The console under test runs as it ships.** `devbox.py` and `dhcpbox.py` start it as `www-data` with the group `f-control`, in a read-only file system but for its state directory, with a private `/tmp`, no new privileges and the one capability, by `unshare` and `setpriv` from the directives of `deploy/systemd/einheit-f-ui.service` (`tests/ui/shipped.py`; `deploy/tests/test_ui_as_shipped.py` fails when the unit gains a directive nobody decided how to test). `--as root` runs it as root, as every test did until a packaged box turned out to be read-only; it is for looking at something, not for calling a test passed. What that cannot reproduce (the unit's system call filters, `ExecCondition=`, systemd starting the units at all) is checked on a real systemd: `deploy/image/console_vm.py` boots an official Debian 13 cloud image under QEMU/KVM with user-mode networking only, installs the `.deb` with apt, provisions it with firstboot, and `console_vm.py walk` checks the console's process as systemd made it, where it listens and with which certificate, the first-run setup with the code from the guest's serial console, a policy and a system change (confirmed, and left to the deadline), a backup, a diagnostic, the network tools as shipped (a ping, a DNS query at the box's forwarder for a name it answers itself, and an nmap connect scan of its LAN, all as `www-data` under the unit), the terminal (opened through `f-terminal.socket`, a shell refused, a system change made in it recorded under the console user, `einheit-f` running as root told the user and the role by `f-terminal`) and a certificate of its own installed through the console. `deploy/image/console_vm_scenarios.py` adds three more: `upgrade` installs an older `.deb`, makes an account the old way and installs this one over it, watching from inside the guest whether the firewall ever left the ports; `factory` boots an appliance nobody provisioned beside a second guest that plays the laptop on its LAN port (a QEMU socket between the two processes), which takes a lease, opens `https://192.168.0.1/` and completes the setup with the code from the box's serial console; `clash` puts the same box on an uplink whose network is `192.168.0.0/24` and reads what it says.

**A box to test on.** `tests/ui/devbox.py dev` brings up a container with this build's `fd`, `f-confd` and dashboard on `http://127.0.0.1:8444`, a policy with a writable table, traffic, and a port whose address `f-confd` really changes; `devbox.py scale` brings up a second one on `http://127.0.0.1:8446` with 48 ports, 30 zones and 300 VLAN sub-interfaces. Both run `fd` only inside the container's own network namespace, with `/proc/sys` read-only and a private bpffs, and load no kernel module: the ports are veth pairs and the scale box's VLAN sub-interfaces are declared and stood in for by veth devices. The file's first page says what it does and what it may never do. `--features FILE` puts a features file in the box before its console starts (`--features none` removes it), and `console_e2e.py --only features --features-box host` (or `policy-edit-off`) checks the navigation and the routes of such a box; the two files are in `tests/ui/devbox/features/`. With `--prefix NAME --dev-port P --scale-port Q` it makes a second set of boxes (`NAME-dev`, `NAME-scale`, `NAME-gen`) beside the first and leaves the first alone. Its browser reaches the dashboard through a listener on the box's own loopback, so the page can only say that it cannot tell where the session arrives; `devbox.py session --user <account> --password-file <file>` logs in from the host on the dev box's LAN instead and prints what the page says then: that the session arrives on `lan0`, with that row marked and its panel warning.

**DHCP, with real leases.** The dev box has no systemd, so nothing there starts dnsmasq. `tests/cli/dhcpbox.py up` and `dhcpbox.py console` bring up a box where `f-confd` really starts it (through a `systemctl` that runs the unit's own lines), with a DHCP client in a namespace on the LAN and a provider's DHCP server on the uplink, and the console on `http://127.0.0.1:8464` with an operator and a viewer account of its own. `console_e2e.py --only dhcp --url http://127.0.0.1:8464` then adds a server in the sheet, applies and confirms it, has the client take a lease, finds it in the list, makes it static, and checks the page at 1440 and 390 pixels. It then draws the page and the server's sheet in light and in compact and measures every text on them against the ground it stands on, and sets change rules with `einheit-f` in the box: with `review` and `comment` on, a DHCP change is refused from the review page, from a request that only claims the tick, after an edit made since the diff was read, and for `set dhcp` at the CLI, each naming the rule, and is applied once both are said; with `confirm-max` and `confirm-required` a longer window and a CLI apply with no window are refused, and the console's apply, which always has a window, goes through. What dnsmasq is told to hand out is read from its generated configuration after each.

**Settings' grids and tables, and the backups.** `console_e2e.py --only settings-look,backups --box <container>` (as an admin, with `--policy-user` an operator and `--viewer-user` a viewer). `settings-look` draws Settings, Settings › Updates with a history that has a long apt error, a refusal with code in it, a moment in a message and a long user name, and Settings › Backup with stored backups, at 1440 and 390 pixels, dark and light, comfortable and compact, and measures each: every key/value grid starts its values on one column, no label wraps, no value runs out of its box or becomes a paragraph, no state word, moment or version is cut by its cell, and every row of the history and of the backups has as many cells as headings, each in its heading's column, one line tall. `backups` takes one with *Back up now*, finds it root's alone in the box, downloads it, finds the download on the change log, is refused a retention of 5000 where it is typed and sends nothing, saves a weekly schedule and reads it back from `f-backup`, restores a stored backup into the candidates, and deletes one after the dialog; then, as the operator and the viewer, reads what each is offered and is refused the rest by the server.

**Changes.** `console_e2e.py --only changes --box <container>` needs the dev box at its base state, an admin as `--user`, an operator as `--policy-user`, a second operator as `--other-user` and a viewer as `--viewer-user` (`tests/ui/e2e_changes.py`). It makes a candidate of the policy and of `system.yaml`, finds each part as a group with the failing test under the line that breaks it and the validator's warning under its key, discards a group, is refused before every group is viewed, without the override and its reason, without a comment and with a window outside the rules, applies it, finds the bar on another page and the area's own buttons on Live, confirms it from the bar and finds both parts on the box and its commit in the history; reverts a change now and leaves another to its window; has the second operator apply while the first's candidate waits (the bar names them, Apply waits, the base says after it, a viewer is refused every action) and confirms theirs after a dialog that names them, then rebases; restores a version of the history into the candidates, follows the old addresses, and draws the area at 390 pixels with the apply in the footer, in both themes and both densities, and with `policy-edit` off. Its screenshots are the mock's scenes, beside the mock's.

**History.** `console_e2e.py --only history --box <container>` first applies and confirms a change of more than eighty lines with `f-history` put aside, opens it on Changes › History at every window size of the layout check and finds the page whole, the diff scrolling to its last line inside the panel and no word of the change's facts broken over two lines, and puts the policy back; then it puts git and this tree's `f-history` in the dev box and records three commits, then reads the table, measures the page at 1440 and 390 pixels in both themes, opens a commit and finds its diff, is refused an HTTPS remote, sets an SSH one and finds the deploy key to copy, and restores a commit into the candidates and finds it in the policy review and not on the box; as `--viewer-user`, reads the history, is offered nothing, and is refused a push, a remote and a restore by the server. The push itself is `deploy/tests/test_f_history_ssh.py` (`F_TEST_DOCKER=1`), against a git server in a container.

**Search fields.** Every search and filter field of the console has a clear button at its right end while it has text, and Escape in it clears it too (`adapters/ui/assets/search.js`, loaded on every page; a field is one by `data-search`, and einheit-ui's picker searches, the editor's find and *Go to a page* are found by their classes). Clearing raises what typing would, so the list, the URL's `q` and a server's search all go back to everything; a form that searched (Logs, a table's entries) is sent again without `q`. In an empty field Escape does what it did before, and the editor's find and *Go to a page* keep Escape for themselves. `console_e2e.py --only search` clears each kind by the button, by the keyboard and by Escape, follows the URL, and measures the button at 390 pixels.

**What the console learned later, each on its own.** `console_e2e.py --only reject,gateway,conntrack,forwards,services,tools --box <container>` runs as `--user`, who has to be an admin, against the dev box, and with `--policy-user` and `--viewer-user` repeats what an operator and a viewer get. `reject` adds a rejecting rule in the form and measures its colour and its edge against a drop's in both themes. `gateway` sets, changes and removes a static port's gateway in its form and reads the review. `conntrack` reads the kinds and the fill level, saves a timeout and reads it back with `einheit-f show conntrack settings` and in `fd.yaml`, forgets one flow, and forgets all of them only once the words are typed. `forwards` adds a forward in the sheet, is refused a range, changes it, is held by a change rule, applies it with a window, reads the pair in the policy file and has `einheit-f no forward` remove it. `tools` (or `diagnostics`, the same checks, in `tests/ui/e2e_tools.py`) follows a ping on the stream while it runs, drops the socket in the middle and finds every line once and in order afterwards, and stops a run; then holds each tool's view against what its program printed in a scenario the dev box sets up (the LAN host 10.9.0.2 listening on known ports with its own name server and an HTTPS page, a network behind it at 10.99.0.0/24): a ping of the LAN host and of a silent address and one too big for the path with DF, a trace to the network behind the LAN, the box's own host record at its forwarder, the forwarder and its upstream compared, a reverse lookup, a scan of the LAN host's ports, a scan outside the box's networks asked about, cancelled and then confirmed, and an HTTPS check with its self-signed certificate; it is refused every form that is not one, follows a neighbour's and a flow's row action, takes each tool's screenshot mid-run and finished in both themes at 1440 and 390, and with `--policy-user` and `--viewer-user` checks that an operator has no scan and a viewer no run at all. `services` adds a DNS forwarder, a host record, a time service and a log collector in their sheets and reads each on the review; it adds a static route, applies it through `f-confd`, finds it in the kernel's table, takes a backup, removes the route, and restores the backup: the route is in the candidate again and nowhere on the box. Each page is drawn in both themes at 1440 and 390 pixels and in compact, and measured. `devbox.py ui --features tests/ui/devbox/features/services-off.yaml` with `--only features --features-box services-off` checks that DNS, NTP, Logging and Forwards are gone with their features and that Routes and Backup stay.

With `--policy` the run also fills a table (one entry, a pasted list, a file, replace all, reload) and takes an interface's address through `f-confd` three times: left to expire, confirmed, and reverted from the bar, each checked against the address that is on the link. With `--scale-url` it checks grouping, paging, the filter, sorting, range and shift-click selection, the picker and the builder's zone list on the scale box, moves ports between zones through the pipeline, and measures and photographs those pages in large and small windows in both browsers.

`console_e2e.py --only proxies,verdict,hairpin --box <container>` (`tests/ui/e2e_gateway_l7.py`) checks the Layer 7 operator surface of a gateway: the Rules page's Proxies (declared, refused twice and with a port that is not one, changed under its name, made a rule's proxy and then refused deletion, deleted after the dialog), the Names page's *What decides a connection* (the zone found by the route, a refusal, a name denied by its rule, the rules a name decides between, the ECH caveat, the answer drawn whole), and the forward sheet's *Also from inside* (refused without a public address on an uplink that has no static one, one row that says it, the hairpin in the candidate, removed with its forward), each page in both themes at 1440 and 390.

With `--box <container>` (the container `devbox.py` runs the console in) it also checks Settings, as `--user`, who has to be an admin; `--only settings --box <container>` runs that alone. It chooses each theme and reads it back from the HTML the server sends and from a second browser, measures contrast in both, turns Vim keys on and edits modally, sets change rules in the browser and with `einheit-f` in the container, and is refused by the console, by the CLI and by `fd` over a raw socket, each naming the rule. It leaves the box with no rule set and no preference stored.

`tests/ui/console_e2e.py` drives a headless Chromium against a running dashboard: it logs in, loads every page in both themes, measures the layout at seven window sizes (and again in Firefox), fails on any JavaScript error or failed request, and exercises the keyboard, the filter and the inspector. With `--policy` it also changes the policy of the box it is pointed at: it adds a rule in the builder, applies it with a one minute window and confirms it, applies a second and lets it expire, and checks that an error typed into the editor is diagnosed and cannot be applied. It needs Python's `websockets`, a Chromium and, for the second browser, a Firefox.
