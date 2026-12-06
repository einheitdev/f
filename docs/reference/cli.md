# CLI reference

`einheit-f` is both a one-shot command and an interactive shell. Run it with a command as arguments to get one answer and exit; run it with no arguments to get a prompt with completion, history and a status bar.

```
$ einheit-f show system
$ einheit-f
karl@f> show system
```

## Global options

| Option | Meaning |
|---|---|
| `--format table\|json\|yaml\|set` | Output form. Under a machine-readable format the prose goes to stderr, so `\| jq` gets clean JSON and you still see the warnings. |
| `--color always\|never\|auto` | |
| `--ascii` | Force ASCII table borders. |
| `--width N` | Override the detected terminal width. |
| `--locked` | Restricted mode: no shell escapes. |
| `--socket <endpoint>` | `fd` control socket. |
| `--confd-socket <endpoint>` | `f-confd` control socket, the daemon that owns the commit-confirm revert timer. |
| `--system-config <path>` | The system configuration. Default `/etc/f/system.yaml`. |
| `--dnsmasq-conf <path>` | Where the generated dnsmasq config is installed. |
| `--networkd-dir <path>` | Where generated networkd units are installed. |
| `--source <path>` | The main `.fw` policy file. |
| `--lease-file <path>` | dnsmasq's lease database. |
| `--device-journal <path>` | Where device arrival history is recorded. |
| `--pin-path <path>` | BPF map pin directory. |

## Two documents, two lifecycles

Read this before the tables, because the single most confusing thing about this CLI used to be that it looked like it had two rival configuration systems. It has two, they are not rivals, and the reason there are two is that there are two documents:

| The document | What is in it | How a change is made live |
|---|---|---|
| `/etc/f/system.yaml` | Ports, zones, addresses, DHCP, DNS, NTP, the IPv6 stance. What the box *is*. | `apply system`, `apply system confirmed <minutes>`, `confirm system` |
| `/etc/f/*.fw` | The firewall policy. What the box *does to packets*. | `configure` … `commit` / `rollback candidate`, or a single `set rule` / `set forward` which applies on the spot |

Every `set`/`no` verb below edits one of those two documents in place (comments, ordering and formatting preserved) and then takes that document's own path to becoming live. There is no third place a setting can live.

The two lifecycles are not symmetric, and it is worth knowing how. The **system configuration** has recorded revisions (`show commits`, `rollback system`) and an anti-lockout timer (`apply system confirmed`), because the changes in it are the ones that can cut your access to the box. The **policy** has a candidate you snapshot and put back (`configure` … `rollback candidate`), and no revision history: a bad policy is recovered from the console or by `fctl`, and [recovery.md](../recovery.md) is written around that.

**What used to be here and is now gone.** The framework ships a generic candidate-config family (`set <path> <value>`, `delete <path>`, `save`, `load factory|merge|replace`, `rollback previous|rescue|to`, `commit confirmed`, `confirm`, `show configs`, `show commit`). This product implements none of it. `set <path> <value>` in particular parsed its arguments, answered `status: set`, and wrote nothing anywhere: `show diff` said "no changes" on the very next line. Those verbs are no longer registered, and `set`/`delete` on the wire are refused with a message naming the verb you wanted instead.

## The system configuration

`/etc/f/system.yaml`. Every verb here edits that file and applies it: through `f-confd` when it is running, which means the change gets a recorded revision you can return to with `rollback system`, and directly onto the generated artifacts when it is not, in which case the files are written and nothing is reloaded. The reply always says which of the two happened, and the direct case says in as many words what did not.

**These verbs apply on the spot; there is no confirm window on any of them.** For a change that could sever your own session, edit the file and use `apply system confirmed <minutes>`, which is what has the timer. See [howto/change-something-safely.md](../howto/change-something-safely.md).

| Command | Question it answers |
|---|---|
| `check system` | Does the configuration validate, without applying it? |
| `apply system [force]` | Make it live. `force` discards a hand-edit of a generated file. |
| `apply system confirmed <minutes> [force]` | Make it live with an automatic undo if you do not confirm. See [howto/change-something-safely.md](../howto/change-something-safely.md). |
| `apply system auto <minutes> <check>` | The same window, confirmed by the box instead of by you. Only a **healthy** verdict keeps the change; a check that fails, hangs, crashes or cannot be run leaves the automatic undo to happen. `confirm system` and `rollback system` still work in both directions. |
| `confirm system` | Keep a confirmed apply; cancel the undo. |
| `show system` | What ports, zones and services are declared; whether the ports are physically here; where services will answer. |
| `show services` | Are the backing daemons running, where are they actually bound, and does that match what was asked for? |
| `show commits` | The revisions `f-confd` has recorded: who applied what, and when. Says so when `f-confd` is not running rather than printing an empty history. |
| `rollback system [<revision>]` | Restore a recorded revision: the previous one, or an id from `show commits`. This is the way back from a `set` verb, which applies on the spot. It does not touch the policy. Issued while a confirm window is open, it resolves that window too: an operator who aborts by hand does not get a second, automatic revert minutes later. |

#### The checks `apply system auto` accepts

They run **on the box**, inside `f-confd`; a checker anywhere else cannot confirm a commit that just cut off management, which is the only situation this verb exists for. Each is schema-validated when you type it, so a check this box does not have is refused before anything is applied, and the refusal lists what it would have accepted.

| Check | What it reads |
|---|---|
| `service <unit> active` | systemd, through the same classifier `show services` uses. A unit still starting is *not yet*, not *no*; a unit flapping between restarts is a fault even though systemd calls it `activating`. |
| `link <interface> up` | The kernel's `operstate`, falling back to `carrier` for devices that do not report one. An interface that does not exist **yet** is no-evidence, because that is what a pending `.link` rename looks like. |
| `ping <address>` | One ICMP echo from this box. Address literals only: a hostname needs DNS, and DNS is one of the things a bad commit takes down. |
| `counter <name> increasing` | A `count <name>` statement in the loaded policy, read over the same opcode as `show counters` and watched for movement. |
| `script <path> [args...]` | Your own program, under a hard timeout. Exit 0 confirms; anything else does not. Run **once**, never on a schedule. |

Three things are worth knowing before you rely on one.

**Only *healthy* confirms, and that is the whole design.** A check that exits non-zero, hangs, crashes, or cannot be started leaves the deadline exactly where `apply system confirmed` would have left it, and the box restores the previous revision. A dead health check is indistinguishable from a dead box, so it is treated as one. A broken check can cost you a rollback you did not need; it can never make an unconfirmed configuration permanent.

**Prefer the passive checks.** `counter`, `link` and `service` read evidence the box already has. `ping` asks the network a question the policy you just committed may be correctly refusing to answer, which is why an unanswered ping is reported as *no evidence* and never as a failure. A health check that a correct firewall rule causes to fail rolls back good configurations, and that is worse than no health check at all.

**A quiet link is not a failed one.** `counter <name> increasing` takes a baseline and then keeps reading for the whole window, so an interface that carries its first packet at minute four of a five-minute window still confirms. A counter that never moves is reported as *no evidence* with a sentence saying so (not as a fault) and, since only healthy confirms, the window ends the way an unconfirmed `apply system confirmed` would. `show system` shows what the check last saw while the clock is running, so the decision to `confirm system` by hand is an informed one.

A restart of `f-confd` mid-window does **not** re-run the check: the window stays armed and durable, and the box reports it as `abandoned` rather than letting you believe something is still watching. Re-running it would hand a configuration that is crashing `f-confd` a fresh chance to be confirmed on every restart.

### Zones and ports

| Command | |
|---|---|
| `set zone <name> [off\|ra]` | Declare a zone, or change its IPv6 stance. A new zone may be empty; the reply says it is, because a zone with no port attaches no program. |
| `no zone <name>` | Remove one. Refused while an interface is still in it or a service is still bound to it, and the refusal names them. |
| `set interface zone <iface> <zone>` | Put a port in a zone. Declares the port, pinned to its MAC, if the configuration does not mention it yet. An interface is in exactly one zone; the model has no way to say otherwise. |
| `no interface zone <iface>` | Take it out, leaving it declared and in no zone. |
| `set address <iface> <cidr\|dhcp>` | Set the port's address. |
| `no address <iface> [cidr]` | Remove it. |
| `set mtu <iface> <bytes>` | Live only: MTU is not in the model, and the command says so. |
| `set link <iface> up\|down` | Live only. |

A zone name is not created by being referenced: `set interface zone lan0 dmzz` is refused and lists the zones that do exist. That is the whole value of a declared zone list.

### Services

| Command | |
|---|---|
| `set dhcp <zone> <first>-<last> [lease]` | Serve DHCP on a zone. |
| `no dhcp <zone>` | Stop. Reservations on that zone go with it. |
| `set dns <zone> [<upstream> …]` | Forward DNS for a zone. With no upstream named it inherits the system resolver, which on a DHCP uplink is whatever the upstream handed us. |
| `no dns <zone>` | Stop. |
| `set reservation <mac> <ip> [name]` | Pin a board to an address. The zone is derived from which DHCP subnet the address falls in. |
| `no reservation <mac>` | Unpin it. Removing one that is not there is an error. |

**No service verb takes an interface, and none can.** A service binds to a zone and the ports it answers on are derived from zone membership every time the config is generated, so "DHCP answers on the uplink" is not a mistake you can make at this prompt any more than you can make it in the file.

**The apply path owns the unit, in both directions.** `set dhcp` and `set dns` enable and start `f-dnsmasq.service` as part of the same apply that writes the model; `no dhcp` on the last binding stops and disables it. There is no verb that starts a service, because a service that is bound and not running is not a state this surface offers you. What the reply says about the unit is read out of `systemctl show` **after** the action, never from the exit code: `systemctl enable --now` returns 0 for a unit that started, crashed and entered auto-restart. A unit that will not come up makes the verb an **error**, naming systemd's own reason: the edit is on disk and the service is not running, and those are two facts the reply is not allowed to merge.

NTP has no verb yet; see the gaps at the bottom of this page.

## Devices on the segment

| Command | |
|---|---|
| `show leases [new\|all]` | What has taken an address, when it appeared, when it was last seen. |
| `watch show leases [window]` | Arrivals as they happen; repaints only on change. |
| `show device <mac\|ip\|name>` | One device, including the connections it has open, joined through NAT, so it works behind a masquerade. |

## The firewall

| Command | |
|---|---|
| `show status` | Daemon status, uptime, attach state. |
| `show zones` | Zones, their interfaces, attach state and XDP mode, and for a zone declared with `stats = on`, the packets and bytes it allowed (passed to the stack or redirected) and dropped since the policy was loaded. A zone that does not count shows `-`, and the two columns appear only when some zone counts. *Verdict counters since 0.16.* |
| `show drops` | The most recent packets the policy dropped, for zones declared with `drop_events = on`: time (UTC), zone, interface, protocol, source, destination, TCP flags, and the rule that dropped each as the policy writes it, with its line. Under them, the tally since the policy was loaded: recorded, past the rate (dropped but not recorded), and lost to a full ring. A policy that records none says so and says how to turn it on, which is not the same screen as "no drops recorded". `fd` keeps the last 2048 in memory, and the last 50 are shown. *Since 0.16.* |
| `show nat` | Active translations and the masquerade source. |
| `show conntrack` | Connection-tracking table entries. |
| `show counters [<name>]` | What each `count <name>` in the loaded policy has counted, per zone, read out of that zone's `fwl_counters_<zone>` map. |
| `show interfaces` | Interfaces, addresses, counters. |
| `show tables` | Every `table` the running policy declares: entries against `max`, whether it is writable, whether it has changed since the policy was loaded, its source and its kernel map. |
| `show table <name>` | One table's entries as the kernel holds them (`table list [<name>]` is the same answer). |
| `table add <name> <entry>...` | Add entries to a `writable = true` table now, with no recompile or reload. An entry is what the table is keyed by: a prefix, a bare address (one host), an identity, a port, and for a `value = ident` table `<key>=<identity>`; or `@<file>` of them, one per line (`<key> <identity>` in a value table's file). A present key given a new identity is changed in place and reported as `updated`. Identity 0 is refused: it is what an unknown address reads. All or nothing; refused at capacity, never evicting. Written to the table's file first, so it survives a reload, a restart and a reboot. Operator. |
| `table del <name> <key>...` | Remove entries, named by key (no identity); an entry that is not there is reported, not refused. Operator. |
| `table forget <name> <address>...` | Delete addresses a learned table's rules remembered (a ban), before its `ttl`; `show table <name>` lists them with their ages. The next matching `remember` writes them again. Operator. *Since 0.14.* |
| `table replace <name> [<entry>...] [--force]` | Make the table hold exactly this list, by diff, never passing through empty. Refused without `--force` if it would empty the table or remove more than half of it. Operator. |
| `table reload <name> [--force]` | Re-read a table's `source` and bring the kernel to match, without reloading the policy. Any table with a source. Operator. |
| `reload firewall` | Recompile the policy and hot-reload it. A policy that does not compile is never loaded. |
| `show log` | Recent daemon log entries. |
| `logs [--follow]` | Daemon logs from the journal. |

## The box itself

| Command | |
|---|---|
| `show ipv6` | Per-zone stance: how many router advertisements arrived, and whether anything autoconfigured anyway. |
| `show time` | The clock, whether it is synchronised, and whether this board can keep time across a power cut. |
| `show storage` | Disk, compiled bundles, and whether log events have been dropped. |
| `daemon start` / `daemon status` | The `fd` unit, via systemd. |
| `doctor` | Framework health checks: transport, schema, theme, keys. |

## The web UI's accounts

| Command | |
|---|---|
| `set ui user <name> role <admin\|operator\|viewer>` | Create a web UI account, or reset its password and role. The password is asked for twice with echo off, or read as one line of stdin when stdin is not a terminal (`printf '%s\n' "$pw" \| sudo einheit-f set ui user alice role admin`). It is never an argument. |
| `no ui user <name>` | Remove an account. |
| `show ui users` | The accounts and their roles. Never the hashes. |

**There is no default account.** Until `set ui user` has created one, `einheit-f-ui` serves only a page saying how, and no data route answers. The accounts live in `/etc/f/ui-users` (`--ui-users`), one `name:role:argon2id-hash` line each, mode 0640, owned by root and group `www-data` (`--ui-users-group`) so the dashboard can read it and nobody else sees the hashes. The dashboard notices a change within a second: a new account works at once, and a reset password or a removed account ends that account's open sessions at their next request. All three verbs are admin-only, and writing the file needs root.

The roles are the CLI's: `admin` is the CLI's admin, `operator` its operator, and `viewer` the role every caller has. Today every page is read-only, so all three see the same pages; a page that changes something will gate on the same role the CLI command does.

## The policy

`/etc/f/*.fw`. These verbs read and edit the source, and the compiler has the last word before anything is written: an edit is compiled on a copy, and only a policy that compiles replaces one that does. A rule that is saved but that `fd` would not load reports both halves: the file it reached, and the fact that the running policy is unchanged.

| Command | |
|---|---|
| `show policy [zone]` | Two answers on one screen. **LOADED** is what `fd` has in the packet path, zone by zone in policy order: the rules the compiler wrote into the bundle manifest, captured by the load that attached the programs. **SOURCE** is the `.fw` on disk, block by block, numbered; those numbers are what `no rule` takes and they restart in each `@xdp` block. Below both, a verdict on whether the file is still the policy that is running. The `MATCHES` column marks the statements that act on **every** packet, because nothing below one of those can ever match. |
| `set rule <zone> allow\|drop [tcp\|udp\|icmp] [<port>] [from <cidr>] [to <cidr>]` | Add a filter rule. |
| `no rule <zone> <position>` | Remove a statement by the position `show policy` gives it. |
| `set forward <zone> tcp\|udp <port> <ip>:<port> [from <cidr>]` | Forward a port to a machine inside. |
| `no forward <zone> tcp\|udp <port>` | Remove both halves of one. |
| `show files` | List `.fw` files. |
| `new file <name>` | Create one. |
| `rename file <old> <new>` | |
| `delete file <name>` | |
| `edit [file]` | Open one in an editor. The editor runs on a **scratch copy** and `fwl check` runs on save: a policy that does not compile never reaches the file, and the text you typed is kept so the next `edit` reopens it. |
| `set editor <name>` | Persist a preferred editor. Refuses a name that is not on the box, and the list it offers instead is what it found there. |
| `set editor` | Report which editor would run, where the preference came from, and which editors this box actually has. |

Three things about these are decisions rather than details.

**Placement is computed, not chosen.** `allow` is terminal and `masquerade` / `redirect` / `default` are unconditional, so a rule appended to the end of a block is usually a rule that can never match, and it would look identical, in the file and in every listing, to one that works. `set rule` therefore lands at the end of the *guarded* region, after the last rule carrying an `if`, and the reply says which statement it went in front of.

**A port needs a protocol.** `set rule lan allow 443` is refused. FWL does not infer the guard, and the reason is better than the guess: without it the program reads whatever bytes sit at the port offset of a packet that has no ports.

**The editor never opens the candidate.** `f`'s candidate *is* the file on disk: the one `reload firewall` reads, the one `fd` reads on a cold start, and the one another operator's editor would show. So `edit` copies it into a scratch buffer, runs the editor there, and runs `fwl check` on the result; only a clean check writes it back. A refused save leaves the file byte-for-byte what it was and names the buffer that still holds your text, because refusing a broken save *and* deleting it would make validate-on-save a reason to avoid the editor.

**The editor is an operator preference, not device configuration.** It lives per user in `~/.einheit/editor.yaml`, beside `theme.yaml` and `aliases.yaml`; it is not in the committed configuration and not in a backup of it. Resolution order is the stored preference, then `$VISUAL`, then `$EDITOR`, then (and only then) a first-use prompt. That prompt offers what is **installed on this box**, found by asking the filesystem: `vim` is a workstation habit and an appliance image does not have it, `nano` usually is, and on a BusyBox image `vi` is a symlink. A configured editor that is missing is named as missing and never quietly replaced with another one, because running `vi` for somebody who asked for `nano` is how an operator ends up in an editor they cannot leave.

**A forward is one edit, not two.** `dnat` rewrites the destination and falls through; `redirect` is what emits the frame into the inside zone. A `redirect` whose guard is wider than its `dnat`'s sends untranslated frames inside, so the pair is always written together with one guard, character for character. The inside zone is derived from `system.yaml`: the model knows which segment an address is in, so you are not asked and cannot get it wrong.

`show policy` reports both halves and compares them. The **LOADED** table comes from `fd` over opcode 13 and describes the packet path; the **SOURCE** table is the file. The verdict under them is three-valued and none of the three is a guess: the file is the loaded policy, the file has been **edited since this policy was compiled** (the box is enforcing the older one), or this box **cannot tell**, because the bundle records no source, or because the file could not be read. A box that answered "matches" for a comparison it never made would be the worse failure, so it does not.

The LOADED rows carry no position. `no rule` numbers the SOURCE statements (the compiler folds some of them away and the default action is not among them at all), so a position taken from a loaded row would delete a statement nobody was looking at.

For anything these verbs cannot express (a helper, a rate limit, a chain, a condition with an `or` in it), the language is [fwl/](../fwl/README.md) and the file is still a file. The verbs are the changes you make weekly, not a front end for the language.

## The policy candidate

`configure` opens a candidate over the `.fw` files: it snapshots them, and holds your edits until `commit`. `commit` compiles every source and, only if they all pass, asks `fd` to hot-reload. `rollback candidate` puts the snapshots back.

| Command | |
|---|---|
| `configure` | Open a candidate over the policy files. Refused when another session holds one. |
| `configure force` | Take configure mode from whoever holds it. Their session can no longer commit or roll back, and the policy as their `configure` found it is stashed. |
| `show configure lock` | Who holds configure mode, since when, whether their session is still running, which editor is open in it, and what stashes previous takeovers left. |
| `clear configure lock [force]` | Free configure mode **without** taking it: the verb for a session whose connection dropped. A holder that is demonstrably still running needs the word `force`. |
| `commit` | Compile them all, then hot-reload. A policy that does not compile is never loaded, and a commit `fd` did not apply keeps the session open so `rollback` still works. |
| `rollback candidate` | Restore the snapshots and discard the session. |
| `show diff` | What the candidate changed. |
| `show config` | The policy files as text. |
| `show schema` | The keys of `/etc/f/fd.yaml`: the daemon's own paths and log level. Not the system configuration and not the policy. |

**Configure mode is locked, and the lock outlives the process that took it.** It is a file beside the policy state, not a flag in one `einheit-f`, because two SSH sessions are two processes: without it both entered configure mode over the same `.fw` files, each operator's editor showed them the other's half-finished work, and either operator's `rollback candidate` silently reverted a policy the other had committed. The lock records **your** process, so a connection that drops makes it genuinely stale and the next `configure` reclaims it, saying whose session it cleaned up rather than doing it quietly. A holder whose process is still running is only displaced deliberately, and `show configure lock` is where you look before deciding. The design is written up in `cli/docs/EDIT_LOCK.md`, in the framework repo, since the lock is the framework's.

**A takeover never silently discards the way back.** What a displaced session loses is not its edits (those are in the `.fw` files, because on this product the candidate is the file); it is the state its `configure` started from, which is what `rollback candidate` would have restored and which nothing else on the box remembers. So `configure force`, `clear configure lock` and a reclaim after a dropped connection all copy that state into `<policy state>/stash/` first and name the directory. The new session's snapshot is that state too, not whatever the abandoned session left half-typed, so `show diff` shows the previous operator's uncommitted work instead of hiding it.

`set rule` and `set forward` work with or without a session. Inside one they join the candidate and wait for `commit`; outside one they compile, write and reload on the spot, and say so. `new file`, `rename file`, `delete file` and `edit` require a session, because a snapshot is the only way back from an editor.

**This is not the system configuration.** `commit` will not apply `system.yaml`, and `apply system` will not load a policy. If you want an anti-lockout window it is `apply system confirmed <minutes>`, and it covers addressing, zones and services: the changes that can actually cut your access. A policy that drops your own SSH is recovered with `rollback candidate`, or with [recovery.md](../recovery.md).

## Finding a command

| | |
|---|---|
| `einheit-f --help` | Global options **and every command**, with one line each. |
| `help` | The same index, inside the shell. |
| `?` | The same thing. In an interactive terminal `?` mid-line opens the completion overlay instead; typed on its own line it prints the index. |
| `help <command>` | What one command takes. |
| `explain <command>` | Its wire representation, the role it needs and whether it needs a session, which answers "why was I refused" without guessing. |

Tab completes command paths at any depth.

## Shell conveniences

`help`, `?`, `explain <command>`, `history`, `history explore`, `history replay`, `alias`, `macro record|end|list|show|run|delete`, `theme list|use`, `statusbar on|off`, `show env`, `shell`, `exit`, `quit`.

## Command history

History is per user, persistent across sessions, and written the way the configuration store is written: appended and fsynced before the command runs, so a box that loses power in the middle of a change still has the command that was running when it went. It lives at `/var/lib/einheit/users/<user>/history`.

At the prompt: `Ctrl-R` searches it incrementally and reaches previous sessions, not just this one. The arrow keys are **prefix-filtered**: type `show` and press up and you walk only the `show …` lines; press up on an empty line and you walk everything. `!!` reruns the last command and `!<id>` reruns the one with that id from the `history` table.

| Command | What it answers |
|---|---|
| `history` | Every command, with when it ran, whether it ran in configure mode, and **which revision it produced**. |
| `history [<count>]` | The last `<count>` of them. |
| `history explore` | The same thing full-screen: filter to configure-mode commands, jump from an entry to what it changed, and roll back to the state before it. Needs a terminal; on a pipe or a `dumb` TERM it says so and points at `history` and `show commits`. |
| `history replay <from> [<to>]` | Re-send a run of recorded commands into a fresh candidate. Nothing is committed; the point is that you read `show diff` and decide. A `commit` or a `rollback` inside the run stops the replay rather than being re-run. |

**The revision column is the daemon's answer, not an inference.** `apply system`, `apply system confirmed` and `rollback system` each return the revision `f-confd` recorded, and the history entry keeps THAT number. A command that produced no revision says which kind of none it was (`no commit` for one that was refused, an empty cell for one that could never produce a revision) rather than showing a blank an operator could read either way. With `f-confd` not running, an apply still writes the units and the entry honestly carries no revision.

In the explorer: `a` all / `c` configure-only / `K` revisions-only, `/` search, `d` show what a revision changed, `r` roll back to the state before the selected command, `space` mark a run, `R` replay it, `q` quit. `d` on this product answers that `einheit-f` exposes no per-revision diff verb: the revisions are recorded, and their contents are not something `f-confd` can be asked for through this CLI.

**Secret arguments are redacted when the line is captured, not when it is shown.** A password never reaches the file, so it is not in a backup, a support bundle, or the output of `cat`. The redactor knows three things: an argument a command declares secret, a schema path marked `secret: true`, and (as a net that needs nothing to resolve) any value typed after a secret-sounding word (`password`, `psk`, `token`, `community`, …). The last one fires even on a line that does not parse, which is exactly when an operator has fumbled a credential onto the wrong verb. A redacted entry cannot be re-run with `!<id>` and is skipped by `history replay`: the marker is not the value, and sending it would write `<redacted>` into the candidate as if it were the password.

---

## Gaps in the command surface

Recorded here because a reader looking for one of these should find out it does not exist rather than conclude they are searching badly.

- **NTP has no verb.** `services.ntp` (the upstreams and whether the box answers NTP for a zone) is the one service block still edited with an editor. `show time` reads it; nothing writes it.
- **`gateway:` and `address6:` have no verb.** A default route on a static interface and the v6 prefix a `ra` zone advertises are both editor-only. `set zone <name> ra` is therefore refused on a zone with no v6 prefix (`SC031`) and there is no verb that adds one; the message is correct and the way out of it is the file.
- **`set rule` covers a conjunction and nothing else.** Every term it takes is `and`-ed together. An `or`, a rate limit, a helper, a chain, a `log`, a `count`, a conntrack state or a rule at a chosen position all need the language and the file. This is a deliberate boundary, not a stub: `set rule` is for the changes that happen weekly.
- **`show firewall`, `show firewall rules` and `clear counters` do not exist.** All three addressed the v0.1 single-program datapath: a separate `counters` map keyed by match tier rather than by rule, which no v0.4 bundle has. On a real box `show firewall` printed a fixed `default_action drop / active_table 0 / conntrack disabled / rule_count 0` regardless of the policy, and the other two were refused by the daemon. They are removed rather than left answering. `show counters` is back, reading the map the datapath actually writes (`fwl_counters_<zone>`) and naming each slot from the compiler's own `// fwl_counter_table:` block: a different map, a different opcode, and a different answer. There is still no per-rule hit count, and that is now a deliberate omission rather than a missing input: the bundle carries per-zone rule metadata and `show policy` renders it, but a rule and a counter are joined by nothing in that answer. Pairing them by position is exactly what the retired `kGetRules` did: it walked a rule list and a counter array in step while the datapath keyed them by match tier, so `show counters` answers by NAME and `show policy` answers by ORDER, and neither offers an index the other could be indexed with.
- **`no rule` on one half of a port forward is allowed.** It names the survivor in a warning (a `redirect` without its `dnat` sends untranslated frames into the inside zone), but it does not refuse. Use `no forward` for the pair.
- **The UI has no view for `show leases`, `show device`, `show ipv6`, `show time`, `show storage`, or a pending confirm window.** Those exist only on the CLI. `show counters` now has one (`/counters`, the same opcode and the same four states), and `/policy` shows what `fd` has loaded per zone, rules included: the same opcode-13 answer `show policy` renders, so the two surfaces agree by construction. What `/policy` does **not** show is the drift verdict, because computing it means reading the `.fw` on disk and that page's whole claim is the packet path; it prints the loaded policy's source name and digest instead, and names `einheit-f show policy` as the thing that makes the comparison.
- **An unrecognised `--option` becomes a command token.** The CLI accepts extra arguments so that command words can reach the shell, so `einheit-f --no-such-flag show system` reports `no matching command` rather than an unknown option.
