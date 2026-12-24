# CLI reference

<!-- GENERATED from the commands `einheit-f` registers. Do not edit: change the command's help in adapters/cli/src/adapter.cc, or the hand-written notes in docs/reference/cli-notes.md, and run `F_UPDATE_CLI_REFERENCE=1 build/tests/test_fw_cli_reference`. The test `CliReference.TheCheckedInPageIsWhatTheCommandsSay` fails while this file differs. -->

`einheit-f` is both a one-shot command and an interactive shell. Run it with a command as arguments to get one answer and exit; run it with no arguments to get a prompt with completion, history and a status bar. `help <command>` prints a command's full help; the tables below carry its first sentence.

The **role** is the least one that may run the command: `any` caller, an `operator`, or an `admin` (root, or the `f-operator` / `f-admin` groups). **Goes through** says how the command relates to the change pipeline (candidate, check, test, apply with a confirm window, confirm or revert), which the notes below describe.

**Feature** is the feature switch a command hangs on ([features.md](features.md)). This page lists every command f has; a box registers only those whose features are on, so on a host firewall or a Kubernetes node `help`, completion and the overview show fewer, and typing one of the others answers with the feature that is off. `a + b` needs both, `a / b` needs either, `any system` is any feature that lives in `system.yaml`, and `-` is always there. `einheit-f show features` says what this box has.

174 commands, and 26 of the shell's own.

## Where to start

`help` in the shell, or `einheit-f help` outside it, prints the screen below. `help <word>` lists the commands that start with a word (`help set`), `help <command>` shows one with its arguments and an example, and `help all` is the whole index.

```
Look               show status       The daemons, what is attached, what waits
                   show policy       The rules that are loaded, zone by zone
                   show drops        Packets the policy dropped, and the rule
                   show verdict      What the policy does to one packet, and why
Change the policy  configure         Open a candidate: several edits, one commit
                   set rule          Add a rule to a zone, or replace one
                   set forward       Forward a port to a machine inside
                   edit              The rules file in your editor
Change the system  set address       An interface's address, or `dhcp`
                   set zone          Declare a zone, or change one
                   set dhcp          Serve DHCP on a zone
Apply and confirm  show diff         What the candidate changes
                   check             Compile the candidate, apply nothing
                   test              Run the policy's tests on the candidate
                   commit confirmed  Apply; reverts unless you `confirm`
                   confirm           Keep the change that is waiting
                   rollback now      Put the previous configuration back now
                   extend            Start the confirm window again

Finding more       help <word>       Commands that start with it: `help show`
                   help <command>    Its arguments, its role and an example
                   help all          All commands; | grep, | less: `help pipes`
                   ? or Tab          What can come next here; complete the word
```

## Commands

### add

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `add ssh key <user> <key>...` | operator | ssh | immediate, not through the pipeline | Let a console account in over SSH with a public key: the line of its .pub file, or `-` to read lines from stdin. |

### apply

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `apply system [force] [comment <text>...]` | operator | any system | applies with NO window | Generate, validate and install the daemon configs from the system configuration |
| `apply system auto <minutes> <check>...` | operator | any system | applies and opens a confirm window | Apply the system configuration and let a health check on this box confirm it. |
| `apply system confirmed [<minutes>] [force] [comment <text>...]` | operator | any system | applies and opens a confirm window | Apply the system configuration and roll it back automatically unless `confirm` is run within the window (5 minutes unless you name one). |

### backup

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `backup now` | operator | backups | immediate, not through the pipeline | Take a backup now and keep it on this box: the document `save config` writes (system, policy, daemon settings; no accounts, no keys), root's alone. |

### ban

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `ban <address> [<table>]` | operator | tables | immediate, not through the pipeline | Put an address or a prefix into a writable table of the running policy, now, with no reload: the rule that reads the table drops it from the next packet. |

### check

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `check` | any | policy-edit | works on the candidate | Compile-check the policy files as they are on disk: inside `configure`, the candidate. |
| `check system` | any | any system | works on the candidate | Validate the system configuration without applying it |

### clear

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `clear configure lock [force]` | admin | policy-edit | immediate, not through the pipeline | Free configure mode without taking it, the verb for a session whose SSH connection dropped. |
| `clear conntrack <what>...` | admin | - | immediate, not through the pipeline | Forget tracked flows now, without waiting for them to go idle. |

### commit

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `commit [ignore-failing-tests] [comment <text>] [reason <text>...]` | operator | policy-edit | applies with NO window | Compile and test the candidate and make it the policy, with NO confirm window. |
| `commit confirmed [<minutes>] [ignore-failing-tests] [comment <text>] [reason <text>...]` | operator | policy-edit | applies and opens a confirm window | Compile, test and apply the candidate, and open a confirm window (5 minutes unless you name one, 1 to 1440). |

### configure

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `configure` | operator | policy-edit | works on the candidate | Open a policy candidate: snapshot the .fw files so `rollback` can put them back, and hold the edits until `commit`. |
| `configure force` | admin | policy-edit | works on the candidate | Take configure mode from whoever holds it. |

### confirm

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `confirm` | operator | policy-edit | ends or extends a window | Keep the change that is waiting to be confirmed, policy or system, whoever applied it and whether it was applied here or in the web console. |
| `confirm firewall` | operator | - | ends or extends a window | Keep the policy from the last `reload firewall confirmed` and disarm its revert timer. |
| `confirm system` | operator | any system | ends or extends a window | Keep the configuration applied by `apply system confirmed`, cancels the automatic rollback |

### delete

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `delete file <name>` | operator | policy-edit | works on the candidate | Delete a .fw rules file. |

### discard

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `discard system` | operator | any system | works on the candidate | Drop the system edits this session has staged, leaving the policy candidate as it is |

### edit

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `edit [<file>]` | operator | policy-edit | works on the candidate | Open a firewall rules file in the configured editor (`set editor`), on a copy: when the editor closes the copy is checked with fwl, the change is shown, and only a copy that compiles joins the candidate for `commit`. |

### endpoint

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `endpoint attach <ifname> <identity> [<zone>...]` | operator | endpoints | immediate, not through the pipeline | Put the running policy's tc programs on a pod's host-side interface, now, with no compile and no reload: one shared program per hook, the same for every endpoint. |
| `endpoint detach <ifname>` | operator | endpoints | immediate, not through the pipeline | Take the tc programs off an endpoint, then delete its identity. |

### extend

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `extend [<minutes>]` | operator | policy-edit | ends or extends a window | Start the confirm window of the pending policy change again: that many minutes from now (5 when left out). |

### history

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `history push` | admin | history | immediate, not through the pipeline | Push the history to its remote now, without waiting for the next try. |

### insert

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `insert rule <zone> [<fwl>...]` | operator | policy-edit | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Put FWL as it is written into a zone's block: one or more statements, whatever FWL takes there (a conntrack match, `remember`, `redirect`, `or`, `log`, a port range), comments and continuation lines included. |

### load

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `load config <file> [force]` | admin | - | applies with NO window | Restore a configuration saved with `save config`. |

### log

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `log explore [<filter>...]` | operator | - | reads | The journal of f's units full-screen. |

### logs

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `logs [<filter>...]` | operator | - | reads | The same as `show log`: the journal of f's units, with the same filter and `follow`. |

### move

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `move rule <zone> <from> <to>` | operator | policy-edit | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Move a statement of a zone's block to another position, with the comment above it. |

### new

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `new file <name>` | operator | policy-edit | works on the candidate | Create a new .fw rules file. |

### no

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `no address <interface> [<address>]` | operator | interfaces | system: staged in `configure`; outside it, applied with a confirm window | Remove an address from an interface. |
| `no autoreload` | admin | - | immediate, not through the pipeline | Turn off source-file autoreload. |
| `no backup <id>` | admin | backups | immediate, not through the pipeline | Remove a backup this box keeps. |
| `no dhcp <zone>` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | Stop serving DHCP on a zone. |
| `no dhcp option <zone> <number>` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | Stop sending a DHCP option that was set by number |
| `no dns <zone>` | operator | dns | system: staged in `configure`; outside it, applied with a confirm window | Stop forwarding DNS for a zone |
| `no dns host <name>` | operator | dns | system: staged in `configure`; outside it, applied with a confirm window | Stop answering a name here: every record of it goes, and the name is asked upstream like any other. |
| `no editor` | operator | policy-edit | system: staged in `configure`; outside it, applied with a confirm window | Take the editor out of the system configuration: `edit` then says none is configured. |
| `no forward <zone> <proto> <port>` | operator | policy-edit + forwards | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Remove both halves of a port forward |
| `no gateway <interface>` | operator | interfaces | system: staged in `configure`; outside it, applied with a confirm window | Remove an interface's default gateway. |
| `no history remote` | admin | history | immediate, not through the pipeline | Stop pushing the history, and forget the remote's pinned host key. |
| `no hostname` | admin | identity | system: staged in `configure`; outside it, applied with a confirm window | Stop managing the name. |
| `no interface zone <interface>` | operator | zones | system: staged in `configure`; outside it, applied with a confirm window | Take an interface out of its zone, leaving it declared and in no zone |
| `no log remote <host>` | operator | log-forwarding | system: staged in `configure`; outside it, applied with a confirm window | Stop copying the log to a collector. |
| `no metrics password` | admin | metrics | immediate, not through the pipeline | Remove the metrics endpoint's account: with `auth on`, every scrape is refused until one is set again. |
| `no ntp <zone>` | operator | ntp | system: staged in `configure`; outside it, applied with a confirm window | Stop learning and serving time on a zone |
| `no reservation <mac>` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | Remove a static reservation |
| `no route <prefix>` | operator | interfaces | system: staged in `configure`; outside it, applied with a confirm window | Remove a static route by its destination prefix. |
| `no rule <zone> <position>` | operator | policy-edit | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Remove a statement from a zone's block by the position `show policy` gives it |
| `no ssh [<setting>]` | admin | ssh | system: staged in `configure`; outside it, applied with a confirm window | `no ssh password` puts passwords back to their default (off once anybody has a key); `no ssh` alone gives sshd back to the system: f's drop-in and accounts go. |
| `no ssh key <user> <fingerprint>` | operator | ssh | immediate, not through the pipeline | Take a key away, by its fingerprint (`show ssh keys`). |
| `no table <name>` | operator | policy-edit + tables | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Delete a table's declaration from the policy. |
| `no timezone` | admin | identity | system: staged in `configure`; outside it, applied with a confirm window | Stop managing the timezone. |
| `no ui user <name>` | admin | console-users | immediate, not through the pipeline | Remove a web UI account. |
| `no upstream <name>` | operator | policy-edit | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Delete a proxy's declaration from the policy. |
| `no vlan <name>` | operator | vlans | system: staged in `configure`; outside it, applied with a confirm window | Remove an 802.1Q subinterface from the system configuration: its entry, its address and its place in a zone. |
| `no zone <name> [<what>...]` | operator | zones / policy-edit | system (the zone, its stance) or policy (`interfaces`, `drop-events`, `stats`, `policy`): each its own candidate and window | Remove a zone from the system configuration. |

### policy

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `policy file add <file>` | operator | - | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Make a file of the policy directory, empty, and an `import "<file>"` line for it at the end of main.fw. |
| `policy file remove <file>` | operator | - | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Take a file of the policy directory away, and the line of main.fw that imports it. |
| `policy file rename <from> <to>` | operator | - | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Give a file of the policy directory another name, and change the line of main.fw that imports it in the same change, so the policy compiles to the same program. |
| `policy join` | operator | policy-edit | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Write a policy directory as one file beside it, rules.fw: main.fw with each import line replaced by the file it names, the same text. |
| `policy split` | operator | policy-edit | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Write the policy as a policy directory beside it: main.fw with the zone declarations, the tables and the helpers and an `import "zones/<zone>.fw"` line for each zone, and zones/<zone>.fw with that zone's blocks. |

### reload

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `reload firewall [<confirmed>] [<minutes>]` | operator | - | applies the file; `confirmed <minutes>` opens a window | Recompile the policy source and hot-swap it. |

### rename

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `rename file <from> <to>` | operator | policy-edit | works on the candidate | Rename a .fw rules file. |

### restart

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `restart service <name>` | operator | - | immediate, not through the pipeline | Start one of f's services again when its configuration is fine and it has stopped, or systemd has given up on it (a port another program held, memory): clears the failure, restarts it and says what systemd reports afterwards. |

### restore

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `restore backup <id> [force]` | admin | backups | works on the candidate | Stage a backup this box keeps into the candidate, in `configure`: its system configuration as the staged system edit, its policy as the candidate policy. |
| `restore history <commit> [force]` | admin | history | works on the candidate | Stage a version of the configuration from the history into the candidate, in `configure`: its system configuration and its policy, checked against this box's ports first. |

### rollback

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `rollback candidate` | operator | policy-edit | works on the candidate | Restore the .fw files to what they were when `configure` opened, and discard the session |
| `rollback now` | operator | policy-edit | ends or extends a window | Put the previous configuration back at once, for the change that is waiting to be confirmed: what its window would do when it ran out, without the wait. |
| `rollback system [<revision>]` | operator | any system | applies with NO window | Restore a system-configuration revision f-confd recorded, the previous one, or the id from `show commits`. |

### save

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `save config` | operator | - | immediate, not through the pipeline | Write this box's whole configuration, system, policy and daemon settings, as one document on stdout. |

### set

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `set address <interface> <address>` | operator | interfaces | system: staged in `configure`; outside it, applied with a confirm window | Set an interface's address in the system configuration (accepts a CIDR or 'dhcp') and apply it |
| `set autoreload <state> [<seconds>]` | admin | - | immediate, not through the pipeline | Whether the box recompiles and hot-swaps the policy when its source file changes on disk. |
| `set backup keep [last <n>] [days <n>...]` | admin | backups | immediate, not through the pipeline | How many backups the box keeps: `last <n>` backups, `days <n>` days, or both (a backup goes when either says so; the newest stays). |
| `set backup schedule <mode> [at <HH:MM>] [on <day>...]` | admin | backups | immediate, not through the pipeline | When the box backs itself up: `off`, `daily at 03:00`, `weekly on sun at 03:00`, or `change` (after every applied change, once its confirm window is closed, when the configuration differs from the newest backup). |
| `set change-rule <rule> <value>` | admin | - | immediate, not through the pipeline | Set one of the box's change rules: `review` on\|off, `tests` must-pass\|override-reason\|override\|off, `comment` on\|off, `confirm-default`, `confirm-min` and `confirm-max` in minutes, `confirm-required` on\|off. |
| `set conntrack <field> <seconds>` | admin | - | immediate, not through the pipeline | How long an idle flow of one kind stays tracked, or how often the daemon sweeps expired ones (`gc-interval`). |
| `set dhcp <zone> <range> [<lease>]` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | Serve DHCP on a zone. |
| `set dhcp dns <zone> [<server>...]` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | Resolvers the DHCP server advertises to clients. |
| `set dhcp domain <zone> [<domain>]` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | The domain DHCP clients are given, and the one their hostnames are known under in this box's DNS forwarder. |
| `set dhcp gateway <zone> [<address>]` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | The router the DHCP server advertises to clients. |
| `set dhcp lease <zone> [<time>]` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | How long the DHCP server lends an address. |
| `set dhcp ntp <zone> [<server>...]` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | Time servers the DHCP server advertises to clients (option 42). |
| `set dhcp option <zone> <number> <value>...` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | Send a DHCP option by its number, for what has no verb of its own: 66 and 67 for network boot, 121 for classless routes. |
| `set dhcp search <zone> [<domain>...]` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | The DNS search list DHCP clients are given (option 119). |
| `set dhcp static-only <zone> <state>` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | Answer only devices that have a reservation. |
| `set dns <zone> [<upstream>...]` | operator | dns | system: staged in `configure`; outside it, applied with a confirm window | Forward DNS for a zone. |
| `set dns host <name> <address>` | operator | dns | system: staged in `configure`; outside it, applied with a confirm window | A name this box answers itself, wherever it forwards DNS: `set dns host nas.lab.example 10.9.0.7`. |
| `set editor <name>` | operator | policy-edit | system: staged in `configure`; outside it, applied with a confirm window | The editor `edit` runs, for everybody on this box: one of nano, vim, vi, nvim, emacs, mg, zile. |
| `set forward <zone> <proto> <port> <target> [<from>...]` | operator | policy-edit + forwards | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Forward a port to a machine inside. |
| `set gateway <interface> <address>` | operator | interfaces | system: staged in `configure`; outside it, applied with a confirm window | Set the default gateway of a statically addressed interface: the router everything without a route of its own is sent to. |
| `set history remote <url> [branch <name>...]` | admin | history | immediate, not through the pipeline | Push the history to a git server over SSH after every commit: git@host:path.git or ssh://git@host:port/path.git, to the branch named after the box unless `branch <name>`. |
| `set hostname <name>` | admin | identity | system: staged in `configure`; outside it, applied with a confirm window | Name this box. |
| `set interface zone <interface> <zone>` | operator | zones | system: staged in `configure`; outside it, applied with a confirm window | Put an interface in a zone, declaring the interface (pinned to its MAC) if the configuration does not mention it yet. |
| `set l7 <state>` | admin | - | immediate, not through the pipeline | Turn filtering by name on or off: whether fd hands the connections a policy holds for a name to f-l7. |
| `set link <interface> <state>` | operator | interfaces | immediate, not through the pipeline | Bring an interface administratively up or down on the live link, now. |
| `set log level <level>` | admin | - | immediate, not through the pipeline | How much the daemon logs. |
| `set log remote <host> [<spec>...]` | operator | log-forwarding | system: staged in `configure`; outside it, applied with a confirm window | Copy this box's log to a collector. |
| `set log retention <limit>...` | admin | - | system: staged in `configure`; outside it, applied with a confirm window | How much disk the logs and records may take: the journal (`journal` MiB, 200; `days`, 90), the console's change log (`files` MiB before it is rotated, 4, and `keep` gzip generations, 5), the console's history (`history` MiB, 64) and the configuration snapshots kept beyond what the history names (`snapshots`, 100). |
| `set metrics <setting>...` | admin | metrics | system: staged in `configure`; outside it, applied with a confirm window | The box's Prometheus endpoint (f-metrics): `enabled on`, `port <n>` (9890), `tls on\|off` (the console's certificate), `auth on\|off` (the account `set metrics password` makes), `bind <address>\|management`. |
| `set metrics password <user>` | admin | metrics | immediate, not through the pipeline | The metrics endpoint's one account, for `auth on`. |
| `set mtu <interface> <mtu>` | operator | interfaces | immediate, not through the pipeline | Set an interface's MTU on the live link, now. |
| `set ntp <zone> [<upstream>...]` | operator | ntp | system: staged in `configure`; outside it, applied with a confirm window | Where this box learns the time. |
| `set reservation <mac> <address> [<hostname>]` | operator | dhcp | system: staged in `configure`; outside it, applied with a confirm window | Pin a MAC to an address in the system configuration, so the board keeps it across reboots |
| `set route <prefix> <spec>...` | operator | interfaces | system: staged in `configure`; outside it, applied with a confirm window | A static route: which next hop reaches a prefix. |
| `set rule <zone> <action> [<match>...]` | operator | policy-edit | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Add a rule to a zone's block, or replace one. |
| `set ssh <setting> <value>` | admin | ssh | system: staged in `configure`; outside it, applied with a confirm window | One of sshd's settings, applied with a confirm window: `enabled on\|off`, `port <n>` (the policy must admit it), `password on\|off`, `root-login keys\|off`. |
| `set table <name> [<attributes>...]` | operator | policy-edit + tables | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Declare a table in the policy, or change the one that is declared: `kind` (cidr4, ipv4, ...), `max` entries, and either `ttl <seconds>` (rules write it with `remember`) or `source <path>` (it is read from a file; `writable on` lets `table add`, `ban` and the console change it). |
| `set timezone <zone>` | admin | identity | system: staged in `configure`; outside it, applied with a confirm window | The zone this box reports its timestamps in. |
| `set ui certificate <certificate> <key>` | admin | console-users + console-lan | immediate, not through the pipeline | Replace the web console's self-signed certificate with your own: a PEM certificate (with its chain) and its PEM key, without a passphrase. |
| `set ui user <name> <role>...` | admin | console-users | immediate, not through the pipeline | Create a web UI account, or reset its password and role. |
| `set upstream <name> [<where>...]` | operator | policy-edit | policy: joins the candidate in `configure`; outside it, applied with a confirm window | Declare a proxy that `proxy to` hands connections to, or change the one declared: `set upstream squid address 10.0.2.5 port 3128`. |
| `set vlan <name> <spec>...` | operator | vlans | system: staged in `configure`; outside it, applied with a confirm window | Declare an 802.1Q subinterface on a trunk port, so the box can address a VLAN and bind DHCP or DNS to it. |
| `set zone <name> [<what>...]` | operator | zones / policy-edit | system (the zone, its stance) or policy (`interfaces`, `drop-events`, `stats`, `policy`): each its own candidate and window | Declare a zone, or change one. |

### show

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `show backups` | any | backups | reads | The backups this box keeps in /var/lib/f/backups: the schedule, how many are kept, and each with when it was taken, what took it, its size, the version that took it and its digest. |
| `show boot` | any | - | reads | What the last boot did: which revision was applied, whether every step worked, and whether the box disagreed with the configuration once it was on. |
| `show change-rules` | any | - | reads | What a change must have gone through before this box applies it: whether the diff must have been looked at, what failing tests mean, the confirm window anybody may ask for, whether an apply may go without one, and whether it must say what it is for. |
| `show commits` | any | - | reads | System-configuration revisions f-confd has recorded, who applied what, and when. |
| `show config` | any | - | reads | The policy files as text. |
| `show configure lock` | any | policy-edit | reads | Who holds configure mode, since when, whether their session is still running, and whether an editor is open in it |
| `show conntrack` | any | - | reads | The tracked flows: each one's state, the kind its idle timeout is chosen by, how long it has been idle and the timeout that applies to it now. |
| `show conntrack settings` | any | - | reads | The idle timeout of each kind of flow as the daemon applies it now, how often it sweeps, and how full the table is. |
| `show counters [<counter>]` | any | - | reads | What the policy's own `count <name>` statements have counted, per zone, the map the datapath writes, read back under the names the policy gave the counters |
| `show device <device>` | any | dhcp | reads | Everything known about one device: its lease, its zone, and the connections it currently has open |
| `show dhcp [<zone>]` | any | dhcp | reads | The DHCP server of each zone: its ranges, its lease time and everything it hands a client, defaults applied, with its reservations. |
| `show diff` | any | policy-edit | reads | What the open candidate changed in the policy files, against the snapshot `configure` took |
| `show diff system` | any | any system | reads | The system edits this session has staged, against the system configuration on the box |
| `show dns` | any | dns | reads | The DNS forwarder of each zone, where it answers and whom it asks, and the names this box answers itself (`set dns host`) |
| `show drops [<filter>...]` | any | - | reads | Packets the policy dropped, and the rule that dropped each, for zones that record them (`set zone <z> drop-events on`). |
| `show editor` | any | policy-edit | reads | The editor `edit` runs, and which of the ones it may run are installed |
| `show endpoints` | any | endpoints | reads | Every endpoint attached at runtime: its identity, zone and attach mode, and whether the running policy's program is on each hook right now -- asked of the kernel. |
| `show features` | any | - | reads | What this box does at all: each feature, on or off, and where that was decided. |
| `show files` | any | - | reads | List firewall rule files |
| `show history [<commit>]` | any | history | reads | The configuration's history: one commit for every change that was applied and confirmed, with who made it, and where it is pushed. |
| `show install` | any | - | reads | What this box has of the deployable set, and what it is missing |
| `show interfaces` | any | - | reads | Network interfaces, addresses, counters |
| `show ipv6` | any | zones / interfaces | reads | Per-zone IPv6 stance: advertisements refused, and whether anything autoconfigured anyway |
| `show l7` | any | - | reads | Filtering by name: whether it is on, whether f-l7 (the small daemon that reads a connection's name) is up and how old its heartbeat is, what each zone holds for it and what happens while it is gone, decisions a second, connections waiting for a name against their caps, guarded connections, releases, re-injections, resends, and resets and drops by reason. |
| `show l7 flows [<filter>...]` | any | - | reads | The connections held for f-l7 or decided by it: pending (waiting for their name), allowed, denied or bypassed (let through while f-l7 was gone), each with the rule that decided, by its file and line as `show drops` names it (`rules.fw:56`), and its name where it is kept: every denied connection's, and an allowed one's in a zone that says `l7_names = all`. |
| `show leases [<filter>]` | any | dhcp | reads | Devices that have taken a DHCP address: what they are, when they appeared, when they were last seen. |
| `show log [<filter>...]` | operator | - | reads | The journal of f's units, the lines the console's Settings, Logs shows for the same filter: oldest first, so the newest is just above the prompt; times in the box's time zone. |
| `show metrics` | any | metrics | reads | The metrics endpoint: on or off, where it listens and why, its URL, and a scrape configuration for Prometheus. |
| `show nat` | any | - | reads | Active NAT translations and masquerade source |
| `show policy [<zone>]` | any | - | reads | What fd has LOADED, zone by zone in policy order, and the source on disk beside it, with a verdict on whether the file is still the policy in the packet path. |
| `show routes` | any | - | reads | Where traffic goes: the static routes and the per-interface default gateways, which are routes too. |
| `show services` | any | dhcp / dns / ntp | reads | DHCP/DNS health, and what they are bound to |
| `show setup-code` | admin | console-users | reads | The one-time code that creates the web console's first account from its setup page, and the SHA-256 fingerprint of the certificate the console serves, to compare with what the browser shows. |
| `show ssh` | any | ssh | reads | SSH on this box: whether f runs sshd, its port, passwords and root's login, which zones the policy admits it on, the host keys' fingerprints to compare on a first connection, and who has SSH. |
| `show ssh keys [<user>]` | operator | ssh | reads | The SSH keys this box admits: yours, or (an admin) everybody's and root's break-glass list, each with its fingerprint, comment, and when and by whom it was added. |
| `show status` | any | - | reads | Daemon status, uptime, attach state |
| `show storage` | any | - | reads | Disk, compiled bundles, and whether log events are being dropped |
| `show system` | any | any system | reads | Interfaces, zones and where services will answer |
| `show table <table>` | any | tables | reads | One table's entries, as the kernel holds them. |
| `show tables` | any | tables | reads | Every table the running policy declares: how full it is, whether it can be changed at runtime, and whether it has been since the policy was loaded -- once it has, the policy text alone no longer says what this box enforces. |
| `show time` | any | ntp | reads | The clock, whether it is synchronised, and whether this board can keep time across a power cut |
| `show ui users` | admin | console-users | reads | The web UI's accounts and their roles |
| `show update` | any | updates | reads | The box's own update: the version installed, the channel, the last check and what it found, an update waiting to be confirmed with its countdown, the last outcome, and whether Debian's security updates are installed by themselves. |
| `show verdict [<zone>] [<protocol>] <ends>...` | any | - | reads | What the policy does to a packet, and which statement decides: `show verdict wan tcp from 203.0.113.7 to 10.0.0.1:22`. |
| `show version` | any | - | reads | What software this box is running, both this CLI and the daemon it is talking to. |
| `show zones [<rate>] [<seconds>]` | any | - | reads | Zones, interfaces, redirect topology, and what each zone allowed and dropped. |

### table

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `table add <table> <entry>...` | operator | tables | immediate, not through the pipeline | Add entries to a writable table, now, without a recompile or a reload: the next packet sees them. |
| `table del <table> <entry>...` | operator | tables | immediate, not through the pipeline | Remove entries from a writable table, now, named by key (no identity). |
| `table forget <table> <entry>...` | operator | tables | immediate, not through the pipeline | Delete addresses a table's own rules remembered (`remember ... |
| `table list [<table>]` | any | tables | reads | Every table the running policy declares: how full it is, whether it can be changed at runtime, and whether it has been since the policy was loaded -- once it has, the policy text alone no longer says what this box enforces. |
| `table reload <table>...` | operator | tables | immediate, not through the pipeline | Re-read a table's source file now and bring the kernel to match it, without reloading the policy. |
| `table replace <table> [<entry>...]` | operator | tables | immediate, not through the pipeline | Make a writable table hold exactly these entries -- the bulk refresh a feeder does. |

### test

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `test` | any | policy-edit | works on the candidate | Run the box's tests (`tests/*.pkt` beside the policy) against the policy files as they are on disk: inside `configure`, the candidate. |

### unban

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `unban <address> [<table>]` | operator | tables | immediate, not through the pipeline | Take an address out of a table of the running policy, now: a ban made with `ban`, or one a rule made (`remember ... |

### update

| Command | Role | Feature | Goes through | What it does |
|---|---|---|---|---|
| `update apply [<version>] [window <minutes>...]` | admin | updates | applies and opens a confirm window | Install a newer version of f with a confirm window. |
| `update channel <channel>` | admin | updates | immediate, not through the pipeline | Which of the repository's suites the box follows: stable (releases) or testing (releases and their candidates). |
| `update check` | admin | updates | immediate, not through the pipeline | Ask f's APT repository what is newer than what is installed: an `apt update` of f's own source alone, and the newest version in the channel with what it changes. |
| `update confirm` | admin | updates | ends or extends a window | Keep an update that is waiting to be confirmed. |
| `update download [<version>]` | admin | updates | immediate, not through the pipeline | Fetch a version into apt's cache and hold it to the SHA-256 the signed index names. |
| `update rollback` | admin | updates | ends or extends a window | Put back the version the box had before an update that is waiting to be confirmed, and /etc/f as it was, now. |

## The shell's own commands

| Command | Role | What it does |
|---|---|---|
| `?` | any | The same as `help`. |
| `alias` | any | List aliases; `alias <name> <expansion...>` to define, `alias delete <name>` to remove. |
| `daemon start` | admin | Start the daemon via systemd (local only) |
| `daemon status` | any | Show the service's systemd status (local only) |
| `doctor` | any | Run framework health checks (transport, schema, theme, keys) |
| `exit` | any | Exit the shell |
| `explain` | any | Show the wire representation + role + session requirement for a command |
| `help` | any | Where to start, the commands that start with a word, or one command with its arguments and an example |
| `history [<count>]` | any | Show this user's command history: when, mode, and the commit each config command produced |
| `history explore` | any | Browse history full-screen: filter to config commands, jump to a commit's diff, roll back to before it |
| `history replay <from> [<to>]` | admin | Re-send a run of recorded commands into a fresh candidate (nothing is committed) |
| `macro delete` | any | Remove a saved macro |
| `macro end` | any | Stop recording the current macro |
| `macro list` | any | List saved macros |
| `macro record` | any | Start recording a macro; `macro end` stops |
| `macro run` | any | Replay a saved macro by name |
| `macro show` | any | Show the commands in a saved macro |
| `pager [<mode>]` | any | Say or set how output longer than the screen is shown: `pager builtin`, `pager external` ($PAGER), `pager off`. |
| `quit` | any | Exit the shell |
| `shell` | admin | Drop to a POSIX shell (audit-logged) |
| `show env` | any | Show terminal caps, active theme, aliases, target, session |
| `show schema` | any | List every configurable path with type + help |
| `statusbar` | any | Toggle the status chips line above the prompt: `statusbar on\|off` |
| `theme list` | any | List shipped named themes |
| `theme use` | any | Switch to a named theme for the remainder of this session |
| `watch` | any | Re-run a show command on event |

## Notes

What follows is written by hand: why things are the way they are. The tables above are generated.

### The change pipeline

There are two documents, and a change to either goes the same way, here and in the web console: a candidate, a check, the tests, an apply with a confirm window, and then `confirm`, `rollback now`, or the window running out. [howto/change-something-safely.md](../howto/change-something-safely.md) walks it.

| Document | What it is | Applied by | The window is held by |
|---|---|---|---|
| `/etc/f/rules.fw`, or `/etc/f/policy/` | The firewall policy, one file or a policy directory (`main.fw` and the files it imports). What the box *does to packets*. | `commit confirmed [minutes]`, or a single `set rule` / `set forward` outside a session | `fd` |
| `/etc/f/system.yaml` | Ports, zones, addresses, DHCP, DNS, NTP, the IPv6 stance. What the box *is*. | `apply system confirmed [minutes]`, or a single `set` verb outside a session | `f-confd` |

One change waits at a time, whichever document it is and whichever client made it. `show status` names it, its author and the time it has left; `confirm` keeps it, `rollback now` reverts it, `extend [minutes]` restarts a policy window. While one waits, every other change is refused and told what is waiting.

One limit is `f-confd`'s: a system window cannot be extended, and the command says so when it meets it. (Until 0.17 the first revision a box ever recorded could also not be reverted by hand, only by its deadline.)

A commit runs the tests in `tests/*.pkt` beside the policy and refuses a candidate that fails one, unless the word `ignore-failing-tests` is given. Nothing overrides the compiler.

**How strict all of this is, is the box's change rules** ([change-rules.md](change-rules.md)): whether `show diff` must have been run before a commit, whether the word above is enough, needs a `reason <why>` or is no use at all, how long a window may be and what it is when none is named, whether `commit`, `apply system` and `reload firewall` may go without one, and whether a change must carry `comment <text>`. `show change-rules` lists them; an admin sets one with `set change-rule <rule> <value>`, here or in the console, and it binds both. With none set, everything above is exactly as written.

### Global options

| Option | Meaning |
|---|---|
| `--format table\|json\|yaml\|set` | Output form. Under a machine-readable format the prose goes to stderr, so `\| jq` gets clean JSON and you still see the warnings. |
| `--color always\|never\|auto` | |
| `--ascii` | Force ASCII table borders. |
| `--width N` | Override the detected terminal width. |
| `--locked` | Restricted mode, as the web console's terminal runs it: no shell, no `$PAGER` (long output opens the CLI's own pager), no file named on the command line (`load config`, `set ui certificate`; a policy file is a plain name, and `edit` opens only a file of the policy), no macro or alias file, history in memory only. `edit` runs the configured editor in a sandbox (below). See [security.md](../security.md#the-terminal). |
| `--socket <endpoint>` | `fd` control socket. |
| `--confd-socket <endpoint>` | `f-confd` control socket, the daemon that owns the commit-confirm revert timer. |
| `--system-config <path>` | The system configuration. Default `/etc/f/system.yaml`. |
| `--dnsmasq-conf <path>` | Where the generated dnsmasq config is installed. |
| `--networkd-dir <path>` | Where generated networkd units are installed. |
| `--source <path>` | The main `.fw` policy file. |
| `--lease-file <path>` | dnsmasq's lease database. |
| `--device-journal <path>` | Where device arrival history is recorded. |
| `--pin-path <path>` | BPF map pin directory. |

### Feature switches

Not every box has every command. `/etc/f/features.yaml` ([features.md](features.md)) says which features a box has, and `einheit-f` registers only the commands of the ones that are on: the others are not in `help`, the overview or completion. The **Feature** column above names what each command hangs on. `show features` lists every feature with its state and whether the profile, an override or the default decided it; nothing in the shell changes one.

Typed as `einheit-f <command>`, a command of a feature that is off answers with the feature and the file, and exits 1:

```
$ einheit-f set dhcp lan 10.9.0.100-10.9.0.200
error: DHCP is turned off on this box (/etc/f/features.yaml, profile host)
```

Inside the interactive shell the answer is the shell's own `no matching command`, with the commands the verb does take on this box. A shell that was open when a switch was thrown still lists the command, and running it is refused with the same sentence (`feature_off`).

`check system` and `apply system` hold `system.yaml` to the switches as `f-confd` does (`FT010`, `FT011`), and `show status` and `show system` carry one line when a features file is in force.

### The system configuration

`/etc/f/system.yaml`. Every `set` and `no` verb for it edits that file in place (comments, ordering and formatting preserved). Outside `configure` the edit is applied at once through `f-confd` with a confirm window; inside, it is staged with the session's other edits. Without `f-confd` there is no window and no revision, and the reply says so.

#### DHCP

`set dhcp <zone> <range>[,<range>...] [<lease>]` declares a zone's server; `set dhcp gateway`, `dns`, `ntp`, `domain`, `search`, `lease` and `static-only` each set one thing it hands out or does, and with nothing after the zone put the default back; `set dhcp option <zone> <number> <value>` and `no dhcp option` are for what has no verb. `show dhcp [<zone>]` says what a client is handed, defaults applied. The recipe, with what a real box said, is [howto/serve-dhcp-on-a-zone.md](../howto/serve-dhcp-on-a-zone.md).

The box is handed out as DNS server only on a zone where it forwards DNS (`set dns <zone>`), and as NTP server only where it serves time (`set ntp <zone> serve`). A server with neither a forwarder nor a named resolver hands out none and `check system` warns (`SC037`).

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

#### Zones and ports

A zone name is not created by being referenced: `set interface zone lan0 dmzz` is refused and lists the zones that do exist. That is the whole value of a declared zone list.

#### Services

**No service verb takes an interface, and none can.** A service binds to a zone and the ports it answers on are derived from zone membership every time the config is generated, so "DHCP answers on the uplink" is not a mistake you can make at this prompt any more than you can make it in the file.

**The apply path owns the unit, in both directions.** `set dhcp` and `set dns` enable and start `f-dnsmasq.service` as part of the same apply that writes the model; `no dhcp` on the last binding stops and disables it. There is no verb that starts a service, because a service that is bound and not running is not a state this surface offers you. What the reply says about the unit is read out of `systemctl show` **after** the action, never from the exit code: `systemctl enable --now` returns 0 for a unit that started, crashed and entered auto-restart. A unit that will not come up makes the verb an **error**, naming systemd's own reason: the edit is on disk and the service is not running, and those are two facts the reply is not allowed to merge.

### The web UI's accounts

**There is no default account.** Until `set ui user` has created one, `einheit-f-ui` serves only a page saying how, and no data route answers. The accounts live in `/etc/f/ui-users` (`--ui-users`), one `name:role:argon2id-hash` line each, mode 0640, owned by root and group `www-data` (`--ui-users-group`) so the dashboard can read it and nobody else sees the hashes. The dashboard notices a change within a second: a new account works at once, and a reset password or a removed account ends that account's open sessions at their next request. All three verbs are admin-only, and writing the file needs root.

The roles are the CLI's: `admin` is the CLI's admin, `operator` its operator, and `viewer` the role every caller has. A viewer looks; an operator or an admin changes the policy and the system configuration, in the console and, since 0.17, at this prompt: one rule for both (`MayChange`).

### The policy

`/etc/f/*.fw`. These verbs read and edit the source, and the compiler has the last word before anything is written: an edit is compiled on a copy, and only a policy that compiles and passes the box's tests replaces one that does.

Three things about these are decisions rather than details.

**Placement is computed, not chosen.** `allow` is terminal and `masquerade` / `redirect` / `default` are unconditional, so a rule appended to the end of a block is usually a rule that can never match, and it would look identical, in the file and in every listing, to one that works. `set rule` therefore lands at the end of the *guarded* region, after the last rule carrying an `if`, and the reply says which statement it went in front of.

**A port needs a protocol.** `set rule lan allow 443` is refused. FWL does not infer the guard, and the reason is better than the guess: without it the program reads whatever bytes sit at the port offset of a packet that has no ports.

**The editor never opens the candidate.** `f`'s candidate *is* the file on disk: the one `reload firewall` reads, the one `fd` reads on a cold start, and the one another operator's editor would show. So `edit` copies it into a scratch buffer, runs the editor there, and runs `fwl check` on the result; only a clean check writes it back, and the reply shows what the edit changed against the file before it, so the change is read before `commit confirmed` installs it. A refused save leaves the file byte-for-byte what it was and names the buffer that still holds your text, because refusing a broken save *and* deleting it would make validate-on-save a reason to avoid the editor. At a terminal you are asked at once: `e` opens the editor again on your text, `d` discards it, and Enter keeps it for a later `edit`.

**The editor is the box's configuration.** `set editor <name>` chooses it for everybody on the box, `no editor` takes it away, and `show editor` lists the editors, whether each is installed and the package that has it. It is `editor:` in system.yaml, so `set editor` is staged in a session and applied with a confirm window like `set hostname`, and it is in backups and in the history. An operator or an admin sets it: the roles that may change the policy. The name is one of `nano`, `vim`, `vi`, `nvim`, `emacs`, `mg` and `zile`, each mapped to one program in `/usr/bin`, and never a command. `$EDITOR` and `$VISUAL` choose nothing, over SSH or in the console: one rule, so the editor does not depend on how you reached the box. Over SSH the editor runs as you, with your environment and your own configuration files (`~/.vimrc`), on the scratch copy. A configured editor that is not installed is named, with the package that has it (`apt install emacs-nox`), and never quietly replaced with another one, because running `vi` for somebody who asked for `nano` is how an operator ends up in an editor they cannot leave. The f-cli package suggests `vim | neovim | nano | emacs-nox` and requires none of them. The per-user `~/.einheit/editor.yaml` of earlier versions is no longer read; `edit` names it when it finds one.

**In the console's terminal the editor runs in a sandbox, on the sudoedit model.** The terminal runs `einheit-f --locked` as root for a person who has no account on the box, and an editor is a shell to whoever knows its escape (`:!sh` in vim, `M-!` in emacs). So there `edit` does what `sudoedit` does. The copy goes into a directory of its own, `/run/f-edit/<id>`, that only root can reach. The editor runs in a transient systemd unit (`systemd-run --pty`) with `DynamicUser=yes`, a user that exists only while it runs, and `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateNetwork`, `PrivateDevices`, `NoNewPrivileges`, an empty capability set, a system call filter, and `/etc/f`, `/var/lib/f`, `/run/f` and `/var/log` out of sight; `systemd-analyze security` rates it 0.6, SAFE. Its whole environment is a `HOME` in its directory, `TERM`, `LANG`, `PATH` and `SHELL=/usr/sbin/nologin`, and the unit is bound to the terminal's session, so it ends with it. When the unit has ended, root reads the copy back as sudoedit does: by name, never through a link, and only a single regular file owned by the unit's user, at most 8 MiB; then `fwl check` runs on root's own copy. The editor is also started in its restricted mode, as a second layer and not the boundary: `vim -Z` with no vimrc, plugins, swap file or viminfo; `nano -R -I`; `emacs -nw -Q` with its shell, terminal, eval, package and dired commands replaced by a refusal. Neovim 0.10 (Debian trixie) has no restricted mode, and emacs, mg and zile have none either: in them a shell command can still be run, and it runs as the unit's user, with no network, nothing to write but the copy and no file of root's to read. `tests/pty/suite_editor_sandbox.py` types the escapes into every editor.

**A forward is one edit, not two.** `dnat` rewrites the destination and falls through; `redirect` is what emits the frame into the inside zone. A `redirect` whose guard is wider than its `dnat`'s sends untranslated frames inside, so the pair is always written together with one guard, character for character. The inside zone is derived from `system.yaml`: the model knows which segment an address is in, so you are not asked and cannot get it wrong.

`show policy` reports both halves and compares them. The **LOADED** table comes from `fd` over opcode 13 and describes the packet path; the **SOURCE** table is the file. The verdict under them is three-valued and none of the three is a guess: the file is the loaded policy, the file has been **edited since this policy was compiled** (the box is enforcing the older one), or this box **cannot tell**, because the bundle records no source, or because the file could not be read. A box that answered "matches" for a comparison it never made would be the worse failure, so it does not.

The LOADED rows carry no position. `no rule` numbers the SOURCE statements (the compiler folds some of them away and the default action is not among them at all), so a position taken from a loaded row would delete a statement nobody was looking at.

For anything these verbs cannot express (a helper, a port range, a chain, a condition with an `or` in it), the language is [fwl/](../fwl/README.md) and the file is still a file. The verbs are the changes you make weekly, not a front end for the language.

**A policy in several files.** With the policy as a directory (`/etc/f/policy`: `main.fw` and the files its `import "<path>.fw"` lines name, or with no import line `main.fw` and `zones/<zone>.fw`), every verb reads the files in the order the compiler puts them together and writes each line of an edit into the file the line around it is in: `set rule`, `insert rule`, `move rule`, `no rule` and `set forward` into the file that holds the zone's block, `set table` and `set zone ... drop-events` where the declarations are, and `set zone <z> interfaces` for a new zone (or `no zone <z> policy`) into both, a new zone's blocks in a file of their own, `zones/<zone>.fw`, imported by `main.fw` (or taken away with its line). An edit is compiled with the other files, as `fd` compiles them, and a problem is named by its file and line. `edit` opens `main.fw`, `edit <zone>` the file that holds the zone's blocks (a new zone's file is made with its block), `edit <path>.fw` any file of the directory (a new one is made and imported). `policy file add <path>`, `policy file rename <from> <to>` and `policy file remove <path>` make, rename and take away a file with the import line that names it, each as one change with a confirm window; inside `configure`, `new file`, `rename file` and `delete file` do the same in the candidate. The first file of another name puts a `main.fw` with no import line in the import form (the import lines of its zone files added at its end: the same text). `show files` and `show policy` list the files in that order, `check` and `test` run once on the whole, and the drift verdict digests the files together, which is what the bundle records. `policy split` writes the one file as the directory (`fwl split`: the same text, comments and order kept) and `policy join` the directory as `rules.fw`; each is one change with a confirm window that switches `fd`'s `watch.source` with the files, and a revert or the deadline puts back the files and the source together. Neither runs inside `configure`. `save config` keeps a directory's files beside their text and `load config` puts them back as files.

### Tracked flows and their idle timeouts

A stateful policy (`conntrack(pkt).state`, `masquerade`, a port forward) keeps one entry per flow, and `fd` removes an entry that has been idle for longer than the timeout of its kind. `show conntrack settings` lists the kinds with what is set and what applies now; `show conntrack` lists the flows, each with its kind, how long it has been idle and its timeout.

| Kind | A flow that is | Default |
|---|---|---|
| `tcp-established` | TCP past its handshake, neither end closed | 1 day |
| `tcp-opening` | TCP, a SYN its sender has not followed up | 60 s |
| `tcp-closing` | TCP, one end sent a FIN | 5 min |
| `tcp-closed` | TCP, a FIN from each end or a RST | 10 s |
| `udp` | UDP seen one way | 60 s |
| `udp-stream` | UDP seen both ways, and every translated UDP flow | 5 min |
| `icmp` | ICMP and ICMPv6 | 30 s |
| `other` | every other protocol | 10 min |

`set conntrack <kind> <seconds>` changes one, at once, and writes it to `fd.yaml` (`conntrack.<kind>`, with `_` for `-`). `set conntrack timeout <seconds>` sets every kind but `tcp-closed`: through 0.16 that was the one timeout there was, 300 s, and it ended every SSH and database session through the box that was quiet for five minutes. An `fd.yaml` that still says `timeout: 300s` gets the defaults above; a `timeout:` somebody changed still applies to every kind without a key of its own.

**A day and not longer**, because the table is a fixed 65,536 flows of each address family. When it is full a new flow is not tracked and the answers to it are dropped by any rule that asks for `established`: connections that were open go on, new ones hang, and `show status` reads `65536 flows`. So the sweep gives ground before that: above 60% full it applies a falling share of every timeout, a third of it when the table is full (`show conntrack settings` shows the share under NOW, and `fd` logs when it starts and stops). What a full table then holds is what was most recently used.

**What the kinds cannot tell.** A translated UDP flow counts as a stream from its first packet, and so does a UDP flow this box itself starts: both are recorded where no answer is seen. The datapath checks no TCP sequence numbers, so `tcp-opening` ends when the side that sent the SYN sends anything without one. A policy compiled before 0.17 does not mark `tcp-opening` at all, and until it is recompiled (`fd` does so once it has started, with the installed `fwl`, or `reload firewall`) `fd` holds `tcp-established` to the old 300 s, and both `show` commands say so.

`clear conntrack flow <proto> <address[:port]> <address[:port]>` forgets one flow, named as `show conntrack` lists it and in either direction; `clear conntrack all` forgets every flow. The next packet of a forgotten TCP connection reads `invalid`, so under a stateful policy the connection is cut, yours to the box included. A translated flow's NAT mapping is freed by the next sweeps, as for any flow that ended.

### The policy candidate

`configure` opens a candidate over the `.fw` files: it snapshots them, and holds your edits until the commit. `check` compiles the candidate and `test` runs the box's tests on it. `commit confirmed [minutes]` does both, asks `fd` to load it, and opens a confirm window `fd` holds, with the snapshots as the way back; `commit` does the same with no window. `rollback candidate` puts the snapshots back.

**Configure mode is locked, and the lock outlives the process that took it.** It is a file beside the policy state, not a flag in one `einheit-f`, because two SSH sessions are two processes: without it both entered configure mode over the same `.fw` files, each operator's editor showed them the other's half-finished work, and either operator's `rollback candidate` silently reverted a policy the other had committed. The lock records **your** process, so a connection that drops makes it genuinely stale and the next `configure` reclaims it, saying whose session it cleaned up rather than doing it quietly. A holder whose process is still running is only displaced deliberately, and `show configure lock` is where you look before deciding. The design is written up in `cli/docs/EDIT_LOCK.md`, in the framework repo, since the lock is the framework's.

**A takeover never silently discards the way back.** What a displaced session loses is not its edits (those are in the `.fw` files, because on this product the candidate is the file); it is the state its `configure` started from, which is what `rollback candidate` would have restored and which nothing else on the box remembers. So `configure force`, `clear configure lock` and a reclaim after a dropped connection all copy that state into `<policy state>/stash/` first and name the directory. The new session's snapshot is that state too, not whatever the abandoned session left half-typed, so `show diff` shows the previous operator's uncommitted work instead of hiding it.

`set rule` and `set forward` work with or without a session. Inside one they join the candidate and wait for the commit; outside one each is a whole change: compiled, tested, written by `fd` and applied with a confirm window, and the reply says which command confirms. `new file`, `rename file`, `delete file` and `edit` require a session, because a half-made file is nobody's policy.

**The system configuration goes the same way, through its own daemon.** In a session a system `set` verb is staged (`show diff system`), and `apply system confirmed [minutes]` applies the staged edits with one window held by `f-confd`; `commit confirmed` does the same for a session that changed only the system configuration. A session that changed both documents applies them one after the other: one change waits at a time.

### Logs

`show log` reads what the console's Settings › Logs reads, the same way: f-confd's `journal` verb, which runs `journalctl` for the units of one allow-list and nothing else (`include/f/confd/journal_units.h`). The filter becomes the verb's flags exactly as the page's filter does, so the same question gets the same lines in both places (`tests/test_ui_log_parity.cc` holds the two to it). Like the page it is an operator's or an admin's: the lines carry addresses and user names.

```
show log [<unit>...] [priority <p>] [grep <text>] [since <t>] [until <t>] [lines <n>] [follow]
log explore [<unit>...] [priority <p>] [grep <text>] [since <t>] [until <t>] [lines <n>]
```

- **Units** are words: `fd`, `f-confd`, `f-update`, `dnsmasq`, `chrony`, `console`, `f-metrics`, `firstboot`, `f-backup`, `f-history`, `f-ssh-sync`, `f-terminal`, `sshd`, `rsyslog`. None named is all of them.
- **`priority <p>`** is the least urgent shown: `emerg`, `alert`, `crit`, `err` (or `error`), `warning` (or `warn`), `notice`, `info` (the default), `debug`, or 0 to 7.
- **`grep <text>`** keeps the lines that contain the text, in any case, matched literally. The text runs to the next keyword (`priority`, `grep`, `since`, `until`, `lines`, `follow`); quote it to put a keyword in it (`grep "since boot"`).
- **`since <t>` and `until <t>`** take the console's time range grammar (`adapters/common/include/adapters/fw/time_range.h`): `now`, `15m`, `3h`, `2d`, `now-1h`, `last 3 hours`, an ISO time (`2026-12-09T10:00`, in the box's time zone unless it names one), `@<seconds>`; and the box's calendar: `today` and `yesterday` (their midnight) and a time of day (`10:00`, today). The time runs to the next keyword or unit word. A start that is still to come, or one not before the end, is refused with why.
- **`lines <n>`** is how many of the newest, 1 to 5000; 50 by default. A bare number is the same, so `show log 100` still works.

The lines are printed oldest first, so the newest is the last, just above the prompt, and never through the pager. A line above the table says the filter and the period in the console's words (`fd, warning and more urgent; Last 2 hours`, `Today`, `9 Dec 00:00 to 10:00`). Times are in the box's time zone, which the header names (`TIME (CET)`). The priority is coloured with the theme's roles: red for `err` and worse, amber for `warning`, dim for `debug` (a debug line is dim whole). A message wider than the terminal wraps under the message column; into a pipe it is one line an entry. A control character in a message is shown as `^X`, never sent to the terminal. `--format json` writes one JSON object a line, the console's JSON export.

Tab completes the unit words, the keywords, the priorities after `priority` and a few times after `since` and `until`.

**Through a pipe** (`show log | grep lease`, `| tail 20`, `| count`, `| less`) each entry is one line, so a filter keeps or drops an entry whole, and the line above the table and the header stay. Without a pipe a long answer is not paged, so that the newest line is above the prompt. `log explore` takes the terminal and is not piped. `follow` is not piped either: it does not end, and a pipe shows what it caught when the command has ended; filter a follow with its own `grep <text>` (`show log grep lease follow`).

`follow` prints the matching lines and then each new one as it arrives, until Ctrl-C, from where the last line left off (the journal's cursor), so nothing written between two looks is missed or printed twice. It works in a `--locked` session and over SSH: it starts no pager and no shell. `until` and `follow` do not go together.

`log explore` is the same filter full-screen, in the console's terminal (its colours) as over SSH. It opens on the newest line and follows new ones while the selection is there; moving up pauses it and the status line counts what arrives (`3 new lines`), `End` goes back and follows again. `/` searches the messages and marks the matches, `n` goes to the next older match and `N` the next newer, round the end; `u` ticks units, `p` chooses the least urgent priority, `t` asks for a time range in the same grammar (`1h`, `today until 10:00`, `2026-12-09T10:00 until 2026-12-09T12:00`, empty for any), and the title says it in words; `Enter` shows a line whole with its journal fields (time in the box's zone and in UTC, unit, priority, process, identifier, cursor); `q` or Ctrl-C quits. It holds the newest 5000 lines.

**Where the lines come from when f-confd is not there.** `show log` runs the verb itself: the same `journalctl` arguments from the same checked flags, read by the same parser, and says so above the lines. That reads the journal as the user running `einheit-f`, which for root and the `systemd-journal` group is all of it.

**`logs` is `show log`.** The framework's `logs` had no daemon log to print on this product and printed nothing; here it takes the same filter and `follow`.

### Shell conveniences

`help`, `?`, `explain <command>`, `history`, `history explore`, `history replay`, `alias`, `macro record|end|list|show|run|delete`, `theme list|use`, `statusbar on|off`, `pager builtin|external|off`, `show env`, `shell`, `exit`, `quit`.

### Filtering and paging output

Any command's output can be filtered or paged: `<command> | <filter> [| <filter>...]`, as in `show interfaces | grep up`, `show log | tail 20` or `show config | grep -i rule | less`. The filters are the CLI's own and run on the text the command printed; none of them is a program and none writes a file, so the console's terminal and an operator's SSH session (both `--locked`) have them too. `save`, `tee`, `sh` and the like after a `|` are refused by name.

| Filter | What it does |
|---|---|
| `grep [-i] [-v] [-E] [-c] <pattern>` | The lines that match a POSIX regular expression (basic; extended with `-E`): `-i` ignores case, `-v` keeps the lines that do not match, `-c` prints how many matched. A match is highlighted. |
| `match <pattern>`, `except <pattern>` | `grep -E` and `grep -v -E`, as Junos spells them. |
| `head [<n>]`, `tail [<n>]` | The first or last n lines, 10 by default. |
| `count` | How many lines, or rows of a table. |
| `less [-S]`, `more [-S]` | Read it in the CLI's own pager: `j` `k` and the arrows a line, Space and `b` a page, `d` `u` half a page, `g` `G` the top and the end, `/` and `?` search forward and back with `n` `N` for the next and previous match, `-S` cuts long lines instead of wrapping them (left and right then scroll), `q` or Ctrl-C leaves. `more` leaves by itself at the end, and prints what fits on one screen. |

A table keeps its header, and an error is never filtered away. A `|` inside quotes or after a backslash is part of the pattern: `grep -E "eth0|wg0"`. Under `--format json` or `yaml` the filters see that text line by line: `grep` finds the lines a value is on, not whole records, and YAML puts one field on a line. A command that takes the whole terminal (`history explore`, `watch`, `edit`) cannot be piped and says so. As a one-shot the pipe is a word of its own: `einheit-f show leases '|' grep printer`. `help pipes` says all of this at the prompt, and Tab after a `|` completes the filters and their flags.

**Long output.** Output taller than the terminal is paged. In the console's terminal and any other `--locked` session that is the CLI's own pager; elsewhere it is `$PAGER` (`less -R` by default), as before. `pager builtin`, `pager external` and `pager off` change that for the session (`EINHEIT_PAGER` sets it from the environment); a locked session refuses `pager external`. A terminal that cannot draw a pager (`TERM=dumb`, output to a pipe) gets the text printed.

### Colours

`einheit-f` draws in the framework's `einheit` theme, mono with signals: the logo, the prompt, headers, labels, dim text and table rules are ink and greys, and only state has a colour (green for good, amber for a warning or a change waiting, red for a failure). f adds its own red, bold, on the prompt's `>` and on the "f" of the banner, as the console's logo does; the framework's theme has none, so another product on it gets none. Over SSH it is the console's dark colours, or its light ones on a terminal that says it is light (`COLORFGBG`); in the console's terminal it is the terminal's own sixteen colours, which the page paints (f's red as bright red, a failure as red). Completion hints and the punctuation of `--format json` are the theme's dim grey. `theme list` shows the other themes (`psychotropic`, `ocean`, `forest`, `solarized-dark`, `high-contrast`, and `einheit-light` and `einheit-ansi` to force a variant); `theme use <name>` switches to one and keeps the choice in `~/.einheit/state` for the next session. The code is `adapters/cli/src/cli_theme.cc`.

### Command history

History is per user, persistent across sessions, and written the way the configuration store is written: appended and fsynced before the command runs, so a box that loses power in the middle of a change still has the command that was running when it went. It lives at `/var/lib/einheit/users/<user>/history`.

At the prompt: `Ctrl-R` searches it incrementally and reaches previous sessions, not just this one. The arrow keys are **prefix-filtered**: type `show` and press up and you walk only the `show …` lines; press up on an empty line and you walk everything. `!!` reruns the last command and `!<id>` reruns the one with that id from the `history` table.

**The revision column is the daemon's answer, not an inference.** `apply system`, `apply system confirmed` and `rollback system` each return the revision `f-confd` recorded, and the history entry keeps THAT number. A command that produced no revision says which kind of none it was (`no commit` for one that was refused, an empty cell for one that could never produce a revision) rather than showing a blank an operator could read either way. With `f-confd` not running, an apply still writes the units and the entry honestly carries no revision.

In the explorer: `a` all / `c` configure-only / `K` revisions-only, `/` search, `d` show what a revision changed, `r` roll back to the state before the selected command, `space` mark a run, `R` replay it, `q` quit. `d` on this product answers that `einheit-f` exposes no per-revision diff verb: the revisions are recorded, and their contents are not something `f-confd` can be asked for through this CLI.

**Secret arguments are redacted when the line is captured, not when it is shown.** A password never reaches the file, so it is not in a backup, a support bundle, or the output of `cat`. The redactor knows three things: an argument a command declares secret, a schema path marked `secret: true`, and (as a net that needs nothing to resolve) any value typed after a secret-sounding word (`password`, `psk`, `token`, `community`, …). The last one fires even on a line that does not parse, which is exactly when an operator has fumbled a credential onto the wrong verb. A redacted entry cannot be re-run with `!<id>` and is skipped by `history replay`: the marker is not the value, and sending it would write `<redacted>` into the candidate as if it were the password.

### Gaps in the command surface

Recorded here because a reader looking for one of these should find out it does not exist rather than conclude they are searching badly.

- **An IPv6 default gateway is a route, not `set gateway`.** `set gateway <interface> <address>` writes a static interface's IPv4 default route (`gateway:`), and refuses an address that is not a neighbour on the interface's own subnet. A static IPv6 address exists only on a zone this box advertises on (`ipv6: ra`), which is never an uplink, so there is no `gateway6:`; `set route ::/0 via <address> interface <name>` is the IPv6 default route.
- **`set rule` says what the console's rule form says.** Every term is `and`-ed together: an action (`allow`, `drop` or `reject`) or `count <name>`, a protocol, ports, a source and destination (an address or a table), a rate limit, and a place (`at`, `replace`; `move rule` reorders). An `or`, a port range, a chain, a `log` or a conntrack state are written in FWL itself: `insert rule <zone> [at <n> | replace <n>] <fwl>` puts the statements given (as words, or on stdin, comments and continuation lines kept) where it is told, after the compiler has taken the policy with them in it, and says a problem on the line and column of the FWL given. A helper or a new block needs the file (`configure`, `edit`). This is a deliberate edge: the verbs and the form write the same statements with the same code.
- **`show firewall`, `show firewall rules` and `clear counters` do not exist.** All three addressed the v0.1 single-program datapath: a separate `counters` map keyed by match tier rather than by rule, which no v0.4 bundle has. On a real box `show firewall` printed a fixed `default_action drop / active_table 0 / conntrack disabled / rule_count 0` regardless of the policy, and the other two were refused by the daemon. They are removed rather than left answering. `show counters` is back, reading the map the datapath actually writes (`fwl_counters_<zone>`) and naming each slot from the compiler's own `// fwl_counter_table:` block: a different map, a different opcode, and a different answer. There is still no per-rule hit count, and that is now a deliberate omission rather than a missing input: the bundle carries per-zone rule metadata and `show policy` renders it, but a rule and a counter are joined by nothing in that answer. Pairing them by position is exactly what the retired `kGetRules` did: it walked a rule list and a counter array in step while the datapath keyed them by match tier, so `show counters` answers by NAME and `show policy` answers by ORDER, and neither offers an index the other could be indexed with.
- **`no rule` on one half of a port forward is allowed.** It names the survivor in a warning (a `redirect` without its `dnat` sends untranslated frames into the inside zone), but it does not refuse. Use `no forward` for the pair.
- **A name this box answers itself is `set dns host`.** `set dns host nas.lab.example 10.9.0.7` adds a host record (`services.dns_hosts`), answered on every zone the box forwards DNS for and never asked upstream; the name is matched exactly and the address resolves back to it. A name has one IPv4 and one IPv6 address at most, and naming it again replaces the one of that family. `no dns host <name>` removes every record of the name. Nothing answers until a zone forwards DNS, and the verb says so. `show dns` lists the forwarder of each zone (where it answers, whom it asks) and the host records, and `show services` says how many records there are and whether anything answers with them.
- **The UI has no view for `show device`, `show ipv6`, `show storage`.** Those exist only on the CLI. `show time` has one now (Network › NTP: the clock's state beside the time service), and so have `show routes` (Network › Routes, with the kernel's own table), `ping` (Network › Diagnostics, which also takes a host name, runs a traceroute and a lookup, and lists the neighbours) and `save config` and `load config` (Settings › Backup, where a backup goes into candidates). The leases have one now (Network › DHCP: who holds an address, with the servers and reservations beside it), without the arrival history `show leases` keeps. `show counters` now has one (`/counters`, the same opcode and the same four states), and `/policy` shows what `fd` has loaded per zone, rules included: the same opcode-13 answer `show policy` renders, so the two surfaces agree by construction. What `/policy` does **not** show is the drift verdict, because computing it means reading the `.fw` on disk and that page's whole claim is the packet path; it prints the loaded policy's source name and digest instead, and names `einheit-f show policy` as the thing that makes the comparison.
- **An unrecognised `--option` becomes a command token.** The CLI accepts extra arguments so that command words can reach the shell, so `einheit-f --no-such-flag show system` reports `no matching command` rather than an unknown option.
