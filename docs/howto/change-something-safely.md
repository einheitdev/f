# Change something without locking yourself out

You are on SSH, about to change an address, a zone, or an interface's pinning. If you get it wrong you lose the session and the box.

## Every change has a window

There are two documents, and since 0.17 both go the same way, in the CLI and in the web console: a candidate, a check, the tests, an apply with a confirm window, and then `confirm`, or the previous configuration comes back by itself.

| Changing | Verbs | Applied by | The window is held by |
|---|---|---|---|
| `/etc/f/*.fw`: the firewall policy | `set rule`, `no rule`, `set forward`, `no forward`, `edit` | `commit confirmed [minutes]` | `fd` |
| `/etc/f/system.yaml`: addresses, zones, ports, DHCP, DNS | `set address`, `set zone`, `set interface zone`, `set vlan`, `set dhcp`, `set dns`, `set reservation`, ... | `apply system confirmed [minutes]` | `f-confd` |

The window is 5 minutes when you name none, from 1 to 1440.

**One command outside a session is a whole change.** It is checked, tested, applied and given a window, and the reply ends with what to type next:

```
$ einheit-f set rule lan allow tcp 9443
 ...
 running   │ yes — fd reloaded
live but NOT CONFIRMED: reverts in 5 min unless confirmed
`confirm` keeps it, `rollback now` puts the previous policy back at once,
`extend [minutes]` starts the window again
if you have just cut your own access, do nothing and wait: it reverts by itself
the next change is refused while this one waits; several share one window when
made inside `configure`

$ einheit-f confirm
```

A script that makes a change has to confirm it too, or the change is gone five minutes later.

**Several edits get one window inside `configure`.** Nothing is applied until the commit:

```
$ einheit-f
f> configure
f# set rule lan allow tcp 9443
f# set rule lan allow udp 9444
f# show diff
f# check
f# test
f# commit confirmed 10
f> confirm
```

**Several commands in a row from the shell is the one pattern that changed.** The second is refused while the first waits, and the refusal says what to do instead:

```
$ einheit-f set zone dmz
 ...
live but NOT CONFIRMED: reverts in 5 min unless confirmed

$ einheit-f set zone guest
error  change_pending
a system change (revision 2) by root, 4 min 59 s left is live and not
confirmed. One change waits at a time, so nothing was changed. `confirm` keeps
it, `rollback now` puts the previous configuration back; then run this again

hint: several changes to make? Make them in one session and they share one
      window: run `einheit-f`, then `configure`, the changes, `commit
      confirmed`, `confirm`. `show status` names what is waiting now and how
      long it has
```

A script that used to run six `set` verbs either confirms after each, or pipes the six into one session:

```
$ printf 'configure\nset zone dmz\nset zone guest\ncommit confirmed\n' | einheit-f
$ einheit-f confirm
```

System edits in a session are staged the same way. `show diff system` shows them, and `commit confirmed` (or `apply system confirmed`, which keeps the session open) applies them with one window. A session that changed both documents is told to apply them one after the other: they are two windows, and one change waits at a time.

## What ends a window

| Command | What it does |
|---|---|
| `confirm` | Keeps the change, policy or system, whoever applied it. |
| `rollback now` | Puts the previous configuration back at once: for the policy, the bundle in the packet path and the text in the files. |
| `extend [minutes]` | Starts the policy's window again. A system window cannot be extended; `rollback now` and apply again with a longer one. |
| nothing | The window runs out and the previous configuration comes back. This is the one to use when you have cut your own access. |

`show status` names the change that is waiting, its author and the time it has left, from any session:

```
 NOT CONFIRMED │ a policy change by ada (console 10.9.0.2): add to wan: allow tcp 443, 4 min 10 s left. `confirm` keeps it, `rollback now` reverts it
```

That line is the same change the web console shows in its bar. A change applied in the console is confirmed, reverted or extended from the CLI, and one applied in the CLI from the console. While one is waiting, every other change is refused and told what is waiting.

## A commit runs the tests

`commit` and `commit confirmed` compile the candidate and run the box's tests (`tests/*.pkt` beside the policy), as the console's Test does. A candidate that does not compile is never applied. One that fails a test is refused, unless you type the word:

```
f# commit confirmed ignore-failing-tests
```

`check` and `test` run the two steps on their own.

`commit` without `confirmed` applies with no window. It is for a change made at the box itself; over the network it is the one way left to lock yourself out.

## A box may ask for more

Everything above is how a box behaves when nobody has said otherwise. An admin can make it stricter, or looser, with the box's change rules ([reference/change-rules.md](../reference/change-rules.md)):

```
$ einheit-f show change-rules
$ sudo einheit-f set change-rule confirm-required on
$ sudo einheit-f set change-rule review on
```

With those two, a plain `commit` is refused and says to use `commit confirmed`, and a `commit confirmed` is refused until `show diff` has been run in the session after its last edit. A box can also ask for a comment (`commit confirmed comment <text>`), narrow the windows anybody may open, and decide what failing tests mean. A refusal names the rule and where it is set, and the same rules hold in the web console.

## After a change was confirmed

Every applied system configuration is a recorded revision, which is the way back after the fact:

```
$ einheit-f show commits
 ID │ BY   │ AT
  1 │ root │ 2026-08-15T08:48:35Z
  2 │ root │ 2026-08-15T08:48:35Z

$ einheit-f rollback system        # back to the previous revision
$ einheit-f rollback system 1      # back to a named one
```

That works when you can still reach the box. It is not a substitute for the window, which is what covers the case where you cannot.

## A hand-edited system.yaml

When you edited `/etc/f/system.yaml` yourself, apply the file with a window:

```
$ einheit-f apply system confirmed 5
```

Then check you still have the box: that your session works, that the ports came up, that DHCP still answers. If you do:

```
$ einheit-f confirm
```

If you do not, **do nothing**. After the window `f-confd` puts the previous configuration back by itself:

```
audit user=confd cmd=auto_revert ok=true
  outcome=commit-confirm expired; reverted to commit 1
```

One limit: `f-confd` cannot go back by hand before the first revision it ever recorded on a box. On a box nothing was applied to yet, `rollback now` says so and the window still reverts by itself; `apply system` once on a new box records that first revision.

## Why this works when a shell trick would not

The timers live in `fd` (policy) and `f-confd` (system), two long-lived daemons, not in your CLI. A timer in a CLI over SSH dies with the connection it exists to protect, which is the one failure it was supposed to cover.

If you reconnect mid-window, `show system` leads with the countdown, so you find out the clock is running without having to know to ask:

```
CONFIRM PENDING — 59s left on revision 2. Run `confirm system` to keep
this configuration, or wait and the previous one is restored.
```

## If f-confd is not running

The confirmed apply is **refused** rather than applied without a way back:

```
error  no_confd
the revert timer lives in f-confd, which is not running — a confirmed
apply would have nothing to undo it

hint: start it (systemctl start f-confd), or use `apply system` and
      accept that a change which severs your access will not be
      rolled back
```

Start `f-confd` first.

## What the revert does and does not cover

It restores the **system configuration** and the artifacts derived from it. It is not a snapshot of the whole box: a change you made outside `system.yaml` (an `ip addr add` by hand, a hand-edited unit) is not part of the revision and does not come back.

It also does not un-rename a port. If the applied configuration renamed an interface and you rebooted inside the window, you are past the point where the timer helps.

## Check first, always

`check system` validates without applying, and it is instant:

```
$ einheit-f check system
ok — /etc/f/system.yaml
```

Warnings are worth reading rather than skipping. They are things that are legal and that somebody has been surprised by, for example `SC045`, which fires when DNS rebind protection would silently delete every internal name in the building.
