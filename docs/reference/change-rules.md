# Change rules

Every change to this box goes the same way: a candidate, a check, the tests, an apply with a confirm window, and then a confirm or a revert ([howto/change-something-safely.md](../howto/change-something-safely.md)). How strict that way is, is a team's decision and not the software's. The change rules are where an admin makes it: whether somebody must have looked at the diff, what failing tests mean, how long a confirm window may be, whether a change may be applied without one, and whether it must say what it is for.

They bind everybody, the admin who set them included, in the web console and in `einheit-f` alike. With no rule set the box behaves exactly as it did before the rules existed.

```
$ einheit-f show change-rules
 RULE             │ VALUE    │ DEFAULT  │ WHAT IT DOES
 review           │ off      │ off      │ The diff must have been shown to whoever applies a change, after its last edit.
 tests            │ override │ override │ What a failing policy test means: ...
 comment          │ off      │ off      │ An apply must say what the change is for.
 confirm-default  │ 5        │ 5        │ The confirm window opened when nobody names one.
 confirm-min      │ 1        │ 1        │ The shortest confirm window anybody may ask for.
 confirm-max      │ 1440     │ 1440     │ The longest confirm window anybody may ask for.
 confirm-required │ off      │ off      │ An apply without a confirm window is refused.
```

## The rules

| Rule | Values | Default | What it does |
|---|---|---|---|
| `review` | `on`, `off` | `off` | On: a change is applied only by someone who was shown its diff after its last edit. |
| `tests` | `must-pass`, `override-reason`, `override`, `off` | `override` | What a policy that fails its tests means for an apply. See below. |
| `comment` | `on`, `off` | `off` | On: an apply must say what the change is for. The comment is kept with the change. |
| `confirm-default` | minutes | `5` | The confirm window opened when nobody names one. |
| `confirm-min` | minutes, 1 or more | `1` | The shortest window anybody may ask for. |
| `confirm-max` | minutes, 1440 or fewer | `1440` | The longest window anybody may ask for, and the longest `extend` may set. |
| `confirm-required` | `on`, `off` | `off` | On: an apply without a confirm window is refused. |

`confirm-default` has to lie between `confirm-min` and `confirm-max`. A setting that would break that is refused and nothing changes, so widen the range first.

`tests` is about the policy only: the system configuration has a validator and no tests. Every other rule binds both documents.

### `review`

What counts as having looked depends on where the change is made.

- **In the console** every group of the change in Changes, Pending (a policy file, a test, a part of `system.yaml`) has a *Viewed* tick, and Apply is refused until every group is ticked. A tick is kept by the server for the group's content as it was shown: a group edited after its tick is unread again, so a request that claims the review for a candidate that was edited since is refused.
- **At the CLI** it is `show diff` (or `show diff system`) in the `configure` session, after the last edit and before `commit`. An edit after it makes it void.

A single `set rule` or `set address` outside `configure`, and `reload firewall`, show nobody a diff, so with `review: on` they are refused and say to use a session.

### `tests`

| Value | A policy that fails a test | A policy whose tests were not run |
|---|---|---|
| `must-pass` | is never applied. No word overrides it. | is refused (`reload firewall` runs none). |
| `override-reason` | is applied by someone who says why. At the CLI: `commit confirmed ignore-failing-tests reason <why>`. In the console: a box to tick and a reason on the review page. The reason is kept with the change and shown while it waits. | is refused. |
| `override` | is applied at the CLI with the word `ignore-failing-tests`. The console applies no failing policy. | is applied. |
| `off` | is applied: the tests are not run for an apply, and the reply says so. | is applied. |

`override` is what every box did before the rules existed, which is why it is the default and why the two clients differ under it. Nothing overrides the compiler under any value: a policy that does not compile is never loaded.

`test` at the CLI and the editor's *Run tests* still run the tests under `off`. The rule is about what an apply requires.

### `comment`

`commit confirmed comment <text>` and `apply system confirmed comment <text>` at the CLI, the field *Comment* on the console's review pages. `comment` takes the rest of the line. A comment is kept whether the rule asks for one or not: `fd` holds it with the confirm window (`fctl status`, `policy_pending_comment`), and the console shows it on the change's page and in its record.

With `comment: on`, what has nowhere to put a comment is refused: a single `set` outside `configure`, `reload firewall`, `apply system auto`.

### The confirm window

`confirm-min` and `confirm-max` are held against the window of every confirmed apply and of `extend`. `confirm-default` is what `commit confirmed` and `apply system confirmed` open when no minutes are given, what a single `set` outside `configure` opens, and what the console's review page selects; the page offers no window outside the range.

`confirm-required: on` refuses the three ways of applying with no window: `commit`, `apply system` and `reload firewall` without `confirmed`. The console always applies with a window, so it is not affected.

## Setting them

An admin sets one rule at a time. It is in force for the next apply, at once, on both clients.

```
$ sudo einheit-f set change-rule confirm-required on
change rule confirm-required is now on (was off). It is in force for the next
apply, here and in the web console.
```

In the console: *Settings*, *Change rules*. Every role sees the rules there; only an admin has controls, and the server refuses a request from anybody else.

Setting a rule is not itself a change that waits for a confirmation, in the same way `set autoreload` and `set log level` are not. It is on the record: `fd` logs who set which rule from what to what, and a rule set in the console is in its change log.

## A refusal

A refusal names the rule, its value, and where it is set. It reads the same wherever it is met.

```
$ einheit-f commit
error  change_rule
change rule `confirm-required: on` refuses an apply without a confirm window.
Nothing was applied. An admin sets the rule with `set change-rule
confirm-required <value>` or in the console under Settings, Change rules
(/etc/f/change-rules.yaml)

hint: use `commit confirmed`, or Apply in the console
```

Nothing is written, compiled or staged for a change that is refused.

## The file

```yaml
# /etc/f/change-rules.yaml
review: off
tests: override
comment: off
confirm-default: 5
confirm-min: 1
confirm-max: 1440
confirm-required: off
```

`fd` writes it, whole, when a rule is set, and everybody may read it (mode 0644). It is read again for every apply, so an edit by root with an editor counts as well. A rule that is not in the file has its default; no file is every default.

**A file in error lets no apply through.** A rule that exists to hold changes back must not stop holding because of a typing mistake, so a file that does not parse, names a rule that does not exist or gives one a value it does not take refuses every apply and says which line. `confirm`, `rollback now` and `extend` still work, so a change that is already waiting can always be kept or undone. Fix the file or remove it; setting any rule with `set change-rule` rewrites it from the defaults and says what it threw away.

### Why it is not in `system.yaml`

`system.yaml` is changed through the pipeline these rules govern. A rule kept there would be loosened by a candidate, applied under the old rule, and the change that loosened it would be the last one held to it. The rules are a setting of the daemon instead, like autoreload: they take effect at once and are not a document with a candidate.

It is not `features.yaml` either. That file says what a box does at all and is written by whoever builds it, as root; nothing in the CLI or the console changes it. The change rules are an admin's to set while the box runs.

## Where they are enforced

One function judges an apply (`JudgeChange`, `src/sysconfig/change_rules.cc`), and three callers ask it.

| Who | For what | When |
|---|---|---|
| `fd` | every policy apply it is asked for: a reload, a confirmed reload, an `extend` | before a file is written or anything compiled |
| `f-confd` | every system apply it is asked for: a commit, with a window or without | before the backend is touched |
| `einheit-f` | every policy and system apply | before it asks `fd` or `f-confd` for anything |
| the console's server | every policy and system apply | before the candidate leaves its state directory |

A client tells `fd` what the change went through (reviewed or not, what the tests said, an override and its reason, the comment), and `fd` holds that against the rules. A client that says nothing has reviewed and tested nothing: `fctl`, a script on the control socket, or an `einheit-f` from before the rules is refused by `fd` wherever a rule asks for more than it said.

What `fd` cannot see it cannot judge. Whether a diff was really read and whether the tests really passed is the client's word. The rules bind what the console and `einheit-f` do; they are not a defence against somebody who can open the control socket and is willing to lie to it. That somebody can already load any policy.

**The system configuration is judged by `f-confd` too** (*since 0.19*). It reads the rules for every apply it is asked for and refuses with the rule's own sentence. Whether the apply has a window, and of what length, it knows itself; that the diff was shown and what the change is for it is told by the client with the commit (`evidence` and `comment`), and a client that says nothing has reviewed nothing. `confirm`, `rollback` and the deadline's own revert are ways out of a change and are never refused by a rule. Through 0.18 only `einheit-f` and the console judged a system change, so a request made by hand was held to nothing.

### What is not bound

- `confirm`, `rollback now`, `extend` to a window inside the range: the way out of a change is never refused.
- `rollback system <revision>`: it puts a recorded configuration back.
- The console putting the previous policy back when `fd`'s own file watcher loaded a candidate before its window could be opened. It reloads without a window, tells `fd` that this is a restore, and `fd` logs it.
- `fd`'s own autoreload (`set autoreload on`), which loads the policy file when it changes on disk. It is an admin's setting of its own; with it on, an edit of the file is live with no review, no test and no window, whatever the rules say.
- The Kubernetes agent, which hands `fd` bundles it compiled itself.
- Tables: `table add`, `ban` and their console forms are immediate and are not policy changes.

## Checking it

`tests/test_sysconfig_change_rules.cc` (the document and the judgement), `tests/test_confd_system_verbs.cc` (`f-confd`, through the real runtime), `tests/test_confirm_window.cc` (`ConfirmRules`: `fd`), `tests/test_fw_pipeline.cc` (the CLI against `fd`'s own state machine and a real `f-confd`), `tests/test_ui_policy_change.cc` (the console's server), and `tests/ui/console_e2e.py --only settings --box <container>`, which sets rules in a browser and at the CLI and is refused by both, and by `fd` itself over a raw socket.
