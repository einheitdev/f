# Keep the configuration in git

The box keeps its configuration's history in a git repository of its own: one commit for every change that was applied and confirmed, by whoever made it, with what they said it was for. You can read it on the box, and push it to a git server you already have (GitHub, Gitea, GitLab, or a plain one over SSH) to have it off the box.

## What is recorded

Every change that ends confirmed: a policy change, a system change, from the console or the CLI, a restore that was applied, an update's change of `/etc/f`. One commit each, written by the box (`f-history`), not by the console:

- **Author**: the console or CLI user who made the change, as `user@<the box's hostname>`. A change nobody is known for (a file edited by hand, an update that was rolled back) is `the box <f@<hostname>>`.
- **Message**: the change's comment as its subject when one was given, else a summary (`Change the policy`); the files it changed; and trailers: `Change-Id` (the change's id), `Change-Kind` (`policy`, `system`, `settings`), `Confirm-Window` (`confirmed (5 min)`, or `none` for a change applied without a window), `Box-Version`.
- **Not recorded**: a change that was not confirmed. A window that runs out puts the files back, so there is nothing new to commit. The history is what the box ran with someone's consent, nothing else.

The repository holds `system.yaml`, `fd.yaml`, `change-rules.yaml`, `features.yaml`, and the policy under `policy/` with its tests (`policy/rules.fw`, `policy/tests/*.pkt`; a policy directory keeps its layout, `policy/main.fw`, `policy/zones/<zone>.fw`). It does not hold the console's accounts or their password hashes, the console's private key, the setup code, the generated files, or what runtime tables hold (bans and `table add` entries change at run time and are not reviewed changes). See [security.md § The configuration's history](../security.md#the-configurations-history).

The box notices a change by what it does when one is applied: `fd` loads a new bundle (`/var/lib/f/compiled`), `f-confd` writes its state (`/var/lib/f/confd`), or a file of `/etc/f` is replaced. A policy test edited on its own, with no reload, is committed with the next change.

The first commit is made when `f-confd` starts after the package is installed: the configuration as it was, by `the box`. The revisions `f-confd` kept before (`show commits`) are not imported: they hold the system configuration and not the policy, and a history that had half the configuration in its first commits would mislead more than it helps.

## Read it

```
$ sudo einheit-f show history                 # the commits, and the push
$ sudo einheit-f show history 3f2a9c1b         # one commit, with its diff
```

On the console: Changes › History, every change with how it ended and every commit, newest first, and per commit who, when and the diff of each part it changed; *Remote* there is the remote and the push.

## Push it somewhere

1. Make an empty repository on your git server.
2. Point the box at it, over SSH (HTTPS with a token is not supported):

   ```
   $ sudo einheit-f set history remote git@git.example.lan:ops/fw-config.git
   $ sudo einheit-f set history remote ssh://git@git.example.lan:2222/ops/fw-config.git branch gw-office
   ```

   The branch is the box's hostname unless you name one, so several boxes can share one repository. The answer prints the **deploy key** the box made for this (an ed25519 key, `/var/lib/f/history/id_ed25519`, root's): add its public half to the repository as a deploy key **with write access**. On the console, Changes › History › Remote has the same form and shows the key to copy.
3. The box pushes after every commit. The first push pins the server's **host key** (`/var/lib/f/history/known_hosts`); `show history` and the console show its fingerprint: compare it with the server's own (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server). A server that later answers with another key is refused, and the push says so.
4. A push that fails (the key not added yet, the server down) is tried again after a minute, then two, doubling to an hour, by `f-history-push.timer`. `einheit-f history push` (or *Push now*) tries at once. `show history` says when the last push landed and why the last one failed.

`einheit-f no history remote` stops pushing and forgets the pinned host key; the history on the box stays.

The box only pushes: it never pulls a branch and applies what is on it. A history that changes the box when someone pushes to a server is not built.

## Go back to a version

```
$ sudo einheit-f configure
[edit]# restore history 3f2a9c1b
[edit]# show diff
[edit]# commit confirmed 10
[edit]# apply system
```

`restore history` puts the commit's system configuration and policy into the candidate, after the same check against this box's ports as a backup (`force` stages it anyway). Nothing is applied until you commit and apply, each with its window; the restore, once confirmed, is a commit of its own. On the console, *Restore this version* on a commit, or its row, puts it into your candidates; each is then reviewed and applied like any change.

## Mercurial and others

Only git. Pushing to a Mercurial server would need hg-git on the box and a translation of every commit, which is not small; a git server is everywhere a Mercurial one is.
