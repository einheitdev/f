# fctl reference

`fctl` talks to `fd`'s control socket directly and prints `fd`'s reply as it came, in JSON. It is for scripts, health probes and the moment `einheit-f` is not installed or not working; for everything a person does at a box, use [`einheit-f`](cli.md).

```
fctl [-s <endpoint>] <command>
```

| Option | Meaning |
|---|---|
| `-s`, `--socket <endpoint>` | `fd`'s control socket. Default `ipc:///run/f/control.sock`. |

| Command | What it does | Exit status |
|---|---|---|
| `fctl status` | Prints `fd`'s whole status: version, uptime, the attached interfaces, tables, endpoints, reload counts, and a pending change with its author (`policy_unconfirmed`, `policy_pending_by`, `policy_revert_in_s`). | 0 when `fd` answered, 2 when it did not. |
| `fctl health [-q]` | One line: whether the datapath is armed. `-q` prints nothing. For a liveness or readiness probe. | 0 healthy, 1 `fd` answers but is not filtering, 2 `fd` does not answer. |
| `fctl load <version>` | Loads a bundle that is already compiled, by its directory name under the compiled directory, and makes it current. No compile. Refused while a change is waiting to be confirmed. | 0 loaded, 1 refused. |
| `fctl l7 [--flows] [--name <pattern>]` | Prints what `fd` says of f-l7 (filtering by name): on or off, whether f-l7 is deciding and how old its heartbeat is, what each zone holds, its counters and the datapath's; with `--flows`, the connections held or decided by name, and with `--name` those whose name matches. `fctl status` carries the same under `l7`. | 0 when `fd` answered, 1 when it said an error. |
| `fctl stop` | Asks `fd` to stop and waits for the process to exit. | 0 stopped. |

## When fd does not answer

The reply is still JSON, with the reason in words and as a stable name:

```
$ fctl status
{"error":"permission denied on /run/f/control.sock (root:f-control mode 0660) for user alice. By default fd grants its socket to group 'f-control' (control_group in fd.yaml): run this process with that group, and restart fd if it started before the group existed. Fix: sudo usermod -aG f-control $USER, then log in again; or run fctl with sudo","reason":"permission_denied"}
```

| `reason` | What it means |
|---|---|
| `socket_missing` | No socket at that path: `fd` is not running. |
| `permission_denied` | The socket is there and this user may not open it. The message names the file's owner, group and mode, the user, and the group that is let in. |
| `not_listening` | The socket file is there and nothing is bound to it: `fd` stopped without removing it. |
| `no_answer` | `fd` accepted the connection and did not reply in time. It is single-threaded, so this is what a compile or a load in progress looks like. |

## What fctl does not do

It checks no role and opens no confirm window. Whoever may open the socket (group `f-control`) can stop `fd` or load a bundle with it, which is the same power `einheit-f` has; what `einheit-f` adds is the pipeline: a check, the tests, a window and the way back.
