"""What f leaves on a node when it is removed as the CNI.

The agent's preStop hook (`f-agent --pre-stop`) runs whenever the pod
stops: a DaemonSet update, a node drain, a deletion. Only the last is
an uninstall, and only then may the node's CNI configuration go -- an
update that removed it would make the node NotReady for the length of
the restart and refuse every pod ADD in between, where a configuration
left in place answers an ADD with "try again later" (fd not answering
is CNI error 11) and the kubelet retries.

So the hook asks the API whether the DaemonSet is going:

  * **404**, or the object carries a `deletionTimestamp`: it is being
    deleted. Uninstall.
  * **401 / 403**: the agent's own ServiceAccount or RBAC is gone, which
    only happens when f's manifest is being deleted (`kubectl delete -f
    f-cni.yaml` takes the account before the DaemonSet's pods stop).
    Uninstall.
  * **200** without a deletion: an update or a restart. Keep.
  * anything else (the API unreachable): cannot tell, and keep -- a
    configuration left behind is a node an operator can fix by hand,
    one removed during an update is an outage nobody asked for.

On uninstall the hook removes `05-f.conflist` (only if it is f-cni's)
and `/opt/cni/bin/f-cni`, removes the agent's routes to the other nodes'
pods, puts back the reverse-path filtering the tunnel loosened (where
it is still what the agent set), and leaves a marker in `/run/f` that
makes `fd`'s stop detach everything even under `on_stop: keep`. Either
way it then writes the decision for `fd`'s own preStop, which waits for
it so that `fd` does not stop before it knows which stop it is.
"""

import contextlib
import fcntl
import json
import logging
import os

from f_agent import kube
from f_agent import node
from f_agent import taint

LOG = logging.getLogger("f-agent.uninstall")

# Under fd's run directory, which both containers mount. `fd` reads the
# first at its stop (include/f/engine.h kUninstallMarkerPath); its
# preStop waits for the second.
UNINSTALL_MARKER = "uninstalling"
DECISION = "stop-decided"
PLUGIN = "f-cni"
# Held by the hook while it writes the marker and takes things away, and
# by the agent's loop around each change it makes to the node. A check of
# the marker alone was not enough: a pass that read it before the hook
# wrote it went on to write the configuration and the routes back after
# the hook had removed them (the 0.9.0 release check, on kind).
LOCK = ".node.lock"

@contextlib.contextmanager
def node_lock(run_dir):
  """Exclusive between the hook and the loop's node changes. A run
  directory that does not exist has no hook to race (it writes there),
  and one the lock cannot be made in leaves the marker alone to decide,
  as before the lock: then nothing is locked."""
  try:
    fh = open(os.path.join(run_dir, LOCK), "a", encoding="utf-8")
  except FileNotFoundError:
    yield
    return
  except OSError as exc:
    LOG.debug("node lock in %s: %s; not locking", run_dir, exc)
    yield
    return
  with fh:
    fcntl.flock(fh, fcntl.LOCK_EX)
    try:
      yield
    finally:
      fcntl.flock(fh, fcntl.LOCK_UN)

def decide(status, document=None):
  """(uninstall?, why) from the answer to GET <the DaemonSet>.

  `status` is the HTTP status, or None when the API did not answer;
  `document` the object for a 200.
  """
  if status == 404:
    return True, "the DaemonSet is gone"
  if status in (401, 403):
    return True, ("the agent's own account or RBAC is gone, so f's "
                  "manifest is being deleted")
  if status == 200:
    meta = (document or {}).get("metadata") or {}
    if meta.get("deletionTimestamp"):
      return True, "the DaemonSet is being deleted"
    return False, "the DaemonSet is still there: an update or a restart"
  return False, f"cannot tell (API answered {status}); keeping"

def is_ours(path):
  """Whether a conflist names f-cni: never remove another CNI's."""
  try:
    with open(path, encoding="utf-8") as fh:
      doc = json.load(fh)
  except (OSError, ValueError):
    return False
  return any(p.get("type") == PLUGIN for p in doc.get("plugins") or ()
             if isinstance(p, dict))

def remove_cni_files(conf_dir, bin_dir):
  """Remove f's conflist (if it is f's) and its plugin; what went."""
  removed = []
  conf = os.path.join(conf_dir, node.CONFLIST)
  if is_ours(conf):
    node.remove_conflist(conf_dir)
    removed.append(conf)
  plugin = os.path.join(bin_dir, PLUGIN)
  try:
    os.unlink(plugin)
    removed.append(plugin)
  except FileNotFoundError:
    pass
  return removed

def ask(client, namespace, name):
  """(status, document) for the DaemonSet; status None if unreachable."""
  path = f"/apis/apps/v1/namespaces/{namespace}/daemonsets/{name}"
  try:
    return 200, client.get(path)
  except kube.ApiError as exc:
    return exc.status, None
  except (OSError, ValueError) as exc:
    LOG.warning("pre-stop: GET %s: %s", path, exc)
    return None, None

def pre_stop(client, namespace, name, conf_dir, bin_dir, run_dir,
             node_name="", routes=True, sync_routes=node.sync_routes,
             remove_tunnel=node.remove_tunnel, remove_wireguard=None,
             ready_taint="", sysctl=None):
  """The hook. Returns True when it uninstalled. `sysctl`: where the
  reverse-path filtering the tunnel loosened is put back (the node's
  own, node.host_sysctl, by default)."""
  status, doc = ask(client, namespace, name)
  uninstall, why = decide(status, doc)
  if uninstall:
    with node_lock(run_dir):
      _take_away(why, conf_dir, bin_dir, run_dir, node_name, routes,
                 sync_routes, remove_tunnel, remove_wireguard,
                 sysctl if sysctl is not None else node.host_sysctl())
    if ready_taint and node_name:
      # The node is no longer f's to hold (taint.py): a taint an agent
      # put back must not outlive f.
      try:
        if taint.remove(client, node_name, ready_taint):
          LOG.info("pre-stop: removed the taint %s", ready_taint)
      except Exception as exc:  # noqa: BLE001 - best effort on the way out
        LOG.warning("pre-stop: taint %s: %s", ready_taint, exc)
  else:
    LOG.info("pre-stop: %s; the CNI configuration stays", why)
  with open(os.path.join(run_dir, DECISION), "w", encoding="utf-8") as fh:
    fh.write(("uninstall" if uninstall else "keep") + "\n")
  return uninstall

def _take_away(why, conf_dir, bin_dir, run_dir, node_name, routes,
               sync_routes, remove_tunnel, remove_wireguard, sysctl):
  """The uninstall itself: the marker first, then what f put on the
  node. Under `node_lock`."""
  LOG.warning("pre-stop: f is being removed (%s): taking away its CNI "
              "configuration, plugin and routes, and telling fd to "
              "detach", why)
  with open(os.path.join(run_dir, UNINSTALL_MARKER), "w",
            encoding="utf-8") as fh:
    fh.write(why + "\n")
  for path in remove_cni_files(conf_dir, bin_dir):
    LOG.info("pre-stop: removed %s", path)
  if routes:
    try:
      sync_routes({}, node_name)
    except Exception as exc:  # noqa: BLE001 - best effort on the way out
      LOG.warning("pre-stop: routes: %s", exc)
    # A dual-stack node's IPv6 routes too; nothing on a node with none.
    try:
      sync_routes({}, node_name, family=6)
    except Exception as exc:  # noqa: BLE001 - best effort on the way out
      LOG.warning("pre-stop: IPv6 routes: %s", exc)
    # The VXLAN device of `routing: tunnel`, if this node made one.
    try:
      remove_tunnel()
    except Exception as exc:  # noqa: BLE001 - best effort on the way out
      LOG.warning("pre-stop: tunnel device: %s", exc)
  # The reverse-path filtering the tunnel had loosened, back to what the
  # node had (node.restore_rp_filter): f's tunnel is gone, so nothing of
  # f's needs it loose. A mere stop or upgrade leaves it loose, as the
  # tunnel stays and carries the node's connections meanwhile.
  try:
    for dev, now, was in node.restore_rp_filter(run_dir, sysctl):
      LOG.info("pre-stop: net.ipv4.conf.%s.rp_filter %d -> %d, as the node "
               "had it before f's tunnel", dev, now, was)
  except Exception as exc:  # noqa: BLE001 - best effort on the way out
    LOG.warning("pre-stop: rp_filter: %s", exc)
  # The WireGuard device of `encryption: wireguard`, and the rules
  # into its table. The key stays on the node, for a reinstall.
  if remove_wireguard is not None:
    try:
      remove_wireguard()
    except Exception as exc:  # noqa: BLE001 - best effort on the way out
      LOG.warning("pre-stop: WireGuard device: %s", exc)

def clear_stale(run_dir):
  """Remove a decision a previous stop left behind.

  fd's preStop proceeds as soon as it sees one, so a stale decision
  would let it stop before this pod's hook has decided. Called when the
  agent starts, which is before any stop of this pod.
  """
  try:
    os.unlink(os.path.join(run_dir, DECISION))
  except FileNotFoundError:
    pass

def uninstalling(run_dir):
  """Whether a pre-stop decided this node's f is being removed."""
  return os.path.exists(os.path.join(run_dir, UNINSTALL_MARKER))
