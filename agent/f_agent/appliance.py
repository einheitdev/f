"""f-metrics: Prometheus metrics for f on an appliance or a host firewall.

docs/observability.md § On an appliance is the long form, and lists every
metric below. f-agent is the exporter on a Kubernetes node
(f_agent.metrics); this is the same renderer (f_agent.expo) and, where
a number means the same thing, the same name (`APPLIANCE_CATALOGUE`
takes those rows from `metrics.CATALOGUE` itself), over what a box that
f owns has besides: its ports, its zones' verdicts, DHCP, DNS, the
clock, the configuration plane and the processes that make it up.

Every scrape asks afresh: fd over its control socket, f-confd's
`observe` verb, the kernel's interface counters, dnsmasq's statistics
(a DNS CHAOS query to the loopback), chronyd's tracking (`chronyc`,
over the loopback command port, monitoring only) and /proc. A part that
cannot be read is absent from that scrape, never zero, and counted in
`f_metrics_scrape_errors_total`.

Where it listens is the policy's decision, made by the same rule that
places the console (`einheit-f-ui --resolve-bind metrics`): the address
of the first management zone whose policy admits the port, never an
uplink, else loopback. Nothing here opens a port in the policy. With
`metrics.tls` it serves the console's certificate, and with
`metrics.auth` it asks for the account `set metrics password` made;
systemd hands both over (LoadCredential=), so this process runs as a
user of its own that may read neither file itself.
"""

import argparse
import ctypes
import ctypes.util
import json
import logging
import os
import random
import socket
import struct
import subprocess
import sys
import threading
import time

from f_agent import confdctl
from f_agent import expo
from f_agent import fdctl
from f_agent import metrics
from f_agent.expo import COUNTER, GAUGE, Sample

LOG = logging.getLogger("f-metrics")

DEFAULT_PORT = 9890

# The names fd's numbers have on a Kubernetes node, taken as they are:
# a dashboard or an alert over them reads both shapes of f.
SHARED = (
  "f_fd_up", "f_fd_info", "f_fd_uptime_seconds",
  "f_fd_process_cpu_seconds_total", "f_fd_process_resident_memory_bytes",
  "f_fd_process_virtual_memory_bytes", "f_fd_process_start_time_seconds",
  "f_fd_process_open_fds", "f_reloads_total", "f_reload_compiles_total",
  "f_reload_last_load_seconds", "f_reload_last_compile_seconds",
  "f_reload_last_success_timestamp_seconds", "f_conntrack_entries",
  "f_conntrack_evicted_total", "f_nat_entries", "f_nat_capacity",
  "f_nat_events_total", "f_nat_reclaimed_total", "f_endpoints",
  "f_policy_counter_packets_total", "f_table_entries", "f_table_capacity",
  "f_drop_events_total",
)

# name -> (type, help): what only an appliance has. The order is the
# order of the output.
OWN = {
  # -- versions --------------------------------------------------------------
  "f_build_info": (GAUGE, "Always 1; the labels say which build of each "
                   "part of f runs: component (fd, package, f-metrics), "
                   "version, git_sha."),
  # -- ports -----------------------------------------------------------------
  "f_interface_up": (GAUGE, "1 when a port of a zone is operationally up "
                     "(operstate up), else 0, by interface and zone."),
  "f_interface_speed_bytes": (GAUGE, "A port's link speed, bytes a second; "
                              "absent where the driver reports none."),
  "f_interface_bytes_total": (COUNTER, "Bytes a port received (rx) and "
                              "sent (tx), as the kernel counts them, by "
                              "interface, zone and direction."),
  "f_interface_packets_total": (COUNTER, "Packets a port received and "
                                "sent, by interface, zone and direction."),
  "f_interface_errors_total": (COUNTER, "Receive and transmit errors of a "
                               "port, by interface, zone and direction."),
  "f_interface_drops_total": (COUNTER, "Packets the kernel dropped on a "
                              "port (rx: no buffer or filtered before the "
                              "stack; tx: the queue), by interface, zone "
                              "and direction. The policy's drops are "
                              "f_zone_packets_total."),
  # -- zones -----------------------------------------------------------------
  "f_zone_counting": (GAUGE, "1 for a zone whose program counts its "
                      "verdicts (stats = on in its declaration), 0 for one "
                      "that does not: its f_zone_* series are then absent, "
                      "not zero."),
  "f_zone_packets_total": (COUNTER, "Packets a zone's program decided, by "
                           "zone and verdict: allowed (passed or "
                           "redirected), dropped (dropped or rejected; a "
                           "reject is counted as the drop it is)."),
  "f_zone_bytes_total": (COUNTER, "Bytes of the packets a zone's program "
                         "decided, by zone and verdict."),
  # -- f-l7 (names) ----------------------------------------------------------
  "f_l7_state": (GAUGE, "Always 1; the label says what f-l7 is: off, idle "
                 "(the policy holds nothing), up, waiting (it never "
                 "wrote a heartbeat) or stale (the fail mode decides)."),
  "f_l7_up": (GAUGE, "1 when the policy holds connections for f-l7 and its "
              "heartbeat is under a second old, else 0."),
  "f_l7_heartbeat_age_seconds": (GAUGE, "How old f-l7's last heartbeat is; "
                                 "absent before the first."),
  "f_l7_decisions_total": (COUNTER, "Connections f-l7 decided by name, by "
                           "verdict: allowed, denied."),
  "f_l7_pending_flows": (GAUGE, "Connections waiting for their name now."),
  "f_l7_pending_cap": (GAUGE, "The most pending connections f-l7 takes, by "
                       "cap: per_source (one client), global."),
  "f_l7_guarded_flows": (GAUGE, "Allowed connections whose first bytes "
                         "f-l7 still keeps for a resend."),
  "f_l7_resets_total": (COUNTER, "Connections f-l7 refused with resets, by "
                        "reason: rule, per_source_cap, global_cap, "
                        "no_rules."),
  "f_l7_allowed_names_total": (COUNTER, "Names of allowed connections "
                               "(l7_names = all), by result: recorded as a "
                               "flow record, suppressed by the rate."),
  "f_l7_table_updates_total": (COUNTER, "Runtime table writes f-l7 was "
                               "told of, by result: taken, refused."),
  "f_l7_terminated_total": (COUNTER, "Connections f-l7 terminated for "
                            "proxy to, by result: proxied, onward, denied, "
                            "at_deadline, capped, unverified, "
                            "connect_failed, onward_refused, "
                            "proxy_refused."),
  "f_l7_terminated_open": (GAUGE, "Terminated connections f-l7 holds "
                           "now."),
  "f_l7_counter_total": (COUNTER, "Every one of f-l7's own counters, by "
                         "counter (show l7's raw counters)."),
  "f_l7_datapath_total": (COUNTER, "The park's and the tc companion's "
                          "tally (fwl_l7_stats), by counter: copies, "
                          "drops by reason, fail-mode resets, Fast Open "
                          "strips."),
  # -- conntrack -------------------------------------------------------------
  "f_conntrack_capacity": (GAUGE, "The conntrack table's size, by family."),
  "f_conntrack_pressure_ratio": (GAUGE, "What fd's sweep scales every idle "
                                 "timeout by: 1 below 60% full, less as "
                                 "the fuller table fills."),
  "f_conntrack_kind_entries": (GAUGE, "Tracked flows by kind at fd's last "
                               "sweep: tcp_established, tcp_opening, "
                               "tcp_closing, tcp_closed, udp, udp_stream, "
                               "icmp, other."),
  # -- DHCP ------------------------------------------------------------------
  "f_dhcp_pool_addresses": (GAUGE, "Addresses in a zone's DHCP pools."),
  "f_dhcp_leases": (GAUGE, "Leases held now (not expired), by zone; "
                    "`other` for an address in no pool (a reservation)."),
  "f_dhcp_lease_events_total": (COUNTER, "Changes f-metrics saw in the "
                                "lease file between scrapes, by kind: new, "
                                "renewed, released, expired. Starts at "
                                "zero when f-metrics does."),
  # -- DNS -------------------------------------------------------------------
  "f_dns_up": (GAUGE, "1 when dnsmasq answered its statistics query, else "
               "0 (every other f_dns_* series is then absent). Absent "
               "on a box that forwards no DNS."),
  "f_dns_cache_size": (GAUGE, "dnsmasq's cache size, entries."),
  "f_dns_cache_insertions_total": (COUNTER, "Names dnsmasq put in its "
                                   "cache."),
  "f_dns_cache_evictions_total": (COUNTER, "Names dnsmasq evicted from a "
                                  "full cache before they expired."),
  "f_dns_queries_total": (COUNTER, "Queries dnsmasq answered, by how: "
                          "cache (from its cache or its own names), "
                          "forwarded (asked upstream)."),
  # -- NTP -------------------------------------------------------------------
  "f_ntp_synchronized": (GAUGE, "1 when the kernel's clock is "
                         "synchronised (adjtimex), else 0."),
  "f_ntp_offset_seconds": (GAUGE, "How far the system clock is from the "
                           "reference, seconds, as chronyd says (positive: "
                           "fast); absent when chronyd cannot be asked."),
  "f_ntp_stratum": (GAUGE, "chronyd's stratum: 1 + its source's; 0 "
                    "unsynchronised."),
  "f_ntp_max_error_seconds": (GAUGE, "The kernel's estimate of the "
                              "clock's maximum error, seconds."),
  # -- the configuration plane -----------------------------------------------
  "f_confd_up": (GAUGE, "1 when f-confd answered this scrape, else 0 (the "
                 "f_system_*, f_update_* and f_dhcp_pool_* series are then "
                 "absent)."),
  "f_confirm_window_open": (GAUGE, "1 while a change waits to be confirmed "
                            "and reverts at its deadline, by plane: "
                            "policy (fd) or system (f-confd)."),
  "f_confirm_window_remaining_seconds": (GAUGE, "Seconds until an "
                                         "unconfirmed change reverts, by "
                                         "plane; absent when none waits."),
  "f_system_commits": (GAUGE, "Changes of the system configuration in "
                       "f-confd's history (the policy's are "
                       "f_reloads_total)."),
  "f_update_available": (GAUGE, "1 when the box's channel has a newer "
                         "release than the one installed, else 0."),
  "f_update_last_check_timestamp_seconds": (GAUGE, "Unix time the box "
                                            "last asked its channel for "
                                            "updates; 0 for never."),
  "f_update_last_check_ok": (GAUGE, "1 when the last check reached the "
                             "channel, else 0."),
  "f_update_phase": (GAUGE, "Always 1; the label says what f-update is "
                     "doing: idle, checking, downloading, applying, "
                     "confirming, ..."),
  "f_backups": (GAUGE, "Backups the box keeps of its configuration "
                "(/var/lib/f/backups)."),
  "f_backup_bytes": (GAUGE, "Bytes the box's backups take."),
  "f_backup_last_timestamp_seconds": (GAUGE, "Unix time of the newest "
                                      "backup; 0 for none."),
  "f_backup_last_run_ok": (GAUGE, "1 when the last scheduled or "
                           "after-a-change backup run succeeded (systemd's "
                           "Result of f-backup@<trigger>), else 0, by "
                           "trigger."),
  "f_history_commits": (GAUGE, "Commits in the configuration's git "
                        "history."),
  "f_history_behind": (GAUGE, "1 while a remote is set and the newest "
                       "commit is not pushed to it, else 0."),
  "f_history_last_push_timestamp_seconds": (GAUGE, "Unix time of the last "
                                            "push that reached the "
                                            "remote; 0 for none."),
  "f_history_last_push_ok": (GAUGE, "1 when the last push to the remote "
                             "worked, 0 when it did not; absent before "
                             "the first."),
  "f_log_disk_bytes": (GAUGE, "Bytes the box's logs and records take, by "
                       "category: journal, history, changes, leases, "
                       "updates, snapshots, syslog, f-logs."),
  "f_log_disk_limit_bytes": (GAUGE, "The limit a category is held to "
                             "(logging.retention), by category; absent "
                             "where it keeps its own (a number of "
                             "entries)."),
  "f_log_disk_tight": (GAUGE, "1 when a category is past nine tenths of "
                       "its limit or the disk has less free than the "
                       "journal leaves, else 0."),
  # -- processes -------------------------------------------------------------
  "f_process_cpu_seconds_total": (COUNTER, "CPU time a process of the box "
                                  "has used, user and system, by "
                                  "process "
                                  "(f-confd, einheit-f-ui, dnsmasq, "
                                  "chronyd, rsyslogd)."),
  "f_process_resident_memory_bytes": (GAUGE, "A process's resident "
                                      "memory, by process."),
  "f_process_start_time_seconds": (GAUGE, "Unix time a process started, by "
                                   "process; a change is a restart."),
  # -- f-metrics itself ------------------------------------------------------
  "f_metrics_scrape_errors_total": (COUNTER, "Scrapes that could not read "
                                    "a part, by what: fd, confd, "
                                    "interfaces, dns, ntp, leases."),
  "process_cpu_seconds_total": (COUNTER, "CPU time f-metrics has used, "
                                "user and system, in seconds."),
  "process_resident_memory_bytes": (GAUGE, "f-metrics' resident memory, "
                                    "in bytes."),
  "process_virtual_memory_bytes": (GAUGE, "f-metrics' virtual memory, in "
                                   "bytes."),
  "process_start_time_seconds": (GAUGE, "Unix time f-metrics started."),
  "process_open_fds": (GAUGE, "File descriptors f-metrics holds open."),
  "process_max_fds": (GAUGE, "The most file descriptors f-metrics may "
                      "open."),
}

APPLIANCE_CATALOGUE = {name: metrics.CATALOGUE[name] for name in SHARED}
APPLIANCE_CATALOGUE.update(OWN)

# The processes f_process_* follows, by their /proc comm.
PROCESSES = ("f-confd", "einheit-f-ui", "dnsmasq", "chronyd", "rsyslogd")

class Errors:
  """Counts of parts a scrape could not read. Thread-safe."""

  def __init__(self):
    self._lock = threading.Lock()
    self._n = {}

  def inc(self, what):
    """One more scrape that could not read `what`."""
    with self._lock:
      self._n[what] = self._n.get(what, 0) + 1

  def samples(self):
    """f_metrics_scrape_errors_total for every part, zero included."""
    with self._lock:
      n = dict(self._n)
    return [Sample("f_metrics_scrape_errors_total", n.get(w, 0), what=w)
            for w in ("fd", "confd", "interfaces", "dns", "ntp", "leases")]

# -- fd ----------------------------------------------------------------------

def fd_samples(fd, errors, timeout=5.0):
  """fd's shared families and the appliance's zone and conntrack ones,
  with the zones fd reported ({zone: [interfaces]}) for the ports."""
  out = []
  zones = {}
  try:
    st = fd.call("status", timeout=timeout)
  except (fdctl.FdUnreachable, fdctl.FdProtocolError):
    errors.inc("fd")
    return [Sample("f_fd_up", 0)], zones
  out.append(Sample("f_fd_up", 1))
  out += metrics.fd_status_samples(st)
  out.append(Sample("f_build_info", 1, component="fd",
                    version=st.get("fd_version", ""),
                    git_sha=st.get("fd_git_sha", "")))
  out += conntrack_samples(st.get("conntrack"))
  out += l7_samples(st.get("l7"))
  out += confirm_policy_samples(st)
  for op, convert in (("endpoint_list", metrics.fd_endpoint_samples),
                      ("table_list", metrics.fd_table_samples),
                      ("fwl_counters", metrics.fd_counter_samples),
                      ("zones", None), ("drops", None)):
    try:
      body = {"since": 0, "max": 0} if op == "drops" else None
      reply = fd.call(op, body, timeout=timeout,
                      allow_list=op == "zones")
    except (fdctl.FdUnreachable, fdctl.FdProtocolError):
      errors.inc("fd")
      continue
    if isinstance(reply, dict) and reply.get("error"):
      continue
    if op == "zones":
      rows = reply.get("zones", reply) if isinstance(reply, dict) else reply
      zs, zones = zone_samples(rows)
      out += zs
    elif op == "drops":
      out += drop_tally_samples(reply)
    else:
      out += convert(reply)
  return out, zones

def conntrack_samples(ct):
  """The appliance's conntrack families from status' `conntrack`."""
  if not isinstance(ct, dict):
    return []
  num = expo.num
  out = [Sample("f_conntrack_capacity", num(ct.get("capacity")),
                family="ipv4"),
         Sample("f_conntrack_capacity", num(ct.get("capacity6")),
                family="ipv6"),
         Sample("f_conntrack_pressure_ratio",
                num(ct.get("pressure_scale", 1000)) / 1000.0)]
  kinds = ct.get("by_kind")
  if isinstance(kinds, dict):
    for kind, n in sorted(kinds.items()):
      out.append(Sample("f_conntrack_kind_entries", num(n), kind=kind))
  return out

# f-l7's counters that are levels, not counts: the gauges say them.
L7_LEVELS = ("pending", "retained", "term_open")
# What became of a terminated connection (`show l7`'s `terminated`).
L7_TERM_RESULTS = ("proxied", "onward", "denied", "at_deadline", "capped",
                   "unverified", "connect_failed", "onward_refused",
                   "proxy_refused")
L7_STATES = ("off", "idle", "up", "waiting", "stale")

def l7_samples(l7):
  """f-l7 (`show l7`), from status' `l7`: its state, its decisions, its
  own counters and the datapath's (the park's and the tc companion's).
  Nothing from an fd too old to say."""
  if not isinstance(l7, dict) or l7.get("state") not in L7_STATES:
    return []
  num = expo.num
  out = [Sample("f_l7_state", 1, state=l7["state"]),
         Sample("f_l7_up", 1 if l7.get("up") else 0)]
  if isinstance(l7.get("heartbeat_age_ms"), (int, float)):
    out.append(Sample("f_l7_heartbeat_age_seconds",
                      l7["heartbeat_age_ms"] / 1000.0))
  decided = l7.get("decided")
  if isinstance(decided, dict):
    for verdict in ("allowed", "denied"):
      out.append(Sample("f_l7_decisions_total", num(decided.get(verdict)),
                        verdict=verdict))
  pending = l7.get("pending")
  if isinstance(pending, dict):
    out.append(Sample("f_l7_pending_flows", num(pending.get("now"))))
    for cap in ("per_source", "global"):
      if isinstance(pending.get(f"{cap}_cap"), int):
        out.append(Sample("f_l7_pending_cap", pending[f"{cap}_cap"],
                          cap=cap))
  if isinstance(l7.get("guarded"), int):
    out.append(Sample("f_l7_guarded_flows", l7["guarded"]))
  resets = l7.get("resets")
  if isinstance(resets, dict):
    for reason in ("rule", "per_source_cap", "global_cap", "no_rules"):
      out.append(Sample("f_l7_resets_total", num(resets.get(reason)),
                        reason=reason))
  names = l7.get("allowed_names")
  if isinstance(names, dict):
    for result in ("recorded", "suppressed"):
      out.append(Sample("f_l7_allowed_names_total",
                        num(names.get(result)), result=result))
  updates = l7.get("table_updates")
  if isinstance(updates, dict):
    for result in ("taken", "refused"):
      out.append(Sample("f_l7_table_updates_total",
                        num(updates.get(result)), result=result))
  term = l7.get("terminated")
  if isinstance(term, dict):
    for result in L7_TERM_RESULTS:
      out.append(Sample("f_l7_terminated_total", num(term.get(result)),
                        result=result))
    out.append(Sample("f_l7_terminated_open", num(term.get("open"))))
  counters = l7.get("counters")
  if isinstance(counters, dict):
    for name, n in sorted(counters.items()):
      if name not in L7_LEVELS and isinstance(n, int):
        out.append(Sample("f_l7_counter_total", n, counter=name))
  datapath = l7.get("datapath")
  if isinstance(datapath, dict):
    for name, n in sorted(datapath.items()):
      if isinstance(n, int):
        out.append(Sample("f_l7_datapath_total", n, counter=name))
  return out

def confirm_policy_samples(st):
  """The policy plane's confirm window, from fd's status."""
  if not st.get("policy_unconfirmed"):
    return [Sample("f_confirm_window_open", 0, plane="policy")]
  return [Sample("f_confirm_window_open", 1, plane="policy"),
          Sample("f_confirm_window_remaining_seconds",
                 expo.num(st.get("policy_revert_in_s")), plane="policy")]

def zone_samples(rows):
  """Zone verdicts from opcode 9's rows, and {zone: [interfaces]}."""
  out = []
  zones = {}
  if not isinstance(rows, list):
    return out, zones
  for z in rows:
    if not isinstance(z, dict) or not z.get("zone"):
      continue
    name = z["zone"]
    zones[name] = list(z.get("interfaces") or [])
    stats = z.get("stats") or {}
    counting = bool(stats.get("enabled"))
    out.append(Sample("f_zone_counting", 1 if counting else 0, zone=name))
    if not counting:
      continue
    for verdict in ("allowed", "dropped"):
      row = stats.get(verdict) or {}
      out.append(Sample("f_zone_packets_total", expo.num(row.get("packets")),
                        zone=name, verdict=verdict))
      out.append(Sample("f_zone_bytes_total", expo.num(row.get("bytes")),
                        zone=name, verdict=verdict))
  return out, zones

def drop_tally_samples(reply):
  """f_drop_events_total from opcode 29's tally, when drop events are
  on."""
  if not isinstance(reply, dict) or not reply.get("enabled"):
    return []
  tally = reply.get("stats") or {}
  return [Sample("f_drop_events_total", expo.num(tally.get(r)), result=r)
          for r in ("recorded", "suppressed", "lost")]

# -- the ports ---------------------------------------------------------------

def interface_samples(zones, sys_net="/sys/class/net", read=expo.read_text):
  """Each zone's ports' kernel counters, state and speed."""
  out = []
  failed = False
  for zone, names in sorted(zones.items()):
    for name in names:
      base = f"{sys_net}/{name}"
      try:
        state = read(f"{base}/operstate").strip()
      except OSError:
        continue
      out.append(Sample("f_interface_up", 1 if state == "up" else 0,
                        interface=name, zone=zone))
      try:
        speed = int(read(f"{base}/speed").strip())
        if speed > 0:
          out.append(Sample("f_interface_speed_bytes", speed * 125000,
                            interface=name, zone=zone))
      except (OSError, ValueError):
        pass
      for stat, family in (("bytes", "f_interface_bytes_total"),
                           ("packets", "f_interface_packets_total"),
                           ("errors", "f_interface_errors_total"),
                           ("dropped", "f_interface_drops_total")):
        for direction in ("rx", "tx"):
          try:
            v = int(read(f"{base}/statistics/{direction}_{stat}").strip())
          except (OSError, ValueError):
            failed = True
            continue
          out.append(Sample(family, v, interface=name, zone=zone,
                            direction=direction))
  return out, failed

# -- f-confd -----------------------------------------------------------------

def confd_samples(observed, now):
  """The configuration plane's families from f-confd's `observe`."""
  out = [Sample("f_confd_up", 1),
         Sample("f_system_commits", expo.num(observed.get("commits")))]
  confirm = observed.get("confirm") or {}
  if confirm.get("open"):
    out.append(Sample("f_confirm_window_open", 1, plane="system"))
    out.append(Sample("f_confirm_window_remaining_seconds",
                      max(0, expo.num(confirm.get("deadline_s")) - now),
                      plane="system"))
  else:
    out.append(Sample("f_confirm_window_open", 0, plane="system"))
  for row in observed.get("dhcp") or []:
    out.append(Sample("f_dhcp_pool_addresses",
                      expo.num(row.get("pool_size")),
                      zone=row.get("zone", "")))
  up = observed.get("update")
  if isinstance(up, dict):
    out += update_samples(up)
  out += disk_samples(observed.get("disk"))
  out += backup_samples(observed.get("backups"))
  out += history_samples(observed.get("history"))
  return out

def backup_samples(b):
  """The f_backup* families from f-confd's `backups`."""
  if not isinstance(b, dict):
    return []
  out = [Sample("f_backups", expo.num(b.get("count"))),
         Sample("f_backup_bytes", expo.num(b.get("bytes"))),
         Sample("f_backup_last_timestamp_seconds", expo.num(b.get("last_s")))]
  for trigger, ok in sorted((b.get("runs_ok") or {}).items()):
    out.append(Sample("f_backup_last_run_ok", 1 if ok else 0,
                      trigger=trigger))
  return out

def history_samples(h):
  """The f_history_* families from f-confd's `history`."""
  if not isinstance(h, dict):
    return []
  out = [Sample("f_history_commits", expo.num(h.get("commits"))),
         Sample("f_history_behind", 1 if h.get("behind") else 0),
         Sample("f_history_last_push_timestamp_seconds",
                expo.num(h.get("push_s")))]
  if h.get("push_ok") is not None:
    out.append(Sample("f_history_last_push_ok", 1 if h["push_ok"] else 0))
  return out

def disk_samples(disk):
  """The f_log_disk_* families from f-confd's `disk`."""
  if not isinstance(disk, dict):
    return []
  out = [Sample("f_log_disk_tight", 1 if disk.get("tight") else 0)]
  for c in disk.get("categories") or []:
    name = c.get("name", "")
    out.append(Sample("f_log_disk_bytes", expo.num(c.get("bytes")),
                      category=name))
    if expo.num(c.get("limit")) > 0:
      out.append(Sample("f_log_disk_limit_bytes", expo.num(c.get("limit")),
                        category=name))
  return out

def update_samples(up):
  """f-update's state: versions, the last check, what it is doing."""
  out = []
  if up.get("installed"):
    out.append(Sample("f_build_info", 1, component="package",
                      version=up["installed"], git_sha=""))
  out.append(Sample("f_update_available", 1 if up.get("available") else 0))
  last = up.get("last_check") or {}
  out.append(Sample("f_update_last_check_timestamp_seconds",
                    expo.num(last.get("at_s"))))
  if last:
    out.append(Sample("f_update_last_check_ok", 1 if last.get("ok") else 0))
  out.append(Sample("f_update_phase", 1, phase=str(up.get("phase", "idle"))))
  return out

def dhcp_ranges(observed):
  """[(zone, first, last)] of the pools, addresses as integers."""
  out = []
  for row in observed.get("dhcp") or []:
    for pair in row.get("ranges") or []:
      try:
        lo, hi = (struct.unpack(">I", socket.inet_aton(a))[0] for a in pair)
      except (OSError, ValueError, TypeError):
        continue
      out.append((row.get("zone", ""), lo, hi))
  return out

# -- DHCP leases -------------------------------------------------------------

def parse_leases(text):
  """{mac: (expiry, address)} of a dnsmasq lease file."""
  out = {}
  for line in text.splitlines():
    f = line.split()
    if len(f) < 3 or ":" not in f[1]:
      continue
    try:
      out[f[1].lower()] = (int(f[0]), f[2])
    except ValueError:
      continue
  return out

def lease_events(before, after, now):
  """{kind: n} between two reads of the lease file: new (a device not
  there before, or at another address), renewed (its expiry moved on),
  released (gone before its time), expired (gone after it)."""
  n = {"new": 0, "renewed": 0, "released": 0, "expired": 0}
  for mac, (expiry, addr) in after.items():
    old = before.get(mac)
    if old is None or old[1] != addr:
      n["new"] += 1
    elif expiry > old[0]:
      n["renewed"] += 1
  for mac, (expiry, _addr) in before.items():
    if mac in after:
      continue
    if expiry == 0 or expiry > now:
      n["released"] += 1
    else:
      n["expired"] += 1
  return n

class Leases:
  """The lease file between scrapes: what is held now, per zone, and
  the changes since f-metrics started."""

  def __init__(self, path, read=expo.read_text, clock=time.time):
    self.path = path
    self._read = read
    self._clock = clock
    self._last = None
    self._events = {"new": 0, "renewed": 0, "released": 0, "expired": 0}
    self._lock = threading.Lock()

  def samples(self, ranges, errors):
    """f_dhcp_leases per zone and f_dhcp_lease_events_total; [] when
    there is no lease file (no DHCP served)."""
    try:
      text = self._read(self.path)
    except FileNotFoundError:
      return []
    except OSError:
      errors.inc("leases")
      return []
    now = int(self._clock())
    now_leases = parse_leases(text)
    with self._lock:
      if self._last is not None:
        for k, v in lease_events(self._last, now_leases, now).items():
          self._events[k] += v
      self._last = now_leases
      events = dict(self._events)
    held = {zone: 0 for zone, _lo, _hi in ranges}
    for expiry, addr in now_leases.values():
      if expiry and expiry <= now:
        continue
      try:
        ip = struct.unpack(">I", socket.inet_aton(addr))[0]
      except OSError:
        continue
      zone = next((z for z, lo, hi in ranges if lo <= ip <= hi), "other")
      held[zone] = held.get(zone, 0) + 1
    out = [Sample("f_dhcp_leases", n, zone=z) for z, n in sorted(held.items())]
    out += [Sample("f_dhcp_lease_events_total", v, kind=k)
            for k, v in sorted(events.items())]
    return out

# -- DNS: dnsmasq's statistics over CHAOS TXT --------------------------------

DNS_STATS = ("cachesize.bind", "insertions.bind", "evictions.bind",
             "misses.bind", "hits.bind")

def chaos_query(name, qid):
  """A DNS query for `name` TXT in class CHAOS."""
  header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
  qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
  return header + qname + b"\x00" + struct.pack(">HH", 16, 3)

def parse_txt_answer(reply, qid):
  """The first TXT string of a reply to query `qid`, or None."""
  if len(reply) < 12:
    return None
  rid, flags, qd, an = struct.unpack(">HHHH", reply[:8])
  if rid != qid or flags & 0x000F or an < 1:
    return None
  at = 12
  for _ in range(qd):
    at = _skip_name(reply, at) + 4
  at = _skip_name(reply, at)
  if at + 10 > len(reply):
    return None
  rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", reply[at:at + 10])
  at += 10
  if rtype != 16 or rdlen < 1 or at + rdlen > len(reply):
    return None
  n = reply[at]
  return reply[at + 1:at + 1 + n].decode("ascii", "replace")

def _skip_name(data, at):
  while at < len(data):
    n = data[at]
    if n == 0:
      return at + 1
    if n & 0xC0 == 0xC0:
      return at + 2
    at += n + 1
  return at

def dns_stats(server=("127.0.0.1", 53), timeout=1.0, sock_factory=None):
  """{name: int} of dnsmasq's statistics, or None when it does not
  answer."""
  make = sock_factory or (lambda: socket.socket(socket.AF_INET,
                                                socket.SOCK_DGRAM))
  out = {}
  s = make()
  try:
    s.settimeout(timeout)
    for name in DNS_STATS:
      qid = random.randrange(1, 0xFFFF)
      s.sendto(chaos_query(name, qid), server)
      try:
        reply, _ = s.recvfrom(1500)
      except (socket.timeout, OSError):
        return None
      text = parse_txt_answer(reply, qid)
      if text is None or not text.strip().isdigit():
        return None
      out[name] = int(text)
  finally:
    s.close()
  return out

def dns_samples(stats):
  """The f_dns_* families from `dns_stats`."""
  if stats is None:
    return [Sample("f_dns_up", 0)]
  return [Sample("f_dns_up", 1),
          Sample("f_dns_cache_size", stats["cachesize.bind"]),
          Sample("f_dns_cache_insertions_total", stats["insertions.bind"]),
          Sample("f_dns_cache_evictions_total", stats["evictions.bind"]),
          Sample("f_dns_queries_total", stats["hits.bind"], answered="cache"),
          Sample("f_dns_queries_total", stats["misses.bind"],
                 answered="forwarded")]

# -- NTP ---------------------------------------------------------------------

class _Timex(ctypes.Structure):
  # struct timex, Linux x86_64 and aarch64: a long per field.
  _fields_ = [("modes", ctypes.c_uint), ("offset", ctypes.c_long),
              ("freq", ctypes.c_long), ("maxerror", ctypes.c_long),
              ("esterror", ctypes.c_long), ("status", ctypes.c_int),
              ("constant", ctypes.c_long), ("precision", ctypes.c_long),
              ("tolerance", ctypes.c_long), ("tv_sec", ctypes.c_long),
              ("tv_usec", ctypes.c_long), ("tick", ctypes.c_long),
              ("ppsfreq", ctypes.c_long), ("jitter", ctypes.c_long),
              ("shift", ctypes.c_int), ("stabil", ctypes.c_long),
              ("jitcnt", ctypes.c_long), ("calcnt", ctypes.c_long),
              ("errcnt", ctypes.c_long), ("stbcnt", ctypes.c_long),
              ("tai", ctypes.c_int), ("pad", ctypes.c_int * 11)]

TIME_ERROR = 5

def kernel_clock():
  """(synchronised, max error seconds) from adjtimex, or None."""
  try:
    libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6",
                       use_errno=True)
  except OSError:
    return None
  tx = _Timex()
  rc = libc.adjtimex(ctypes.byref(tx))
  if rc < 0:
    return None
  return rc != TIME_ERROR, tx.maxerror / 1e6

def parse_tracking(text):
  """{stratum, offset, leap} of `chronyc -c tracking`, or None."""
  f = text.strip().split(",")
  if len(f) < 14:
    return None
  try:
    return {"stratum": int(f[2]), "offset": float(f[4]), "leap": f[13]}
  except ValueError:
    return None

def chrony_tracking(run=subprocess.run):
  """chronyd's tracking over its loopback command port, or None."""
  try:
    done = run(["chronyc", "-c", "-n", "-h", "127.0.0.1", "tracking"],
               capture_output=True, text=True, timeout=3, check=False)
  except (OSError, subprocess.SubprocessError):
    return None
  if done.returncode != 0:
    return None
  return parse_tracking(done.stdout)

def ntp_samples(kernel, tracking):
  """The f_ntp_* families."""
  out = []
  if kernel is not None:
    synced, max_error = kernel
    out.append(Sample("f_ntp_synchronized", 1 if synced else 0))
    out.append(Sample("f_ntp_max_error_seconds", max_error))
  if tracking is not None:
    out.append(Sample("f_ntp_offset_seconds", tracking["offset"]))
    out.append(Sample("f_ntp_stratum", tracking["stratum"]))
  return out

# -- processes ---------------------------------------------------------------

def find_processes(names, proc="/proc", read=expo.read_text,
                   listdir=os.listdir):
  """{name: pid} of the oldest process of each name (by /proc comm)."""
  found = {}
  try:
    pids = [p for p in listdir(proc) if p.isdigit()]
  except OSError:
    return found
  for pid in sorted(pids, key=int):
    try:
      comm = read(f"{proc}/{pid}/comm").strip()
    except OSError:
      continue
    # comm is cut at 15 characters.
    for name in names:
      if name[:15] == comm and name not in found:
        found[name] = pid
  return found

def process_samples_of(found, proc="/proc", read=expo.read_text):
  """f_process_* for each found process."""
  out = []
  for name, pid in sorted(found.items()):
    st = expo.process_stats(pid, proc, read, listdir=lambda _p: [])
    if not st:
      continue
    out += [Sample("f_process_cpu_seconds_total", st["cpu"], process=name),
            Sample("f_process_resident_memory_bytes", st["rss"],
                   process=name),
            Sample("f_process_start_time_seconds", st["start"],
                   process=name)]
  return out

# -- the exporter ------------------------------------------------------------

def read_settings(text):
  """{enabled, port, bind, tls, auth} of the generated metrics.conf."""
  out = {"enabled": False, "port": DEFAULT_PORT, "bind": "", "tls": True,
         "auth": False}
  for line in text.splitlines():
    line = line.strip()
    if not line or line.startswith("#") or "=" not in line:
      continue
    key, _, value = line.partition("=")
    key, value = key.strip(), value.strip()
    if key in ("enabled", "tls", "auth"):
      out[key] = value == "1"
    elif key == "port" and value.isdigit():
      out[key] = int(value)
    elif key == "bind":
      out[key] = value
  return out

class ApplianceExporter:
  """One scrape: every part asked afresh, rendered with the appliance's
  catalogue."""

  def __init__(self, fd, confd, leases, sys_net="/sys/class/net",
               proc="/proc", dns=dns_stats, kernel=kernel_clock,
               tracking=chrony_tracking, clock=time.time, version="",
               git_sha=""):
    self.fd = fd
    self.confd = confd
    self.leases = leases
    self.sys_net = sys_net
    self.proc = proc
    self.dns = dns
    self.kernel = kernel
    self.tracking = tracking
    self.clock = clock
    self.errors = Errors()
    self.version = version
    self.git_sha = git_sha

  def samples(self):
    """Every sample of one scrape."""
    out, zones = fd_samples(self.fd, self.errors)
    ports, failed = interface_samples(zones, self.sys_net)
    if failed:
      self.errors.inc("interfaces")
    out += ports
    observed = None
    try:
      observed = self.confd.call_json("observe")
      out += confd_samples(observed, self.clock())
    except (fdctl.FdUnreachable, fdctl.FdProtocolError, confdctl.ConfdError,
            ValueError):
      self.errors.inc("confd")
      out.append(Sample("f_confd_up", 0))
    if self.leases is not None:
      out += self.leases.samples(dhcp_ranges(observed or {}), self.errors)
    # A box that forwards no DNS has no statistics to miss.
    if (observed or {}).get("dns") is not False:
      stats = self.dns()
      if stats is None:
        self.errors.inc("dns")
      out += dns_samples(stats)
    kernel = self.kernel()
    tracking = self.tracking()
    if tracking is None:
      self.errors.inc("ntp")
    out += ntp_samples(kernel, tracking)
    out += process_samples_of(find_processes(PROCESSES, self.proc),
                              self.proc)
    out.append(Sample("f_build_info", 1, component="f-metrics",
                      version=self.version, git_sha=self.git_sha))
    out += self.errors.samples()
    out += expo.process_samples(self.proc)
    return out

  def text(self):
    """One scrape's exposition text."""
    return expo.render(self.samples(), APPLIANCE_CATALOGUE)

  def route(self, _path):
    """GET /metrics."""
    return 200, self.text(), expo.CONTENT_TYPE

def resolve_bind(port, tool="einheit-f-ui", policy="/etc/f/rules.fw",
                 features="/etc/f/features.yaml", run=subprocess.run):
  """(address, why) where the policy admits `port` (the console's rule,
  for the `metrics` feature): loopback when it admits it nowhere."""
  try:
    done = run([tool, "--resolve-bind", "metrics", "--port", str(port),
                "--policy-file", policy, "--features", features],
               capture_output=True, text=True, timeout=20, check=False)
    got = json.loads(done.stdout)
    return got.get("address") or "127.0.0.1", got.get("why", "")
  except (OSError, ValueError, subprocess.SubprocessError) as exc:
    return "127.0.0.1", f"where the policy admits it could not be read " \
                        f"({exc}), so metrics are on loopback"

def _version():
  # The release and the commit, as f-agent says its own.
  from f_agent import status  # noqa: PLC0415 - only for the labels
  return status.agent_version(), status.agent_git_sha()

def main(argv=None):
  """f-metrics' entry point."""
  ap = argparse.ArgumentParser(
    prog="f-metrics",
    description="Prometheus metrics for f on an appliance or a host "
                "firewall (docs/observability.md).")
  ap.add_argument("--settings", default="/etc/f/generated/metrics.conf",
                  help="the generated settings (system.yaml `metrics:`)")
  ap.add_argument("--fd-socket", default="/run/f/control.sock")
  ap.add_argument("--confd-socket", default="/run/f/confd.sock")
  ap.add_argument("--leases", default="/var/lib/f/dnsmasq.leases")
  ap.add_argument("--policy-file", default="/etc/f/rules.fw")
  ap.add_argument("--features", default="/etc/f/features.yaml")
  ap.add_argument("--resolver", default="einheit-f-ui",
                  help="what says where the policy admits the port")
  ap.add_argument("--credentials", default=os.environ.get(
                    "CREDENTIALS_DIRECTORY", ""),
                  help="where tls.crt, tls.key and users are (systemd's "
                       "LoadCredential=)")
  ap.add_argument("--bind", default=None,
                  help="listen here, whatever the settings and the "
                       "policy say (a test's loopback)")
  ap.add_argument("--port", type=int, default=0,
                  help="listen on this port instead of the settings'")
  ap.add_argument("--once", action="store_true",
                  help="print one scrape and exit")
  ap.add_argument("--log-level", default="info")
  args = ap.parse_args(argv)
  logging.basicConfig(level=getattr(logging, args.log_level.upper(),
                                    logging.INFO),
                      format="%(levelname)s %(message)s")
  version, git_sha = _version()
  exporter = ApplianceExporter(
    fdctl.FdClient(args.fd_socket), confdctl.ConfdClient(args.confd_socket),
    Leases(args.leases), version=version, git_sha=git_sha)
  if args.once:
    sys.stdout.write(exporter.text())
    return 0
  try:
    settings = read_settings(expo.read_text(args.settings))
  except OSError as exc:
    LOG.error("f-metrics: %s cannot be read (%s): nothing to serve",
              args.settings, exc)
    return 1
  if not settings["enabled"] and args.bind is None:
    LOG.info("f-metrics: metrics are off (`set metrics enabled on`)")
    return 0
  port = args.port or settings["port"]
  if args.bind is not None:
    host, why = args.bind, "--bind"
  elif settings["bind"]:
    host, why = settings["bind"], "metrics.bind in system.yaml"
  else:
    host, why = resolve_bind(port, args.resolver, args.policy_file,
                             args.features)
  creds = args.credentials
  tls = None
  if settings["tls"]:
    if not creds:
      LOG.error("f-metrics: metrics.tls is on and no certificate was "
                "handed over (LoadCredential=tls.crt, tls.key)")
      return 1
    tls = (os.path.join(creds, "tls.crt"), os.path.join(creds, "tls.key"))
  auth = None
  if settings["auth"]:
    auth = expo.BasicAuth(os.path.join(creds, "users") if creds else "")
  endpoint = expo.Endpoint({"/metrics": exporter.route}, auth=auth, tls=tls,
                           name="f-metrics")
  endpoint.start(port, host)
  LOG.info("f-metrics: %s://%s:%d/metrics (%s)%s",
           "https" if tls else "http", host, port, why,
           ", basic auth" if auth else "")
  if args.bind is not None or settings["bind"]:
    while True:
      time.sleep(3600)
  # The policy can move management, and the LAN can get its address
  # after this started: look again, and end when the answer changed, so
  # that the unit starts it on the new address (as the console does).
  while True:
    time.sleep(10)
    now, now_why = resolve_bind(port, args.resolver, args.policy_file,
                                args.features)
    if now != host:
      LOG.warning("f-metrics: the address is now %s (%s), not %s: ending "
                  "so that it starts there", now, now_why, host)
      endpoint.close()
      return 75

if __name__ == "__main__":
  sys.exit(main())
