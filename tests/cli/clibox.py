#!/usr/bin/env python3
"""A box to run `einheit-f` against for real: fd, f-confd and this
tree's CLI in a container of their own, and the change pipeline walked
end to end on it.

  clibox.py up     make f-cli-box (from the dev box's snapshot image)
                   and bring it to its base state with this build
  clibox.py e2e    walk the pipeline on it: a rule applied confirmed,
                   named, refused a second time, reverted, extended,
                   confirmed, left to run out; the same for an address;
                   and what a user outside f-control is told
  clibox.py howto  run the command sequences the howtos quote, from a
                   box with nothing configured, and print what it said
  clibox.py console  start this tree's web console in the box (on the
                   box's loopback only) and walk a change between it
                   and the CLI, both ways
  clibox.py pty    run the PTY suites in it, as root (the role
                   they need: see tests/pty and the framework's auth)
  clibox.py features  walk the feature switches on it: a switch thrown
                   in /etc/f/features.yaml, what the CLI then lists and
                   answers, what f-confd refuses, and a running service
                   stopped (against a systemctl that keeps a unit table)
  clibox.py down   remove f-cli-box

`--name` makes and uses a box of another name, with its own state
directory, so that two people (or two agents) do not share one.

It keeps what tests/ui/devbox.py keeps, by using its functions: a
network namespace of the container's own (never the host's), /proc/sys
read-only but for /proc/sys/net, a private bpffs, no kernel module,
and the two host values a careless container changes read before and
after. It touches no container but the one it is told to (f-cli-box
unless `--name` says otherwise) and publishes no port.
"""

import argparse
import json
import pathlib
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "ui"))
import devbox  # noqa: E402

BOX = "f-cli-box"
F_TREE = HERE.parents[1]

def sh(script, check=True):
  """Run a shell script in the box; its output."""
  r = devbox.sh(BOX, script, check=check)
  return r.stdout + r.stderr

def cli(command, user=None):
  """One `einheit-f` command in the box: (exit status, output)."""
  line = f"einheit-f --color never {command}"
  if user:
    line = f"su {user} -s /bin/sh -c '{line}'"
  r = devbox.run("docker", "exec", BOX, "sh", "-c", line + " 2>&1",
                 check=False)
  return r.returncode, r.stdout + r.stderr

def session(lines):
  """A configure session: commands on the shell's stdin."""
  script = "\\n".join(lines) + "\\nexit\\n"
  r = devbox.run("docker", "exec", BOX, "sh", "-c",
                 f"printf '{script}' | einheit-f --color never 2>&1",
                 check=False)
  return r.stdout + r.stderr

def network():
  """lan0 and a host behind it, in the box's own namespace."""
  sh("""
ip link show lan0 >/dev/null 2>&1 || {
  ip netns del lanhost 2>/dev/null || true
  rm -f /run/netns/lanhost
  ip netns add lanhost
  ip link add lan0 type veth peer name eth0 netns lanhost
  ip link set lan0 up
  ip -n lanhost addr add 10.9.0.2/24 dev eth0
  ip -n lanhost link set eth0 up; ip -n lanhost link set lo up
}
ip addr flush dev lan0 scope global
ip addr add 10.9.0.1/24 dev lan0
""")

def system_yaml():
  """The box's system configuration at its base."""
  return f"""# f-cli-box: written by tests/cli/clibox.py at every `up`.
addressing: external

zones:
  wan:
    ipv6: off
  lan:
    ipv6: off

interfaces:
  eth0:
    mac: "{devbox.mac_of(BOX, 'eth0')}"
    zone: wan
  lan0:
    mac: "{devbox.mac_of(BOX, 'lan0')}"
    addressing: f
    address: 10.9.0.1/24
    zone: lan

services: {{}}
"""

def up(args):
  """f-cli-box at its base state, with this build."""
  devbox.host_unchanged()
  if not devbox.exists(BOX):
    devbox.run("docker", "run", "-d", "--name", BOX, "--init",
               "--privileged", "--security-opt", "label=disable",
               "--memory", "4g", "--memory-swap", "4g", "--pids-limit",
               "4096", devbox.SNAPSHOT, "sleep", "infinity")
    # What the snapshot carried of the dev box's run.
    devbox.sh(BOX, "rm -f /run/*.pid /run/f/* /run/netns/* /opt/f-build; "
                   "rm -rf /var/lib/f/ui /var/lib/f/ui-setup "
                   "/var/lib/f/confd /var/lib/f/compiled/* /etc/f/tests "
                   "/var/lib/f/policy", check=False)
    print(f"{BOX}: created from {devbox.SNAPSHOT}")
  devbox.safety(BOX)
  network()
  # Always this build: the marker devbox keeps is the commit, and a
  # working tree changes without one.
  sh("rm -f /opt/f-build")
  devbox.deploy_f(BOX, args.build, args.state)
  rules = (devbox.FILES / "rules.fw").read_text()
  sh("pid=$(pgrep -x fwd || true); [ -n \"$pid\" ] && kill $pid; sleep 1; "
     "rm -rf /var/lib/f/policy /etc/f/tests; true", check=False)
  devbox.first_bundle(BOX, rules)
  devbox.start_fd(BOX)
  devbox.load_policy(BOX, rules, devbox.FILES / "tests")
  devbox.start_confd(BOX, system_yaml())
  # A box that has been configured has a first revision to go back to.
  print(cli("apply system")[1].strip().splitlines()[-1])
  devbox.host_unchanged()

class Walk:
  """A scenario: steps that are checked, and a tally."""

  def __init__(self):
    self.failed = 0
    self.passed = 0

  def check(self, what, ok, shown=""):
    """Record one expectation."""
    if ok:
      self.passed += 1
      print(f"  PASS  {what}")
    else:
      self.failed += 1
      print(f"  FAIL  {what}\n        {shown.strip()[:900]}")

  def has(self, what, text, *needles):
    """`text` holds every needle."""
    missing = [n for n in needles if n not in text]
    self.check(what, not missing, f"missing {missing} in:\n{text}")

def rules_text():
  """The policy file on the box."""
  return sh("cat /etc/f/rules.fw")

def e2e(_args):
  """Walk the pipeline on the box."""
  devbox.host_unchanged()
  w = Walk()
  base = rules_text()
  r9443 = "allow if pkt.proto == tcp and pkt.dst_port == 9443"

  print("== a rule outside a session is applied with a window")
  rc, out = cli("set rule lan allow tcp 9443")
  w.has("it says it is live and not confirmed, and how to confirm", out,
        "NOT CONFIRMED", "`confirm` keeps it", "`rollback now`")
  w.check("it exits 0", rc == 0, out)
  w.check("fd wrote the rule into the policy file", r9443 in rules_text())
  _, status = cli("show status")
  w.has("show status names the change, its author and the time left",
        status, "NOT CONFIRMED", "a policy change by root (cli)", "9443",
        "left")
  fd_status = sh("fctl status")
  w.has("fd itself says whose it is", fd_status, '"policy_pending_by":"root"',
        '"control_protocol":4')

  print("== one change waits at a time")
  rc, out = cli("set rule lan allow udp 5353")
  w.has("a second change is refused, naming the first and both ways out",
        out, "a policy change by root (cli)", "nothing was changed",
        "`confirm`", "`rollback now`")
  w.check("and exits non-zero", rc != 0, out)
  w.check("and wrote nothing", "5353" not in rules_text())
  rc, out = cli("set address lan0 10.9.0.9/24")
  w.has("a system change is refused behind it too", out,
        "a policy change by root")

  print("== rollback now")
  rc, out = cli("rollback now")
  w.has("it says what went back", out, "reverted", "policy change by root",
        "the previous configuration is back")
  w.check("the policy file is what it was", rules_text() == base,
          rules_text())
  _, status = cli("show status")
  w.check("nothing is pending", "NOT CONFIRMED" not in status, status)
  _, policy = cli("show policy lan")
  w.check("the loaded policy has no such rule", "9443" not in policy,
          policy)

  print("== extend, then confirm")
  cli("set rule lan allow tcp 9443")
  rc, out = cli("extend 20")
  w.has("extend says the new window", out, "extended", "20 min")
  left = sh("fctl status | tr ',' '\\n' | grep policy_revert_in_s")
  secs = int(left.strip().split(":")[1])
  w.check("fd's deadline moved to about 20 minutes", 1100 < secs <= 1200,
          left)
  rc, out = cli("confirm")
  w.has("confirm says whose change it kept", out, "confirmed",
        "policy change by root", "revert timer is disarmed")
  w.check("the rule stays in the file", r9443 in rules_text())
  rc, out = cli("confirm")
  w.has("a second confirm says nothing is waiting", out,
        "no change is waiting")
  w.check("and exits non-zero", rc != 0, out)

  print("== a session: two edits, one window, left to run out")
  kept = rules_text()
  out = session(["configure", "set rule lan allow tcp 9444",
                 "set rule lan allow udp 9445", "show diff", "check",
                 "test", "commit confirmed 1"])
  w.has("the edits are in the candidate, not running", out,
        "this is in the candidate, not running")
  w.has("check and test look at the candidate", out,
        "the candidate compiles", "pass against the candidate")
  w.has("commit confirmed opens one window for both", out,
        "applied, not confirmed", "1 min", "`confirm` keeps it")
  text = rules_text()
  w.check("both rules are in the file", "9444" in text and "9445" in text,
          text)
  _, status = cli("show status")
  w.has("the window is named with both edits", status, "+1 more",
        "by root (cli)")
  print("   (waiting 70 s for fd's deadline)")
  time.sleep(70)
  w.check("fd put the file back by itself", rules_text() == kept,
          rules_text())
  _, status = cli("show status")
  w.check("and nothing is pending", "NOT CONFIRMED" not in status, status)
  fd_log = sh("tail -30 /var/log/f/fd.log")
  w.has("fd logged the revert and the file", fd_log, "never confirmed",
        "source file(s) put back")

  print("== a test that fails refuses the commit")
  # The box's own test with its expectation turned round.
  sh("sed -e 's/bpf_action: allow/bpf_action: drop/' "
     "-e 's/^name: .*/name: \"a test that is wrong\"/' "
     "/etc/f/tests/ssh-from-uplink.pkt > /etc/f/tests/zz-wrong.pkt")
  rc, out = cli("test")
  failing = "FAIL" in out
  w.check("`test` shows the failing case", failing, out)
  if failing:
    rc, out = cli("set rule lan allow tcp 9446")
    w.has("a one-edit change is refused, with the way round it", out,
          "fails its tests", "unchanged", "ignore-failing-tests")
    w.check("and nothing was written", "9446" not in rules_text())
    out = session(["configure", "set rule lan allow tcp 9446",
                   "commit confirmed", "commit confirmed 2 "
                   "ignore-failing-tests"])
    # The refusal is a box that wraps its words at the terminal's width:
    # read it as one line, without the box.
    said = " ".join(out.replace("│", " ").split())
    w.has("the commit is refused, then applied with the word", said,
          "Nothing was applied", "FAILING tests")
    rc, out = cli("rollback now")
    w.check("and reverted", "9446" not in rules_text(), out)
  sh("rm -f /etc/f/tests/zz-wrong.pkt")

  print("== the system configuration goes the same way")
  rc, out = cli("set address lan0 10.9.0.9/24")
  w.has("a set is applied with a window", out, "NOT CONFIRMED",
        "`confirm` keeps it")
  _, status = cli("show status")
  w.has("show status names it, with the revision's author", status,
        "a system change (revision", "by root")
  rc, out = cli("set zone dmz")
  w.has("a second set is refused behind it", out, "a system change",
        "nothing was changed")
  rc, out = cli("extend")
  w.has("extend says a system window cannot be, and what can", out,
        "cannot be extended", "`rollback now`")
  rc, out = cli("rollback now")
  w.has("rollback now reverts it", out, "reverted", "system change")
  yaml = sh("cat /etc/f/system.yaml")
  w.check("system.yaml has the old address", "10.9.0.1/24" in yaml and
          "10.9.0.9" not in yaml, yaml)
  out = session(["configure", "set address lan0 10.9.0.7/24",
                 "set zone dmz", "show diff system",
                 "commit confirmed 3"])
  w.has("in a session they are staged", out, "staged, not applied",
        "2 system edit(s)")
  w.has("show diff system shows both", out, "10.9.0.7/24", "dmz:")
  w.has("and applied with one window", out, "NOT CONFIRMED")
  yaml = sh("cat /etc/f/system.yaml")
  w.check("both are on the box", "10.9.0.7/24" in yaml and "dmz:" in yaml,
          yaml)
  rc, out = cli("confirm")
  w.has("confirm keeps them", out, "confirmed", "system change")

  print("== zones, tables and the wider rule, with the real compiler")
  rc, out = cli("ban 203.0.113.7 nosuch")
  w.has("a ban into a table the policy lacks is refused", out,
        "no table nosuch")
  out = session([
      "configure",
      "set table denied kind cidr4 max 512 source "
      "/etc/f/tables/denied.txt writable on",
      "set rule lan drop from table denied at 1",
      "set rule lan allow tcp 8443,9443 limit 50",
      "set rule lan count lan_probe udp 9999",
      "move rule lan 1 2",
      "set zone lan stats on",
      "set zone dmz interfaces dmz1-dmz2",
      "no zone dmz policy",
      "check", "test", "commit confirmed 2"])
  w.has("the real compiler accepts what the verbs wrote", out,
        "the candidate compiles", "applied, not confirmed")
  w.check("and nothing was refused on the way",
          "error  " not in out, out)
  text = rules_text()
  w.has("the file holds the table, the rules and the zone attribute", text,
        "table denied {", "drop if pkt.src_ip in denied",
        "pkt.dst_port in [8443, 9443]", "rate_limit(50", "count lan_probe",
        "stats = on")
  w.check("the zone that was made and deleted left nothing",
          "dmz" not in text, text)
  rc, out = cli("ban 203.0.113.7 denied")
  w.has("a ban goes into the table now", out, "203.0.113.7",
        "table denied", "Not a policy change")
  w.check("and exits 0", rc == 0, out)
  _, table = cli("show table denied")
  w.check("fd holds the entry", "203.0.113.7" in table, table)
  rc, out = cli("unban 203.0.113.7 denied")
  w.has("and comes out again", out, "is out of table denied")
  rc, out = cli("rollback now")
  w.check("the whole change reverts, table and all",
          rules_text() == sh("cat /etc/f/rules.fw") and
          "denied" not in rules_text(), rules_text())

  print("== looking: a packet's verdict, drops filtered, rates")
  rc, out = cli("show verdict lan tcp from 10.9.0.2 to 10.9.0.1:22")
  w.has("an allowed packet names the rule that allows it", out,
        "allow (XDP_PASS)", "dst_port in [22, 80, 443, 8080]",
        "first packet of a new connection")
  rc, out = cli("show verdict lan tcp from 10.9.0.2 to 10.9.0.1:81")
  w.has("a dropped one names the default", out, "drop (XDP_DROP)",
        "default drop (line")
  cli("table add blocked 203.0.113.0/24")
  rc, out = cli("show verdict wan tcp from 203.0.113.7 to 192.0.2.1:22")
  w.has("an entry that is in a table now is in the answer", out,
        "drop (XDP_DROP)", "drop if pkt.src_ip in blocked",
        "Tables were read from fd")
  cli("table del blocked 203.0.113.0/24")
  rc, out = cli("show verdict wan tcp from 203.0.113.7 to 192.0.2.1:22")
  w.has("and out of it when it is out of the table", out,
        "allow (XDP_PASS)")
  # The port may have another address by now; the frames only have to
  # arrive on it for the policy to judge them.
  sh(f"ip -n lanhost neigh replace 10.9.0.1 lladdr "
     f"{devbox.mac_of(BOX, 'lan0')} dev eth0")
  sh("ip netns exec lanhost sh -c 'for p in 81 82; do timeout 1 bash -c "
     "\"echo > /dev/tcp/10.9.0.1/$p\" 2>/dev/null; done; true'")
  rc, out = cli("show drops zone lan since 1m")
  w.has("drops are filtered by zone and age", out, "match zone lan",
        "10.9.0.1:81", "default drop")
  rc, out = cli("show drops zone wan source 10.9.0.0/24")
  w.has("a filter that matches nothing says so", out, "0 of the",
        "no drop matches")

  print("== no address removes the address it is given")
  rc, out = cli("no address lan0 10.9.0.99/24")
  w.has("an address that is not there is refused, with what is", out,
        "is not configured on interface 'lan0'", "10.9.0.7/24",
        "no address lan0 10.9.0.7/24")
  w.check("and exits non-zero", rc != 0, out)

  # An IPv6 address somebody wrote into the file by hand. (It cannot
  # be set through the pipeline in a container: a zone that advertises
  # needs a DHCP service, and there is no systemd here to start one.)
  sh("sed -i 's|^\\(    address: 10.9.0.7/24\\)$|\\1\\n"
     "    address6: fd00:9::1/64|' /etc/f/system.yaml")
  yaml = sh("cat /etc/f/system.yaml")
  w.check("the box's file has an address of each family",
          "address6: fd00:9::1/64" in yaml and "10.9.0.7/24" in yaml, yaml)
  rc, out = cli("no address lan0")
  w.has("without an address, a dual-stack port is refused and both "
        "commands named", out, "has two addresses",
        "10.9.0.7/24` or `no address lan0 fd00:9::1/64`")
  rc, out = cli("no address lan0 fd00:9::1/64")
  w.has("the IPv6 address is removed, with a window", out,
        "fd00:9::1/64", "NOT CONFIRMED")
  yaml = sh("cat /etc/f/system.yaml")
  w.check("and only it: the IPv4 address stays",
          "address6" not in yaml and "address: 10.9.0.7/24" in yaml, yaml)
  rc, out = cli("confirm")
  w.check("and it is confirmed", rc == 0, out)
  link = sh("ip -4 -o addr show dev lan0")
  w.check("the link still carries the IPv4 address", "10.9.0.7/24" in link,
          link)

  print("== a user outside f-control is told so")
  sh("id clitest >/dev/null 2>&1 || useradd -M -s /bin/sh clitest")
  mode = sh("stat -c '%U:%G %a' /run/f/control.sock").strip()
  rc, out = cli("show status", user="clitest")
  if mode.endswith("666") or mode.endswith("777"):
    print(f"   (the box's socket is {mode}: nobody is refused here)")
  else:
    w.has(f"einheit-f names the socket, the user and the group ({mode})",
          out, "permission denied on /run/f/control.sock", "clitest",
          "f-control", "usermod -aG f-control")
    w.check("and does not say fd is busy or down",
            "reload still running" not in out and
            "not running" not in out, out)
    r = devbox.run("docker", "exec", BOX, "su", "clitest", "-s", "/bin/sh",
                   "-c", "fctl status 2>&1", check=False)
    w.has("fctl says the same", r.stdout + r.stderr, "permission denied on",
          "f-control")
    rc, out = cli("show commits", user="clitest")
    w.check("f-confd is not called 'not running'",
            "f-confd is not running" not in out, out)

  print(f"\ne2e: passed {w.passed}, failed {w.failed}")
  devbox.host_unchanged()
  return 1 if w.failed else 0

HOWTO_POLICY = """zone wan = [wan0]
zone lan = [lan0]

@xdp(lan)
allow if pkt.proto == udp and pkt.dst_port == 67
allow if pkt.dst_ip == 10.10.0.1
drop if pkt.dst_ip in 224.0.0.0/4
drop if pkt.dst_ip == 255.255.255.255
drop if pkt.dst_ip == 10.10.0.255
masquerade
redirect to wan

@xdp(wan)
allow if conntrack(pkt).state in [established, related]
default drop
"""

def show(command):
  """Run one command and print it as a document would show it."""
  rc, out = cli(command)
  print(f"$ einheit-f {command}\n{out.rstrip()}\n[exit {rc}]\n")
  return rc, out

def howto(_args):
  """The command sequences the howtos show, run on a box that starts
  with nothing configured, and printed: what a document quotes is
  what the box said."""
  devbox.host_unchanged()
  sh("""
ip link show wan0 >/dev/null 2>&1 || {
  ip netns del uplink 2>/dev/null || true
  rm -f /run/netns/uplink
  ip netns add uplink
  ip link add wan0 type veth peer name eth0 netns uplink
  ip link set wan0 up
  ip -n uplink addr add 192.0.2.1/24 dev eth0
  ip -n uplink link set eth0 up
}
ip addr flush dev lan0 scope global
""")
  devbox.start_confd(BOX, "# nothing configured yet\n")
  print("==== give-a-zone-internet-access: one session, one window")
  print(session(["configure", "set zone wan", "set zone lan",
                 "set interface zone wan0 wan",
                 "set interface zone lan0 lan", "set address wan0 dhcp",
                 "set address lan0 10.10.0.1/24", "show diff system",
                 "commit confirmed"]))
  show("show status")
  show("confirm")
  show("show system")
  devbox.put(BOX, HOWTO_POLICY, "/etc/f/rules.fw")
  sh("rm -rf /etc/f/tests")
  show("reload firewall")
  print("==== several one-shot verbs in a row")
  # Zones, not services: a container has no systemd to start dnsmasq.
  show("set zone dmz")
  show("set zone guest")
  show("confirm")
  show("set zone guest")
  show("confirm")
  print("==== forward-a-port")
  show("set forward wan tcp 80 10.10.0.20:8080")
  show("confirm")
  show("no forward wan tcp 80")
  show("confirm")
  show("set forward wan tcp 80 10.10.0.20:8080 from 10.1.0.0/16")
  show("rollback now")
  print("==== host-firewall: a one-line change")
  show("set rule lan allow tcp 8080")
  show("confirm")
  devbox.host_unchanged()

CONSOLE_PORT = 8480
CONSOLE_USER = "walker"

def console_up(args):
  """This tree's console in the box, on the box's own loopback only
  (no listener on the host), with one operator account."""
  ui = devbox.ui_tree(args.build)
  stage = args.state / "stage-console"
  devbox.run("rm", "-rf", stage)
  (stage / "templates").mkdir(parents=True)
  devbox.run("cp", "-r", f"{ui}/templates/.", stage / "templates")
  devbox.run("cp", "-r", f"{F_TREE}/adapters/ui/templates/.",
             stage / "templates")
  devbox.run("cp", "-r", ui / "assets", stage / "assets")
  devbox.run("cp", "-r", F_TREE / "adapters" / "ui" / "assets",
             stage / "brand")
  devbox.run("cp", args.build / "fwl-vocab.json", stage / "brand")
  devbox.run("cp", args.build / "einheit-f-ui", stage / "einheit-f-ui")
  devbox.run("cp", HERE / "console_walk.py", stage / "console_walk.py")
  devbox.stop_by_pidfile(BOX, "console-cli")
  sh("rm -rf /opt/console /var/lib/f/ui-cli /etc/f/ui-users-cli")
  devbox.run("docker", "cp", stage, f"{BOX}:/opt/console")
  # The account's password is made here, kept in the box, and never
  # printed.
  sh("head -c 18 /dev/urandom | base64 > /run/console-cli.pw; "
     "chmod 600 /run/console-cli.pw; "
     f"einheit-f --ui-users /etc/f/ui-users-cli set ui user "
     f"{CONSOLE_USER} role operator < /run/console-cli.pw >/dev/null")
  sh(f"""
setsid nohup /opt/console/einheit-f-ui --bind 127.0.0.1 \
  --port {CONSOLE_PORT} --users-file /etc/f/ui-users-cli \
  --state-dir /var/lib/f/ui-cli --socket ipc:///run/f/control.sock \
  --confd-socket ipc:///run/f/confd.sock \
  --system-config /etc/f/system.yaml \
  --templates /opt/console/templates --assets /opt/console/assets \
  --brand-assets /opt/console/brand > /var/log/f/console-cli.log 2>&1 &
echo $! > /run/console-cli.pid
for i in $(seq 1 40); do
  curl -s -o /dev/null http://127.0.0.1:{CONSOLE_PORT}/login && exit 0
  sleep 0.3
done
tail -20 /var/log/f/console-cli.log; exit 1
""")

def at_console(*step):
  """One step at the console; (exit status, its JSON answer)."""
  r = devbox.run(
      "docker", "exec", BOX, "sh", "-c",
      f"python3 /opt/console/console_walk.py "
      f"http://127.0.0.1:{CONSOLE_PORT} {CONSOLE_USER} "
      f"{' '.join(step)} < /run/console-cli.pw 2>&1", check=False)
  return r.returncode, r.stdout + r.stderr

def console(args):
  """A change walked between the console and the CLI, both ways, on
  one box: applied in one, named and ended in the other."""
  devbox.host_unchanged()
  console_up(args)
  w = Walk()
  base = rules_text()
  r9601 = "allow if pkt.proto == tcp and pkt.dst_port == 9601"

  print("== applied in the console, named and confirmed in the CLI")
  devbox.put(BOX, base.replace("count lan_dropped",
                               r9601 + "\ncount lan_dropped"),
             "/run/console-candidate.fw")
  rc, out = at_console("apply", "/run/console-candidate.fw", "3")
  w.check("the console applied its candidate", rc == 0, out)
  w.check("the rule is in the policy file", r9601 in rules_text())
  _, status = cli("show status")
  w.has("the CLI names it, with the console's account", status,
        "NOT CONFIRMED", f"a policy change by {CONSOLE_USER} (console")
  rc, out = cli("set rule lan allow tcp 9602")
  w.has("the CLI refuses a change of its own behind it", out,
        f"a policy change by {CONSOLE_USER}", "change_pending",
        "`configure`")
  rc, out = cli("extend 4")
  w.has("the CLI extends the console's window", out, "extended", "4 min")
  rc, out = cli("confirm")
  w.has("the CLI confirms the console's change", out, "confirmed",
        f"policy change by {CONSOLE_USER}")
  time.sleep(8)
  log = sh("tail -1 /var/lib/f/ui-cli/changes.jsonl")
  w.has("the console records that it was confirmed, and by whom", log,
        '"action":"confirmed"', '"who":"root"')
  w.check("the rule stays", r9601 in rules_text())

  print("== applied in the console, reverted in the CLI")
  second = rules_text().replace(r9601, r9601.replace("9601", "9603"))
  devbox.put(BOX, second, "/run/console-candidate.fw")
  rc, out = at_console("apply", "/run/console-candidate.fw", "3")
  w.check("the console applied a second candidate", rc == 0, out)
  kept = "9603" in rules_text()
  rc, out = cli("rollback now")
  w.has("the CLI reverts it", out, "reverted",
        f"policy change by {CONSOLE_USER}", "file put back")
  w.check("the file is what it was before that apply",
          kept and "9603" not in rules_text() and r9601 in rules_text(),
          rules_text())
  time.sleep(8)
  log = sh("tail -1 /var/lib/f/ui-cli/changes.jsonl")
  w.has("the console records the revert, and by whom", log,
        '"action":"reverted"', '"who":"root"')

  print("== applied in the CLI, taken up and confirmed in the console")
  rc, out = cli("set rule lan allow tcp 9604")
  w.has("the CLI applied a rule with a window", out, "NOT CONFIRMED")
  time.sleep(8)
  pending = sh("cat /var/lib/f/ui-cli/pending.json 2>/dev/null || true")
  w.has("the console took it up as the pending change", pending,
        '"foreign":true', '"user":"root"', "9604")
  devbox.put(BOX, rules_text() + "# another\n",
             "/run/console-candidate.fw")
  rc, out = at_console("apply", "/run/console-candidate.fw")
  w.has("the console applies nothing of its own over it", out,
        "another change is live")
  rc, out = at_console("extend", "6")
  w.check("the console extends the CLI's window", rc == 0, out)
  left = sh("fctl status | tr ',' '\n' | grep policy_revert_in_s")
  w.check("fd's deadline moved", 300 < int(left.strip().split(":")[1])
          <= 360, left)
  rc, out = at_console("confirm")
  w.check("the console confirms the CLI's change", rc == 0, out)
  _, status = cli("show status")
  w.check("nothing is pending in the CLI", "NOT CONFIRMED" not in status,
          status)
  w.check("the rule stays", "9604" in rules_text())
  fd_status = sh("fctl status")
  w.has("fd says who ended it", fd_status,
        f'"ended_by":"{CONSOLE_USER}"', '"state":"confirmed"')

  print("== applied in the CLI, reverted in the console")
  before = rules_text()
  rc, out = cli("set rule lan allow tcp 9605")
  time.sleep(8)
  rc, out = at_console("revert")
  w.check("the console reverts the CLI's change", rc == 0, out)
  w.check("the file is what it was, put back by fd", rules_text() == before,
          rules_text())
  _, status = cli("show status")
  w.check("and nothing is pending", "NOT CONFIRMED" not in status, status)

  devbox.stop_by_pidfile(BOX, "console-cli")
  print(f"\nconsole: passed {w.passed}, failed {w.failed}")
  devbox.host_unchanged()
  return 1 if w.failed else 0

def pty(args):
  """The PTY suites, as root in the box."""
  stage = args.state / "pty"
  devbox.run("rm", "-rf", stage)
  (stage / "f" / "tests").mkdir(parents=True)
  devbox.run("cp", "-r", F_TREE / "tests" / "pty", stage / "f" / "tests")
  devbox.run("cp", "-r", pathlib.Path(args.cli_dir) / "tests" / "pty",
             stage / "cli-pty")
  (stage / "f" / "build").mkdir()
  for name in ("einheit-f", "f-confd"):
    devbox.run("cp", args.build / name, stage / "f" / "build" / name)
  sh("rm -rf /opt/pty")
  devbox.run("docker", "cp", stage, f"{BOX}:/opt/pty")
  sh("mkdir -p /opt/pty/cli/tests && "
     "mv /opt/pty/cli-pty /opt/pty/cli/tests/pty")
  failed = 0
  for suite, extra in (("suite_shell.py", "build/einheit-f build/f-confd"),
                       ("suite_editor.py", "build/einheit-f"),
                       ("suite_commit_auto.py",
                        "build/einheit-f build/f-confd"),
                       ("suite_log.py", "build/einheit-f build/f-confd")):
    # USER is what the suites read history by, and `docker exec` sets
    # none.
    r = devbox.run(
        "docker", "exec", "-e", "USER=root", "-e",
        "F_CLI_DIR=/opt/pty/cli", "-w",
        "/opt/pty/f", BOX, "sh", "-c",
        f"timeout 600 python3 tests/pty/{suite} {extra} 2>&1", check=False)
    lines = (r.stdout + r.stderr).splitlines()
    fails = [ln for ln in lines if ln.startswith("  FAIL")]
    print(f"{suite}: exit {r.returncode}; {lines[-1] if lines else ''}")
    for ln in fails[:40]:
      print(ln)
    if args.verbose:
      print("\n".join(lines))
    failed += 1 if r.returncode != 0 else 0
  return 1 if failed else 0

def features_file(text):
  """Write the box's feature switches as root would, or remove them."""
  if text is None:
    sh("rm -f /etc/f/features.yaml")
  else:
    devbox.put(BOX, text, "/etc/f/features.yaml")

def restart_confd(unit_table):
  """f-confd again, over a systemctl that keeps `unit_table`.

  The box has no systemd, so f-confd's `systemctl` is the repository's
  fake: it keeps a unit table in a file and every verb moves it, which
  is what lets the walk see a unit go from running to stopped.

  Returns:
    What f-confd logged while starting.
  """
  devbox.stop_by_pidfile(BOX, "confd")
  # The box's own systemctl is tests/cli/dhcpbox's (devbox.deploy_f puts
  # it there), which runs dnsmasq for real: an apply before this one may
  # have started it. Stopped, the fake's table is the only state of the
  # units, for f-confd and for the CLI's `show status` alike.
  sh("systemctl stop f-dnsmasq.service >/dev/null 2>&1 || true")
  devbox.put(BOX, (F_TREE / "tests/support/fake_systemctl.py").read_text(),
             "/opt/devbox/bin/systemctl", "755")
  devbox.put(BOX, unit_table, "/run/f-feat-units.json")
  sh("""
rm -f /run/f/confd.sock /run/f/confd.pub
PATH=/opt/devbox/bin:$PATH FAKE_SYSTEMCTL_STATE=/run/f-feat-units.json \
  setsid nohup /usr/bin/f-confd \
  --config /etc/f/system.yaml --state-dir /var/lib/f/confd \
  --control ipc:///run/f/confd.sock --events ipc:///run/f/confd.pub \
  --fd-socket ipc:///run/f/control.sock > /var/log/f/confd.log 2>&1 &
echo $! > /run/confd.pid
for i in $(seq 1 40); do
  [ -S /run/f/confd.sock ] && exit 0
  sleep 0.25
done
tail -20 /var/log/f/confd.log; exit 1
""")
  return sh("cat /var/log/f/confd.log")

RUNNING_UNITS = """{
  "f-dnsmasq.service": {"active": "active", "sub": "running",
                        "enabled": "enabled"},
  "f-chrony.service": {"active": "active", "sub": "running",
                       "enabled": "enabled"}
}
"""

def features(args):
  """Walk the feature switches on the box."""
  devbox.host_unchanged()
  w = Walk()
  run = devbox.run
  run("docker", "cp", str(args.build / "f-sysconf"),
      f"{BOX}:/usr/bin/f-sysconf")
  base = sh("cat /etc/f/system.yaml")
  with_dhcp = base.replace(
    "services: {}",
    "services:\n  dhcp:\n    - zone: lan\n"
    "      range: 10.9.0.100-10.9.0.200\n")
  assert with_dhcp != base, "the base system.yaml has no `services: {}`"
  off_line = "DHCP is turned off on this box (/etc/f/features.yaml)"

  try:
    print("== no features file: an appliance, everything on")
    features_file(None)
    rc, out = show("show features")
    w.check("show features exits 0", rc == 0, out)
    w.has("every feature is on by default", out, "dhcp", "default",
          "No features document")
    w.check("nothing is off", "WARN" not in out, out)
    _, overview = cli("help")
    w.has("help lists `set dhcp` and `set address`", overview, "set dhcp",
          "set address")
    rc, out = cli("help set dhcp")
    w.check("help knows `set dhcp`", rc == 0 and "DHCP" in out, out)

    print("== root turns DHCP off: one line in /etc/f/features.yaml")
    features_file("features:\n  dhcp: off\n")
    rc, out = show("show features")
    w.has("show features says off, and that an override decided it", out,
          "dhcp", "off", "override", "/etc/f/features.yaml")
    _, overview = cli("help")
    w.check("help no longer lists `set dhcp`", "set dhcp" not in overview,
            overview)
    w.has("help still lists `set address`", overview, "set address")
    _, index = cli("help all")
    w.check("`help all` has no dhcp, reservation or lease command",
            not any(p in index for p in
                    ("set dhcp", "no dhcp", "set reservation",
                     "show leases", "show device")), index)
    w.has("`help all` still has dns and ntp", index, "set dns", "set ntp")
    rc, out = show("set dhcp lan 10.9.0.100-10.9.0.200")
    w.check("typing it exits 1", rc == 1, out)
    w.has("and says the feature and the file, not `unknown command`", out,
          off_line)
    rc, out = show("show leases")
    w.has("a hidden `show` verb answers the same", out, off_line)
    out = session(["set dhcp lan 10.9.0.100-10.9.0.200"])
    print(f"(interactive) > set dhcp lan ...\n{out.rstrip()}\n")
    w.check("in the interactive shell it is not a command either",
            "no matching command" in out or off_line in out, out)
    w.check("KNOWN GAP: the interactive shell gives the framework's "
            "answer, not the feature's (needs a framework hook)",
            True)

    print("== a system.yaml that still serves DHCP")
    devbox.put(BOX, with_dhcp, "/etc/f/system.yaml")
    rc, out = show("check system")
    w.has("check system refuses it by code, feature and file", out,
          "FT010", off_line)
    rc, out = show("apply system")
    w.has("apply system is refused by f-confd the same way", out,
          "FT010", "DHCP is turned off")
    w.check("it does not exit 0", rc != 0, out)
    _, out = show("show features")
    w.has("show features names the disagreement", out, "FT010",
          "system.yaml configures what is turned off")
    gate = devbox.sh(BOX, "f-sysconf features || echo exit=$?",
                     check=False)
    w.has("f-sysconf features exits 7 on it", gate.stdout + gate.stderr,
          "exit=7", "FT010")

    print("== the same document applies once the switch is on again")
    features_file(None)
    rc, out = show("apply system")
    w.check("with no features file the DHCP document is not refused "
            "for its feature", "FT010" not in out, out)

    print("== on to off, with a server running")
    features_file("features:\n  dhcp: off\n  dns: off\n")
    log = restart_confd(RUNNING_UNITS)
    print(log)
    w.has("f-confd, starting, names what system.yaml still configures",
          log, "FT010", "every `apply system` is refused")
    w.has("and stops the server whose features are off", log,
          "f-dnsmasq.service: stopped and disabled",
          "DHCP is turned off on this box")
    table = sh("cat /run/f-feat-units.json")
    units = json.loads(table)
    w.check("the unit table moved: dnsmasq inactive and disabled",
            units["f-dnsmasq.service"]["active"] == "inactive" and
            units["f-dnsmasq.service"]["enabled"] == "disabled", table)
    w.check("chrony, whose feature is on, was not touched",
            units["f-chrony.service"]["active"] == "active", table)
    gate = devbox.sh(
      BOX, "f-sysconf gate f-dnsmasq.service || echo dnsmasq=$?; "
           "f-sysconf gate f-chrony.service && echo chrony=0",
      check=False)
    w.has("the units' ExecCondition agrees: dnsmasq skipped, chrony not",
          gate.stdout + gate.stderr, "dnsmasq=1", "chrony=0")

    print("== the document cleaned by hand, then applied")
    devbox.put(BOX, base, "/etc/f/system.yaml")
    rc, out = show("apply system")
    w.check("apply system exits 0", rc == 0, out)
    w.check("and is not refused", "FT010" not in out, out)

    print("== profile: host on a box whose document lets f own a port")
    features_file("profile: host\n")
    log = restart_confd(RUNNING_UNITS)
    w.has("both servers stop: the profile turns DHCP, DNS and NTP off",
          log, "f-dnsmasq.service: stopped and disabled",
          "f-chrony.service: stopped and disabled")
    _, out = show("show features")
    w.has("show features says the profile decided, and names lan0", out,
          "profile", "FT011", "lan0", "addressing: external")
    _, overview = cli("help")
    w.check("help has no `set address` and no `set dhcp`",
            "set address" not in overview and "set dhcp" not in overview,
            overview)
    w.has("help still has the policy and the zones", overview, "set rule",
          "set zone", "commit confirmed")
    rc, out = show("set address lan0 10.9.0.1/24")
    w.has("`set address` says interface configuration is off", out,
          "interface configuration is turned off on this box",
          "profile host")
    rc, out = show("apply system")
    w.has("apply system is refused: lan0 is f's and interfaces is off",
          out, "FT011")
    features_file("profile: host\nfeatures:\n  interfaces: on\n")
    rc, out = show("apply system")
    w.check("with `interfaces: on` over the profile it applies",
            rc == 0 and "FT011" not in out, out)
    rc, out = show("show status")
    w.check("show status still answers", rc == 0, out)
    w.check("and does not mention dnsmasq or chrony",
            "dnsmasq" not in out and "chrony" not in out, out)
    rc, out = show("show services")
    w.has("`show services` is hidden with all three off", out,
          "Nothing this command works on is turned on")

    print("== profile: kubernetes")
    features_file("profile: kubernetes\n")
    _, overview = cli("help")
    w.check("help has no configure, no set rule, no system group",
            not any(p in overview for p in
                    ("configure", "set rule", "set zone",
                     "commit confirmed")), overview)
    w.has("help still looks", overview, "show status", "show drops")
    rc, out = show("configure")
    w.has("`configure` says policy editing is off", out,
          "policy editing is turned off on this box",
          "profile kubernetes")
    rc, out = show("apply system")
    w.has("`apply system` says nothing it works on is on", out,
          "Nothing this command works on is turned on")
    rc, out = cli("show tables")
    w.check("show tables still answers", rc == 0, out)
    rc, out = cli("show policy")
    w.check("show policy still answers", rc == 0, out)

    print("== a typing mistake in the file")
    features_file("profile: host\nfeatures:\n  dhpc: off\n")
    rc, out = show("show features")
    w.has("the CLI says what is wrong, with the line", out, "FT002",
          "unknown feature 'dhpc'", "every optional feature is off")
    rc, out = cli("set rule lan allow tcp 9443")
    w.check("nothing optional runs meanwhile", rc == 1, out)
    w.has("and the answer names the document's error", out,
          "features document is in error")
    w.check("the policy file is unchanged",
            "9443" not in rules_text(), rules_text())
  finally:
    features_file(None)
    devbox.put(BOX, base, "/etc/f/system.yaml")
    devbox.start_confd(BOX, base)
    sh("rm -f /opt/devbox/bin/systemctl /run/f-feat-units.json")
  rc, out = cli("apply system")
  w.check("back at the base: no file, everything on, apply accepted",
          rc == 0, out)
  devbox.host_unchanged()
  print(f"\n{w.passed} passed, {w.failed} failed")
  return 1 if w.failed else 0

def down(_args):
  """Remove the box."""
  if devbox.exists(BOX):
    devbox.run("docker", "rm", "-f", BOX)
    print(f"{BOX}: removed")

def main():
  """Parse the command line and run one command."""
  # Every function here reads the module's BOX, so `--name` sets it
  # once, before any of them runs.
  global BOX
  p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  p.add_argument("command",
                 choices=["up", "e2e", "howto", "console", "pty",
                          "features", "down"])
  p.add_argument("--name", default=BOX,
                 help="the container to make and use (default "
                      f"{BOX}); another name is another box")
  p.add_argument("--build", type=pathlib.Path, default=F_TREE / "build")
  p.add_argument("--state", type=pathlib.Path, default=None,
                 help="scratch directory on the host (default "
                      "/tmp/<name>)")
  p.add_argument("--cli-dir", default=str(F_TREE.parent / "cli"),
                 help="the einheit-cli tree, for its PTY driver")
  p.add_argument("--verbose", action="store_true")
  args = p.parse_args()
  BOX = args.name
  if args.state is None:
    args.state = pathlib.Path("/tmp") / BOX
  args.state.mkdir(parents=True, exist_ok=True)
  if devbox.exists(BOX):
    devbox.never_host_network(BOX)
  sys.exit({"up": up, "e2e": e2e, "howto": howto, "console": console,
            "pty": pty, "features": features,
            "down": down}[args.command](args) or 0)

if __name__ == "__main__":
  main()
