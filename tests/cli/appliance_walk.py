#!/usr/bin/env python3
"""What a gateway appliance has to do, walked on a real box: the
container tests/cli/clibox.py makes, with fd, f-confd and this tree's
CLI in a network namespace of its own.

  appliance_walk.py gateway   a static uplink: `set address`, then
                   `set gateway`, through the confirm window; a client
                   behind the box reaches a host two hops away,
                   masqueraded; `rollback now` and `no gateway` take
                   the way out away again
  appliance_walk.py conntrack  idle timeouts by kind of flow, with the
                   clock made short: a TCP session through the gateway
                   that is silent for three times the old timeout and
                   is still there when the far end speaks, and gone
                   when `tcp-established` is as short as the rest; a
                   SYN nobody answers, UDP one way and both ways; one
                   flow forgotten, the table flushed, the table full

The box is clibox's (`clibox.py --name <box> up` first) and every
address, route and namespace this makes is inside it:

  lanhost 10.9.0.2 -- lan0 [box] wan0 198.51.100.10/29
      -- 198.51.100.9 [isp] 203.0.113.1 -- 203.0.113.10 far

`isp` routes and knows no way back to 10.9.0.0/24, so an answer that
arrives at the client was masqueraded. The box's own default route
(docker's) is taken away for the walk and put back after it: a packet
of a test must not leave through the host.
"""

import argparse
import pathlib
import re
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "ui"))
import clibox  # noqa: E402
import devbox  # noqa: E402

WAN = "198.51.100.10/29"
GATEWAY = "198.51.100.9"
FAR = "203.0.113.10"

GATEWAY_RULES = """# appliance_walk.py: a gateway with one uplink.
zone wan = [wan0] { drop_events = on }
zone lan = [lan0] { drop_events = on }

@xdp(lan)
allow if pkt.dst_ip == 10.9.0.1
masquerade
redirect to wan

@xdp(wan)
allow if conntrack(pkt).state in [established, related]
default drop
"""

CONNTRACK_RULES = """# appliance_walk.py: the gateway, with the inside's
# own flows to the box tracked too.
zone wan = [wan0] { drop_events = on }
zone lan = [lan0] { drop_events = on }

@xdp(lan)
allow if conntrack(pkt).state in [established, related]
allow if pkt.dst_ip == 10.9.0.1
masquerade
redirect to wan

@xdp(wan)
allow if conntrack(pkt).state in [established, related]
default drop
"""

# What stands at the far end, and on the box: a TCP server that says
# `hello`, is silent for as long as the client asked, and then speaks
# first (as an SSH server's keepalive or a database's answer to a long
# query does), and a UDP echo.
PEER = r'''#!/usr/bin/env python3
"""appliance_walk.py's far end: `peer.py <tcp port> <udp port>`."""
import socket
import sys
import threading
import time


def talk(conn):
  """One session: hello, silence, then the server speaks first."""
  with conn:
    line = conn.makefile().readline()
    conn.sendall(b"hello\n")
    time.sleep(float(line))
    try:
      conn.sendall(b"after-idle\n")
      time.sleep(3)
    except OSError:
      pass


def echo(port):
  """Answer every datagram with itself."""
  u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  u.bind(("0.0.0.0", port))
  while True:
    data, peer = u.recvfrom(2048)
    u.sendto(data, peer)


threading.Thread(target=echo, args=(int(sys.argv[2]),),
                 daemon=True).start()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1])))
s.listen(16)
while True:
  threading.Thread(target=talk, args=(s.accept()[0],),
                   daemon=True).start()
'''

CLIENT = r'''#!/usr/bin/env python3
"""appliance_walk.py's client: `client.py tcp <host> <port> <idle>
[<source port>]` prints what the server said, comma separated;
`client.py udp <host> <port>` prints `answered` or `silence`."""
import socket
import sys

kind, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
if kind == "udp":
  u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  u.settimeout(2)
  u.sendto(b"ping", (host, port))
  try:
    u.recvfrom(64)
    print("answered")
  except OSError:
    print("silence")
  sys.exit(0)
idle = float(sys.argv[4])
source = ("", int(sys.argv[5])) if len(sys.argv) > 5 else None
c = socket.create_connection((host, port), timeout=5,
                             source_address=source)
c.sendall(f"{idle}\n".encode())
c.settimeout(idle + 4)
said = []
try:
  f = c.makefile()
  for _ in range(2):
    line = f.readline().strip()
    if not line:
      break
    said.append(line)
except OSError:
  pass
print(",".join(said) or "nothing")
'''

def sh(script, check=True):
  """Run a shell script in the box; its output."""
  return clibox.sh(script, check=check)

def cli(command):
  """One `einheit-f` command in the box: (exit status, output)."""
  return clibox.cli(command)

def topology():
  """wan0, the router beyond it and the host beyond that."""
  sh("""
ip link show wan0 >/dev/null 2>&1 || {
  for n in isp far; do
    ip netns del $n 2>/dev/null || true
    rm -f /run/netns/$n
    ip netns add $n
    ip -n $n link set lo up
  done
  ip link add wan0 type veth peer name up0 netns isp
  ip link set wan0 up
  ip -n isp link add far0 type veth peer name eth0 netns far
  ip -n isp addr add 198.51.100.9/29 dev up0
  ip -n isp addr add 203.0.113.1/24 dev far0
  ip -n isp link set up0 up; ip -n isp link set far0 up
  ip -n far addr add 203.0.113.10/24 dev eth0
  ip -n far link set eth0 up
  ip -n far route add default via 203.0.113.1
  ip netns exec isp sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
}
ip -n lanhost route replace default via 10.9.0.1
# Native XDP on a veth: the senders compute their own checksums, and
# a frame XDP redirects into a veth is delivered only where the peer
# runs NAPI, which GRO turns on.
ip netns exec lanhost ethtool -K eth0 tx off gro on >/dev/null 2>&1 || true
ip netns exec isp ethtool -K up0 tx off gro on >/dev/null 2>&1 || true
ip netns exec isp ethtool -K far0 tx off >/dev/null 2>&1 || true
ip netns exec far ethtool -K eth0 tx off >/dev/null 2>&1 || true
# A web server on the far host; its log names who asked, as it saw
# them. Appended to, so that the walk can empty it between steps.
if ! { [ -f /run/far-http.pid ] &&
       kill -0 $(cat /run/far-http.pid) 2>/dev/null; }; then
  mkdir -p /run/far-www; echo far > /run/far-www/index.html
  ip netns exec far setsid nohup python3 -u -m http.server 8080 \
    --directory /run/far-www >> /run/far-http.log 2>&1 &
  echo $! > /run/far-http.pid
  sleep 1
fi
""")

def system_yaml():
  """The box with an uplink of f's own, not yet addressed."""
  return f"""# {clibox.BOX}: written by tests/cli/appliance_walk.py.
addressing: external

zones:
  mgmt:
    ipv6: off
  wan:
    ipv6: off
  lan:
    ipv6: off

interfaces:
  eth0:
    mac: "{devbox.mac_of(clibox.BOX, 'eth0')}"
    zone: mgmt
  wan0:
    mac: "{devbox.mac_of(clibox.BOX, 'wan0')}"
    addressing: f
    zone: wan
  lan0:
    mac: "{devbox.mac_of(clibox.BOX, 'lan0')}"
    addressing: f
    address: 10.9.0.1/24
    zone: lan

services: {{}}
"""

def fetch():
  """The client asks the far host: (reached, what came back)."""
  out = sh("ip netns exec lanhost curl -sS -m 3 "
           f"http://{FAR}:8080/ 2>&1 || echo failed", check=False)
  return out.strip() == "far", out

def clients_seen():
  """The addresses the far host's web server answered."""
  log = sh("cat /run/far-http.log")
  return sorted({line.split()[0] for line in log.splitlines()
                 if '"GET ' in line})

def flat(text):
  """Output with its box drawing and line breaks taken out."""
  return " ".join(text.replace("│", " ").split())

def default_route():
  """The box's default routes, as the kernel lists them."""
  return sh("ip route show default").strip()

def real_networkd(w):
  """The unit f-confd wrote for wan0, given to systemd-networkd itself
  in a namespace made for it: the default route is the daemon's."""
  if sh("test -x /usr/lib/systemd/systemd-networkd && echo yes",
        check=False).strip() != "yes":
    print("  SKIP  the box has no systemd-networkd to read the unit")
    return
  out = sh("""
ip netns del ndtest 2>/dev/null || true
ip netns add ndtest
ip -n ndtest link add wan0 type veth peer name peer0
ip -n ndtest link set peer0 up
rm -rf /tmp/ndtest; mkdir -p /tmp/ndtest
cp /etc/systemd/network/10-f-wan0.network /tmp/ndtest/
# In mounts of its own: the unit directory holds this one unit, and
# /sys is read-only, which is how networkd knows no udev will come.
ip netns exec ndtest unshare -m sh -c '
  mount --bind /tmp/ndtest /etc/systemd/network
  mount -t tmpfs tmpfs /run/systemd
  mkdir -p /run/systemd/netif/links /run/systemd/netif/leases \
    /run/systemd/netif/lldp
  chown -R systemd-network:systemd-network /run/systemd/netif
  mount -o remount,ro,bind /sys
  timeout 6 /usr/lib/systemd/systemd-networkd >/dev/null 2>&1
' || true
ip -n ndtest -br addr show dev wan0
ip -n ndtest route
ip netns del ndtest
""", check=False)
  w.has("systemd-networkd, given the unit, makes the address and the "
        "default route", out, WAN, f"default via {GATEWAY} dev wan0")

def flows():
  """`show conntrack`, as rows of words."""
  out = cli("show conntrack")[1]
  # A cell may begin with the mark of its colour, `[OK] established`.
  return [[re.sub(r"^\[..\] ", "", w.strip()) for w in line.split("│")]
          for line in out.splitlines() if "│" in line], out

def flow_to(rows, destination, source_port=None):
  """The row of the flow to `destination` (`address:port`), from
  `source_port` when one is given; or None."""
  for row in rows:
    if len(row) > 2 and row[2] == destination and (
        source_port is None or row[1].endswith(f":{source_port}")):
      return row
  return None

def seconds(span):
  """`show conntrack`'s IDLE and TIMEOUT as seconds."""
  units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
  return int(span[:-1]) * units[span[-1]] if span[-1] in units else -1

def client(*argv, background=None):
  """Run the client in the namespace behind the box; what it printed,
  or nothing yet when its output goes to the file `background`."""
  args = " ".join(str(a) for a in argv)
  line = f"ip netns exec lanhost python3 /opt/walk/client.py {args}"
  if background:
    sh(f"setsid nohup {line} > {background} 2>&1 &")
    return ""
  return sh(line + " 2>&1 || true", check=False).strip()

def set_conntrack(w, field, value):
  """`set conntrack`, checked."""
  rc, out = cli(f"set conntrack {field} {value}")
  w.check(f"set conntrack {field} {value}", rc == 0 and
          "survives a restart" in out, out)

def conntrack(_args):
  """Walk the idle timeouts on the box."""
  devbox.host_unchanged()
  w = clibox.Walk()
  base_yaml = sh("cat /etc/f/system.yaml")
  base_rules = sh("cat /etc/f/rules.fw")
  docker_route = default_route()
  topology()
  devbox.put(clibox.BOX, PEER, "/opt/walk/peer.py", "755")
  devbox.put(clibox.BOX, CLIENT, "/opt/walk/client.py", "755")
  sh("""
for where in far box; do
  [ -f /run/walk-$where.pid ] && kill $(cat /run/walk-$where.pid) \
    2>/dev/null
done
ip netns exec far setsid nohup python3 /opt/walk/peer.py 7000 7001 \
  >/dev/null 2>&1 &
echo $! > /run/walk-far.pid
setsid nohup python3 /opt/walk/peer.py 7002 7002 >/dev/null 2>&1 &
echo $! > /run/walk-box.pid
ip -n lanhost addr add 10.9.0.3/24 dev eth0 2>/dev/null || true
ip -n isp neigh replace 203.0.113.77 lladdr 02:00:00:00:00:77 dev far0
""")
  try:
    sh("ip route del default 2>/dev/null || true")
    devbox.start_confd(clibox.BOX, system_yaml())
    devbox.load_policy(clibox.BOX, CONNTRACK_RULES, None)
    cli("apply system")
    time.sleep(8)
    for command in (f"set address wan0 {WAN}", "confirm",
                    f"set gateway wan0 {GATEWAY}", "confirm"):
      rc, out = cli(command)
      w.check(command, rc == 0, out)

    print("== what is set, and the clock made short")
    rc, out = cli("show conntrack settings")
    w.has("the defaults: a day for a session, a minute for a SYN",
          flat(out), "tcp-established 1d", "tcp-opening 60s",
          "tcp-closing 5m", "tcp-closed 10s", "udp 60s", "udp-stream 5m",
          "icmp 30s", "other 10m", "of 65536 IPv4 flows")
    rc, out = cli("set conntrack tcp-established 0")
    w.has("a zero timeout is refused", flat(out), "must be 1-2592000")
    rc, out = cli("set conntrack tcp 60")
    w.has("so is a word that is no kind, with the kinds", flat(out),
          "'tcp' is not a kind of flow", "tcp-established")
    set_conntrack(w, "gc-interval", 1)
    # Six seconds stand for the 300 s every flow had before: the old
    # verb, which still sets every kind but a closed one.
    set_conntrack(w, "timeout", 6)
    set_conntrack(w, "tcp-established", 3600)
    rc, out = cli("show conntrack settings")
    w.has("show conntrack settings has them", flat(out),
          "tcp-established 1h", "tcp-opening 6s", "udp-stream 6s",
          "tcp-closed 10s", "swept every 1s")
    w.has("and so has fd.yaml", sh("cat /etc/f/fd.yaml"),
          "tcp_established: 3600s", "udp: 6s", "gc_interval: 1s")

    print("== a session silent for three times the old timeout")
    client("tcp", FAR, 7000, 18, 47001, background="/run/walk-a.out")
    # A SYN to an address behind the router that nobody holds.
    sh("ip netns exec lanhost setsid nohup hping3 -q -S -c 1 -p 80 "
       "-s 45000 203.0.113.77 >/dev/null 2>&1 &")
    time.sleep(1.5)
    rows, out = flows()
    session = flow_to(rows, f"{FAR}:7000", 47001)
    syn = flow_to(rows, "203.0.113.77:80")
    w.check("the session is tracked as established",
            session is not None and session[4] == "tcp-established", out)
    w.check("the SYN nobody answered as opening",
            syn is not None and syn[4] == "tcp-opening", out)
    time.sleep(9.5)
    rows, out = flows()
    session = flow_to(rows, f"{FAR}:7000", 47001)
    w.check("eleven seconds on the session is still there, idle past "
            "the old timeout, with an hour to go",
            session is not None and seconds(session[5]) >= 8 and
            session[6] == "1h", out)
    w.check("and the SYN nobody answered is gone",
            flow_to(rows, "203.0.113.77:80") is None, out)
    time.sleep(10)
    said = sh("cat /run/walk-a.out").strip()
    w.check("the far end spoke first after 18 s of silence and was heard",
            said == "hello,after-idle", said)

    print("== the same session with one timeout for everything")
    set_conntrack(w, "tcp-established", 6)
    said = client("tcp", FAR, 7000, 18, 47002)
    w.check("what the far end said after the silence never arrived",
            said == "hello", said)
    rc, out = cli("show drops zone wan")
    w.has("it was dropped at the uplink as a packet of no flow", out,
          f"{FAR}", "7000", "default drop")
    set_conntrack(w, "tcp-established", 3600)

    print("== UDP one way and both ways")
    w.check("a translated query is answered",
            client("udp", FAR, 7001) == "answered")
    w.check("a query to the box that nothing answers",
            client("udp", "10.9.0.1", 7009) == "silence")
    w.check("a query to the box that it answers",
            client("udp", "10.9.0.1", 7002) == "answered")
    rows, out = flows()
    kinds = {row[2]: row[4] for row in rows if len(row) > 4}
    w.check("the translated flow is a stream",
            kinds.get(f"{FAR}:7001") == "udp-stream", out)
    w.check("the unanswered one is udp, seen one way",
            kinds.get("10.9.0.1:7009") == "udp", out)
    w.check("the answered one is a stream",
            kinds.get("10.9.0.1:7002") == "udp-stream", out)

    print("== forget one flow, then all of them")
    client("tcp", FAR, 7000, 6, 47003, background="/run/walk-b.out")
    time.sleep(1.5)
    rows, out = flows()
    session = flow_to(rows, f"{FAR}:7000", 47003)
    w.check("a new session is tracked", session is not None, out)
    if session is not None:
      rc, out = cli(f"clear conntrack flow tcp {session[1]} {session[2]}")
      w.has("clear conntrack flow forgets it", out, "forgot tcp")
      rc, out = cli(f"clear conntrack flow tcp {session[1]} {session[2]}")
      w.has("a second time there is no such flow", flat(out),
            "no tracked flow", "Nothing was changed")
      w.check("and that exits non-zero", rc != 0, out)
      time.sleep(9)
      said = sh("cat /run/walk-b.out").strip()
      w.check("the forgotten session no longer hears the far end",
              said == "hello", said)
    client("udp", FAR, 7001)
    rc, out = cli("clear conntrack all")
    w.has("clear conntrack all says how many went", out, "forgotten")
    rows, out = flows()
    w.check("the table is empty", not rows or "no tracked" in out, out)

    print("== the table at its cap")
    set_conntrack(w, "tcp-opening", 3600)
    # SYNs to the box from every source port of two addresses: each is
    # admitted and tracked, and none is ever followed up.
    sh("ip netns exec lanhost hping3 -q -S -p 81 -s 1 -c 65000 -i u40 "
       "10.9.0.1 >/dev/null 2>&1 || true; "
       "ip netns exec lanhost hping3 -q -S -p 81 -s 1 -c 3000 -i u40 "
       "-a 10.9.0.3 10.9.0.1 >/dev/null 2>&1 || true", check=False)
    time.sleep(2)
    rc, out = cli("show conntrack settings")
    w.has("show conntrack settings says the table is full and what "
          "the sweep does about it", flat(out),
          "65536 of 65536 IPv4 flows", "more than 60% full", "1198s")
    w.has("fd logged it", sh("grep 'conntrack: the table' "
                             "/var/log/f/fd.log | tail -1"),
          "more than 60% full")
    ok, out = fetch()
    w.check("a new connection through the gateway is not tracked, and "
            "its answer is dropped", not ok, out)
    rc, out = cli("show status")
    w.has("show status counts the full table", out, "65536 flows")
    set_conntrack(w, "tcp-opening", 2)
    time.sleep(4)
    rows, out = flows()
    w.check("with the timeout short again the sweep empties it",
            len(rows) < 100, out[:400])
    ok, out = fetch()
    w.check("and a new connection is answered", ok, out)
  finally:
    for field, value in (("tcp-established", 86400), ("tcp-opening", 60),
                         ("tcp-closing", 300), ("tcp-closed", 10),
                         ("udp", 60), ("udp-stream", 300), ("icmp", 30),
                         ("other", 600), ("gc-interval", 30)):
      cli(f"set conntrack {field} {value}")
    sh("for where in far box; do [ -f /run/walk-$where.pid ] && "
       "kill $(cat /run/walk-$where.pid) 2>/dev/null; "
       "rm -f /run/walk-$where.pid; done; "
       "if [ -f /run/far-http.pid ]; then "
       "kill $(cat /run/far-http.pid) 2>/dev/null; "
       "rm -f /run/far-http.pid; fi; true", check=False)
    cli("rollback now")
    cli("clear conntrack all")
    devbox.start_confd(clibox.BOX, base_yaml)
    devbox.load_policy(clibox.BOX, base_rules, devbox.FILES / "tests")
    sh("ip addr flush dev wan0 scope global 2>/dev/null; "
       "rm -f /run/f-devbox-routes; true", check=False)
    if docker_route:
      sh(f"ip route replace {docker_route}", check=False)
    cli("apply system")
  rc, out = cli("show conntrack settings")
  w.has("the timeouts are the defaults again", flat(out),
        "tcp-established 1d", "tcp-opening 60s", "swept every 30s")
  devbox.host_unchanged()
  print(f"\n{w.passed} passed, {w.failed} failed")
  return 1 if w.failed else 0

def gateway(_args):
  """Walk a static uplink's gateway on the box."""
  devbox.host_unchanged()
  w = clibox.Walk()
  base_yaml = sh("cat /etc/f/system.yaml")
  base_rules = sh("cat /etc/f/rules.fw")
  docker_route = default_route()
  topology()
  try:
    sh("ip route del default 2>/dev/null || true")
    devbox.start_confd(clibox.BOX, system_yaml())
    devbox.load_policy(clibox.BOX, GATEWAY_RULES, None)
    cli("apply system")
    # fd's watcher sees the new rules file once more and reloads; what
    # follows must not owe anything to a reload that happens to come
    # after the address.
    time.sleep(8)

    print("== a static address on the uplink, and no way out yet")
    rc, out = cli(f"set address wan0 {WAN}")
    w.has("set address is applied with a window", out, "NOT CONFIRMED")
    rc, out = cli("confirm")
    w.check("and confirmed", rc == 0, out)
    w.check("the kernel has no default route", default_route() == "",
            default_route())
    status = ""
    for _ in range(10):
      status = cli("show status")[1]
      if "198.51.100.10" in status:
        break
      time.sleep(1)
    w.has("the loaded policy masquerades to the new address, with no "
          "reload", status, "nat_masquerade[lan]", "198.51.100.10")
    w.has("fd says why", sh("grep 'masquerade address' /var/log/f/fd.log "
                            "| tail -1"),
          "-> 198.51.100.10", "changed under the loaded policy")
    rc, out = cli("show routes")
    w.has("show routes says the box reaches only its own subnets", out,
          "no default gateway")
    ok, out = fetch()
    w.check("the client behind the box does not reach the far host",
            not ok, out)

    print("== what is not a gateway is refused")
    before = sh("cat /etc/f/system.yaml")
    rc, out = cli("set gateway wan0 198.51.100.1")
    w.has("a gateway outside the uplink's subnet, naming both", out,
          "gateway 198.51.100.1 is outside its own subnet", WAN,
          "Nothing was changed")
    w.check("exits non-zero", rc != 0, out)
    rc, out = cli("set gateway wan0 198.51.100.10")
    w.has("the uplink's own address", out, "own address")
    rc, out = cli("set gateway wan0 198.51.100.15")
    w.has("the subnet's broadcast address", out, "broadcast address")
    rc, out = cli("set gateway eth0 172.17.0.1")
    w.has("a port with no address of f's", out, "has no address")
    rc, out = cli("set gateway wan0 fe80::1")
    w.has("an IPv6 next hop, with the verb that takes one", flat(out),
          "IPv6", "set route ::/0 via fe80::1 interface wan0")
    w.check("none of them changed the document",
            sh("cat /etc/f/system.yaml") == before)
    w.check("or the kernel", default_route() == "", default_route())

    print("== set gateway: applied, not confirmed")
    rc, out = cli(f"set gateway wan0 {GATEWAY}")
    w.has("it says it is live and not confirmed", out, "set gateway",
          GATEWAY, "NOT CONFIRMED", "`confirm` keeps it")
    w.check("exits 0", rc == 0, out)
    w.has("the document has the line", sh("cat /etc/f/system.yaml"),
          f"gateway: {GATEWAY}")
    w.has("the unit f-confd wrote has it",
          sh("cat /etc/systemd/network/10-f-wan0.network"),
          f"Address={WAN}", f"Gateway={GATEWAY}")
    w.has("the kernel has the default route", default_route(),
          f"default via {GATEWAY} dev wan0")
    real_networkd(w)
    rc, out = cli("show routes")
    w.has("show routes lists it as the default route", out, "0.0.0.0/0",
          GATEWAY, "wan0")
    rc, out = cli("show system")
    w.has("show system has it beside the address", out, "GATEWAY",
          GATEWAY)

    print("== the client reaches the far host, masqueraded")
    sh(": > /run/far-http.log")
    ok, out = fetch()
    w.check("a TCP connection from 10.9.0.2 to 203.0.113.10 is answered",
            ok, out)
    seen = clients_seen()
    w.check("the far host saw the uplink's address, not the client's",
            seen == ["198.51.100.10"], str(seen))
    rc, out = cli("show nat")
    w.has("show nat lists the translation", out, "10.9.0.2",
          "198.51.100.10")
    out = sh("ip netns exec lanhost ping -c 2 -W 2 203.0.113.10 2>&1",
             check=False)
    w.has("ping is answered too", out, "2 received")

    print("== rollback now takes the way out away")
    rc, out = cli("rollback now")
    w.has("it says what went back", out, "reverted", "system change")
    w.check("the document has no gateway",
            "gateway" not in sh("cat /etc/f/system.yaml"))
    w.check("the kernel has no default route", default_route() == "",
            default_route())
    ok, out = fetch()
    w.check("and the client no longer reaches the far host", not ok, out)

    print("== in a session, confirmed, then removed")
    out = clibox.session(["configure", f"set gateway wan0 {GATEWAY}",
                          "show diff system", "commit confirmed 3"])
    w.has("the edit is staged and shown", out, "staged, not applied",
          f"gateway: {GATEWAY}")
    w.has("and applied with a window", out, "NOT CONFIRMED")
    rc, out = cli("confirm")
    w.has("confirm keeps it", out, "confirmed", "system change")
    ok, out = fetch()
    w.check("the client reaches the far host again", ok, out)
    rc, out = cli("set gateway lan0 10.9.0.254")
    w.has("a second default gateway is refused, naming the first", out,
          "'wan0' already has the default gateway", "no gateway wan0")
    rc, out = cli("set address wan0 192.0.2.10/24")
    w.has("an address that strands the gateway is refused by name", out,
          "SC011", "outside its own subnet", "nothing was changed")
    rc, out = cli("no gateway lan0")
    w.has("no gateway on the wrong port says who has one", out,
          "'lan0' has no gateway", "interface 'wan0' has gateway")
    rc, out = cli("no gateway wan0")
    w.has("no gateway removes it, with a window", out, "remove gateway",
          GATEWAY, "NOT CONFIRMED")
    w.check("the kernel's default route is gone", default_route() == "",
            default_route())
    ok, out = fetch()
    w.check("and so is the client's way out", not ok, out)
    rc, out = cli("confirm")
    w.check("confirmed", rc == 0, out)
  finally:
    sh("if [ -f /run/far-http.pid ]; then "
       "kill $(cat /run/far-http.pid) 2>/dev/null; "
       "rm -f /run/far-http.pid; fi; true", check=False)
    cli("rollback now")
    devbox.start_confd(clibox.BOX, base_yaml)
    devbox.load_policy(clibox.BOX, base_rules, devbox.FILES / "tests")
    sh("ip addr flush dev wan0 scope global 2>/dev/null; "
       "rm -f /run/f-devbox-routes; true", check=False)
    if docker_route:
      sh(f"ip route replace {docker_route}", check=False)
    cli("apply system")
  w.check("the box's own default route is back",
          default_route() == docker_route, default_route())
  devbox.host_unchanged()
  print(f"\n{w.passed} passed, {w.failed} failed")
  return 1 if w.failed else 0

def main():
  """Parse the command line and run one walk."""
  p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  p.add_argument("command", choices=["gateway", "conntrack"])
  p.add_argument("--name", default=clibox.BOX,
                 help="the box clibox.py made (default "
                      f"{clibox.BOX})")
  args = p.parse_args()
  clibox.BOX = args.name
  if not devbox.exists(clibox.BOX):
    sys.exit(f"{clibox.BOX}: no such box. `clibox.py --name "
             f"{clibox.BOX} up` makes it")
  devbox.never_host_network(clibox.BOX)
  sys.exit({"gateway": gateway,
            "conntrack": conntrack}[args.command](args) or 0)

if __name__ == "__main__":
  main()
