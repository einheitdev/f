#!/usr/bin/env python3
"""A DNS server and client for the gateway bench, over UDP alone.

  dns_peer.py serve <answers.json> <addr>...   answer on port 53 of each
      address; prints "ready" once every socket is bound. The JSON maps
      a name to its records, each [type, address, ttl], type A or AAAA.
      A name it does not hold is answered NXDOMAIN.
  dns_peer.py ask <server> <name> <type> [--source <addr>]
      one query from `source`; prints {"rcode": n, "answers": [...]}.

No library beyond the standard one, so it runs in any namespace the
bench makes (tests/system/test_l7_gateway.py, scenario `dnsobs`).
"""

import argparse
import ipaddress
import json
import random
import select
import socket
import struct
import sys

TYPES = {"A": 1, "AAAA": 28}


def encode_name(name):
  """A name in wire form, uncompressed."""
  out = b""
  for label in name.rstrip(".").split("."):
    out += bytes([len(label)]) + label.encode("ascii")
  return out + b"\x00"


def query(name, qtype, qid):
  """A standard query for `name`, recursion desired."""
  return (struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) +
          encode_name(name) + struct.pack(">HH", TYPES[qtype], 1))


def parse_question(msg):
  """(id, name, type, the question's bytes) of a query, or None."""
  if len(msg) < 12:
    return None
  qid, _flags, qd = struct.unpack(">HHH", msg[:6])
  if qd != 1:
    return None
  i, labels = 12, []
  while i < len(msg) and msg[i]:
    n = msg[i]
    labels.append(msg[i + 1:i + 1 + n].decode("ascii", "replace"))
    i += 1 + n
  end = i + 1 + 4
  if end > len(msg):
    return None
  qtype = struct.unpack(">H", msg[i + 1:i + 3])[0]
  return qid, ".".join(labels).lower(), qtype, msg[12:end]


def answer(msg, table):
  """The response to the query `msg` from `table`, or None."""
  q = parse_question(msg)
  if q is None:
    return None
  qid, name, qtype, question = q
  records = [r for r in table.get(name, ()) if TYPES[r[0]] == qtype]
  rcode = 0 if name in table else 3
  body = b""
  for rtype, addr, ttl in records:
    data = ipaddress.ip_address(addr).packed
    # The owner is a pointer to the question's name (offset 12).
    body += struct.pack(">HHHIH", 0xC00C, TYPES[rtype], 1, ttl,
                        len(data)) + data
  head = struct.pack(">HHHHHH", qid, 0x8180 | rcode, 1, len(records), 0, 0)
  return head + question + body


def serve(args):
  """Answer on port 53 of every address until killed."""
  with open(args.answers, encoding="utf-8") as f:
    table = {k.lower(): v for k, v in json.load(f).items()}
  socks = []
  for addr in args.addrs:
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 53))
    socks.append(s)
  print("ready", flush=True)
  while True:
    ready, _, _ = select.select(socks, [], [])
    for s in ready:
      msg, peer = s.recvfrom(4096)
      out = answer(msg, table)
      if out is not None:
        s.sendto(out, peer)


def ask(args):
  """One query, its answer's addresses printed as JSON."""
  fam = socket.AF_INET6 if ":" in args.server else socket.AF_INET
  s = socket.socket(fam, socket.SOCK_DGRAM)
  if args.source:
    s.bind((args.source, 0))
  s.settimeout(2.0)
  qid = random.randrange(65536)
  s.sendto(query(args.name, args.type, qid), (args.server, 53))
  try:
    msg, _ = s.recvfrom(4096)
  except socket.timeout:
    print(json.dumps({"error": "timeout"}))
    return 1
  rcode = struct.unpack(">H", msg[2:4])[0] & 0x0F
  an = struct.unpack(">H", msg[6:8])[0]
  i = 12
  while msg[i]:
    i += 1 + msg[i]
  i += 1 + 4
  answers = []
  for _ in range(an):
    i += 2
    rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", msg[i:i + 10])
    i += 10
    answers.append([rtype, str(ipaddress.ip_address(msg[i:i + rdlen])),
                    ttl])
    i += rdlen
  print(json.dumps({"rcode": rcode, "answers": answers}))
  return 0


def main():
  """Parses the command line and runs the server or one query."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  sub = ap.add_subparsers(dest="cmd", required=True)
  sv = sub.add_parser("serve")
  sv.add_argument("answers")
  sv.add_argument("addrs", nargs="+")
  ak = sub.add_parser("ask")
  ak.add_argument("server")
  ak.add_argument("name")
  ak.add_argument("type", choices=sorted(TYPES))
  ak.add_argument("--source", default=None)
  args = ap.parse_args()
  if args.cmd == "serve":
    return serve(args)
  return ask(args)


if __name__ == "__main__":
  sys.exit(main())
