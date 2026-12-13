#!/usr/bin/env python3
"""Synthesises the parts of f-l7's seed corpus no client sends.

From the captured hellos in `tests/fuzz/corpus/tls` (capture_hellos.py)
it writes: the same hellos split across 2, 3 and many handshake records;
request heads of the shapes servers disagree on; programs for the
reassembly target (a hello in copies, out of order, duplicated,
overlapping with other bytes, frozen, around the sequence wrap); seeds
for the packet builders; and rulesets. Deterministic: run it again and
the files are the same.

  python3 tests/fuzz/make_corpus.py tests/fuzz/corpus
"""

import argparse
import json
import pathlib
import random
import struct

RECORD_MAX = 16384

def records_of(stream):
  """The handshake message a captured hello's records carry."""
  msg = b""
  off = 0
  while off + 5 <= len(stream):
    n = int.from_bytes(stream[off + 3:off + 5], "big")
    msg += stream[off + 5:off + 5 + n]
    off += 5 + n
  return msg

def split_records(stream, sizes, version=b"\x03\x01"):
  """A hello's handshake message again, in records of `sizes` bytes,
  the last size repeated."""
  msg = records_of(stream)
  out = b""
  off = 0
  i = 0
  while off < len(msg):
    n = min(sizes[min(i, len(sizes) - 1)], len(msg) - off)
    out += b"\x16" + version + n.to_bytes(2, "big") + msg[off:off + n]
    off += n
    i += 1
  return out

def parts(n_bytes, n_parts):
  """Sizes that cut `n_bytes` into `n_parts` records."""
  size = -(-n_bytes // n_parts)
  return [size]

HTTP_HEADS = {
  "get-host": b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n",
  "get-host-port": b"GET /a?b HTTP/1.1\r\nHost: Example.COM.:8080\r\n"
                   b"Accept: */*\r\n\r\n",
  "two-hosts": b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n"
               b"\r\n",
  "absolute": b"GET http://target.example/x HTTP/1.1\r\nHost: o.example\r\n"
              b"\r\n",
  "absolute-same": b"GET http://A.Example:8080/x HTTP/1.1\r\n"
                   b"Host: a.example.\r\n\r\n",
  "absolute-nohost": b"GET http://blocked.example/ HTTP/1.0\r\n\r\n",
  "absolute-userinfo": b"GET http://ok.example@blocked.example/ HTTP/1.1"
                       b"\r\nHost: ok.example\r\n\r\n",
  "absolute-empty": b"GET http:///x HTTP/1.1\r\nHost: a.example\r\n\r\n",
  "absolute-literal": b"GET https://[2001:db8::1]:443/ HTTP/1.1\r\n"
                      b"Host: [2001:DB8::1]\r\n\r\n",
  "absolute-query": b"GET http://a.example?x=http://b.example/ HTTP/1.1\r\n"
                    b"Host: a.example\r\n\r\n",
  "connect": b"CONNECT tunnel.example:443 HTTP/1.1\r\n\r\n",
  "options-star": b"OPTIONS * HTTP/1.1\r\nHost: h.example\r\n\r\n",
  "http10-nohost": b"GET / HTTP/1.0\r\n\r\n",
  "bare-lf": b"GET / HTTP/1.1\nHost: a.example\n\n",
  "obs-fold": b"GET / HTTP/1.1\r\nX: a\r\n b\r\nHost: a.example\r\n\r\n",
  "space-colon": b"GET / HTTP/1.1\r\nHost : a.example\r\n\r\n",
  "ipv6-host": b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n",
  "userinfo": b"GET / HTTP/1.1\r\nHost: u@a.example\r\n\r\n",
  "obs-text": b"GET / HTTP/1.1\r\nX: caf\xc3\xa9\r\nHost: a.example\r\n\r\n",
  "post-body": b"POST /p HTTP/1.1\r\nHost: a.example\r\nContent-Length: 4"
               b"\r\n\r\nbody",
}

def program(base, copies):
  """A reassembly target program: the base, then ops.

  `copies` holds ("place", offset, data, gso, far), ("freeze", upto)
  and ("resend", offset, data, gso), in the target's encoding
  (tests/fuzz/fuzz_l7_reassembly.cc).
  """
  out = struct.pack(">I", base & 0xFFFFFFFF)
  for c in copies:
    if c[0] == "place":
      _, offset, data, gso, far = c
      op = 0 | (0x40 if gso else 0) | (0x80 if far else 0)
      out += bytes([op])
      if far:
        out += struct.pack(">I", (base + offset) & 0xFFFFFFFF)
      else:
        out += struct.pack(">H", offset + 1024)
      out += struct.pack(">H", len(data))
      if gso:
        out += struct.pack(">H", gso)
      out += struct.pack(">H", 0x1234)
      out += data
    elif c[0] == "freeze":
      out += bytes([2]) + struct.pack(">H", c[1])
    elif c[0] == "resend":
      _, offset, data, gso = c
      out += bytes([3]) + struct.pack(">H", offset + 512)
      out += struct.pack(">H", len(data)) + data + struct.pack(">H", gso)
  return out

def segments(data, mss):
  """(offset, bytes) of `data` cut at `mss`."""
  return [(i, data[i:i + mss]) for i in range(0, len(data), mss)]

def reassembly_programs(hellos):
  """Named programs over the captured hellos."""
  rng = random.Random(7)
  out = {}
  for name, hello in hellos.items():
    segs = segments(hello, 1448)
    out[f"{name}-in-order"] = program(
      0x1000, [("place", o, d, 0, False) for o, d in segs])
    shuffled = list(segs)
    rng.shuffle(shuffled)
    out[f"{name}-reordered-dup"] = program(
      0x20000, [("place", o, d, 0, False) for o, d in shuffled + segs[:1]])
    out[f"{name}-wrap"] = program(
      0xFFFFFF00, [("place", o, d, 0, True) for o, d in segs])
    out[f"{name}-gso"] = program(
      7, [("place", 0, hello, 1200, False)])
    other = bytes(b ^ 0x20 for b in hello[:600])
    out[f"{name}-freeze-overlap"] = program(
      99, [("place", 0, hello[:600], 0, False), ("freeze", 600),
           ("place", 0, other, 0, False),
           ("place", 600, hello[600:], 0, False),
           ("resend", 0, other, 0)])
  return out

def packet_seeds():
  """Seeds for the packet-builder target: a header length, base, seq,
  GSO size, decided length, then the header and the payload."""
  v4 = bytes([0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, 6, 0, 0, 10, 0, 1, 2,
              10, 0, 2, 1])
  v6 = bytes([0x60, 0x02, 0x8a, 0xbc, 0, 0, 6, 64]) + bytes(16) + bytes(16)
  tcp = bytes([0x9c, 0x40, 1, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x18, 1,
               0xf6, 0, 0, 0, 0]) + bytes([1, 1, 8, 10]) + bytes(8)
  out = {}
  for fam, ip in (("v4", v4), ("v6", v6)):
    hdr = ip + tcp
    for name, seq, gso, decided in (("plain", 0, 0, 0),
                                    ("gso", 0, 500, 100),
                                    ("before-base", 0xFFFFFFF0, 0, 50)):
      out[f"{fam}-{name}"] = (bytes([len(hdr)]) + struct.pack("<I", 0)
                              + struct.pack("<I", seq)
                              + struct.pack("<H", gso) + bytes([decided])
                              + hdr + bytes(range(256)) * 6)
  return out

def ruleset_seeds(compiled):
  """Seeds for the ruleset target from a compiled `l7.json`: the file,
  the same zone failing open, and a table file."""
  doc = json.loads(compiled)
  out = {"compiled": json.dumps(doc, indent=1)}
  for zone in doc["zones"].values():
    zone["fail"] = "bypass"
    zone["bypass"] = len(zone["rules"]) - 1
  out["bypass"] = json.dumps(doc, indent=1)
  out["tables"] = ("# a table file\n*.tiktok.com 1\nwww.example.com=2\n"
                   "10.0.0.0/8\n2001:db8::/32 7\n443\n")
  return out

def write(directory, name, data):
  """Writes one corpus file, creating its directory."""
  directory.mkdir(parents=True, exist_ok=True)
  (directory / name).write_bytes(data)

def main():
  """Writes every synthesised seed under the corpus directory."""
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("corpus", type=pathlib.Path)
  args = parser.parse_args()
  tls = args.corpus / "tls"
  captured = {p.stem: p.read_bytes() for p in sorted(tls.glob("*.bin"))
              if not p.stem.startswith("split-")}
  chosen = {k: v for k, v in captured.items()
            if k in ("curl-openssl-1", "chrome-1", "firefox-1", "go-ech-1",
                     "openssl-pq-1", "gnutls-cli-1", "java-1")}
  for name, hello in chosen.items():
    msg = records_of(hello)
    for n in (2, 3):
      write(tls, f"split-{n}-{name}.bin",
            split_records(hello, parts(len(msg), n)))
    write(tls, f"split-100-{name}.bin", split_records(hello, [100]))
    write(tls, f"split-first1-{name}.bin", split_records(hello, [1, 3, 4000]))
  http = args.corpus / "http"
  for name, head in HTTP_HEADS.items():
    write(http, f"synth-{name}.bin", head)
  for name, prog in reassembly_programs(chosen).items():
    write(args.corpus / "reassembly", f"{name}.bin", prog)
  for name, seed in packet_seeds().items():
    write(args.corpus / "packets", f"{name}.bin", seed)
  compiled = args.corpus.parent.parent / "data" / "l7" / "l7.json"
  for name, text in ruleset_seeds(compiled.read_text()).items():
    write(args.corpus / "ruleset", f"{name}.json", text.encode())

if __name__ == "__main__":
  main()
