"""Checks that what reached the server is what the client sent.

  pktcmp.py capture <interface> <out.pcap>
    writes every TCP frame to or from port 443, 80 or 8443 seen on the
    interface (AF_PACKET), until SIGTERM.
  pktcmp.py <client-side.pcap> <server-side.pcap> <server-port>

Both captures are of TCP to and from <server-port>, the first on the
client's own interface, the second on the server's. Flows are matched by
the client's initial sequence number, which no NAT changes. For every
data segment the server received from the client, the client's segment
with the same sequence number and length is looked up, and every field
compared: the acknowledgment, flags, window, urgent pointer, options and
payload, the TTL or hop limit (one less), the TOS or traffic class, DF,
the flow label and the IPv4 ID; and the checksums the server got are
verified. The addresses and ports the server saw are reported as the
translation the flow got. Prints a JSON summary.
"""

import json
import signal
import socket
import struct
import sys
import time


# The ports captured. f's copy adds 8443, test_l7_gateway.py's byte sink.
PORTS = {443, 80, 8443}


def capture(iface, out):
  """Writes the interface's TCP frames to or from 443 or 80 to a pcap
  file, in both directions, until SIGTERM."""
  stop = []
  signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
  s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
  s.bind((iface, 0))
  s.settimeout(0.2)
  with open(out, 'wb') as f:
    f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    print('capture ready', flush=True)
    while not stop:
      try:
        fr = s.recv(65535)
      except (socket.timeout, InterruptedError):
        continue
      try:
        p = parse(fr) if len(fr) >= 54 else None
      except (struct.error, IndexError):
        p = None
      if not p or not ({p['sport'], p['dport']} & PORTS):
        continue
      t = time.time()
      f.write(struct.pack('<IIII', int(t), int((t % 1) * 1e6), len(fr),
                          len(fr)) + fr)
    f.flush()


def packets(path):
  """Yields the Ethernet frames of a pcap file."""
  with open(path, 'rb') as f:
    hdr = f.read(24)
    magic = struct.unpack('<I', hdr[:4])[0]
    endian = '<' if magic in (0xa1b2c3d4, 0xa1b23c4d) else '>'
    while True:
      rec = f.read(16)
      if len(rec) < 16:
        return
      _, _, incl, _ = struct.unpack(endian + 'IIII', rec)
      yield f.read(incl)


def csum(data):
  """The Internet checksum of data."""
  if len(data) % 2:
    data += b'\0'
  s = sum(struct.unpack(f'!{len(data) // 2}H', data))
  while s >> 16:
    s = (s & 0xffff) + (s >> 16)
  return ~s & 0xffff


def parse(frame):
  """Parses an Ethernet IPv4 or IPv6 TCP frame; None if it is not one."""
  et = struct.unpack('!H', frame[12:14])[0]
  ip = frame[14:]
  if et == 0x0800:
    ihl = (ip[0] & 15) * 4
    if ip[9] != 6:
      return None
    tot = struct.unpack('!H', ip[2:4])[0]
    ip = ip[:tot]
    th = ip[ihl:]
    src, dst = ip[12:16], ip[16:20]
    pseudo = src + dst + struct.pack('!BBH', 0, 6, len(th))
    meta = {'family': 4, 'ttl': ip[8], 'tos': ip[1],
            'df': bool(struct.unpack('!H', ip[6:8])[0] & 0x4000),
            'id': struct.unpack('!H', ip[4:6])[0],
            'ip_csum_ok': csum(ip[:ihl]) == 0}
  elif et == 0x86dd:
    if ip[6] != 6:
      return None
    plen = struct.unpack('!H', ip[4:6])[0]
    ip = ip[:40 + plen]
    th = ip[40:]
    src, dst = ip[8:24], ip[24:40]
    pseudo = src + dst + struct.pack('!IxxxB', len(th), 6)
    w = struct.unpack('!I', ip[:4])[0]
    meta = {'family': 6, 'ttl': ip[7], 'tos': (w >> 20) & 0xff,
            'flowlabel': w & 0xfffff, 'ip_csum_ok': True}
  else:
    return None
  sport, dport, seq, ack, off, flags, win, _, urg = struct.unpack(
      '!HHIIBBHHH', th[:20])
  thl = (off >> 4) * 4
  meta.update({'src': src.hex(), 'dst': dst.hex(), 'sport': sport,
               'dport': dport, 'seq': seq, 'ack': ack, 'flags': flags,
               'win': win, 'urg': urg, 'opts': th[20:thl].hex(),
               'payload': th[thl:], 'tcp_csum_ok': csum(pseudo + th) == 0})
  return meta


def flows(path, port):
  """Client-to-server segments of each flow, keyed by the client's ISN."""
  out, isn_of = {}, {}
  for fr in packets(path):
    p = parse(fr)
    if not p or p['dport'] != port:
      continue
    key = (p['src'], p['sport'], p['dst'])
    if p['flags'] & 0x12 == 0x02:
      isn_of[key] = p['seq']
      out.setdefault(p['seq'], [])
    if key in isn_of:
      out[isn_of[key]].append(p)
  return out


FIELDS = ('ack', 'flags', 'win', 'urg', 'opts', 'payload', 'tos', 'df',
          'flowlabel', 'id')


def main():
  """Captures, or compares two captures."""
  if sys.argv[1] == 'capture':
    capture(sys.argv[2], sys.argv[3])
    return
  cli = flows(sys.argv[1], int(sys.argv[3]))
  srv = flows(sys.argv[2], int(sys.argv[3]))
  res = {'flows_client': len(cli), 'flows_server': len(srv),
         'flows_matched': 0, 'data_segments_server': 0, 'matched': 0,
         'exact': 0, 'unmatched': 0, 'duplicates_server': 0,
         'mismatch': {}, 'ttl_not_minus_1': 0, 'bad_checksum': 0,
         'translations': {}}
  for isn, segs in srv.items():
    if isn not in cli:
      continue
    res['flows_matched'] += 1
    by = {}
    for p in cli[isn]:
      if p['payload']:
        by.setdefault((p['seq'], len(p['payload'])), p)
    seen = set()
    c0 = cli[isn][0]
    s0 = segs[0]
    tr = (f"{c0['src']}:{c0['sport']}->{c0['dst']}  as  "
          f"{s0['src']}:{s0['sport']}->{s0['dst']}")
    kind = 'same' if (c0['src'], c0['sport'], c0['dst']) == (
        s0['src'], s0['sport'], s0['dst']) else 'translated'
    res['translations'][kind] = res['translations'].get(kind, 0) + 1
    if 'example' not in res:
      res['example'] = tr
    for p in segs:
      if not p['payload']:
        continue
      res['data_segments_server'] += 1
      k = (p['seq'], len(p['payload']))
      if k in seen:
        res['duplicates_server'] += 1
        continue
      seen.add(k)
      if not (p['tcp_csum_ok'] and p['ip_csum_ok']):
        res['bad_checksum'] += 1
      c = by.get(k)
      if c is None:
        res['unmatched'] += 1
        continue
      res['matched'] += 1
      bad = [f for f in FIELDS if c.get(f) != p.get(f)]
      if c['ttl'] - 1 != p['ttl']:
        bad.append('ttl')
      for f in bad:
        res['mismatch'][f] = res['mismatch'].get(f, 0) + 1
      if not bad:
        res['exact'] += 1
  print(json.dumps(res))


if __name__ == '__main__':
  main()
