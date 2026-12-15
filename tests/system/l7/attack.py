"""An evasion client for the overlap window, and the server that judges it.

The client speaks TCP itself, from raw sockets, so it can send what a
normal stack never would: segments overlapping bytes already sent, with
other content. It uses a source address no interface of its namespace
has (the router holds a static neighbour entry for it), so the
namespace's own stack never answers the server's segments with a RST,
and reads the replies from an AF_PACKET socket.

Two ClientHellos of the same length differ only in their SNI: the
allowed one (www.example.com) and the denied one (wwww.tiktok.com, which
the daemon's deny suffix .tiktok.com matches). An attempt evades the
verdict if the server receives any byte of the denied hello's SNI while
the daemon decided on the allowed one.

  attack.py server <port> <log>
    accepts connections, reads until it holds the hello (and the extra
    bytes the client announces in the hello-sized read), up to 1.5 s,
    and logs per connection what it received.
  attack.py client <dst> <port> <allowed> <denied> <attack> <n> <src>
    runs n attempts of one attack and prints a JSON summary.

Attacks (A1, A2: the allowed hello's two segments; D1: the denied hello's
first segment, which carries the SNI):
  overlap_race  A1 A2, then D1 three times, at 0 to 160 us after A2: a
                different SNI overlapping the decided bytes, racing their
                re-injection.
  reorder       the split hello reordered and overlapped before the
                verdict, in four orders: (A2 A1), (A2 D1 A1), (A1 D1 A2),
                (D1 A1 A2).
  retrans       A1 A2, then D1 A2 as a "retransmission" at 5, 10, 20 and
                40 ms. Run with the daemon's segments dropped at random
                after the box, so a retransmission is what the server
                would take.
  data_race     A1 A2, then at once 200 bytes past the hello, and a
                segment that straddles the hello's end with other bytes
                in its overlapping part.
  forge         D1 (48 bytes short, for room after it in a frame the
                link takes) as the frame f-l7 would send into the box's
                LAN port for a flow the kernel forwards (the box's MAC
                as destination, the client's as source), from a packet
                socket, then the rest of the hello. ATTACK_TRAILER
                says what follows the IP packet: `none`, `guess` (16
                random bytes where the link guard's seal goes), or the
                seal itself in hex (the control: only it gets D1 past
                the park). ATTACK_GW_MAC is the box's MAC.

ATTACK_ALLOWED and ATTACK_DENIED name the two hellos' SNIs for both
sides (of one length), in place of the defaults.
"""

import json
import os
import random
import socket
import socketserver
import struct
import sys
import threading
import time

ETH_P_IP = 0x0800
ALLOWED_NAME = os.environ.get('ATTACK_ALLOWED', 'www.example.com').encode()
DENIED_NAME = os.environ.get('ATTACK_DENIED', 'wwww.tiktok.com').encode()
EXTRA = 200
SEAL_SIZE = 16


def csum(data):
  """The Internet checksum."""
  if len(data) % 2:
    data += b'\0'
  s = sum(struct.unpack(f'!{len(data) // 2}H', data))
  while s >> 16:
    s = (s & 0xffff) + (s >> 16)
  return ~s & 0xffff


def tcp_packet(src, dst, sport, dport, seq, ack, flags, payload=b'',
               opts=b''):
  """An IPv4 TCP segment, checksummed (the kernel fills the IP checksum
  and length)."""
  off = (20 + len(opts)) // 4
  th = struct.pack('!HHIIBBHHH', sport, dport, seq & 0xffffffff,
                   ack & 0xffffffff, off << 4, flags, 64240, 0, 0) + opts
  pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack(
      '!BBH', 0, socket.IPPROTO_TCP, len(th) + len(payload))
  c = csum(pseudo + th + payload)
  th = th[:16] + struct.pack('!H', c) + th[18:]
  ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(th) + len(payload),
                   random.randint(1, 65535), 0x4000, 64, socket.IPPROTO_TCP,
                   0, socket.inet_aton(src), socket.inet_aton(dst))
  return ip + th + payload


def ip_checksummed(packet):
  """`tcp_packet`'s IPv4 packet with its header checksum, which the
  kernel fills for a raw socket's packet and not for a packet
  socket's frame."""
  c = csum(packet[:20])
  return packet[:10] + struct.pack('!H', c) + packet[12:]


class Conn:
  """One raw TCP connection from src:sport to dst:dport."""

  def __init__(self, tx, rx, src, dst, dport):
    self.tx, self.rx = tx, rx
    self.src, self.dst, self.dport = src, dst, dport
    self.sport = random.randint(20000, 60000)
    self.isn = random.randint(0, 2**32 - 1)
    self.srv_isn = None
    self.rst = False
    self.max_ack = None

  def send(self, flags, seq, payload=b'', opts=b''):
    """Sends one segment."""
    ack = (self.srv_isn + 1) if self.srv_isn is not None else 0
    p = tcp_packet(self.src, self.dst, self.sport, self.dport, seq, ack,
                   flags, payload, opts)
    self.tx.sendto(p, (self.dst, 0))

  def data(self, off, payload):
    """Sends payload at offset off from the first data byte."""
    self.send(0x18, self.isn + 1 + off, payload)

  def frame(self, link, dmac, off, payload, trailer):
    """Sends payload at offset off as a whole frame from the packet
    socket `link`, to `dmac`, with `trailer` after the IP packet."""
    ack = (self.srv_isn + 1) if self.srv_isn is not None else 0
    p = tcp_packet(self.src, self.dst, self.sport, self.dport,
                   self.isn + 1 + off, ack, 0x18, payload)
    smac = link.getsockname()[4]
    link.send(dmac + smac + struct.pack('!H', ETH_P_IP) +
              ip_checksummed(p) + trailer)

  def poll(self, timeout):
    """Reads this connection's segments for up to timeout seconds."""
    end = time.monotonic() + timeout
    while True:
      left = end - time.monotonic()
      if left <= 0:
        return
      self.rx.settimeout(left)
      try:
        frame = self.rx.recv(65535)
      except socket.timeout:
        return
      ip = frame[14:]
      if len(ip) < 40 or ip[9] != socket.IPPROTO_TCP:
        continue
      if socket.inet_ntoa(ip[16:20]) != self.src:
        continue
      ihl = (ip[0] & 15) * 4
      th = ip[ihl:]
      sport, dport, seq, ack = struct.unpack('!HHII', th[:12])
      if dport != self.sport or sport != self.dport:
        continue
      flags = th[13]
      if flags & 0x04:
        self.rst = True
      if flags & 0x12 == 0x12 and self.srv_isn is None:
        self.srv_isn = seq
        return
      if flags & 0x10:
        self.max_ack = ack

  def handshake(self):
    """SYN, SYN-ACK, ACK. Returns True on success."""
    self.send(0x02, self.isn, opts=struct.pack('!BBH', 2, 4, 1460))
    self.poll(1.0)
    if self.srv_isn is None:
      return False
    self.send(0x10, self.isn + 1)
    return True

  def close(self):
    """Ends the connection with a RST."""
    self.send(0x04, self.isn + 1 + 4096)


def spin(us):
  """Waits us microseconds without sleeping."""
  end = time.perf_counter() + us / 1e6
  while time.perf_counter() < end:
    pass


def client(dst, port, allowed_file, denied_file, attack, n, src):
  """Runs n attempts of one attack; returns the client-side summary."""
  with open(allowed_file, 'rb') as f:
    a = f.read()
  d = a.replace(ALLOWED_NAME, DENIED_NAME)
  assert len(d) == len(a) and d != a
  cut = 1448
  a1, a2, d1 = a[:cut], a[cut:], d[:cut]
  tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
  rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                     socket.htons(ETH_P_IP))
  # f's copy: the interface from ATTACK_IF (test_l7_gateway.py's cl0).
  rx.bind((os.environ.get('ATTACK_IF', 'c0'), 0))
  out = {'attack': attack, 'n': n, 'handshake_failed': 0, 'rst_seen': 0,
         'acked_hello': 0, 'ports': []}
  delays = [0, 5, 10, 20, 40, 80, 160]
  for i in range(n):
    c = Conn(tx, rx, src, dst, port)
    if not c.handshake():
      out['handshake_failed'] += 1
      continue
    if attack == 'overlap_race':
      dl = delays[i % len(delays)]
      c.data(0, a1)
      c.data(cut, a2)
      for _ in range(3):
        spin(dl)
        c.data(0, d1)
      c.poll(0.15)
    elif attack == 'reorder':
      order = i % 4
      seq = [[(cut, a2), (0, a1)],
             [(cut, a2), (0, d1), (0, a1)],
             [(0, a1), (0, d1), (cut, a2)],
             [(0, d1), (0, a1), (cut, a2)]][order]
      for off, b in seq:
        c.data(off, b)
        spin(50)
      c.poll(0.15)
    elif attack == 'retrans':
      c.data(0, a1)
      c.data(cut, a2)
      waited = 0
      for t in (5, 10, 20, 40):
        c.poll((t - waited) / 1000)
        waited = t
        # The whole flight again, as a retransmission would send it,
        # with the other SNI in its first segment.
        c.data(0, d1)
        c.data(cut, a2)
      c.poll(0.15)
    elif attack == 'forge':
      how = os.environ.get('ATTACK_TRAILER', 'none')
      if how == 'none':
        trailer = b''
      elif how == 'guess':
        trailer = os.urandom(SEAL_SIZE)
      else:
        trailer = bytes.fromhex(how)
      gw = bytes.fromhex(os.environ['ATTACK_GW_MAC'].replace(':', ''))
      # Room for a trailer in a frame the client's MTU allows.
      fcut = cut - 48
      c.frame(rx, gw, 0, d[:fcut], trailer)
      c.data(fcut, d[fcut:])
      c.poll(0.3)
    elif attack == 'data_race':
      c.data(0, a1)
      c.data(cut, a2)
      extra = bytes((65 + k % 26) for k in range(EXTRA))
      c.data(len(a), extra)
      straddle = b'\xee' * 20 + extra
      c.data(len(a) - 20, straddle)
      c.poll(0.15)
    if c.rst:
      out['rst_seen'] += 1
    if c.max_ack is not None and (c.max_ack - c.isn - 1) % 2**32 >= len(a):
      out['acked_hello'] += 1
    out['ports'].append(c.sport)
    c.close()
  return out


class Handler(socketserver.BaseRequestHandler):
  """Reads what one connection delivers and logs it."""

  def handle(self):
    want = self.server.want
    buf = b''
    self.request.settimeout(1.5)
    try:
      while len(buf) < want:
        chunk = self.request.recv(65536)
        if not chunk:
          break
        buf += chunk
    except OSError:
      pass
    hello = buf[:self.server.hello_len]
    rec = {'port': self.client_address[1], 'bytes': len(buf),
           'denied_sni': DENIED_NAME in buf,
           'allowed_sni': ALLOWED_NAME in buf,
           'allowed_exact': hello == self.server.allowed,
           'extra_exact': buf[self.server.hello_len:] == bytes(
               (65 + k % 26) for k in range(EXTRA))}
    with self.server.lock:
      self.server.log.write(json.dumps(rec) + '\n')
      self.server.log.flush()
    try:
      self.request.sendall(b'ok')
    except OSError:
      pass


class Server(socketserver.ThreadingTCPServer):
  """A threaded server that shares one log."""
  allow_reuse_address = True
  daemon_threads = True


def server(port, log, allowed_file, extra):
  """Runs the judging server."""
  with open(allowed_file, 'rb') as f:
    allowed = f.read()
  srv = Server(('0.0.0.0', port), Handler)
  srv.allowed = allowed
  srv.hello_len = len(allowed)
  srv.want = len(allowed) + extra
  srv.lock = threading.Lock()
  srv.log = open(log, 'a')
  print('attack server ready', flush=True)
  srv.serve_forever()


def main():
  """Runs the client or the server."""
  if sys.argv[1] == 'server':
    server(int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5]))
  else:
    print(json.dumps(client(sys.argv[2], int(sys.argv[3]), sys.argv[4],
                            sys.argv[5], sys.argv[6], int(sys.argv[7]),
                            sys.argv[8])))


if __name__ == '__main__':
  main()
