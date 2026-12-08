"""f-events: the rate per stream, the lines, the cursors, the leases."""

from f_agent import fdctl
from f_agent import logbridge

class Clock:
  def __init__(self, t=0.0):
    self.t = t

  def __call__(self):
    return self.t

class Sink:
  def __init__(self):
    self.lines = []

  def write(self, ident, line, severity=logbridge.INFO):
    self.lines.append((ident, line, severity))

class Fd:
  def __init__(self):
    self.events = []
    self.next = 10
    self.asked = []

  def call(self, op, body=None, timeout=15.0):
    self.asked.append((op, body))
    if op == "flows":
      return {"enabled": False}
    out = [e for e in self.events if e["seq"] > body["since"]]
    return {"enabled": True, "events": out, "next": self.next}

def test_the_bucket_lets_the_rate_through_and_counts_the_rest():
  clock = Clock()
  b = logbridge.Bucket(10, clock=clock)
  # A burst of twice the rate at once, then nothing.
  assert sum(b.take() for _ in range(100)) == 20
  assert b.drain_suppressed() == 80
  assert b.drain_suppressed() == 0
  # A second later, ten more.
  clock.t = 1.0
  assert sum(b.take() for _ in range(100)) == 10

def test_a_drop_line_says_what_and_which_rule():
  line = logbridge.drop_line(
    {"zone": "lan", "interface": "lan0", "proto": "tcp", "src": "10.0.0.2",
     "src_port": 4000, "dst": "10.0.0.1", "dst_port": 23,
     "tcp_flags": "syn", "line": 53, "rule": "default drop"})
  assert line == ('drop zone=lan if=lan0 proto=tcp 10.0.0.2:4000 -> '
                  '10.0.0.1:23 flags=syn line=53 rule="default drop"')

def test_drops_after_the_cursor_and_nothing_from_before_the_start():
  fd = Fd()
  fd.events = [{"seq": 5, "zone": "old"}]
  sink = Sink()
  b = logbridge.Bridge(fd, sink, ["drops"], 100, mono=Clock())
  b.once()
  # The first ask only learns the cursor.
  assert sink.lines == []
  fd.events.append({"seq": 11, "zone": "new"})
  fd.next = 11
  b.once()
  assert [ident for ident, _l, _s in sink.lines] == ["f-drops"]
  assert "zone=new" in sink.lines[0][1]
  # It asked after the cursor the first answer gave.
  assert fd.asked[-1] == ("drops", {"since": 10, "max": 4096})

def test_a_flood_is_held_to_the_rate_and_said_once():
  mono = Clock()
  fd = Fd()
  sink = Sink()
  b = logbridge.Bridge(fd, sink, ["drops"], 5, mono=mono)
  b.once()
  fd.events = [{"seq": 10 + i, "zone": "lan"} for i in range(1, 1001)]
  fd.next = 1010
  b.once()
  written = [s for s in sink.lines if s[2] == logbridge.INFO]
  assert len(written) == 10
  mono.t = 11
  b.once()
  said = [s for s in sink.lines if s[2] == logbridge.NOTICE]
  assert len(said) == 1 and said[0][1].startswith("990 drops lines left")

def test_an_unreachable_fd_writes_nothing():
  class Down:
    def call(self, *_a, **_k):
      raise fdctl.FdUnreachable("no")
  sink = Sink()
  logbridge.Bridge(Down(), sink, ["drops", "flows"], 10,
                   mono=Clock()).once()
  assert sink.lines == []

def test_lease_changes_become_lines(tmp_path):
  path = tmp_path / "leases"
  path.write_text("2000 aa:00:00:00:00:01 10.0.0.11 a *\n")
  sink = Sink()
  b = logbridge.Bridge(Fd(), sink, ["leases"], 100, lease_path=str(path),
                       clock=lambda: 1000, mono=Clock())
  b.once()
  assert sink.lines == []
  path.write_text("3000 aa:00:00:00:00:01 10.0.0.11 a *\n"
                  "2000 aa:00:00:00:00:02 10.0.0.12 b *\n")
  b.once()
  lines = sorted(line for _i, line, _s in sink.lines)
  assert lines == ["lease new mac=aa:00:00:00:00:02 address=10.0.0.12 "
                   "expiry=2000",
                   "lease renewed mac=aa:00:00:00:00:01 address=10.0.0.11 "
                   "expiry=3000"]
  assert {i for i, _l, _s in sink.lines} == {"f-leases"}

def test_settings_and_streams_it_does_not_know():
  s = logbridge.read_settings("# x\nstreams=drops,leases,kernel\nrate=50\n")
  assert s == {"streams": ["drops", "leases", "kernel"], "rate": 50}
  b = logbridge.Bridge(Fd(), Sink(), s["streams"], s["rate"], mono=Clock())
  assert b.streams == ["drops", "leases"]
