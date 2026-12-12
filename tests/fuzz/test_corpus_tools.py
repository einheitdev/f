#!/usr/bin/env python3
"""The corpus tools' own logic: framing, record splitting, programs."""

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))

import capture_hellos  # noqa: E402
import differential  # noqa: E402
import make_corpus  # noqa: E402

def _hello(body_len):
  msg = b"\x01" + body_len.to_bytes(3, "big") + bytes(body_len)
  return b"\x16\x03\x01" + len(msg).to_bytes(2, "big") + msg

class FramingTest(unittest.TestCase):
  """How the capture knows a first flight is whole."""

  def test_hello_length(self):
    h = _hello(100)
    self.assertIsNone(capture_hellos.hello_length(h[:50]))
    self.assertEqual(capture_hellos.hello_length(h + b"x"), len(h))
    self.assertEqual(capture_hellos.hello_length(b"GET /"), 0)
    self.assertIsNone(capture_hellos.hello_length(b""))

  def test_hello_over_records(self):
    two = make_corpus.split_records(_hello(100), [30])
    self.assertEqual(capture_hellos.hello_length(two), len(two))
    self.assertIsNone(capture_hellos.hello_length(two[:-1]))

  def test_head_length(self):
    self.assertIsNone(capture_hellos.head_length(b"GET / HTTP/1.1\r\n"))
    self.assertEqual(capture_hellos.head_length(b"GET /\r\n\r\nbody"), 9)

class SplitTest(unittest.TestCase):
  """Splitting keeps the handshake message."""

  def test_round_trip(self):
    h = _hello(1000)
    for sizes in ([1], [7], [500], [1, 3, 4000]):
      s = make_corpus.split_records(h, sizes)
      self.assertEqual(make_corpus.records_of(s), make_corpus.records_of(h))

  def test_parts(self):
    self.assertEqual(make_corpus.parts(10, 3), [4])

class ProgramTest(unittest.TestCase):
  """Programs are the reassembly target's encoding."""

  def test_place_near_and_far(self):
    p = make_corpus.program(0x01020304, [("place", 5, b"ab", 0, False)])
    self.assertEqual(p[:4], b"\x01\x02\x03\x04")
    self.assertEqual(p[4], 0)
    self.assertEqual(int.from_bytes(p[5:7], "big"), 5 + 1024)
    self.assertEqual(p[-2:], b"ab")
    far = make_corpus.program(0xFFFFFFFF, [("place", 2, b"a", 9, True)])
    self.assertEqual(far[4], 0xC0)
    self.assertEqual(int.from_bytes(far[5:9], "big"), 1)

  def test_freeze_and_resend(self):
    p = make_corpus.program(0, [("freeze", 300), ("resend", 1, b"x", 2)])
    self.assertEqual(p[4:7], b"\x02\x01\x2c")
    self.assertEqual(p[7], 3)

class DifferentialTest(unittest.TestCase):
  """The view both parsers are compared in."""

  def test_cpp_view(self):
    rec = {"status": "ok", "reason": None, "consumed": 9, "kind": "tls",
           "sni": None, "alpn": [[104, 50]], "ech": True, "host": None,
           "versions": [772]}
    self.assertEqual(differential.cpp_view(rec),
                     {"status": "ok", "reason": None, "consumed": 9,
                      "sni": None, "alpn": [b"h2"], "ech": True,
                      "host": None, "versions": [772]})

  def test_skips_without_the_python_parser(self):
    with tempfile.TemporaryDirectory() as tmp:
      sys.argv = ["differential.py", "--dump", "/bin/false", "--repo", tmp]
      self.assertEqual(differential.main(), differential.SKIP)

  def test_ruleset_seeds(self):
    compiled = (pathlib.Path(__file__).parent.parent / "data" / "l7"
                / "l7.json").read_text()
    seeds = make_corpus.ruleset_seeds(compiled)
    self.assertEqual(json.loads(seeds["compiled"])["schema"],
                     "f-l7-ruleset/1")
    for zone in json.loads(seeds["bypass"])["zones"].values():
      self.assertEqual(zone["fail"], "bypass")

if __name__ == "__main__":
  unittest.main()
