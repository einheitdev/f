#!/usr/bin/env python3
"""Unit tests for bounded.py: the caps a browser test runs under."""
import ast
import pathlib
import subprocess
import sys
import textwrap
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import bounded  # noqa: E402


class FakeClock:
  """A clock a test moves by hand."""

  def __init__(self):
    self.now = 100.0

  def __call__(self):
    return self.now


class DeadlineTest(unittest.TestCase):
  """A loop that asks its deadline cannot run for ever."""

  def test_passes_only_after_its_seconds(self):
    clock = FakeClock()
    d = bounded.Deadline(10, "the page", clock=clock)
    self.assertFalse(d.passed())
    d.check()
    self.assertEqual(d.left(), 10)
    clock.now += 9.5
    self.assertFalse(d.passed())
    self.assertAlmostEqual(d.left(), 0.5)
    clock.now += 0.5
    self.assertTrue(d.passed())
    self.assertEqual(d.left(), 0)
    with self.assertRaisesRegex(bounded.BoundExceeded,
                                "10 s waiting for the page"):
      d.check()

  def test_a_loop_whose_condition_never_holds_ends(self):
    clock = FakeClock()
    d = bounded.Deadline(3, "something that never happens", clock=clock)
    turns = 0
    with self.assertRaises(bounded.BoundExceeded):
      while True:
        d.check()
        turns += 1
        clock.now += 1
    self.assertEqual(turns, 3)


class KeepTest(unittest.TestCase):
  """What a page reports is kept up to a size, and not past it."""

  def test_keeps_up_to_the_limit_and_raises_past_it(self):
    items = []
    for i in range(5):
      bounded.keep(items, i, limit=5)
    self.assertEqual(items, [0, 1, 2, 3, 4])
    with self.assertRaisesRegex(bounded.BoundExceeded,
                                "more than 5 errors; the last kept was: 4"):
      bounded.keep(items, 5, limit=5, what="errors")
    # Nothing was added by the refused call.
    self.assertEqual(len(items), 5)

  def test_a_flood_is_stopped_at_the_limit(self):
    items = []
    with self.assertRaises(bounded.BoundExceeded):
      for i in range(10 ** 9):
        bounded.keep(items, "x" * 10, limit=100)
    self.assertEqual(len(items), 100)

  def test_long_text_is_cut_and_says_so(self):
    self.assertEqual(bounded.bounded_text("short"), "short")
    cut = bounded.bounded_text("a" * 5000, limit=10)
    self.assertEqual(cut, "aaaaaaaaaa... (4990 more characters)")


class CapTest(unittest.TestCase):
  """A runaway under the cap dies at the cap, quickly, and leaves no
  core file. Each runs in a child process with a small cap of its own.
  """

  def run_child(self, body):
    code = textwrap.dedent("""
        import sys
        sys.path.insert(0, {here!r})
        import bounded
        bounded.limit_address_space(600 * 1024 ** 2)
        """).format(here=str(pathlib.Path(__file__).resolve().parent))
    return subprocess.run(
        [sys.executable, "-c", code + textwrap.dedent(body)],
        capture_output=True, text=True, timeout=120, check=False)

  def test_a_buffer_that_grows_without_end_stops_at_the_cap(self):
    done = self.run_child("""
        kept = []
        try:
          while True:
            kept.append(bytearray(8 * 1024 ** 2))
        except MemoryError:
          print("stopped at", len(kept) * 8, "MiB")
        """)
    self.assertEqual(done.returncode, 0, done.stderr)
    self.assertIn("stopped at", done.stdout)
    self.assertLess(int(done.stdout.split()[2]), 600)

  def test_a_function_that_calls_itself_for_ever_cannot_take_the_machine(
      self):
    # The mistake that did: a helper rewritten into a call of itself.
    # However this Python ends it (RecursionError, MemoryError or a
    # crash at the cap), it ends, and within the cap.
    done = self.run_child("""
        def discard(b, c, shot=None):
          discard(b, c)
        try:
          discard(1, 2)
        except (RecursionError, MemoryError) as e:
          print("stopped:", type(e).__name__)
        """)
    self.assertTrue(done.returncode != 0 or "stopped:" in done.stdout,
                    (done.returncode, done.stdout, done.stderr[-300:]))

  def test_a_child_may_lift_the_cap_only_to_the_hard_limit(self):
    done = self.run_child("""
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        assert soft == 600 * 1024 ** 2, soft
        bounded.lift_address_space()
        assert resource.getrlimit(resource.RLIMIT_AS) == (hard, hard)
        assert resource.getrlimit(resource.RLIMIT_CORE)[0] == 0
        print("ok")
        """)
    self.assertEqual(done.stdout.strip(), "ok", done.stderr)


class ScopeTest(unittest.TestCase):
  """The command a run re-executes itself with."""

  def test_the_scope_carries_the_memory_cap_no_swap_and_a_timeout(self):
    command = bounded.scope_command(["python3", "x.py"], 2 * 1024 ** 3, 90)
    if command is None:
      self.skipTest("no systemd user scope on this machine")
    self.assertIn(f"MemoryMax={2 * 1024 ** 3}", command)
    self.assertIn("MemorySwapMax=0", command)
    self.assertEqual(command[-3:], ["90", "python3", "x.py"])
    self.assertIn("--kill-after=20", command)


class NoSelfCallTest(unittest.TestCase):
  """No function of the browser test calls itself: none has a reason
  to, and the one that did (by a careless rewrite) took the machine.
  """

  def test_no_function_of_the_browser_test_calls_itself(self):
    here = pathlib.Path(__file__).resolve().parent
    found = []
    for path in sorted(here.glob("*.py")):
      tree = ast.parse(path.read_text())
      for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
          continue
        for inner in ast.walk(node):
          if (isinstance(inner, ast.Call) and
              isinstance(inner.func, ast.Name) and
              inner.func.id == node.name):
            found.append(f"{path.name}:{inner.lineno}: {node.name}")
    self.assertEqual(found, [])

  def test_the_browser_test_caps_itself_before_anything_else(self):
    here = pathlib.Path(__file__).resolve().parent
    text = (here / "console_e2e.py").read_text()
    main = text[text.index("def main():"):]
    self.assertIn("bounded.run_capped(", main)
    self.assertLess(main.index("bounded.run_capped("),
                    main.index("Browser("))
    self.assertNotIn("max_size=None", text)


if __name__ == "__main__":
  unittest.main()
