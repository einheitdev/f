#!/usr/bin/env python3
"""Mutation testing pointed at the configure edit lock, the external
editor and validate-on-save.

A test that cannot fail is worse than no test: it occupies the line in
the report where the evidence should be. So for each defect this
feature could plausibly have — starting with the ones
`cli/docs/EDIT_LOCK.md` argues against by name, and including the two
this work actually found — the sweep plants it, rebuilds, runs the
test that exists to catch it, and requires that test to go RED.

The verdicts are three-valued, and the third one matters:

  discriminating  red with the defect planted, green without it.
  vacuous         green with the defect planted. Either the test is
                  measuring nothing, or the plant did not do what it
                  says — a substitution can compile and have no
                  effect. Reported, not deleted, and investigated
                  before it is believed.
  unrunnable      the question could not be put — the plant did not
                  apply, the build failed, or the test is red with no
                  plant at all. That is a defect in the SWEEP. Folding
                  it into pass or fail is how a sweep comes to report
                  on tests it never ran.

The surface spans two repos, so the sweep does too: `f` builds `cli`
as a subdirectory, so a plant in the framework is compiled into `f`'s
binaries, but the framework's own gtests live in `cli/build`. Each
plant therefore names the tree its catcher runs in.

Everything runs on the workstation: no fd, no daemon, no target to
claim. The editors and the `fwl` are scripts the suites write
themselves.

One defect class is deliberately absent, and saying so is better than
leaving the gap looking like coverage: nothing here can plant "the
lock file was not fsynced". The bytes stay in the page cache and every
test on this machine still finds them; only a real power cut separates
"written" from "durable". What IS covered is the whole of the visible
half — who holds the lock, whether they are alive, and whose work
survives a takeover.

  vacuity_editor.py run
  vacuity_editor.py run --only force_discards
  vacuity_editor.py restore
"""
import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import editor_box  # noqa: E402  pylint: disable=wrong-import-position
import role  # noqa: E402  pylint: disable=wrong-import-position

F = os.path.abspath(os.path.join(HERE, "..", ".."))
WS = os.path.abspath(os.path.join(F, ".."))
CLI = os.path.join(WS, "cli")
TREES = {"f": os.path.join(F, "build"), "cli": os.path.join(CLI, "build")}
# Whole-file copies of everything a plant touches, taken before the
# edit. The sweep restores BYTES, not patterns: undoing a plant by
# substituting the replacement text back out edits every line that
# happens to match, including ones no plant wrote.
BACKUPS = os.path.join(HERE, ".vacuity_editor_backup")


class Plant:
  """One defect, planted deliberately, that a test must notice.

  `defect` says what is broken in the PRODUCT's terms — a plant
  described only by its diff is a plant nobody can check the relevance
  of. `catcher` names the one test that exists to catch it.
  """

  def __init__(self, ident, defect, path, find, replace, catcher):
    self.id = ident
    self.defect = defect
    # Repo-relative: "cli/src/..." or "f/adapters/...".
    self.path = path
    self.find = find
    self.replace = replace
    self.catcher = catcher

  def file(self):
    return os.path.join(WS, self.path)

  def backup(self):
    return os.path.join(BACKUPS, self.path.replace(os.sep, "__"))

  def apply(self):
    """Returns '' on success or a sentence saying why not."""
    with open(self.file(), encoding="utf-8") as f:
      text = f.read()
    n = text.count(self.find)
    if n != 1:
      return (f"the pattern matches {n} times in {self.path}; a plant "
              f"that did not land makes a green run mean nothing")
    os.makedirs(BACKUPS, exist_ok=True)
    shutil.copyfile(self.file(), self.backup())
    with open(self.file(), "w", encoding="utf-8") as f:
      f.write(text.replace(self.find, self.replace))
    return ""

  def restore(self):
    if os.path.exists(self.backup()):
      shutil.copyfile(self.backup(), self.file())
      os.remove(self.backup())


# A catcher is (tree, kind, name): which build tree, then either a
# gtest binary + filter, or the PTY suite + the case whose verdict is
# the answer.
def GT(tree, binary, filt):
  return (tree, binary, filt)


def PTY(tree, suite, case):
  return (tree, "pty:" + suite, case)


PLANTS = [
    # ── docs/EDIT_LOCK.md finding 1: whose process the lock is about ──
    Plant(
        "liveness_ignores_the_client",
        "liveness is judged from the lock's own PID field, which on a "
        "daemon-hosted confd is the DAEMON's — so a client that died "
        "mid-session wedges configure mode forever",
        "cli/src/confd/edit_lock.cc",
        "  if (lock.client.pid > 0) {\n"
        "    const auto here = LocalHostId();",
        "  if (false) {\n"
        "    const auto here = LocalHostId();",
        GT("cli", "test_confd_edit_lock",
           "ConfdEditLock.ADeadClientsLockIsReclaimedByADaemonHosted*")),
    Plant(
        "in_memory_session_shortcuts_liveness",
        "the Runtime refuses a second `configure` from its in-memory "
        "session without ever asking whether the holder is still "
        "there — the same defect one level up, and the one this work "
        "found",
        "cli/src/confd/runtime.cc",
        "    const bool reclaimable = liveness == HolderLiveness::kGone;",
        "    const bool reclaimable = false;",
        GT("cli", "test_confd_edit_lock",
           "ConfdEditLock.ADeadClientsLockIsReclaimedByADaemonHosted*")),
    Plant(
        "pid_without_start_time",
        "a recycled pid counts as the holder, so a dead session reads "
        "as alive for the rest of the box's uptime",
        "cli/src/confd/edit_lock.cc",
        "      if (now && *now != lock.client.start_ticks) {\n"
        "        return HolderLiveness::kGone;\n"
        "      }",
        "      if (false) {\n"
        "        return HolderLiveness::kGone;\n"
        "      }",
        GT("cli", "test_confd_edit_lock",
           "EditLock.ARecycledClientPidIsNotTheHolder")),
    Plant(
        "a_remote_client_is_probed_locally",
        "another machine's pid is probed on THIS box, so the verdict "
        "is about whatever happens to hold that number here",
        "cli/src/confd/edit_lock.cc",
        "    if (!lock.client.host.empty() && !here.empty() &&\n"
        "        lock.client.host != here) {",
        "    if (false) {",
        GT("cli", "test_confd_edit_lock",
           "EditLock.AClientOnAnotherMachineIsCannotTell*")),
    Plant(
        "cannot_tell_reads_as_alive",
        "the three-valued verdict collapses to two, so a screen cannot "
        "tell a holder who is typing from one nobody can reach",
        "cli/src/confd/edit_lock.cc",
        "  return \"cannot tell\";",
        "  return \"alive\";",
        GT("cli", "test_confd_edit_lock",
           "ConfdEditLock.ShowStatusSeparatesAliveFromCannotTell")),

    # ── finding 3: force must never discard ──────────────────────────
    Plant(
        "force_discards",
        "a forced takeover throws the displaced operator's candidate "
        "away — the behaviour this whole design is against",
        "cli/src/confd/runtime.cc",
        "  if (cand.values.empty()) return std::nullopt;\n"
        "  const auto dir = ConfigDir(d);",
        "  if (true) return std::nullopt;\n"
        "  const auto dir = ConfigDir(d);",
        GT("cli", "test_confd_edit_lock",
           "ConfdEditLock.ForcedTakeoverStashesTheDisplacedCandidate")),
    Plant(
        "the_loser_does_not_stash_its_own",
        "a session displaced in ANOTHER process is refused without "
        "keeping its work — the half the thief cannot do for it",
        "cli/src/confd/runtime.cc",
        "  if (d.active) {\n"
        "    stashed = StashCandidate(d, req, d.active->author, "
        "d.active->candidate);\n"
        "  }",
        "  if (false) {\n"
        "    stashed = StashCandidate(d, req, d.active->author, "
        "d.active->candidate);\n"
        "  }",
        GT("cli", "test_confd_edit_lock",
           "ConfdEditLock.ADisplacedSessionInAnotherProcessStashes*")),
    Plant(
        "an_empty_candidate_gets_a_stash_name",
        "a takeover that saved nothing still hands out a name, so "
        "`show configs` lists a rescue that restores nothing",
        "cli/src/confd/runtime.cc",
        "  if (cand.values.empty()) return std::nullopt;",
        "  if (false) return std::nullopt;",
        GT("cli", "test_confd_edit_lock",
           "ConfdEditLock.AnEmptyCandidateIsNotStashedAndSaysSo")),
    Plant(
        "session_id_is_the_whole_blob",
        "the session id is read as the entire reply body, so a "
        "takeover's extra lines are threaded into every later request "
        "and all of them are refused",
        "cli/src/confd/configure_reply.cc",
        "    if (first) {\n"
        "      out.session_id = std::string(line);",
        "    if (first) {\n"
        "      out.session_id = std::string(body);",
        GT("cli", "test_configure_reply",
           "ConfigureReply.ARealRuntimeTakeoverParsesBackToItsOwnFields")),
    Plant(
        "clear_lock_releases_a_live_holder",
        "`clear lock` evicts an operator who is demonstrably still "
        "working, without the word `force`",
        "cli/src/confd/runtime.cc",
        "  if (liveness == HolderLiveness::kAlive && !ours && !forced) {",
        "  if (false) {",
        GT("cli", "test_confd_edit_lock",
           "ConfdEditLock.ClearLockRefusesALiveHolderUntilTheWordIsSaid")),

    # ── the picker ───────────────────────────────────────────────────
    Plant(
        "a_missing_editor_is_silently_substituted",
        "the configured editor is missing, so a different one is run "
        "without saying so — how an operator ends up in vi believing "
        "they are in nano",
        "cli/src/editor.cc",
        "  out.asked_missing = true;\n  return out;",
        "  out.asked_missing = true;\n"
        "  if (!out.installed.empty()) out.chosen = out.installed.front();\n"
        "  return out;",
        GT("cli", "test_editor",
           "Editor.AMissingEditorIsNotSilentlySubstituted")),
    Plant(
        "the_offered_list_is_hardcoded",
        "the editors offered are the shipped candidate list rather "
        "than what is on the image — the rehearsal's own defect, "
        "`vim|nano|emacs` on a box with none of them",
        "cli/src/editor.cc",
        "    if (which(name).empty()) return;\n"
        "    out.push_back(name);",
        "    out.push_back(name);",
        GT("cli", "test_editor", "Editor.TheOfferedListIsProbedNotHardcoded")),
    Plant(
        "set_editor_stores_anything",
        "a name nothing on the box answers to is stored, moving the "
        "failure to the next `edit` where it arrives as exit code 127",
        "cli/src/editor.cc",
        "  if (which(name).empty()) {\n"
        "    return std::unexpected(MakeError(\n"
        "        EditorError::NotInstalled,",
        "  if (false) {\n"
        "    return std::unexpected(MakeError(\n"
        "        EditorError::NotInstalled,",
        GT("cli", "test_editor",
           "Editor.StoringAnEditorThatIsNotThereIsRefused")),
    Plant(
        "the_environment_overrides_the_stored_preference",
        "`$EDITOR` beats what the operator set with `set editor`, so "
        "the preference they wrote down is ignored",
        "cli/src/editor.cc",
        "  if (!in.stored.empty()) {\n"
        "    out.asked = in.stored;",
        "  if (false) {\n"
        "    out.asked = in.stored;",
        GT("cli", "test_editor",
           "Editor.StoredPreferenceWinsOverTheEnvironment")),

    # ── finding 4: the product's policy candidate ───────────────────
    Plant(
        "the_policy_candidate_has_no_lock",
        "two SSH sessions both enter configure mode over the same "
        ".fw files — the state this product was actually in",
        "f/adapters/cli/src/transport.cc",
        "    auto got = cli::confd::AcquireEditLock(cfg_.policy_state_dir, "
        "want,\n                                           force);",
        "    auto got = cli::confd::AcquireEditLock(cfg_.policy_state_dir, "
        "want,\n                                           true);",
        GT("f", "test_fw_edit_lock",
           "FwEditLock.ASecondSessionIsRefusedAndTheHolderIsNamed")),
    Plant(
        "commit_ignores_the_lock",
        "a session that lost the lock still commits, compiling "
        "whatever is on disk under the new holder's nose",
        "f/adapters/cli/src/transport.cc",
        "    if (!StillHoldsLock()) return LockLostError(req.id);\n"
        "    return RefuseIfPending(req);",
        "    return RefuseIfPending(req);",
        GT("f", "test_fw_edit_lock",
           "FwEditLock.ADisplacedSessionCannotCommitOverTheThief")),
    Plant(
        "rollback_ignores_the_lock",
        "a displaced session's `rollback candidate` writes its stale "
        "snapshot over a policy somebody else committed",
        "f/adapters/cli/src/transport.cc",
        "    if (!StillHoldsLock()) return LockLostError(req.id);\n"
        "    // Count the writes that succeeded",
        "    // Count the writes that succeeded",
        GT("f", "test_fw_edit_lock",
           "FwEditLock.ADisplacedSessionCannotRollBackOverTheThief")),
    Plant(
        "a_takeover_snapshots_the_abandoned_edit",
        "the new session's way back is whatever the dead one left "
        "half-typed, so `rollback candidate` restores an abandoned "
        "edit and `show diff` shows nothing",
        "f/adapters/cli/src/transport.cc",
        "    if (!inherited.empty()) {",
        "    if (false) {",
        GT("f", "test_fw_edit_lock",
           "FwEditLock.AForcedTakeoverStashesTheStateTheOther*")),
    Plant(
        "session_ids_collide_across_processes",
        "two `einheit-f` processes mint the same session id, so the "
        "lock reads a rival session as `our own session refreshing` "
        "and lets it straight in — the defect the PTY suite found",
        "f/adapters/cli/src/transport.cc",
        "  return std::format(\"s-{}-{}-{}\", static_cast<long>(::getpid()),"
        " epoch,\n                     ++counter);",
        "  return std::format(\"s-{}-{}\", epoch / 1000, ++counter);",
        PTY("f", "suite_editor.py",
            "two_sessions_opened_in_the_same_second_are_still_two")),

    # ── finding 5: validate on save ─────────────────────────────────
    Plant(
        "the_editor_runs_on_the_candidate",
        "the editor opens the live .fw file, so a broken policy sits "
        "in the file fd reads for as long as the operator takes",
        "f/adapters/cli/src/transport.cc",
        "    const int rc = RunInteractive(PlainEditorArgv(ed.path, scratch));",
        "    const int rc = RunInteractive(PlainEditorArgv(ed.path, target));",
        GT("f", "test_fw_edit_lock",
           "FwEditLock.ABrokenSaveIsRefusedAndTheCandidateIsUntouched")),
    Plant(
        "no_validate_on_save",
        "the edited text becomes the candidate without being checked, "
        "so the first thing that notices is `commit`",
        "f/adapters/cli/src/transport.cc",
        "      if (crc != 0) {\n"
        "        const auto why =",
        "      if (false) {\n"
        "        const auto why =",
        GT("f", "test_fw_edit_lock",
           "FwEditLock.ABrokenSaveIsRefusedAndTheCandidateIsUntouched")),
    Plant(
        "a_refusal_throws_the_typing_away",
        "the rejected buffer is deleted with the refusal, which makes "
        "validate-on-save a reason to avoid the editor",
        "f/adapters/cli/src/transport.cc",
        "      if (crc != 0) {\n"
        "        const auto why =",
        "      if (crc != 0) {\n"
        "        std::error_code rm;\n"
        "        std::filesystem::remove(scratch, rm);\n"
        "        const auto why =",
        GT("f", "test_fw_edit_lock",
           "FwEditLock.ARefusedSaveKeepsTheOperatorsText")),
    Plant(
        "the_lock_never_says_an_editor_is_open",
        "a session silent for twenty minutes because somebody is "
        "typing looks exactly like one that has been abandoned",
        "f/adapters/cli/src/transport.cc",
        "      NoteEditorOnLock(picked->name);",
        "      NoteEditorOnLock(\"\");",
        GT("f", "test_fw_edit_lock",
           "FwEditLock.TheEditorIsRecordedOnTheLockWhileItRuns")),

    # ── the console's terminal: the sandbox ─────────────────────────
    Plant(
        "the_terminal_runs_the_editor_unsandboxed",
        "in the console's terminal the editor runs as root, which is "
        "a root shell to whoever knows its escape",
        "f/adapters/cli/src/transport.cc",
        "    if (cfg_.locked) return RunSandboxedEditor(ed, scratch, target);",
        "    if (false) return RunSandboxedEditor(ed, scratch, target);",
        GT("f", "test_fw_edit_lock",
           "FwEditLock.LockedRunsTheEditorThroughTheSandboxUnit")),
    Plant(
        "the_read_back_follows_a_link",
        "root reads the copy back through whatever link the editor's "
        "user left in its place, so any file root may read is shown",
        "f/adapters/cli/src/policy_editor.cc",
        "                 O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY |",
        "                 O_RDONLY | O_NONBLOCK | O_NOCTTY |",
        GT("f", "test_fw_policy_editor", "EditDir.ALinkIsNeverFollowed")),
    Plant(
        "the_read_back_takes_a_hard_link",
        "a second name for the copy is read, the shape of an editor's "
        "user handing root a file that is not its copy",
        "f/adapters/cli/src/policy_editor.cc",
        "  if (fs.st_nlink != 1) {",
        "  if (false) {",
        GT("f", "test_fw_policy_editor", "EditDir.AHardLinkIsRefused")),
    Plant(
        "the_terminal_edits_any_path",
        "`edit /etc/shadow` in the console's terminal copies any file "
        "root may read into the editor's hands",
        "f/adapters/cli/src/locked.cc",
        "  if (command == \"edit\" && !args.empty()) {",
        "  if (false) {",
        GT("f", "test_fw_locked",
           "Locked.EditOpensAPolicyFileAndNothingElse")),
]


def build(tree):
  r = subprocess.run(["cmake", "--build", TREES[tree], "--parallel"],
                     capture_output=True, text=True, check=False)
  return r.returncode == 0, (r.stdout + r.stderr)[-2000:]


def case_verdict(out, name):
  """(green, detail) of the case `name` in a PTY suite's output.

  The suite runs every case; a plant is about ONE of them, so the
  verdict is that case's block rather than the exit code. A case that
  is not in the output was never put, which is unrunnable (None), not
  green: the suites skip themselves without the admin role, and a
  skipped suite reported as green is a plant reported vacuous that was
  never tried.
  """
  lines = out.splitlines()
  for i, line in enumerate(lines):
    if line.startswith("== ") and line[3:].strip() == name:
      block = []
      for b in lines[i + 1:]:
        if b.startswith("== "):
          break
        block.append(b)
      return all("FAIL" not in b for b in block), "\n".join(block)
  return None, "the named case did not run at all: " + out.strip()[-300:]


def pty_argv(suite, binary, as_admin):
  """The command that runs a PTY suite with the admin role it needs.

  As root or a member of f-admin it runs here. Otherwise it runs as
  root in tests/pty/editor_box.py's image, with its own network
  namespace and the workspace mounted read-only at the same path, so
  the binary and the framework's driver are where the build put them.
  """
  if as_admin:
    return [sys.executable, suite, binary]
  return ["docker", "run", "--rm", "--network", "none",
          "-v", f"{WS}:{WS}:ro", "-e", f"F_CLI_DIR={CLI}",
          editor_box.IMAGE, "python3", suite, binary]


def run_catcher(catcher):
  """Returns (green, detail)."""
  tree, kind, name = catcher
  root = TREES[tree]
  if kind.startswith("pty:"):
    suite = os.path.join(HERE, kind[4:])
    binary = os.path.join(root, "einheit-f")
    r = subprocess.run(pty_argv(suite, binary, role.holds_admin()),
                       capture_output=True, text=True, timeout=900,
                       check=False)
    return case_verdict(r.stdout + r.stderr, name)
  r = subprocess.run([os.path.join(root, "tests", kind),
                      f"--gtest_filter={name}"],
                     capture_output=True, text=True, timeout=900,
                     check=False)
  out = r.stdout + r.stderr
  # A filter that matches nothing exits 0, and counting that as green
  # is how a sweep reports on a test it never ran. The signal is
  # whether any test STARTED — `[  PASSED  ] 0 tests` is not it, since
  # that is also what a run whose only test failed prints.
  if "[ RUN      ]" not in out:
    return None, "the gtest filter matched no test"
  return r.returncode == 0, out[-2000:]


def restore_all():
  for p in PLANTS:
    p.restore()
  if os.path.isdir(BACKUPS) and not os.listdir(BACKUPS):
    os.rmdir(BACKUPS)


def main():
  ap = argparse.ArgumentParser()
  ap.add_argument("action", choices=["run", "restore"])
  ap.add_argument("--only", default=None)
  args = ap.parse_args()

  if args.action == "restore":
    restore_all()
    print("restored")
    return 0

  plants = [p for p in PLANTS
            if args.only is None or p.id == args.only]
  if not plants:
    print(f"no plant named {args.only}")
    return 2

  trees = sorted({p.catcher[0] for p in plants})
  # A PTY catcher needs the admin role: without it, root in a container.
  if (any(p.catcher[1].startswith("pty:") for p in plants) and
      not role.holds_admin() and not editor_box.image_ready()):
    print("UNRUNNABLE: the PTY suites need the admin role, and "
          f"{editor_box.IMAGE} to run them as root could not be built")
    return 2
  print("== baseline (no plant) ==")
  for tree in trees:
    ok, detail = build(tree)
    if not ok:
      print(f"UNRUNNABLE: `{tree}` does not build before any plant")
      print(detail)
      return 2
  for p in plants:
    green, why = run_catcher(p.catcher)
    if green is None:
      print(f"UNRUNNABLE: {p.id}: {why}")
      return 2
    if not green:
      print(f"UNRUNNABLE: {p.catcher} is already red with no plant")
      print(why)
      return 2
  print("baseline green\n")

  results = []
  for p in plants:
    print(f"== {p.id}")
    print(f"   defect: {p.defect}")
    why = p.apply()
    if why:
      results.append((p, "unrunnable", why))
      print(f"   UNRUNNABLE  {why}\n")
      continue
    ok, detail = build(p.catcher[0])
    if not ok:
      p.restore()
      results.append((p, "unrunnable", "the planted tree failed to build"))
      print("   UNRUNNABLE  the planted tree failed to build")
      print(detail)
      continue
    green, detail = run_catcher(p.catcher)
    p.restore()
    if green is None:
      results.append((p, "unrunnable", detail))
      print(f"   UNRUNNABLE  {detail}\n")
    elif green:
      results.append((p, "vacuous", detail))
      print(f"   VACUOUS  {p.catcher[1]} stayed green with the defect "
            f"planted\n")
    else:
      results.append((p, "discriminating", ""))
      print(f"   discriminating — {p.catcher[1]} went red\n")

  print("== restoring and rebuilding ==")
  restore_all()
  for tree in trees:
    ok, detail = build(tree)
    if not ok:
      print(f"WARNING: the restored `{tree}` does not build")
      print(detail)
      return 2
  # A restore that reports success while the tree still runs a
  # sabotaged binary is the failure mode this line exists to close:
  # re-run the baselines and say out loud if they are not green again.
  bad = []
  for p in plants:
    green, why = run_catcher(p.catcher)
    if not green:
      bad.append(f"{p.id}: {why[:200]}")
  if bad:
    print("WARNING: the baselines are NOT green again after restore")
    for b in bad:
      print("  " + b)
    return 2
  print("restore verified: every catcher is green again")

  d = sum(1 for _, v, _ in results if v == "discriminating")
  v = sum(1 for _, v, _ in results if v == "vacuous")
  u = sum(1 for _, v, _ in results if v == "unrunnable")
  print(f"\n{d} discriminating, {v} vacuous, {u} unrunnable "
        f"(of {len(results)})")
  for p, verdict, why in results:
    if verdict != "discriminating":
      print(f"  {verdict}: {p.id} — {why[:300]}")
  return 1 if (v or u) else 0


if __name__ == "__main__":
  sys.exit(main())
