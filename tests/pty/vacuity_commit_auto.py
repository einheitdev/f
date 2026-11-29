#!/usr/bin/env python3
"""Mutation testing pointed at `commit auto` / `apply system auto`.

The whole feature is a claim about what does NOT happen: a check that
fails, hangs, crashes or cannot be run must never confirm, and a check
that is passive must never manufacture a verdict it did not earn.
Claims of that shape are exactly the ones a vacuous test agrees with,
because "the box rolled back" is also what a box with no health check
at all does, and "the configuration survived" is also what happens when
nothing ever ran a check. So for each defect this design argues
against, the sweep plants it, rebuilds, runs the test that exists to
catch it, and requires that test to go RED.

Three-valued, for the reasons the other sweeps in this tree give:

  discriminating  red with the defect planted, green without it.
  vacuous         green with the defect planted — the test measures
                  nothing, or the plant did not land. Reported and
                  investigated, never deleted.
  unrunnable      the question could not be put. A defect in the
                  SWEEP, and folding it into pass or fail is how a
                  sweep comes to report on tests it never ran.

Two repos, because the surface is two repos: the contract, the script
runner and the window live in `cli`; the four probes, the product verb
and its rendering live in `f`. `f` builds `cli` as a subdirectory, so a
plant in the framework reaches `f`'s binaries — but the framework's own
gtests live in `cli/build`, so every plant names the tree its catcher
runs in.

One defect class is deliberately absent, and saying so is better than
leaving the gap looking like coverage: nothing here can plant "a check
that legitimately takes longer than its window". The window is the
timeout's upper bound by construction, so there is no code path to
break — what IS planted is every way the timeout could fail to fire.

  vacuity_commit_auto.py run
  vacuity_commit_auto.py run --only quiet_counter_confirms
  vacuity_commit_auto.py restore
"""
import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
F = os.path.abspath(os.path.join(HERE, "..", ".."))
WS = os.path.abspath(os.path.join(F, ".."))
CLI = os.path.join(WS, "cli")
TREES = {"f": os.path.join(F, "build"), "cli": os.path.join(CLI, "build")}
# Whole-file copies taken before the edit. The sweep restores BYTES,
# not patterns: undoing a plant by substituting the replacement text
# back out edits every line that happens to match it.
BACKUPS = os.path.join(HERE, ".vacuity_commit_auto_backup")


class Plant:
  """One defect, planted deliberately, that a test must notice."""

  def __init__(self, ident, defect, path, find, replace, catcher):
    self.id = ident
    self.defect = defect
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


def GT(tree, binary, filt):
  return (tree, binary, filt)


def PTY(tree, suite, case):
  return (tree, "pty:" + suite, case)


PLANTS = [
    # ── fail-closed: only a healthy verdict may confirm ─────────────
    Plant(
        "fail_open_on_anything_but_unhealthy",
        "the window confirms on anything that is not an outright "
        "failure, so a check that could not run, timed out or found "
        "nothing keeps a configuration nobody verified",
        "cli/src/confd/runtime.cc",
        "      if (res.verdict == HealthVerdict::kHealthy) {",
        "      if (res.verdict != HealthVerdict::kUnhealthy) {",
        GT("cli", "test_confd_health",
           "CommitAuto.AScriptThatCannotBeExecutedIsCouldNotRunNot*")),
    Plant(
        "the_check_never_runs",
        "the window is armed and nothing ever evaluates the check — "
        "the box behaves exactly like plain commit-confirmed while "
        "reporting that a check is watching",
        "cli/src/confd/runtime.cc",
        "  d.health_workers.emplace_back(\n"
        "      done, std::thread([&d, gen, target, spec, done]() {\n"
        "        HealthLoop(d, gen, target, spec, done);\n"
        "      }));",
        "  (void)gen;\n  (void)target;\n  (void)spec;\n  (void)done;",
        GT("cli", "test_confd_health",
           "CommitAuto.AHealthyCheckConfirmsAndTheCheckDemonstrablyRan")),
    Plant(
        "an_unknown_check_is_taken_as_a_script",
        "anything the operator types is treated as a program path, so "
        "the declarative grammar is never validated and a typo arms a "
        "window that could never confirm",
        "cli/src/confd/health.cc",
        "  if (tokens[0] == \"script\") {",
        "  if (true) {",
        GT("cli", "test_confd_health",
           "CommitAuto.AnUnknownCheckIsRefusedAndNothingIsApplied")),
    Plant(
        "a_refusal_is_not_the_menu",
        "a bad check is refused without saying what this box would "
        "have accepted, which is the moment the operator most needs "
        "the vocabulary",
        "cli/src/confd/health.cc",
        "    return std::format(\"checks this box knows: {}\",\n"
        "                       Join(Grammars(), \"; \"));",
        "    return std::string(\"invalid check\");",
        GT("cli", "test_confd_health",
           "CommitAuto.AnUnknownCheckIsRefusedAndNothingIsApplied")),

    # ── the passive-evidence probes keep watching ───────────────────
    Plant(
        "a_repeatable_check_is_sampled_once",
        "the check is read once at t=0 and never again, so a link that "
        "is idle for the first ten seconds of a five-minute window "
        "rolls a healthy box back",
        "cli/src/confd/runtime.cc",
        "      if (!check.repeatable) {",
        "      if (true) {",
        GT("cli", "test_confd_health",
           "CommitAuto.ARepeatableCheckKeepsWatchingForTheWholeWindow")),
    Plant(
        "a_script_is_re_run_on_a_schedule",
        "an operator's own program is executed over and over inside "
        "the window — a contract nobody agreed to, on a program that "
        "may do anything",
        "cli/src/confd/health.cc",
        "    // Deliberately false. See ProbeSpec::repeatable.\n"
        "    c.repeatable = false;",
        "    c.repeatable = true;",
        GT("cli", "test_confd_health",
           "CommitAuto.AScriptIsRunOnceAndIsNotRepeated")),

    # ── the script contract ─────────────────────────────────────────
    Plant(
        "a_nonzero_exit_confirms",
        "any exit status counts as healthy, so the one thing the "
        "script contract asks of an operator's program is ignored",
        "cli/src/confd/health.cc",
        "  if (out.exit_code == 0) {",
        "  if (out.exit_code >= 0) {",
        GT("cli", "test_confd_health",
           "RunScriptCheck.ExitZeroIsTheOnlyHealthyOutcome")),
    Plant(
        "the_hard_timeout_never_fires",
        "a hung check is waited on instead of killed, so the window "
        "reports `not_run` for its whole life and an operator cannot "
        "tell a hang from a check nobody started",
        "cli/src/confd/health.cc",
        "    if (!killed_for_time && ctx.timeout.count() > 0 &&\n"
        "        elapsed >= ctx.timeout) {",
        "    if (false) {",
        GT("cli", "test_confd_health",
           "CommitAuto.AHungCheckIsKilledAtTheHardTimeoutAndTheWindow*")),
    Plant(
        "the_timeout_kills_only_the_shell",
        "the timeout signals the process rather than its group, so a "
        "check that pipelines two commands leaves orphans holding the "
        "resources the next evaluation needs",
        "cli/src/confd/health.cc",
        "      killed_for_time = true;\n      kill(-pid, SIGKILL);",
        "      killed_for_time = true;\n      kill(pid, SIGKILL);",
        GT("cli", "test_confd_health",
           "RunScriptCheck.TheTimeoutKillsTheWholeProcessGroup")),
    Plant(
        "a_failed_exec_reads_as_a_verdict",
        "a program that is not on the box exits 127 like any other "
        "failing check, so `we could not ask` becomes `the answer was "
        "no` — and 127 is a status a real check can also produce",
        "cli/src/confd/health.cc",
        "  if (got == static_cast<ssize_t>(sizeof(exec_errno))) {",
        "  if (false) {",
        GT("cli", "test_confd_health",
           "RunScriptCheck.AProgramThatIsNotThereIsCouldNotRun")),
    Plant(
        "an_unknown_verdict_word_reads_as_healthy",
        "a word a newer daemon knows and this build does not is "
        "guessed as healthy — the one direction a version skew must "
        "never be allowed to guess in",
        "cli/src/confd/health.cc",
        "  return HealthVerdict::kCouldNotRun;\n}\n\nstruct "
        "HealthRegistry::Impl {",
        "  return HealthVerdict::kHealthy;\n}\n\nstruct "
        "HealthRegistry::Impl {",
        GT("cli", "test_confd_health",
           "HealthVerdictWords.AnUnknownWordIsNeverHealthy")),

    # ── the operator override, both directions ──────────────────────
    Plant(
        "a_rollback_leaves_the_window_armed",
        "an operator who aborts by hand still has an auto-revert "
        "waiting, which minutes later writes the pre-window revision "
        "over whatever they deliberately chose",
        "cli/src/confd/runtime.cc",
        "  bool resolved = false;\n  if (d.pending.armed) {",
        "  bool resolved = false;\n  if (false) {",
        GT("cli", "test_confd_health",
           "CommitAuto.AnOperatorRollbackEndsTheWindowSoNoSecond*")),

    # ── what the box says about the window ──────────────────────────
    Plant(
        "status_says_nothing_about_the_check",
        "the countdown is reported with no word about what is "
        "watching it or what it last saw, so an operator cannot tell "
        "`the counter has not moved` from `the unit failed` — "
        "opposite actions, same seconds remaining",
        "cli/src/confd/runtime.cc",
        "    if (!d.pending.check.empty()) {\n      txt += std::format(",
        "    if (false) {\n      txt += std::format(",
        GT("cli", "test_confd_health",
           "CommitAuto.TheCheckIsRecordedInStatusWhileTheWindowIsOpen")),
    Plant(
        "the_check_is_not_durable",
        "the check is forgotten across a confd restart, so the window "
        "that survives the restart cannot say what was watching it",
        "cli/src/confd/store.cc",
        "  if (!state.pending.check.empty()) {",
        "  if (false) {",
        GT("cli", "test_confd_health",
           "CommitAuto.TheCheckAndItsVerdictSurviveASaveLoadRoundTrip")),
    Plant(
        "a_restart_looks_like_nothing_happened",
        "after a restart the window reports the check as merely not "
        "having run yet, so an operator believes something is still "
        "watching a window nothing is watching",
        "cli/src/confd/runtime.cc",
        "    impl_->pending.check_state = \"abandoned\";",
        "    impl_->pending.check_state = \"not_run\";",
        GT("cli", "test_confd_health",
           "CommitAuto.ARestartAbandonsTheCheckAndSaysSoRatherThan*")),

    # ── counter <name> increasing: the sharp one ────────────────────
    Plant(
        "quiet_counter_confirms",
        "a counter that has not moved is read as healthy, which makes "
        "the check vacuous: it confirms every window on every box, "
        "including the one whose new policy dropped all the traffic",
        "f/src/health_probes.cc",
        "    return Verdict(\n"
        "        HealthVerdict::kNoEvidence,\n"
        "        std::format(\"{} has not moved from {} — a quiet link "
        "is not a \"",
        "    return Verdict(\n"
        "        HealthVerdict::kHealthy,\n"
        "        std::format(\"{} has not moved from {} — a quiet link "
        "is not a \"",
        GT("f", "test_confd_health_probes",
           "CounterProbe.AQuietLinkIsNoEvidenceAndSaysWhyInSoManyWords")),
    Plant(
        "quiet_counter_fails",
        "a counter that has not moved is read as a fault, so a link "
        "nobody happened to use at three in the morning rolls back a "
        "healthy configuration — the outcome that teaches an operator "
        "to stop arming health checks at all",
        "f/src/health_probes.cc",
        "        std::format(\"{} has not moved from {} — a quiet link "
        "is not a \"\n"
        "                    \"failed one, so this is not a verdict; "
        "still \"",
        "        std::format(\"{} has not moved from {} — quiet, and "
        "called a \"\n"
        "                    \"failure; still \"",
        GT("f", "test_confd_health_probes",
           "CounterProbe.AQuietLinkIsNoEvidenceAndSaysWhyInSoManyWords")),
    Plant(
        "the_first_reading_is_a_verdict",
        "one reading is treated as movement, so the check confirms "
        "before it has anything to compare against",
        "f/src/health_probes.cc",
        "    if (!baseline_.has_value()) {\n"
        "      baseline_ = total;\n"
        "      return Verdict(\n"
        "          HealthVerdict::kNoEvidence,",
        "    if (!baseline_.has_value()) {\n"
        "      baseline_ = total;\n"
        "      return Verdict(\n"
        "          HealthVerdict::kHealthy,",
        GT("f", "test_confd_health_probes",
           "CounterProbe.TheFirstReadingIsABaselineAndNeverAVerdict")),
    Plant(
        "an_unreadable_slot_counts_as_zero",
        "a slot that could not be read is summed in as 0, so an "
        "unreadable map presents as a counter that never moves — and "
        "the box rolls back for it",
        "f/src/health_probes.cc",
        "        if (!c.read) continue;",
        "        if (false) continue;",
        GT("f", "test_confd_health_probes",
           "CounterProbe.AnUnreadableSlotIsNeverCountedAsZero")),
    Plant(
        "cannot_tell_collapses_into_no_such_name",
        "a zone whose counter table could not be read is treated as a "
        "policy that does not declare the name, so `I did not find "
        "it` is reported as `it is not there`",
        "f/src/health_probes.cc",
        "    if (q.verdict == CounterLookup::kCannotTell) {",
        "    if (false) {",
        GT("f", "test_confd_health_probes",
           "CounterProbe.ANameMissingFromAnUnreadableTableIsCouldNot*")),
    Plant(
        "an_unaskable_fd_reads_as_a_counter_of_zero",
        "fd not answering is folded into the reading itself, so a "
        "daemon that is down looks like a counter standing still",
        "f/src/health_probes.cc",
        "    auto zones = deps_.counters();\n    if (!zones) {",
        "    auto zones = deps_.counters();\n    if (false) {",
        GT("f", "test_confd_health_probes",
           "CounterProbe.AnFdThatCannotBeAskedIsCouldNotRun")),

    # ── ping: the active probe, and the trap it is built around ─────
    Plant(
        "no_ping_reply_reads_as_a_failure",
        "an unanswered ICMP echo is called unhealthy, so a policy "
        "that has just started correctly dropping ICMP rolls itself "
        "back — a health check that a CORRECT firewall rule causes to "
        "fail",
        "f/src/health_probes.cc",
        "    return Verdict(\n"
        "        HealthVerdict::kNoEvidence,\n"
        "        std::format(\"no answer from {} ({}) — this proves "
        "nothing on \"",
        "    return Verdict(\n"
        "        HealthVerdict::kUnhealthy,\n"
        "        std::format(\"no answer from {} ({}) — this proves "
        "nothing on \"",
        GT("f", "test_confd_health_probes",
           "PingProbe.NoAnswerIsNoEvidenceAndNeverUnhealthy")),
    Plant(
        "ping_accepts_a_hostname",
        "the probe resolves a name, so a commit that broke DNS makes "
        "the check report the wrong fault about the wrong subsystem",
        "f/src/health_probes.cc",
        "  if (!IsAddressLiteral(address)) return nullptr;",
        "  if (false) return nullptr;",
        GT("f", "test_confd_health_probes",
           "PingProbe.AHostnameIsRefusedBecauseTheCommitMayHaveBroken*")),

    # ── service and link ────────────────────────────────────────────
    Plant(
        "service_ignores_the_restart_burst",
        "the probe classifies ActiveState alone, so systemd's "
        "`activating` between restarts reads as a unit coming up and "
        "a unit that has never served a packet passes for healthy",
        "f/src/health_probes.cc",
        "        obs.active_state, /*expected=*/true, obs.restarts, "
        "obs.result,\n        obs.load_state);",
        "        obs.active_state, /*expected=*/true, 0, \"\",\n"
        "        \"\");",
        GT("f", "test_confd_health_probes",
           "ServiceProbe.AFlappingUnitIsUnhealthyEvenThoughSystemd*")),
    Plant(
        "a_silent_systemd_reads_as_a_stopped_unit",
        "systemd not answering is reported as the unit being down, "
        "which is a fact about this box's init dressed up as a fact "
        "about the service",
        "f/src/health_probes.cc",
        "    if (!obs.asked) {\n      return Verdict(\n"
        "          HealthVerdict::kCouldNotRun,",
        "    if (!obs.asked) {\n      return Verdict(\n"
        "          HealthVerdict::kUnhealthy,",
        GT("f", "test_confd_health_probes",
           "ServiceProbe.ASystemdThatCannotBeAskedIsCouldNotRun")),
    Plant(
        "a_pending_rename_reads_as_a_dead_port",
        "an interface that does not exist yet is called a failure, so "
        "a `.link` rename inside the window rolls the box back for "
        "being right about the instant and wrong about the box",
        "f/src/health_probes.cc",
        "      return Verdict(\n"
        "          HealthVerdict::kNoEvidence,\n"
        "          std::format(\"there is no interface called {} yet",
        "      return Verdict(\n"
        "          HealthVerdict::kUnhealthy,\n"
        "          std::format(\"there is no interface called {} yet",
        GT("f", "test_confd_health_probes",
           "LinkProbe.AnInterfaceThatIsNotThereYetIsNoEvidence")),
    Plant(
        "a_driverless_link_is_given_a_verdict",
        "a device that reports neither an operational state nor a "
        "carrier is called up, which invents a verdict for a whole "
        "class of interfaces",
        "f/src/health_probes.cc",
        "      return Verdict(\n"
        "          HealthVerdict::kCouldNotRun,\n"
        "          std::format(\"{}'s driver reports neither",
        "      return Verdict(\n"
        "          HealthVerdict::kHealthy,\n"
        "          std::format(\"{}'s driver reports neither",
        GT("f", "test_confd_health_probes",
           "LinkProbe.NoOperstateAndNoCarrierIsCouldNotRunNotUnhealthy")),

    # ── the product verb ────────────────────────────────────────────
    Plant(
        "the_check_is_truncated_on_the_way_back",
        "the reply is parsed with the whitespace splitter, so "
        "`counter wan_total increasing` reaches the operator as "
        "`counter` and the two words that say what is watched are "
        "dropped without a trace",
        "f/adapters/cli/src/transport.cc",
        "    auto body = ParseKvLines(\n"
        "        std::string(committed->data.begin(),\n"
        "                    committed->data.end()));",
        "    auto body = ParseKv(\n"
        "        std::string(committed->data.begin(),\n"
        "                    committed->data.end()));",
        GT("f", "test_fw_apply_auto",
           "ApplySystemAuto.AHealthyCheckKeepsTheConfiguration*")),
    Plant(
        "the_verb_arms_a_window_with_no_confd",
        "the apply goes ahead with f-confd down, so there is neither "
        "a check to run it nor a timer to undo it",
        "f/adapters/cli/src/transport.cc",
        "    if (!ConfdAvailable()) {\n"
        "      return MakeErr(req.id, \"no_confd\",\n"
        "          \"the revert timer and the health check both live "
        "in \"",
        "    if (false) {\n"
        "      return MakeErr(req.id, \"no_confd\",\n"
        "          \"the revert timer and the health check both live "
        "in \"",
        GT("f", "test_fw_apply_auto",
           "ApplySystemAuto.RefusedWhenConfdIsNotRunning")),

    # ── the defect this work found ──────────────────────────────────
    Plant(
        "state_dir_does_not_carry_the_snapshots",
        "`--state-dir` moves the history but not the stored "
        "configurations, so every window has a deadline and nothing "
        "to restore — the auto-revert fails with `no stored "
        "configuration for revision <digest>` and only the audit log "
        "ever says so",
        "f/cmd/f_confd.cc",
        "  if (snapshot_opt->count() == 0) {",
        "  if (opts.snapshot_dir.empty()) {",
        PTY("f", "suite_commit_auto.py",
            "a_failing_check_rolls_back_and_the_check_demonstrably_ran")),
]


def build(tree):
  r = subprocess.run(["cmake", "--build", TREES[tree], "--parallel"],
                     capture_output=True, text=True, check=False)
  return r.returncode == 0, (r.stdout + r.stderr)[-3000:]


def run_catcher(catcher):
  """Returns (green, detail). green is None when it could not be run."""
  tree, kind, name = catcher
  root = TREES[tree]
  if kind.startswith("pty:"):
    suite = os.path.join(HERE, kind[4:])
    r = subprocess.run(
        [sys.executable, suite,
         os.path.join(root, "einheit-f"),
         os.path.join(root, "f-confd")],
        capture_output=True, text=True, timeout=1800, check=False)
    out = r.stdout + r.stderr
    lines = out.splitlines()
    for i, line in enumerate(lines):
      if line.startswith("== ") and line[3:].strip() == name:
        block = []
        for b in lines[i + 1:]:
          if b.startswith("== "):
            break
          block.append(b)
        if not block:
          return None, "the named case produced no checks"
        return all("FAIL" not in b for b in block), "\n".join(block)
    # A case that did not run at all is a SWEEP defect, not a verdict.
    return None, "the named case did not run at all"
  r = subprocess.run([os.path.join(root, "tests", kind),
                      f"--gtest_filter={name}"],
                     capture_output=True, text=True, timeout=1800,
                     check=False)
  out = r.stdout + r.stderr
  # A filter that matches nothing exits 0, and counting that as green
  # is how a sweep reports on a test it never ran. `[  PASSED  ] 0
  # tests` is not the signal either — that is also what a run whose
  # only test FAILED prints.
  if "[ RUN      ]" not in out:
    return None, "the gtest filter matched no test"
  return r.returncode == 0, out[-3000:]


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

  # A plant in `cli` reaches `f`'s binaries too, so both trees are
  # rebuilt whenever either is planted in.
  trees = ["cli", "f"]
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
    built = True
    for tree in trees:
      ok, detail = build(tree)
      if not ok:
        built = False
        break
    if not built:
      p.restore()
      for tree in trees:
        build(tree)
      results.append((p, "unrunnable",
                      "the planted tree failed to build"))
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
  # sabotaged binary is the failure this line exists to close.
  bad = []
  for p in plants:
    green, why = run_catcher(p.catcher)
    if not green:
      bad.append(f"{p.id}: {str(why)[:200]}")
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
      print(f"  {verdict}: {p.id} — {str(why)[:400]}")
  return 1 if (v or u) else 0


if __name__ == "__main__":
  sys.exit(main())
