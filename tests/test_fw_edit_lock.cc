/// @file test_fw_edit_lock.cc
/// @brief The policy candidate's edit lock, and validate-on-save.
///
/// Two things were true of this product before this file existed, and
/// both are in cli/docs/EDIT_LOCK.md.
///
/// The policy lifecycle (`configure` / `commit` / `rollback
/// candidate` over `/etc/f/*.fw`) was a per-process flag, so two SSH
/// sessions were two `einheit-f` processes that each believed they had
/// configure mode to themselves. Because this product's candidate IS
/// the file on disk, each operator's editor showed them the other's
/// half-finished work, the second `commit` compiled whatever was
/// there, and either operator's `rollback candidate` silently reverted
/// a policy the other had committed.
///
/// And `edit` ran the editor directly on that file, so a broken policy
/// sat in `/etc/f/rules.fw` — the file `reload firewall` reads and
/// `fd` reads on a cold start — until `commit` finally looked at it.
///
/// Every test here drives the REAL transport with a real editor
/// (a script) and a real `fwl check` (another script), because a fake
/// that returns a canned verdict cannot tell an edit that reached the
/// candidate from one that did not.

#include <gtest/gtest.h>

#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "adapters/fw/transport.h"
#include "einheit/cli/confd/edit_lock.h"
#include "einheit/cli/protocol/envelope.h"

namespace {

using json = nlohmann::json;
namespace cli = einheit::cli;
namespace proto = cli::protocol;
namespace fw = einheit::adapters::fw;
namespace fs = std::filesystem;

auto Write(const fs::path& p, const std::string& s) -> void {
  fs::create_directories(p.parent_path());
  std::ofstream f(p);
  f << s;
}

auto Read(const fs::path& p) -> std::string {
  std::ifstream f(p);
  if (!f) return "";
  return std::string(std::istreambuf_iterator<char>(f),
                     std::istreambuf_iterator<char>());
}

auto MakeExecutable(const fs::path& p, const std::string& body) -> void {
  Write(p, body);
  fs::permissions(p, fs::perms::owner_all | fs::perms::group_exec |
                         fs::perms::others_exec);
}

/// A scratch box: a policy source, a state directory, a scripted
/// editor and a scripted `fwl check`.
class Box {
 public:
  Box() : root_(fs::temp_directory_path() /
                std::format("f_edit_lock_{}_{}", ::getpid(), ++counter_)) {
    fs::remove_all(root_);
    fs::create_directories(root_);
    Write(policy(), kGoodPolicy);
    // A `fwl check` that actually looks at the file: any line
    // containing BROKEN is a syntax error. Scripted rather than faked
    // so the refusal path runs a real process with a real exit code.
    MakeExecutable(root_ / "fwl",
                   "#!/bin/sh\n"
                   "if grep -rq BROKEN \"$2\"; then\n"
                   "  echo \"$2:1: syntax error near BROKEN\"\n"
                   "  exit 1\n"
                   "fi\n"
                   "exit 0\n");
  }

  ~Box() {
    std::error_code ec;
    fs::remove_all(root_, ec);
  }

  /// An "editor" that replaces the buffer it is given with `text`.
  auto ScriptEditor(const std::string& name, const std::string& text)
      -> std::string {
    auto p = root_ / name;
    MakeExecutable(p, std::format("#!/bin/sh\ncat > \"$1\" <<'XEOF'\n{}"
                                  "XEOF\nexit 0\n",
                                  text));
    return p.string();
  }

  /// An "editor" that exits non-zero without writing anything.
  auto FailingEditor() -> std::string {
    auto p = root_ / "bad-editor";
    MakeExecutable(p, "#!/bin/sh\nexit 3\n");
    return p.string();
  }

  /// Make `path` the configured editor: system.yaml names `nano`, and
  /// `nano` (under the transport's editor root) is that script.
  auto UseEditor(const std::string& path) -> void {
    const auto bin = root_ / "edroot" / "usr" / "bin";
    fs::create_directories(bin);
    fs::remove(bin / "nano");
    fs::create_symlink(path, bin / "nano");
    Write(root_ / "system.yaml", "editor: nano\n");
  }

  auto policy() const -> fs::path {
    return root_ / "rules.fw";
  }

  auto state() const -> std::string {
    return (root_ / "state").string();
  }

  auto path() const -> fs::path {
    return root_;
  }

  /// The policy as a directory: main.fw and zone lan's file.
  auto MakeDirectory() -> fs::path {
    const auto dir = root_ / "policy";
    Write(dir / "main.fw", "zone lan = [lo]\n");
    Write(dir / "zones" / "lan.fw", "@xdp(lan)\ndefault drop\n");
    source_ = dir;
    return dir;
  }

  auto Transport() -> std::unique_ptr<cli::transport::Transport> {
    fw::FLocalConfig cfg;
    cfg.fw_source = source_.empty() ? policy().string() : source_.string();
    cfg.fd_socket = "ipc://" + (root_ / "fd.sock").string();
    cfg.fwl_path = (root_ / "fwl").string();
    cfg.pin_path = (root_ / "pin").string();
    cfg.policy_state_dir = state();
    cfg.system_config = (root_ / "system.yaml").string();
    cfg.editor_root = (root_ / "edroot").string();
    cfg.locked = locked_;
    cfg.systemd_run = (root_ / "systemd-run").string();
    cfg.systemctl = "/bin/true";
    cfg.edit_run_dir = (root_ / "run-f-edit").string();
    auto tx = fw::NewFLocalTransport(cfg);
    EXPECT_TRUE(tx.has_value());
    (*tx)->Connect();
    return std::move(*tx);
  }

  static constexpr const char* kGoodPolicy =
      "# f firewall rules\ndefault drop\n";

  /// Run the transport as the console's terminal does, with a
  /// systemd-run that runs the editor in place (the real unit is the
  /// PTY suite's: tests/pty/suite_editor_sandbox.py). It records its
  /// arguments beside it.
  auto Lock() -> void {
    locked_ = true;
    MakeExecutable(root_ / "systemd-run",
                   std::format("#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\n"
                               "while [ \"$1\" != -- ]; do shift; done\n"
                               "shift\nprog=$1\nfor a; do last=$a; done\n"
                               "exec \"$prog\" \"$last\"\n",
                               (root_ / "systemd-run.args").string()));
  }

 private:
  bool locked_ = false;
  fs::path root_;
  fs::path source_;
  static inline int counter_ = 0;
};

auto Req(const std::string& command, std::vector<std::string> args = {},
         const std::string& user = "alice") -> proto::Request {
  proto::Request r;
  r.id = "t";
  r.user = user;
  r.role = "admin";
  r.command = command;
  r.args = std::move(args);
  return r;
}

auto Send(cli::transport::Transport& tx, const proto::Request& req)
    -> proto::Response {
  auto r = tx.SendRequest(req, std::chrono::seconds(10));
  EXPECT_TRUE(r.has_value());
  return r.value_or(proto::Response{});
}

auto Ok(const proto::Response& r) -> bool {
  return r.status == proto::ResponseStatus::Ok;
}

auto Body(const proto::Response& r) -> json {
  if (r.data.empty()) return json::object();
  try {
    return json::parse(std::string(r.data.begin(), r.data.end()));
  } catch (const std::exception&) {
    return json::object();
  }
}

auto Text(const proto::Response& r) -> std::string {
  return std::string(r.data.begin(), r.data.end());
}

auto Err(const proto::Response& r) -> std::string {
  return r.error ? r.error->code : std::string();
}

auto Explain(const proto::Response& r) -> std::string {
  return r.error ? r.error->message + " / " + r.error->hint
                 : Text(r);
}

// ── Two operators, one box ──────────────────────────────────────

TEST(FwEditLock, ASecondSessionIsRefusedAndTheHolderIsNamed) {
  Box box;
  auto alice = box.Transport();
  auto bob = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));

  auto refused = Send(*bob, Req("configure", {}, "bob"));
  ASSERT_FALSE(Ok(refused)) << Text(refused);
  EXPECT_EQ(Err(refused), "configure_locked");
  EXPECT_NE(Explain(refused).find("alice"), std::string::npos)
      << Explain(refused);
  // The refusal is also the menu: it names both ways out.
  EXPECT_NE(Explain(refused).find("configure force"), std::string::npos);
  EXPECT_NE(Explain(refused).find("clear configure lock"),
            std::string::npos);
}

TEST(FwEditLock, ADisplacedSessionCannotCommitOverTheThief) {
  // The clobber this lock exists to prevent, from the commit side.
  Box box;
  auto alice = box.Transport();
  auto bob = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  ASSERT_TRUE(Ok(Send(*bob, Req("configure_force", {}, "bob"))));

  auto refused = Send(*alice, Req("commit", {}, "alice"));
  ASSERT_FALSE(Ok(refused));
  EXPECT_EQ(Err(refused), "lock_lost");
  EXPECT_NE(Explain(refused).find("bob"), std::string::npos)
      << Explain(refused);
}

TEST(FwEditLock, ADisplacedSessionCannotRollBackOverTheThief) {
  // And from the rollback side, which is the one that used to write
  // a stale snapshot over a policy somebody else had committed.
  Box box;
  auto alice = box.Transport();
  auto bob = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  ASSERT_TRUE(Ok(Send(*bob, Req("configure_force", {}, "bob"))));

  // bob makes a change and it stays: alice's rollback must not undo it.
  Write(box.policy(), "default drop\nallow if pkt.dst_port == 22\n");
  auto refused = Send(*alice, Req("rollback", {}, "alice"));
  ASSERT_FALSE(Ok(refused));
  EXPECT_EQ(Err(refused), "lock_lost");
  EXPECT_NE(Read(box.policy()).find("pkt.dst_port == 22"),
            std::string::npos)
      << "alice's rollback reverted a policy she no longer owns";
}

TEST(FwEditLock, AForcedTakeoverStashesTheStateTheOtherSessionStartedFrom) {
  // What a takeover costs the displaced operator is not their edits —
  // those are on disk, because this product's candidate is the file —
  // it is their way BACK. Taking that quietly is how a half-finished
  // edit becomes the policy nobody meant to run.
  Box box;
  auto alice = box.Transport();
  auto bob = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  Write(box.policy(), "default drop\n# alice was half way through\n");

  auto forced = Send(*bob, Req("configure_force", {}, "bob"));
  ASSERT_TRUE(Ok(forced)) << Explain(forced);
  const auto reply = Text(forced);
  EXPECT_NE(reply.find("!displaced=alice"), std::string::npos) << reply;
  EXPECT_NE(reply.find("!stashed="), std::string::npos) << reply;

  // The stash holds the policy as alice's `configure` found it, not
  // what she left behind.
  const auto at = reply.find("!stashed=");
  const auto stash = reply.substr(at + std::string("!stashed=").size());
  bool found_original = false;
  for (const auto& e : fs::recursive_directory_iterator(stash)) {
    if (!e.is_regular_file()) continue;
    if (e.path().filename() == "MANIFEST") continue;
    if (Read(e.path()) == Box::kGoodPolicy) found_original = true;
  }
  EXPECT_TRUE(found_original)
      << "the stash must hold the state before alice touched it";

  // And bob's rollback goes back to THAT, not to alice's abandoned
  // half-edit.
  ASSERT_TRUE(Ok(Send(*bob, Req("rollback", {}, "bob"))));
  EXPECT_EQ(Read(box.policy()), Box::kGoodPolicy);
}

TEST(FwEditLock, ADeadClientsLockIsReclaimedWithoutForce) {
  // The common failure on this box: an editor open over an SSH
  // connection that dropped. The lock records the OPERATOR's own
  // process — this transport runs inside `einheit-f` — so the process
  // dying is exactly what makes the lock stale.
  Box box;
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));

  // Rewrite the lock as if it had been left by a process that is gone.
  auto held = cli::confd::ReadEditLock(box.state());
  ASSERT_TRUE(held && held->has_value());
  auto lock = **held;
  const pid_t child = ::fork();
  if (child == 0) ::_exit(0);
  int status = 0;
  ::waitpid(child, &status, 0);
  lock.pid = child;
  lock.client.pid = child;
  lock.client.start_ticks = 0;
  lock.client.host = cli::confd::LocalHostId();
  ASSERT_EQ(cli::confd::EditLockHolderLiveness(lock),
            cli::confd::HolderLiveness::kGone);
  cli::confd::ReleaseEditLock(box.state(), lock.session_id);
  ASSERT_TRUE(
      cli::confd::AcquireEditLock(box.state(), lock, false).has_value());

  auto bob = box.Transport();
  auto got = Send(*bob, Req("configure", {}, "bob"));
  EXPECT_TRUE(Ok(got)) << Explain(got);
  EXPECT_NE(Text(got).find("!displaced=alice"), std::string::npos)
      << "a silent reclaim is how the operator never learns their "
         "previous session's work was left behind: "
      << Text(got);
}

// ── Lock visibility ─────────────────────────────────────────────

TEST(FwEditLock, ShowConfigureLockKeepsFreeAliveAndStaleApart) {
  Box box;
  auto alice = box.Transport();
  auto observer = box.Transport();

  const auto free_view = Send(*observer, Req("show_configure_lock"));
  ASSERT_TRUE(Ok(free_view));
  EXPECT_FALSE(Body(free_view).value("held", true));

  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  const auto alive = Send(*observer, Req("show_configure_lock"));
  ASSERT_TRUE(Ok(alive));
  auto ja = Body(alive);
  EXPECT_TRUE(ja.value("held", false));
  EXPECT_EQ(ja.value("holder", ""), "alice");
  EXPECT_EQ(ja.value("holder_state", ""), "alive");
  EXPECT_FALSE(ja.value("since", "").empty());

  // Now the holder's process is gone.
  auto held = cli::confd::ReadEditLock(box.state());
  ASSERT_TRUE(held && held->has_value());
  auto lock = **held;
  const pid_t child = ::fork();
  if (child == 0) ::_exit(0);
  int status = 0;
  ::waitpid(child, &status, 0);
  cli::confd::ReleaseEditLock(box.state(), lock.session_id);
  lock.pid = child;
  lock.client.pid = child;
  lock.client.host = cli::confd::LocalHostId();
  ASSERT_TRUE(
      cli::confd::AcquireEditLock(box.state(), lock, false).has_value());

  const auto stale = Send(*observer, Req("show_configure_lock"));
  ASSERT_TRUE(Ok(stale));
  EXPECT_EQ(Body(stale).value("holder_state", ""), "gone");
  // The three screens must differ. One that cannot tell "typing" from
  // "dead" is the defect, not the check.
  EXPECT_NE(Body(free_view).dump(), ja.dump());
  EXPECT_NE(ja.dump(), Body(stale).dump());
}

TEST(FwEditLock, ClearConfigureLockNeedsTheWordForAgainstALiveHolder) {
  Box box;
  auto alice = box.Transport();
  auto bob = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));

  auto refused = Send(*bob, Req("clear_configure_lock", {}, "bob"));
  ASSERT_FALSE(Ok(refused));
  EXPECT_EQ(Err(refused), "holder_alive");
  EXPECT_NE(Explain(refused).find("alice"), std::string::npos);

  auto forced = Send(*bob, Req("clear_configure_lock", {"force"}, "bob"));
  ASSERT_TRUE(Ok(forced)) << Explain(forced);
  EXPECT_TRUE(Body(forced).value("cleared", false));
  // Freeing it is not taking it: bob is not now in configure mode.
  EXPECT_FALSE(
      cli::confd::ReadEditLock(box.state()).value_or(std::nullopt)
          .has_value());
  EXPECT_TRUE(Ok(Send(*bob, Req("configure", {}, "bob"))));
}

TEST(FwEditLock, CommitReleasesTheLock) {
  Box box;
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  // No fd is listening, so the commit fails at the reload — which is
  // exactly the case where the lock must NOT be dropped, because the
  // session stays open for `rollback`.
  auto failed = Send(*alice, Req("commit", {}, "alice"));
  EXPECT_FALSE(Ok(failed));
  EXPECT_TRUE(
      cli::confd::ReadEditLock(box.state()).value_or(std::nullopt)
          .has_value());
  ASSERT_TRUE(Ok(Send(*alice, Req("rollback", {}, "alice"))));
  EXPECT_FALSE(
      cli::confd::ReadEditLock(box.state()).value_or(std::nullopt)
          .has_value());
}

// ── Validate on save ────────────────────────────────────────────

TEST(FwEditLock, AGoodSaveReachesTheCandidate) {
  // The control. Without it, a test that only proves a broken save is
  // refused cannot tell validate-on-save from an editor that never
  // wrote anything.
  Box box;
  box.UseEditor(box.ScriptEditor(
      "good-editor", "default drop\nallow if pkt.dst_port == 22\n"));
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));

  auto edited = Send(*alice, Req("edit", {}, "alice"));
  ASSERT_TRUE(Ok(edited)) << Explain(edited);
  EXPECT_TRUE(Body(edited).value("validated", false));
  EXPECT_TRUE(Body(edited).value("changed", false));
  EXPECT_NE(Read(box.policy()).find("pkt.dst_port == 22"),
            std::string::npos)
      << Read(box.policy());
}

TEST(FwEditLock, ABrokenSaveIsRefusedAndTheCandidateIsUntouched) {
  // The claim, tested as a claim about BYTES: the candidate afterwards
  // must be byte-identical to what it was, not merely "an error was
  // reported".
  Box box;
  const auto before = Read(box.policy());
  box.UseEditor(box.ScriptEditor("bad-editor-content",
                                 "default drop\nBROKEN nonsense\n"));
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));

  auto edited = Send(*alice, Req("edit", {}, "alice"));
  ASSERT_FALSE(Ok(edited)) << Text(edited);
  EXPECT_EQ(Err(edited), "validation_failed");
  // fwl's own words reach the operator rather than a generic refusal.
  EXPECT_NE(Explain(edited).find("syntax error near BROKEN"),
            std::string::npos)
      << Explain(edited);
  EXPECT_EQ(Read(box.policy()), before)
      << "a refused save left the candidate half-applied";
  EXPECT_EQ(Read(box.policy()).find("BROKEN"), std::string::npos);
}

TEST(FwEditLock, ARefusedSaveKeepsTheOperatorsText) {
  // Refusing a broken save AND deleting it would make validate-on-save
  // a reason to avoid the editor. The refusal must cost a compile
  // error, not the session.
  Box box;
  box.UseEditor(box.ScriptEditor("bad-editor-content",
                                 "default drop\nBROKEN nonsense\n"));
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto edited = Send(*alice, Req("edit", {}, "alice"));
  ASSERT_FALSE(Ok(edited));

  // The refusal names where the text is, and the text is really there.
  const auto hint = edited.error->hint;
  const std::string marker = "kept at ";
  const auto at = hint.find(marker);
  ASSERT_NE(at, std::string::npos) << hint;
  const auto start = at + marker.size();
  const auto end = hint.find(' ', start);
  const auto scratch =
      hint.substr(start, end == std::string::npos ? end : end - start);
  ASSERT_TRUE(fs::exists(scratch)) << scratch;
  EXPECT_NE(Read(scratch).find("BROKEN"), std::string::npos);

  // And a second `edit` reopens it rather than starting over from the
  // candidate — proven by an editor that appends to what it is given.
  auto appender = box.path() / "appender";
  MakeExecutable(appender,
                 "#!/bin/sh\nsed -i 's/BROKEN nonsense/allow/' \"$1\"\n");
  box.UseEditor(appender.string());
  auto second = Send(*alice, Req("edit", {}, "alice"));
  ASSERT_TRUE(Ok(second)) << Explain(second);
  EXPECT_NE(Read(box.policy()).find("allow"), std::string::npos)
      << Read(box.policy());
}

TEST(FwEditLock, AnEditorThatDiesDoesNotTouchTheCandidate) {
  Box box;
  const auto before = Read(box.policy());
  box.UseEditor(box.FailingEditor());
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto edited = Send(*alice, Req("edit", {}, "alice"));
  ASSERT_FALSE(Ok(edited));
  EXPECT_EQ(Err(edited), "editor_failed");
  EXPECT_EQ(Read(box.policy()), before);
}

TEST(FwEditLock, AnEditorThatIsNotThereIsNamedRatherThanRun) {
  // The rehearsal's finding: a missing editor reported as exit code
  // 127, which reads as a program that ran and failed. Now with the
  // package that has it.
  Box box;
  Write(box.path() / "system.yaml", "editor: zile\n");
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto edited = Send(*alice, Req("edit", {}, "alice"));
  ASSERT_FALSE(Ok(edited));
  EXPECT_EQ(Err(edited), "editor_not_installed");
  EXPECT_NE(Explain(edited).find("zile"), std::string::npos)
      << Explain(edited);
  EXPECT_NE(Explain(edited).find("apt install zile"), std::string::npos)
      << Explain(edited);
  EXPECT_EQ(Explain(edited).find("127"), std::string::npos)
      << "an editor that is not installed is not a program that ran";
}

TEST(FwEditLock, NoConfiguredEditorSaysHowToChooseOne) {
  Box box;
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto edited = Send(*alice, Req("edit", {}, "alice"));
  ASSERT_FALSE(Ok(edited));
  EXPECT_EQ(Err(edited), "no_editor");
  EXPECT_NE(Explain(edited).find("set editor"), std::string::npos)
      << Explain(edited);
}

TEST(FwEditLock, TheEnvironmentChoosesNoEditor) {
  // $EDITOR and $VISUAL name nothing on this box: only system.yaml.
  Box box;
  auto marker = box.path() / "env-editor-ran";
  auto env_editor = box.path() / "env-editor";
  MakeExecutable(env_editor,
                 std::format("#!/bin/sh\ntouch {}\n", marker.string()));
  ::setenv("EDITOR", env_editor.c_str(), 1);
  ::setenv("VISUAL", env_editor.c_str(), 1);
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto refused = Send(*alice, Req("edit", {}, "alice"));
  EXPECT_EQ(Err(refused), "no_editor");
  box.UseEditor(box.ScriptEditor("configured", "default drop\n"));
  auto edited = Send(*alice, Req("edit", {}, "alice"));
  EXPECT_TRUE(Ok(edited)) << Explain(edited);
  ::unsetenv("EDITOR");
  ::unsetenv("VISUAL");
  EXPECT_FALSE(fs::exists(marker));
}

TEST(FwEditLock, TheEditorIsRecordedOnTheLockWhileItRuns) {
  // "Held and silent for twenty minutes" is healthy when an editor is
  // open. The lock is the only place that can say so — and the proof
  // is a second session reading it from OUTSIDE the editing process.
  Box box;
  auto watcher = box.path() / "watching-editor";
  auto observed = box.path() / "observed.txt";
  // The editor reads the lock file while it is "running".
  MakeExecutable(watcher,
                 std::format("#!/bin/sh\ncp {}/configure.lock {}\n"
                             "cat > \"$1\" <<'XEOF'\ndefault drop\nXEOF\n",
                             box.state(), observed.string()));
  box.UseEditor(watcher.string());
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  ASSERT_TRUE(Ok(Send(*alice, Req("edit", {}, "alice"))));

  EXPECT_NE(Read(observed).find("EDITOR "), std::string::npos)
      << Read(observed);
  // By the name the configuration gives it.
  EXPECT_NE(Read(observed).find("nano"), std::string::npos)
      << Read(observed);
  // And it is cleared afterwards: a lock that permanently claims an
  // editor is open is as misleading as one that never says it.
  auto after = cli::confd::ReadEditLock(box.state());
  ASSERT_TRUE(after && after->has_value());
  EXPECT_TRUE((*after)->editor.empty());
}

TEST(FwEditLock, SetEditorTakesANameFromTheListNeverACommand) {
  Box box;
  auto alice = box.Transport();
  for (const char* bad : {"/bin/sh", "definitely-not-here-9f3a",
                          "vim -c '!sh'", "sh"}) {
    auto refused = Send(*alice, Req("set_editor", {bad}));
    ASSERT_FALSE(Ok(refused)) << bad;
    EXPECT_EQ(Err(refused), "no_such_editor") << bad;
  }
  // On the list but not installed: refused, with the package.
  auto missing = Send(*alice, Req("set_editor", {"emacs"}));
  ASSERT_FALSE(Ok(missing));
  EXPECT_EQ(Err(missing), "editor_not_installed");
  EXPECT_NE(Explain(missing).find("apt install emacs-nox"),
            std::string::npos)
      << Explain(missing);
}

TEST(FwEditLock, SetEditorIsASystemEditStagedInTheSession) {
  // The editor is the system configuration's: in a session it is
  // staged like `set hostname`, and `edit` in that session uses it.
  Box box;
  auto editor = box.ScriptEditor("my-editor", "default drop\n");
  box.UseEditor(editor);
  Write(box.path() / "system.yaml", "");
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto set = Send(*alice, Req("set_editor", {"nano"}));
  ASSERT_TRUE(Ok(set)) << Explain(set);
  EXPECT_TRUE(Body(set).value("staged", false)) << Text(set);
  // Not written until it is applied.
  EXPECT_EQ(Read(box.path() / "system.yaml"), "");
  auto shown = Send(*alice, Req("show_editor"));
  ASSERT_TRUE(Ok(shown));
  EXPECT_EQ(Body(shown).value("editor", ""), "nano");
  EXPECT_TRUE(Body(shown).value("installed", false));
  ASSERT_TRUE(Ok(Send(*alice, Req("edit", {}, "alice"))));
  auto cleared = Send(*alice, Req("editor_clear"));
  ASSERT_TRUE(Ok(cleared)) << Explain(cleared);
  EXPECT_EQ(Body(Send(*alice, Req("show_editor"))).value("editor", "x"),
            "");
}

TEST(FwEditLock, ShowEditorListsEveryEditorWithItsPackage) {
  Box box;
  box.UseEditor(box.ScriptEditor("e", "default drop\n"));
  auto alice = box.Transport();
  auto shown = Send(*alice, Req("show_editor"));
  ASSERT_TRUE(Ok(shown));
  const auto j = Body(shown);
  EXPECT_EQ(j.value("editor", ""), "nano");
  std::set<std::string> names;
  for (const auto& e : j["editors"]) {
    names.insert(e.value("name", ""));
    if (e.value("name", "") == "nvim") {
      EXPECT_EQ(e.value("package", ""), "neovim");
      EXPECT_FALSE(e.value("installed", true));
    }
  }
  EXPECT_EQ(names, (std::set<std::string>{"nano", "vim", "vi", "nvim",
                                          "emacs", "mg", "zile"}));
}

// ── The console's terminal: the sandbox's side of it ────────────

TEST(FwEditLock, LockedRunsTheEditorThroughTheSandboxUnit) {
  Box box;
  box.Lock();
  box.UseEditor(box.ScriptEditor("good",
                                 "default drop\nallow if pkt.dst_port == 22\n"));
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto edited = Send(*alice, Req("edit", {}, "alice"));
  ASSERT_TRUE(Ok(edited)) << Explain(edited);
  EXPECT_TRUE(Body(edited).value("sandboxed", false));
  EXPECT_NE(Body(edited).value("diff", "").find("+"), std::string::npos);
  EXPECT_NE(Read(box.policy()).find("dst_port == 22"), std::string::npos);
  const auto args = Read(box.path() / "systemd-run.args");
  for (const char* want :
       {"--pty", "--wait", "DynamicUser=yes", "PrivateNetwork=yes",
        "ProtectSystem=strict", "ProtectHome=yes", "NoNewPrivileges=yes",
        "CapabilityBoundingSet=", "SHELL=/usr/sbin/nologin", "-R"}) {
    EXPECT_NE(args.find(want), std::string::npos) << want << "\n" << args;
  }
  // The copy's directory is gone afterwards.
  EXPECT_TRUE(fs::is_empty(box.path() / "run-f-edit"));
}

TEST(FwEditLock, LockedRefusesACopyReplacedWithALink) {
  // The sudoedit checks, end to end: an editor that leaves a link to
  // a secret where its copy was gets nothing read.
  Box box;
  box.Lock();
  Write(box.path() / "secret", "SECRET default drop\n");
  auto evil = box.path() / "evil";
  MakeExecutable(evil, std::format("#!/bin/sh\nrm \"$1\"\nln -s {} \"$1\"\n",
                                   (box.path() / "secret").string()));
  box.UseEditor(evil.string());
  const auto before = Read(box.policy());
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto edited = Send(*alice, Req("edit", {}, "alice"));
  ASSERT_FALSE(Ok(edited));
  EXPECT_EQ(Err(edited), "edit_refused");
  EXPECT_NE(Explain(edited).find("symbolic link"), std::string::npos)
      << Explain(edited);
  EXPECT_EQ(Read(box.policy()), before);
}

TEST(FwEditLock, LockedWithoutTheSandboxHasNoEditor) {
  Box box;
  box.Lock();
  fs::remove(box.path() / "systemd-run");
  box.UseEditor(box.ScriptEditor("good", "default drop\n"));
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto edited = Send(*alice, Req("edit", {}, "alice"));
  ASSERT_FALSE(Ok(edited));
  EXPECT_EQ(Err(edited), "no_sandbox");
}

// ── A policy in several files ───────────────────────────────────

// `edit <zone>` opens that zone's file, `edit main` main.fw; a save is
// checked with the other files and lands in its own file alone.
TEST(FwEditLock, EditOpensAZonesFileOrMainInAPolicyDirectory) {
  Box box;
  const auto dir = box.MakeDirectory();
  box.UseEditor(box.ScriptEditor(
      "lan-editor",
      "@xdp(lan)\nallow if pkt.proto == tcp and pkt.dst_port == 22\n"
      "default drop\n"));
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto edited = Send(*alice, Req("edit", {"lan"}, "alice"));
  ASSERT_TRUE(Ok(edited)) << Explain(edited);
  EXPECT_EQ(Body(edited).value("file", ""),
            (dir / "zones" / "lan.fw").string());
  EXPECT_NE(Read(dir / "zones" / "lan.fw").find("dst_port == 22"),
            std::string::npos);
  EXPECT_EQ(Read(dir / "main.fw"), "zone lan = [lo]\n");
  // A new zone's file is made with its block.
  box.UseEditor(box.ScriptEditor("keep-editor", "@xdp(dmz)\ndefault drop\n"));
  ASSERT_TRUE(Ok(Send(*alice, Req("edit", {"dmz"}, "alice"))));
  EXPECT_EQ(Read(dir / "zones" / "dmz.fw"), "@xdp(dmz)\ndefault drop\n");
  // `edit` alone, and `edit main`, are main.fw.
  box.UseEditor(box.ScriptEditor(
      "main-editor", "zone lan = [lo]\nzone dmz = [lo2]\n"));
  auto main = Send(*alice, Req("edit", {"main"}, "alice"));
  ASSERT_TRUE(Ok(main)) << Explain(main);
  EXPECT_EQ(Read(dir / "main.fw"), "zone lan = [lo]\nzone dmz = [lo2]\n");
  // A file of another name is made and imported, the zone files'
  // import lines put in main.fw first: the same text.
  box.UseEditor(box.ScriptEditor("tables-editor", "# tables\n"));
  ASSERT_TRUE(Ok(Send(*alice, Req("edit", {"tables.fw"}, "alice"))));
  EXPECT_EQ(Read(dir / "tables.fw"), "# tables\n");
  EXPECT_EQ(Read(dir / "main.fw"),
            "zone lan = [lo]\nzone dmz = [lo2]\nimport \"zones/lan.fw\"\n"
            "import \"zones/dmz.fw\"\nimport \"tables.fw\"\n");
  // Nothing that is not a policy file's path can be named.
  for (const char* bad :
       {"Lan", "../x", "zones/../main.fw", "x.txt", ".x.fw", "/etc/x.fw"}) {
    auto refused = Send(*alice, Req("edit", {bad}, "alice"));
    ASSERT_FALSE(Ok(refused)) << bad;
    EXPECT_EQ(Err(refused), "bad_argument") << bad;
  }
}

TEST(FwEditLock, ABrokenZoneFileIsRefusedAndTheFileIsUntouched) {
  Box box;
  const auto dir = box.MakeDirectory();
  const auto before = Read(dir / "zones" / "lan.fw");
  box.UseEditor(box.ScriptEditor("bad-zone-editor",
                                 "@xdp(lan)\nBROKEN nonsense\n"));
  auto alice = box.Transport();
  ASSERT_TRUE(Ok(Send(*alice, Req("configure", {}, "alice"))));
  auto edited = Send(*alice, Req("edit", {"lan"}, "alice"));
  ASSERT_FALSE(Ok(edited)) << Text(edited);
  EXPECT_EQ(Err(edited), "validation_failed");
  EXPECT_EQ(Read(dir / "zones" / "lan.fw"), before);
}

}  // namespace
