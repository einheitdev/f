/// @file test_confirm_window.cc
/// @brief The confirm window of a policy change, with no bundle and
/// no root: who opened it, what goes back, and the four ways it ends.
///
/// `fd` had no test of this at all, because the window lived in the
/// middle of the control switch and needed a loaded engine. The
/// compiler, the kernel, the files and the clock are handed in here.

#include <gtest/gtest.h>

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/policy_confirm.h"
#include "f/protocol.h"
#include "f/watcher.h"

namespace {

using f::ApplyConfirmed;
using f::ConfirmDeps;
using f::ConfirmOutcome;
using f::ConfirmPolicy;
using f::ConfirmReload;
using f::ConfirmRequest;
using f::ConfirmStatus;
using f::ConfirmTick;
using f::ExtendConfirm;
using f::IsPolicySourcePath;
using f::ParseConfirmRequest;
using f::ParseExtendRequest;
using f::PolicyConfirm;
using f::RevertNow;
using json = nlohmann::json;

/// A box that is all bookkeeping: files in a map, bundles as names.
struct FakeBox {
  std::map<std::string, std::string> files{
      {"/etc/f/rules.fw", "default drop\n"}};
  std::string current = "v1";
  int compiles = 0;
  std::int64_t now = 1000;
  bool compile_fails = false;
  bool revert_fails = false;
  std::string unwritable;
  bool autoreload = false;
  int rebaselined = 0;
  std::vector<std::string> reverted_to;
  /// The box's change rules, as the file's text.
  std::string rules;
  /// The policy source, and every switch of it, in order.
  std::string source = "/etc/f/rules.fw";
  std::vector<std::string> switched;
  bool switch_fails = false;

  auto Deps() -> ConfirmDeps {
    ConfirmDeps d;
    d.reload = [this]() -> std::expected<ConfirmReload, std::string> {
      if (compile_fails) {
        return std::unexpected(
            R"({"error":"error: 3:1: no such zone","stage":"compile"})");
      }
      current = "v" + std::to_string(2 + compiles++);
      return ConfirmReload{.version = current, .program_updated = true};
    };
    d.revert = [this](const std::string& v)
        -> std::expected<void, std::string> {
      if (revert_fails) return std::unexpected("bundle is gone");
      reverted_to.push_back(v);
      current = v;
      return {};
    };
    d.current_version = [this] { return current; };
    d.now_s = [this] { return now; };
    d.source_root = "/etc/f";
    d.read_file = [this](const std::string& p)
        -> std::optional<std::string> {
      const auto it = files.find(p);
      if (it == files.end()) return std::nullopt;
      return it->second;
    };
    d.write_file = [this](const std::string& p, const std::string& t) {
      if (p == unwritable) return std::string("read-only file system");
      files[p] = t;
      return std::string();
    };
    d.remove_file = [this](const std::string& p) {
      files.erase(p);
      return std::string();
    };
    d.source_changed = [this] { ++rebaselined; };
    d.source = source;
    d.policy_dir = "policy";
    d.set_source = [this](const std::string& p) {
      if (switch_fails) return std::string("fd.yaml is read-only");
      source = p;
      switched.push_back(p);
      return std::string();
    };
    d.autoreload = [this] { return autoreload; };
    d.rules = [this] {
      return f::sysconfig::ParseChangeRules(rules,
                                            "/etc/f/change-rules.yaml");
    };
    return d;
  }
};

auto Request(int minutes, const std::string& who = "alice")
    -> ConfirmRequest {
  ConfirmRequest r;
  r.minutes = minutes;
  r.who = who;
  r.from = "cli";
  r.summary = "allow tcp 443 in lan";
  r.id = "c-1";
  return r;
}

// -- the payload -------------------------------------------------------

TEST(ConfirmRequestParse, ABareNumberIsWhatOlderClientsSend) {
  auto r = ParseConfirmRequest("5");
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->minutes, 5);
  EXPECT_TRUE(r->who.empty());
  EXPECT_TRUE(r->files.empty());
}

TEST(ConfirmRequestParse, TheOldRefusalKeepsItsWords) {
  for (const char* bad : {"0", "1441", "soon", "", "-3", "5 minutes"}) {
    auto r = ParseConfirmRequest(bad);
    ASSERT_FALSE(r.has_value()) << bad;
    EXPECT_NE(r.error().find("window must be 1-1440 minutes"),
              std::string::npos)
        << r.error();
  }
}

TEST(ConfirmRequestParse, AnObjectNamesWhoAndCarriesTheSource) {
  const json j = {{"minutes", 10},
                  {"who", "alice"},
                  {"from", "cli"},
                  {"summary", "one rule"},
                  {"id", "x"},
                  {"files", {{"/etc/f/rules.fw", "default allow\n"}}},
                  {"remove", {"/etc/f/tests/old.pkt"}},
                  {"before", {{"/etc/f/extra.fw", nullptr}}}};
  auto r = ParseConfirmRequest(j.dump());
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->minutes, 10);
  EXPECT_EQ(r->who, "alice");
  ASSERT_EQ(r->files.size(), 1u);
  EXPECT_EQ(r->files[0].second, "default allow\n");
  ASSERT_EQ(r->remove.size(), 1u);
  ASSERT_EQ(r->before.size(), 1u);
  EXPECT_FALSE(r->before[0].second.has_value());
}

TEST(ConfirmRequestParse, AnObjectIsHeldToItsShape) {
  EXPECT_FALSE(ParseConfirmRequest("{}").has_value());
  EXPECT_FALSE(ParseConfirmRequest(R"({"minutes":"5"})").has_value());
  EXPECT_FALSE(ParseConfirmRequest(R"({"minutes":0})").has_value());
  EXPECT_FALSE(
      ParseConfirmRequest(R"({"minutes":5,"files":["a"]})").has_value());
  EXPECT_FALSE(ParseConfirmRequest(R"({"minutes":5,"files":{"/a.fw":1}})")
                   .has_value());
  EXPECT_FALSE(ParseConfirmRequest("{not json").has_value());
}

TEST(ConfirmRequestParse, ExtendTakesANumberOrAnObject) {
  auto a = ParseExtendRequest("15");
  ASSERT_TRUE(a.has_value());
  EXPECT_EQ(a->first, 15);
  auto b = ParseExtendRequest(R"({"minutes":20,"who":"bob"})");
  ASSERT_TRUE(b.has_value());
  EXPECT_EQ(b->first, 20);
  EXPECT_EQ(b->second, "bob");
  EXPECT_FALSE(ParseExtendRequest("0").has_value());
  EXPECT_FALSE(ParseExtendRequest(R"({"who":"bob"})").has_value());
}

TEST(ConfirmRequestParse, WhoIsOptionalEverywhere) {
  EXPECT_EQ(f::ParseWho(""), "");
  EXPECT_EQ(f::ParseWho("garbage"), "");
  EXPECT_EQ(f::ParseWho(R"({"who":"carol"})"), "carol");
}

// -- which files fd will write ----------------------------------------

TEST(PolicySourcePath, OnlyThePolicysOwnFiles) {
  EXPECT_TRUE(IsPolicySourcePath("/etc/f", "/etc/f/rules.fw"));
  EXPECT_TRUE(IsPolicySourcePath("/etc/f", "/etc/f/tests/ssh.pkt"));
  EXPECT_TRUE(IsPolicySourcePath("/etc/f/", "/etc/f/rules.fw"));
  for (const char* no :
       {"/etc/passwd", "/etc/f/fd.yaml", "/etc/f/system.yaml",
        "/etc/f/../shadow.fw", "/etc/f/./rules.fw", "rules.fw",
        "/etc/f/sub/rules.fw", "/etc/f/tests/x.fw", "/etc/f/x.pkt",
        "/etc/f/tests/../rules.fw", "/etc/f/.hidden.fw", "/etc/f/.fw",
        "/etc/f//rules.fw", "/etc/f/tests/deep/x.pkt", ""}) {
    EXPECT_FALSE(IsPolicySourcePath("/etc/f", no)) << no;
  }
  EXPECT_FALSE(IsPolicySourcePath("", "/etc/f/rules.fw"));
}

// A policy directory's files are its files, by any name a policy file
// may have in it (main.fw imports them), and nothing else in it is: not
// another kind of file, not a hidden one, not a way out of it.
TEST(PolicySourcePath, APolicyDirectorysFilesAndNothingElse) {
  for (const char* yes :
       {"/etc/f/policy/main.fw", "/etc/f/policy/zones/wan.fw",
        "/etc/f/policy/zones/guest_net2.fw", "/etc/f/tests/ssh.pkt",
        "/etc/f/rules.fw", "/etc/f/policy/rules.fw",
        "/etc/f/policy/office.fw", "/etc/f/policy/servers/Web-1.fw",
        "/etc/f/policy/zones/a/b.fw", "/etc/f/policy/zones/1x.fw",
        "/etc/f/policy/a/b/c/d/e/f/g/h.fw"}) {
    EXPECT_TRUE(IsPolicySourcePath("/etc/f", yes)) << yes;
  }
  for (const char* no :
       {"/etc/f/policy/zones/wan.pkt", "/etc/f/policy/zones/../main.fw",
        "/etc/f/policy/../fd.fw", "/etc/f/policy/zones/.wan.fw",
        "/etc/f/policy/tests/x.pkt", "/etc/f/other/main.fw",
        "/etc/f/policyx/main.fw", "/etc/f/policy//main.fw",
        "/etc/f/policy/zones/x.fw.bak", "/etc/f/policy/a b.fw",
        "/etc/f/policy/-x.fw", "/etc/f/policy/servers/",
        "/etc/f/policy/a/b/c/d/e/f/g/h/i.fw", "/etc/f/policy/notes.txt",
        "/etc/f/policy/.fw"}) {
    EXPECT_FALSE(IsPolicySourcePath("/etc/f", no)) << no;
  }
  // Another name for the directory is its own.
  EXPECT_TRUE(IsPolicySourcePath("/srv/fw", "/srv/fw/net/main.fw", "net"));
  EXPECT_FALSE(IsPolicySourcePath("/srv/fw", "/srv/fw/policy/main.fw",
                                  "net"));
}

TEST(PolicySourcePath, TheSourceIsAFileOrThePolicyDirectory) {
  EXPECT_TRUE(f::IsPolicySourceRoot("/etc/f", "/etc/f/policy"));
  EXPECT_TRUE(f::IsPolicySourceRoot("/etc/f", "/etc/f/rules.fw"));
  for (const char* no :
       {"/etc/f/policy/", "/etc/f/other", "/etc/f/policy/main.fw",
        "/etc/passwd", "/etc/f/../f/policy", "/etc/f/.fw", "policy",
        "/etc/f/tests"}) {
    EXPECT_FALSE(f::IsPolicySourceRoot("/etc/f", no)) << no;
  }
}

// What one request may carry: a policy file of more than 4 MiB is
// refused before anything is written, whatever the sum.
TEST(ConfirmRequestParse, AFileOverItsSizeIsRefused) {
  const json big = {{"minutes", 5},
                    {"files",
                     {{"/etc/f/policy/zones/wan.fw",
                       std::string(4 * 1024 * 1024 + 1, '#')}}}};
  const auto parsed = ParseConfirmRequest(big.dump());
  ASSERT_FALSE(parsed.has_value());
  EXPECT_NE(parsed.error().find("at most"), std::string::npos);
  const json with_source = {{"minutes", 5}, {"source", "/etc/f/policy"}};
  EXPECT_EQ(ParseConfirmRequest(with_source.dump())->source,
            "/etc/f/policy");
}

// A split: the directory written, the one file removed, the source
// switched, and on a revert all three put back.
TEST(ConfirmWindow, ASplitSwitchesTheSourceAndARevertSwitchesItBack) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(5);
  req.files = {{"/etc/f/policy/main.fw", "zone wan = [eth0]\n"},
               {"/etc/f/policy/zones/wan.fw", "@xdp(wan)\ndefault drop\n"}};
  req.remove = {"/etc/f/rules.fw"};
  req.source = "/etc/f/policy";
  const auto reply = ApplyConfirmed(&state, &last, box.Deps(), req);
  ASSERT_FALSE(reply.contains("error")) << reply.dump();
  EXPECT_EQ(reply["source"], "/etc/f/policy");
  EXPECT_EQ(box.source, "/etc/f/policy");
  EXPECT_EQ(box.files.count("/etc/f/rules.fw"), 0u);
  EXPECT_EQ(state.restore_source, "/etc/f/rules.fw");
  json status;
  ConfirmStatus(state, last, 1000, &status);
  EXPECT_EQ(status["policy_restore_source"], "/etc/f/rules.fw");
  const auto back = RevertNow(&state, &last, box.Deps(), "bob");
  ASSERT_FALSE(back.contains("error")) << back.dump();
  EXPECT_EQ(box.source, "/etc/f/rules.fw");
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");
  EXPECT_EQ(box.files.count("/etc/f/policy/main.fw"), 0u);
  EXPECT_EQ(box.files.count("/etc/f/policy/zones/wan.fw"), 0u);
}

// The deadline does what revert now does, the source included; a split
// that does not compile switches nothing and leaves nothing.
TEST(ConfirmWindow, TheDeadlineSwitchesBackAndAFailedSplitLeavesNothing) {
  {
    FakeBox box;
    PolicyConfirm state;
    ConfirmOutcome last;
    auto req = Request(1);
    req.files = {{"/etc/f/policy/main.fw", "zone wan = [eth0]\n"}};
    req.remove = {"/etc/f/rules.fw"};
    req.source = "/etc/f/policy";
    ASSERT_FALSE(ApplyConfirmed(&state, &last, box.Deps(), req)
                     .contains("error"));
    box.now = 1060;
    ASSERT_TRUE(ConfirmTick(&state, &last, box.Deps()).has_value());
    EXPECT_EQ(box.source, "/etc/f/rules.fw");
    EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");
  }
  {
    FakeBox box;
    box.compile_fails = true;
    PolicyConfirm state;
    ConfirmOutcome last;
    auto req = Request(5);
    req.files = {{"/etc/f/policy/main.fw", "zone wan = [eth0]\n"}};
    req.remove = {"/etc/f/rules.fw"};
    req.source = "/etc/f/policy";
    const auto reply = ApplyConfirmed(&state, &last, box.Deps(), req);
    ASSERT_TRUE(reply.contains("error"));
    EXPECT_EQ(box.source, "/etc/f/rules.fw");
    EXPECT_EQ(box.switched,
              (std::vector<std::string>{"/etc/f/policy", "/etc/f/rules.fw"}));
    EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");
    EXPECT_EQ(box.files.count("/etc/f/policy/main.fw"), 0u);
    EXPECT_FALSE(state.armed);
  }
}

// Refused before anything is touched: a source that is not this box's
// file or policy directory, a file outside the directory's names, and a
// switch fd cannot make.
TEST(ConfirmWindow, ASwitchElsewhereIsRefusedBeforeAnything) {
  for (const auto& [source, file] :
       std::vector<std::pair<std::string, std::string>>{
           {"/etc/f/elsewhere", "/etc/f/policy/main.fw"},
           {"/etc/f/policy", "/etc/f/policy/zones/../../shadow.fw"},
           {"/etc/f/policy", "/etc/f/policy/notes.txt"}}) {
    FakeBox box;
    PolicyConfirm state;
    ConfirmOutcome last;
    auto req = Request(5);
    req.files = {{file, "x\n"}};
    req.source = source;
    const auto reply = ApplyConfirmed(&state, &last, box.Deps(), req);
    EXPECT_TRUE(reply.contains("error")) << source << " " << file;
    EXPECT_EQ(box.source, "/etc/f/rules.fw");
    EXPECT_EQ(box.files.size(), 1u);
  }
  FakeBox box;
  box.switch_fails = true;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(5);
  req.files = {{"/etc/f/policy/main.fw", "zone wan = [eth0]\n"}};
  req.remove = {"/etc/f/rules.fw"};
  req.source = "/etc/f/policy";
  const auto reply = ApplyConfirmed(&state, &last, box.Deps(), req);
  ASSERT_TRUE(reply.contains("error"));
  EXPECT_NE(reply["error"].get<std::string>().find("read-only"),
            std::string::npos);
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");
  EXPECT_EQ(box.files.count("/etc/f/policy/main.fw"), 0u);
  EXPECT_EQ(box.compiles, 0);
}

// -- apply -------------------------------------------------------------

TEST(ConfirmWindow, AnApplyRecordsWhoAndWhatGoesBack) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(5);
  req.files = {{"/etc/f/rules.fw", "default allow\n"},
               {"/etc/f/tests/new.pkt", "case\n"}};
  const auto reply = ApplyConfirmed(&state, &last, box.Deps(), req);
  ASSERT_FALSE(reply.contains("error")) << reply.dump();
  EXPECT_EQ(reply["revert_to"], "v1");
  EXPECT_EQ(reply["version"], "v2");
  EXPECT_EQ(reply["window_s"], 300);
  EXPECT_EQ(reply["confirm_required"], true);
  EXPECT_EQ(reply["who"], "alice");
  EXPECT_TRUE(state.armed);
  EXPECT_EQ(state.deadline_s, 1300);
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default allow\n");
  // fd wrote the file itself, so the watcher is told it was fd.
  EXPECT_GE(box.rebaselined, 1);

  json status;
  ConfirmStatus(state, last, 1060, &status);
  EXPECT_EQ(status["policy_unconfirmed"], true);
  EXPECT_EQ(status["policy_pending_by"], "alice");
  EXPECT_EQ(status["policy_pending_from"], "cli");
  EXPECT_EQ(status["policy_pending_summary"], "allow tcp 443 in lan");
  EXPECT_EQ(status["policy_revert_in_s"], 240);
  EXPECT_EQ(status["policy_restores_source"], true);
}

TEST(ConfirmWindow, AnOlderClientsApplyStillOpensAWindow) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto parsed = ParseConfirmRequest("3");
  ASSERT_TRUE(parsed.has_value());
  const auto reply = ApplyConfirmed(&state, &last, box.Deps(), *parsed);
  ASSERT_FALSE(reply.contains("error")) << reply.dump();
  // The fields an 0.16 client reads.
  for (const char* key : {"status", "version", "program_updated",
                          "confirm_required", "revert_to", "window_s"}) {
    EXPECT_TRUE(reply.contains(key)) << key;
  }
  EXPECT_EQ(reply["restores_source"], false);
  EXPECT_EQ(box.rebaselined, 0);
}

TEST(ConfirmWindow, APolicyThatDoesNotCompileLeavesNothingBehind) {
  FakeBox box;
  box.compile_fails = true;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(5);
  req.files = {{"/etc/f/rules.fw", "allow if nonsense\n"},
               {"/etc/f/extra.fw", "x\n"}};
  const auto reply = ApplyConfirmed(&state, &last, box.Deps(), req);
  ASSERT_TRUE(reply.contains("error"));
  // The compiler's own words and stage, as a plain reload gives them.
  EXPECT_EQ(reply["stage"], "compile");
  EXPECT_NE(reply["error"].get<std::string>().find("3:1"),
            std::string::npos);
  EXPECT_EQ(reply["source_restored"], true);
  EXPECT_FALSE(state.armed);
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");
  EXPECT_EQ(box.files.count("/etc/f/extra.fw"), 0u);
  EXPECT_EQ(box.current, "v1");
}

TEST(ConfirmWindow, AFileThatCannotBeWrittenUndoesTheOnesThatWere) {
  FakeBox box;
  box.unwritable = "/etc/f/zz.fw";
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(5);
  req.files = {{"/etc/f/rules.fw", "default allow\n"},
               {"/etc/f/zz.fw", "x\n"}};
  const auto reply = ApplyConfirmed(&state, &last, box.Deps(), req);
  ASSERT_TRUE(reply.contains("error"));
  EXPECT_NE(reply["error"].get<std::string>().find("could not write "
                                                    "/etc/f/zz.fw"),
            std::string::npos)
      << reply.dump();
  EXPECT_FALSE(state.armed);
  EXPECT_EQ(box.compiles, 0);
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");
}

TEST(ConfirmWindow, AFileOutsideThePolicyIsRefusedBeforeAnything) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  for (int form = 0; form < 3; ++form) {
    auto req = Request(5);
    if (form == 0) req.files = {{"/etc/shadow", "x"}};
    if (form == 1) req.remove = {"/etc/f/fd.yaml"};
    if (form == 2) req.before = {{"/etc/f/../passwd", std::nullopt}};
    const auto reply = ApplyConfirmed(&state, &last, box.Deps(), req);
    ASSERT_TRUE(reply.contains("error")) << form;
    EXPECT_NE(reply["error"].get<std::string>().find(
                  "not a file of this box's policy"),
              std::string::npos);
  }
  EXPECT_EQ(box.compiles, 0);
  EXPECT_EQ(box.files.size(), 1u);
}

TEST(ConfirmWindow, ABoxWithNoCurrentBundleHasNoWayBack) {
  FakeBox box;
  box.current.clear();
  PolicyConfirm state;
  ConfirmOutcome last;
  const auto reply = ApplyConfirmed(&state, &last, box.Deps(), Request(5));
  ASSERT_TRUE(reply.contains("error"));
  EXPECT_NE(reply["error"].get<std::string>().find("nothing to revert to"),
            std::string::npos);
  EXPECT_EQ(box.compiles, 0);
}

// -- the four ways a window ends ---------------------------------------

TEST(ConfirmWindow, ConfirmKeepsItAndSaysWhoseItWas) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(5);
  req.files = {{"/etc/f/rules.fw", "default allow\n"}};
  req.facts.comment = "open 443 for the web server";
  ApplyConfirmed(&state, &last, box.Deps(), req);
  box.now = 1100;
  const auto reply = ConfirmPolicy(&state, &last, box.Deps(), "bob");
  ASSERT_FALSE(reply.contains("error")) << reply.dump();
  EXPECT_EQ(reply["confirmed"], "v2");
  EXPECT_EQ(reply["applied_by"], "alice");
  EXPECT_FALSE(state.armed);
  EXPECT_TRUE(state.restore.empty());
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default allow\n");
  EXPECT_EQ(last.state, "confirmed");
  EXPECT_EQ(last.ended_by, "bob");
  EXPECT_EQ(last.who, "alice");

  json status;
  ConfirmStatus(state, last, 1101, &status);
  EXPECT_EQ(status["policy_unconfirmed"], false);
  EXPECT_FALSE(status.contains("policy_pending_by"));
  EXPECT_EQ(status["policy_last_change"]["state"], "confirmed");
  EXPECT_EQ(status["policy_last_change"]["ended_by"], "bob");
  // What it was for outlives the window, for the configuration's
  // history to say.
  EXPECT_EQ(status["policy_last_change"]["comment"],
            "open 443 for the web server");
}

TEST(ConfirmWindow, ConfirmWithNothingWaitingKeepsItsOldWords) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  const auto reply = ConfirmPolicy(&state, &last, box.Deps(), "bob");
  EXPECT_EQ(reply["error"], "no policy is waiting to be confirmed");
}

TEST(ConfirmWindow, RevertNowPutsTheBundleAndTheFilesBack) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(5);
  req.files = {{"/etc/f/rules.fw", "default allow\n"},
               {"/etc/f/tests/new.pkt", "case\n"}};
  ApplyConfirmed(&state, &last, box.Deps(), req);
  const int before = box.rebaselined;
  const auto reply = RevertNow(&state, &last, box.Deps(), "bob");
  ASSERT_FALSE(reply.contains("error")) << reply.dump();
  EXPECT_EQ(reply["reverted_to"], "v1");
  EXPECT_EQ(reply["abandoned"], "v2");
  EXPECT_EQ(reply["source_restored"].size(), 2u);
  EXPECT_TRUE(reply["source_errors"].empty());
  EXPECT_EQ(box.current, "v1");
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");
  // A file the change created is gone again.
  EXPECT_EQ(box.files.count("/etc/f/tests/new.pkt"), 0u);
  EXPECT_GT(box.rebaselined, before);
  EXPECT_FALSE(state.armed);
  EXPECT_EQ(last.state, "reverted");
  EXPECT_EQ(last.ended_by, "bob");
  // Nothing fires later.
  box.now = 99999;
  EXPECT_FALSE(ConfirmTick(&state, &last, box.Deps()).has_value());
  EXPECT_EQ(box.reverted_to.size(), 1u);
}

TEST(ConfirmWindow, ARevertThatFailsLeavesTheWindowOpen) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(5);
  req.files = {{"/etc/f/rules.fw", "default allow\n"}};
  ApplyConfirmed(&state, &last, box.Deps(), req);
  box.revert_fails = true;
  const auto reply = RevertNow(&state, &last, box.Deps(), "bob");
  ASSERT_TRUE(reply.contains("error"));
  EXPECT_NE(reply["error"].get<std::string>().find("REVERT FAILED"),
            std::string::npos);
  EXPECT_TRUE(state.armed);
  // The file is the text of what is still running.
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default allow\n");
}

TEST(ConfirmWindow, RevertWithNothingWaitingIsRefused) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  EXPECT_TRUE(RevertNow(&state, &last, box.Deps(), "bob").contains("error"));
  EXPECT_TRUE(ExtendConfirm(&state, box.Deps(), 5, "bob").contains("error"));
}

TEST(ConfirmWindow, ExtendMovesTheDeadlineAndCompilesNothing) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  ApplyConfirmed(&state, &last, box.Deps(), Request(5));
  const int compiles = box.compiles;
  box.now = 1200;
  const auto reply = ExtendConfirm(&state, box.Deps(), 30, "bob");
  ASSERT_FALSE(reply.contains("error")) << reply.dump();
  EXPECT_EQ(reply["window_s"], 1800);
  EXPECT_EQ(state.deadline_s, 3000);
  EXPECT_EQ(state.revert_to, "v1");
  EXPECT_EQ(state.who, "alice");
  EXPECT_EQ(box.compiles, compiles);
  // The old deadline passes and nothing happens.
  box.now = 1400;
  EXPECT_FALSE(ConfirmTick(&state, &last, box.Deps()).has_value());
  EXPECT_TRUE(ExtendConfirm(&state, box.Deps(), 0, "bob").contains("error"));
  EXPECT_TRUE(
      ExtendConfirm(&state, box.Deps(), 1441, "bob").contains("error"));
}

TEST(ConfirmWindow, TheDeadlineRevertsAndPutsTheFilesBack) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(1);
  req.files = {{"/etc/f/rules.fw", "default allow\n"}};
  ApplyConfirmed(&state, &last, box.Deps(), req);
  box.now = 1059;
  EXPECT_FALSE(ConfirmTick(&state, &last, box.Deps()).has_value());
  box.now = 1060;
  const auto line = ConfirmTick(&state, &last, box.Deps());
  ASSERT_TRUE(line.has_value());
  EXPECT_FALSE(line->first) << line->second;
  EXPECT_NE(line->second.find("never confirmed"), std::string::npos);
  EXPECT_EQ(box.current, "v1");
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");
  EXPECT_FALSE(state.armed);
  EXPECT_EQ(last.state, "expired");
  EXPECT_EQ(last.ended_by, "fd");
  EXPECT_EQ(last.who, "alice");
  // Once.
  box.now = 2000;
  EXPECT_FALSE(ConfirmTick(&state, &last, box.Deps()).has_value());
}

TEST(ConfirmWindow, ADeadlineRevertThatFailsDoesNotTryForever) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(1);
  req.files = {{"/etc/f/rules.fw", "default allow\n"}};
  ApplyConfirmed(&state, &last, box.Deps(), req);
  box.revert_fails = true;
  box.now = 1060;
  const auto line = ConfirmTick(&state, &last, box.Deps());
  ASSERT_TRUE(line.has_value());
  EXPECT_TRUE(line->first);
  EXPECT_NE(line->second.find("REVERT FAILED"), std::string::npos);
  EXPECT_FALSE(state.armed);
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default allow\n");
  EXPECT_FALSE(ConfirmTick(&state, &last, box.Deps()).has_value());
}

// -- the way back does not move ----------------------------------------

TEST(ConfirmWindow, ASecondApplyKeepsTheFirstWayBack) {
  FakeBox box;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto first = Request(5);
  first.files = {{"/etc/f/rules.fw", "default allow\n"}};
  ApplyConfirmed(&state, &last, box.Deps(), first);
  auto second = Request(5, "bob");
  second.files = {{"/etc/f/rules.fw", "allow if true\n"},
                  {"/etc/f/extra.fw", "x\n"}};
  const auto reply = ApplyConfirmed(&state, &last, box.Deps(), second);
  ASSERT_FALSE(reply.contains("error")) << reply.dump();
  EXPECT_EQ(reply["revert_to"], "v1");
  RevertNow(&state, &last, box.Deps(), "bob");
  EXPECT_EQ(box.current, "v1");
  // What it was before the FIRST apply, not between the two.
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");
  EXPECT_EQ(box.files.count("/etc/f/extra.fw"), 0u);
}

// -- a client that wrote the files itself ------------------------------

TEST(ConfirmWindow, BeforeIsWhatGoesBackWhenTheClientWroteTheFiles) {
  FakeBox box;
  // The CLI's session already put its candidate on disk.
  box.files["/etc/f/rules.fw"] = "default allow\n";
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(5);
  req.before = {{"/etc/f/rules.fw", std::string("default drop\n")},
                {"/etc/f/added.fw", std::nullopt}};
  box.files["/etc/f/added.fw"] = "y\n";
  const auto reply = ApplyConfirmed(&state, &last, box.Deps(), req);
  ASSERT_FALSE(reply.contains("error")) << reply.dump();
  EXPECT_FALSE(reply.contains("warning"));
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default allow\n");
  RevertNow(&state, &last, box.Deps(), "alice");
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");
  EXPECT_EQ(box.files.count("/etc/f/added.fw"), 0u);
}

TEST(ConfirmWindow, BeforeWithAutoreloadOnSaysTheWayBackMayBeTheChange) {
  FakeBox box;
  box.autoreload = true;
  PolicyConfirm state;
  ConfirmOutcome last;
  auto req = Request(5);
  req.before = {{"/etc/f/rules.fw", std::string("default drop\n")}};
  const auto reply = ApplyConfirmed(&state, &last, box.Deps(), req);
  ASSERT_FALSE(reply.contains("error"));
  ASSERT_TRUE(reply.contains("warning"));
  EXPECT_NE(reply["warning"].get<std::string>().find("autoreload"),
            std::string::npos);
}

// -- the real files ----------------------------------------------------

class SourceFiles : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("f_confirm_" + std::to_string(::getpid()));
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
  }
  void TearDown() override { std::filesystem::remove_all(dir_); }
  std::filesystem::path dir_;
};

TEST_F(SourceFiles, AWriteKeepsTheModeAndLeavesNoTemporary) {
  const auto path = (dir_ / "rules.fw").string();
  { std::ofstream(path) << "old\n"; }
  ::chmod(path.c_str(), 0640);
  EXPECT_EQ(f::WriteSourceFile(path, "new\n"), "");
  EXPECT_EQ(f::ReadSourceFile(path).value_or(""), "new\n");
  struct stat st{};
  ASSERT_EQ(::stat(path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 07777, 0640u);
  int entries = 0;
  for (const auto& e : std::filesystem::directory_iterator(dir_)) {
    (void)e;
    ++entries;
  }
  EXPECT_EQ(entries, 1);
}

TEST_F(SourceFiles, ANewFileInANewDirectoryIsMade) {
  const auto path = (dir_ / "tests" / "a.pkt").string();
  EXPECT_FALSE(f::ReadSourceFile(path).has_value());
  EXPECT_EQ(f::WriteSourceFile(path, "case\n"), "");
  EXPECT_EQ(f::ReadSourceFile(path).value_or(""), "case\n");
  EXPECT_EQ(f::RemoveSourceFile(path), "");
  EXPECT_FALSE(f::ReadSourceFile(path).has_value());
  // Removing what is not there is not an error.
  EXPECT_EQ(f::RemoveSourceFile(path), "");
}

// A nested file taken away takes the directories it leaves empty, up
// to the root and not the root.
TEST_F(SourceFiles, ARemovalTakesTheEmptyDirectoriesUpToTheRoot) {
  const auto root = dir_.string();
  const auto web = (dir_ / "policy" / "servers" / "a" / "web.fw").string();
  const auto main = (dir_ / "policy" / "main.fw").string();
  EXPECT_EQ(f::WriteSourceFile(web, "x\n"), "");
  EXPECT_EQ(f::WriteSourceFile(main, "x\n"), "");
  EXPECT_EQ(f::RemoveSourceFile(web, root), "");
  EXPECT_FALSE(std::filesystem::exists(dir_ / "policy" / "servers"));
  EXPECT_TRUE(std::filesystem::exists(dir_ / "policy"));
  EXPECT_EQ(f::RemoveSourceFile(main, root + "/"), "");
  EXPECT_FALSE(std::filesystem::exists(dir_ / "policy"));
  EXPECT_TRUE(std::filesystem::exists(dir_));
}

// A path that reads as one of the policy directory's and is a link out
// of it on disk is not written.
TEST_F(SourceFiles, ALinkOutOfThePolicyDirectoryIsNotWritten) {
  namespace fs = std::filesystem;
  const auto root = (dir_ / "etc").string();
  fs::create_directories(dir_ / "etc" / "policy");
  fs::create_directories(dir_ / "outside");
  EXPECT_TRUE(f::PolicyPathStaysInside(
      root, root + "/policy/servers/web.fw"));
  EXPECT_TRUE(f::PolicyPathStaysInside(root, root + "/rules.fw"));
  fs::create_directory_symlink(dir_ / "outside", dir_ / "etc" / "policy" /
                                                     "servers");
  EXPECT_FALSE(f::PolicyPathStaysInside(
      root, root + "/policy/servers/web.fw"));
  fs::create_symlink(dir_ / "outside" / "x.fw",
                     dir_ / "etc" / "policy" / "office.fw");
  EXPECT_FALSE(f::PolicyPathStaysInside(root, root + "/policy/office.fw"));
  // One within the directory stays.
  fs::create_directories(dir_ / "etc" / "policy" / "real");
  fs::create_directory_symlink(dir_ / "etc" / "policy" / "real",
                               dir_ / "etc" / "policy" / "alias");
  EXPECT_TRUE(f::PolicyPathStaysInside(root, root + "/policy/alias/a.fw"));
  // The policy directory itself may be a link, the owner's choice of
  // where it is; what is in it stays in it.
  fs::remove_all(dir_ / "etc" / "policy");
  fs::create_directory_symlink(dir_ / "outside", dir_ / "etc" / "policy");
  EXPECT_TRUE(f::PolicyPathStaysInside(root, root + "/policy/main.fw"));
}

TEST_F(SourceFiles, AWriteThatCannotHappenSaysWhy) {
  if (::geteuid() == 0) GTEST_SKIP() << "root writes anywhere";
  ::chmod(dir_.c_str(), 0500);
  const auto why = f::WriteSourceFile((dir_ / "rules.fw").string(), "x");
  ::chmod(dir_.c_str(), 0700);
  EXPECT_FALSE(why.empty());
}

// -- the watcher does not take fd's own write for an edit --------------

TEST_F(SourceFiles, ARebaselineSwallowsFdsOwnWrite) {
  const auto path = (dir_ / "rules.fw").string();
  { std::ofstream(path) << "old\n"; }
  f::Watcher w;
  ASSERT_TRUE(f::WatcherInit(w, path, (dir_ / "compiled").string(),
                             std::chrono::seconds(5))
                  .has_value());
  ASSERT_EQ(f::WriteSourceFile(path, "written by fd\n"), "");
  f::WatcherRebaseline(w);
  EXPECT_FALSE(f::WatcherCheckOnce(w));
  EXPECT_FALSE(f::WatcherConsumeReload(w));
  // An operator's edit afterwards is still an edit.
  { std::ofstream(path) << "edited by hand\n"; }
  EXPECT_TRUE(f::WatcherCheckOnce(w));
}

TEST(ControlProtocol, TheNewOpcodesHaveTheirNumbers) {
  // Numbers on the wire: a renumbering is a different command to
  // every client already deployed.
  EXPECT_EQ(static_cast<int>(f::Cmd::kReloadProgConfirmed), 17);
  EXPECT_EQ(static_cast<int>(f::Cmd::kConfirmProg), 18);
  EXPECT_EQ(static_cast<int>(f::Cmd::kRevertProg), 32);
  EXPECT_EQ(static_cast<int>(f::Cmd::kExtendConfirm), 33);
  EXPECT_EQ(f::kControlProtocol, 4);
  EXPECT_EQ(static_cast<int>(f::Cmd::kChangeRules), 34);
  EXPECT_EQ(static_cast<int>(f::Cmd::kConntrackDelete), 35);
}

// -- the change rules --------------------------------------------------

TEST(ConfirmRules, APayloadCarriesTheCommentAndTheEvidence) {
  const json j = {{"minutes", 5},
                  {"who", "ada"},
                  {"comment", "open 443"},
                  {"evidence",
                   {{"reviewed", true},
                    {"tests", "fail"},
                    {"override_tests", true},
                    {"reason", "test is stale"},
                    {"document", "system"}}}};
  auto r = ParseConfirmRequest(j.dump());
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(r->facts.comment, "open 443");
  EXPECT_TRUE(r->facts.reviewed);
  EXPECT_EQ(r->facts.tests, "fail");
  EXPECT_TRUE(r->facts.override_tests);
  EXPECT_EQ(r->facts.reason, "test is stale");
  // fd applies the policy, whatever a client wrote.
  EXPECT_EQ(r->facts.document, "policy");
  // A client that says nothing has reviewed and tested nothing.
  auto bare = ParseConfirmRequest("5");
  ASSERT_TRUE(bare.has_value());
  EXPECT_FALSE(bare->facts.reviewed);
  EXPECT_TRUE(bare->facts.tests.empty());
  EXPECT_TRUE(f::ParsePlainRequest("").comment.empty());
  EXPECT_EQ(f::ParsePlainRequest(R"({"comment":"x"})").comment, "x");
}

TEST(ConfirmRules, WithNoRulesFileAnOldClientIsServedAsBefore) {
  FakeBox box;
  PolicyConfirm st;
  ConfirmOutcome last;
  auto bare = ParseConfirmRequest("5");
  ASSERT_TRUE(bare.has_value());
  const auto reply = ApplyConfirmed(&st, &last, box.Deps(), *bare);
  EXPECT_FALSE(reply.contains("error")) << reply.dump();
  EXPECT_TRUE(st.armed);
  EXPECT_FALSE(f::RulesRefusal(box.Deps(), f::ParsePlainRequest(""))
                   .has_value());
}

TEST(ConfirmRules, ARefusedApplyWritesNothingAndOpensNoWindow) {
  FakeBox box;
  box.rules = "comment: on\n";
  PolicyConfirm st;
  ConfirmOutcome last;
  auto req = Request(5);
  req.files = {{"/etc/f/rules.fw", "default allow\n"}};
  const auto reply = ApplyConfirmed(&st, &last, box.Deps(), req);
  ASSERT_TRUE(reply.contains("error"));
  EXPECT_EQ(reply["rule"], "comment");
  EXPECT_EQ(reply["stage"], "rules");
  EXPECT_NE(reply["error"].get<std::string>().find(
                "change rule `comment: on`"),
            std::string::npos);
  EXPECT_NE(reply["error"].get<std::string>().find(
                "set change-rule comment"),
            std::string::npos);
  EXPECT_FALSE(reply["hint"].get<std::string>().empty());
  EXPECT_FALSE(st.armed);
  EXPECT_EQ(box.compiles, 0);
  EXPECT_EQ(box.files["/etc/f/rules.fw"], "default drop\n");

  // With the comment it is applied, and the window carries it.
  req.facts.comment = "allow everything for the bench";
  const auto ok = ApplyConfirmed(&st, &last, box.Deps(), req);
  ASSERT_FALSE(ok.contains("error")) << ok.dump();
  json status;
  ConfirmStatus(st, last, box.now, &status);
  EXPECT_EQ(status["policy_pending_comment"],
            "allow everything for the bench");
  EXPECT_EQ(status["policy_pending_override"], "");
}

TEST(ConfirmRules, TheWindowIsHeldToTheBoxsRange) {
  FakeBox box;
  box.rules = "confirm-min: 3\nconfirm-max: 30\n";
  PolicyConfirm st;
  ConfirmOutcome last;
  auto no = ApplyConfirmed(&st, &last, box.Deps(), Request(2));
  ASSERT_TRUE(no.contains("error"));
  EXPECT_EQ(no["rule"], "confirm-min");
  no = ApplyConfirmed(&st, &last, box.Deps(), Request(31));
  EXPECT_EQ(no["rule"], "confirm-max");
  ASSERT_FALSE(
      ApplyConfirmed(&st, &last, box.Deps(), Request(10)).contains("error"));
  // Extending is asking for a window too.
  const auto long_one = ExtendConfirm(&st, box.Deps(), 60, "ada");
  ASSERT_TRUE(long_one.contains("error"));
  EXPECT_EQ(long_one["rule"], "confirm-max");
  EXPECT_EQ(st.window_s, 600);
  EXPECT_FALSE(ExtendConfirm(&st, box.Deps(), 30, "ada").contains("error"));
  EXPECT_EQ(st.window_s, 1800);
}

TEST(ConfirmRules, AnApplyWithNoWindowIsRefusedWhenOneIsRequired) {
  FakeBox box;
  box.rules = "confirm-required: on\n";
  const auto no = f::RulesRefusal(box.Deps(), f::ParsePlainRequest(""));
  ASSERT_TRUE(no.has_value());
  EXPECT_EQ((*no)["rule"], "confirm-required");
  // The confirmed one goes through.
  PolicyConfirm st;
  ConfirmOutcome last;
  EXPECT_FALSE(
      ApplyConfirmed(&st, &last, box.Deps(), Request(5)).contains("error"));
}

TEST(ConfirmRules, AReloadThatPutsThePreviousPolicyBackIsAWayOut) {
  EXPECT_TRUE(f::IsRestoreRequest(R"({"restore": true, "who": "ada"})"));
  for (const char* no :
       {"", "5", "restore", R"({"restore": "yes"})", R"({"restore": false})",
        R"({"who": "ada"})", R"([true])"}) {
    EXPECT_FALSE(f::IsRestoreRequest(no)) << no;
  }
}

TEST(ConfirmRules, FailingTestsNeedTheReasonTheRuleAsksFor) {
  FakeBox box;
  box.rules = "tests: override-reason\n";
  PolicyConfirm st;
  ConfirmOutcome last;
  auto req = Request(5);
  // Says nothing about its tests: an older client, or `fctl`.
  auto no = ApplyConfirmed(&st, &last, box.Deps(), req);
  ASSERT_TRUE(no.contains("error"));
  EXPECT_EQ(no["rule"], "tests");
  req.facts.tests = "fail";
  req.facts.override_tests = true;
  EXPECT_TRUE(ApplyConfirmed(&st, &last, box.Deps(), req).contains("error"));
  req.facts.reason = "the test pins an address that moved";
  const auto ok = ApplyConfirmed(&st, &last, box.Deps(), req);
  ASSERT_FALSE(ok.contains("error")) << ok.dump();
  json status;
  ConfirmStatus(st, last, box.now, &status);
  EXPECT_EQ(status["policy_pending_override"],
            "the test pins an address that moved");
}

TEST(ConfirmRules, ARulesFileInErrorHoldsAppliesBackButNotTheWayOut) {
  FakeBox box;
  PolicyConfirm st;
  ConfirmOutcome last;
  ASSERT_FALSE(
      ApplyConfirmed(&st, &last, box.Deps(), Request(5)).contains("error"));
  box.rules = "review: maybe\n";
  // A second apply is refused, naming the file.
  const auto no = ApplyConfirmed(&st, &last, box.Deps(), Request(5));
  ASSERT_TRUE(no.contains("error"));
  EXPECT_EQ(no["rule"], "file");
  // Extend, confirm and revert do not ask the rules for leave.
  EXPECT_FALSE(ExtendConfirm(&st, box.Deps(), 20, "ada").contains("error"));
  EXPECT_FALSE(RevertNow(&st, &last, box.Deps(), "ada").contains("error"));
  EXPECT_FALSE(st.armed);
}

}  // namespace
