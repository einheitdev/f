/// @file test_confd_system_verbs.cc
/// @brief `stage_system` and the change rules in f-confd: a client
/// that may not write the configuration file changes it all the same,
/// and no client gets past the box's rules.
///
/// Through the real Runtime and the real SystemBackend in a scratch
/// tree. The configuration file is never written by the test after
/// the first one: every later text reaches it as the argument of a
/// request, which is the whole claim.

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "einheit/cli/confd/runtime.h"
#include "f/confd/system_backend.h"
#include "f/confd/system_verbs.h"
#include "f/sysconfig/artifact.h"
#include "f/sysconfig/change_rules.h"

namespace {

namespace cc = einheit::cli::confd;
namespace proto = einheit::cli::protocol;
namespace fs = std::filesystem;
namespace sc = f::sysconfig;

auto Config(const std::string& addr) -> std::string {
  return "zones:\n  lan:\ninterfaces:\n  lan0:\n"
         "    mac: \"52:54:00:aa:bb:02\"\n    address: " +
         addr + "\n    zone: lan\n";
}

auto Read(const fs::path& p) -> std::string {
  std::ifstream in(p, std::ios::binary);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

auto Write(const fs::path& p, const std::string& text) -> void {
  fs::create_directories(p.parent_path());
  std::ofstream(p, std::ios::binary) << text;
}

auto Data(const proto::Response& r) -> std::string {
  return std::string(r.data.begin(), r.data.end());
}

class Verbs : public ::testing::Test {
 protected:
  void SetUp() override {
    root_ = fs::temp_directory_path() /
            ("f_confd_verbs_" + std::to_string(::getpid()) + "_" +
             std::to_string(++counter_));
    fs::remove_all(root_);
    Write(ConfigPath(), Config("10.10.0.1/24"));
    f::confd::SystemBackendOptions o;
    o.config_path = ConfigPath().string();
    o.snapshot_dir = (root_ / "snapshots").string();
    o.networkd_dir = (root_ / "network").string();
    o.sysctl_dir = (root_ / "sysctl.d").string();
    o.sysctl_proc_dir = (root_ / "proc-sys").string();
    o.dnsmasq_conf = (root_ / "dnsmasq.conf").string();
    o.chrony_conf = (root_ / "chrony.conf").string();
    o.rsyslog_conf = (root_ / "rsyslog.conf").string();
    o.features.etc = (root_ / "features.yaml").string();
    o.features.packaged = (root_ / "features-packaged.yaml").string();
    o.activate = f::confd::NullActivator();
    features_ = o.features;
    backend_ = std::make_unique<f::confd::SystemBackend>(o);
    cc::RuntimeOptions rt;
    rt.verbs[f::confd::kStageSystemVerb] = f::confd::StageSystemVerb(
        backend_.get(), [this] { return sc::LoadFeatures(features_); });
    rt.commit_guard = f::confd::SystemCommitGuard(
        [this] { return sc::LoadChangeRules(RulesPath().string()); },
        [this] { return sc::BodyDigest(Read(ConfigPath())); });
    runtime_ = std::make_unique<cc::Runtime>(*backend_, rt);
  }
  void TearDown() override {
    runtime_.reset();
    backend_.reset();
    fs::remove_all(root_);
  }

  auto ConfigPath() const -> fs::path { return root_ / "etc/system.yaml"; }
  auto RulesPath() const -> fs::path {
    return root_ / "etc/change-rules.yaml";
  }

  auto Ask(const std::string& command, std::vector<std::string> args = {},
           std::optional<std::string> session = std::nullopt,
           std::unordered_map<std::string, std::string> flags = {})
      -> proto::Response {
    proto::Request r;
    r.id = "t";
    r.user = "ada";
    r.role = "admin";
    r.command = command;
    r.args = std::move(args);
    r.session_id = std::move(session);
    r.flags = std::move(flags);
    return runtime_->HandleRequest(r);
  }

  // Stage `text` and open a session whose candidate names it.
  auto Staged(const std::string& text) -> std::string {
    const auto staged = Ask(f::confd::kStageSystemVerb, {text});
    EXPECT_EQ(staged.status, proto::ResponseStatus::Ok)
        << (staged.error ? staged.error->message : "");
    const auto digest = Data(staged).substr(7);
    const auto sid = Data(Ask("configure"));
    // The reply's first token is the session id.
    const auto session = sid.substr(0, sid.find_first_of(" \n"));
    EXPECT_EQ(Ask("set", {f::confd::kConfigKey, digest}, session).status,
              proto::ResponseStatus::Ok);
    return session;
  }

  static inline int counter_ = 0;
  fs::path root_;
  sc::FeaturePaths features_;
  std::unique_ptr<f::confd::SystemBackend> backend_;
  std::unique_ptr<cc::Runtime> runtime_;
};

TEST_F(Verbs, ATextHandedOverIsAppliedWithoutTheClientWritingTheFile) {
  const auto text = Config("10.10.0.9/24");
  const auto staged = Ask(f::confd::kStageSystemVerb, {text});
  ASSERT_EQ(staged.status, proto::ResponseStatus::Ok);
  EXPECT_EQ(Data(staged), "digest=" + sc::BodyDigest(text));
  // Staging changes nothing that runs.
  EXPECT_EQ(Read(ConfigPath()), Config("10.10.0.1/24"));

  const auto session = Staged(text);
  const auto committed = Ask("commit_confirmed", {"3"}, session);
  ASSERT_EQ(committed.status, proto::ResponseStatus::Ok)
      << (committed.error ? committed.error->message : "");
  // f-confd wrote the file; the test never did.
  EXPECT_EQ(Read(ConfigPath()), text);
  EXPECT_TRUE(runtime_->PendingConfirmState().armed);

  // And the way back is exact.
  ASSERT_EQ(Ask("rollback_previous").status, proto::ResponseStatus::Ok);
  EXPECT_EQ(Read(ConfigPath()), Config("10.10.0.1/24"));
}

TEST_F(Verbs, WhatIsNotAConfigurationOfThisBoxIsNotKept) {
  auto kept = [this] {
    int n = 0;
    std::error_code ec;
    for (const auto& e : fs::directory_iterator(root_ / "snapshots", ec)) {
      n += e.path().extension() == ".yaml" ? 1 : 0;
    }
    return n;
  };
  const int before = kept();
  auto refused = [&](std::vector<std::string> args, const char* code) {
    const auto r = Ask(f::confd::kStageSystemVerb, std::move(args));
    EXPECT_EQ(r.status, proto::ResponseStatus::Error);
    if (r.error) EXPECT_EQ(r.error->code, code) << r.error->message;
  };
  refused({}, "bad_args");
  refused({"a", "b"}, "bad_args");
  refused({""}, "bad_args");
  refused({std::string(f::confd::kMaxSystemBytes + 1, 'x')}, "too_large");
  refused({"zones: [this is: not\n  a document"}, "invalid");
  // Parses, and the validator refuses it: an address that is none.
  refused({Config("10.10.0.999/24")}, "invalid");
  // A zone the interface names and nothing declares.
  refused({"interfaces:\n  lan0:\n    mac: \"52:54:00:aa:bb:02\"\n"
           "    zone: nowhere\n"},
          "invalid");
  EXPECT_EQ(kept(), before);
  EXPECT_EQ(Read(ConfigPath()), Config("10.10.0.1/24"));
}

TEST_F(Verbs, ThereIsNoPathInTheRequestToAim) {
  // Whatever a client sends is the text or is refused: the one file
  // this can replace is the one the daemon was started with.
  const auto before = Read(ConfigPath());
  const auto r = Ask(f::confd::kStageSystemVerb,
                     {"/etc/passwd", Config("10.10.0.9/24")});
  EXPECT_EQ(r.status, proto::ResponseStatus::Error);
  const auto as_text = Ask(f::confd::kStageSystemVerb, {"/etc/passwd"});
  EXPECT_EQ(as_text.status, proto::ResponseStatus::Error);
  EXPECT_EQ(Read(ConfigPath()), before);
  for (const auto& e : fs::recursive_directory_iterator(root_)) {
    if (!e.is_regular_file()) continue;
    const auto rel = fs::relative(e.path(), root_).string();
    EXPECT_TRUE(rel.starts_with("snapshots/") || rel.starts_with("etc/"))
        << rel;
  }
}

TEST_F(Verbs, TheChangeRulesHoldWhoeverTheClientIs) {
  Write(RulesPath(), "confirm-required: on\ncomment: on\nreview: on\n");
  const auto session = Staged(Config("10.10.0.9/24"));

  // No window: refused by the daemon, not by a client's good manners.
  const auto plain = Ask("commit", {}, session);
  ASSERT_EQ(plain.status, proto::ResponseStatus::Error);
  EXPECT_EQ(plain.error->code, "change_rule");
  EXPECT_NE(plain.error->message.find("confirm"), std::string::npos);
  EXPECT_EQ(Read(ConfigPath()), Config("10.10.0.1/24"));

  // A window, and nothing said about the diff or what it is for.
  const auto silent = Ask("commit_confirmed", {"3"}, session);
  ASSERT_EQ(silent.status, proto::ResponseStatus::Error);
  EXPECT_EQ(silent.error->code, "change_rule");
  EXPECT_EQ(Read(ConfigPath()), Config("10.10.0.1/24"));

  // Reviewed, and still no comment.
  sc::ChangeFacts facts;
  facts.document = "system";
  facts.reviewed = true;
  const auto evidence = sc::FactsJson(facts).dump();
  const auto no_comment = Ask("commit_confirmed", {"3"}, session,
                              {{f::confd::kEvidenceFlag, evidence}});
  ASSERT_EQ(no_comment.status, proto::ResponseStatus::Error);
  EXPECT_NE(no_comment.error->message.find("comment"), std::string::npos);

  // Everything the rules ask for: applied.
  const auto ok = Ask("commit_confirmed", {"3"}, session,
                      {{f::confd::kEvidenceFlag, evidence},
                       {f::confd::kCommentFlag, "ticket 12"}});
  ASSERT_EQ(ok.status, proto::ResponseStatus::Ok)
      << (ok.error ? ok.error->message : "");
  EXPECT_EQ(Read(ConfigPath()), Config("10.10.0.9/24"));

  // The ways out are never refused by a rule.
  EXPECT_EQ(Ask("rollback_previous").status, proto::ResponseStatus::Ok);
  EXPECT_EQ(Read(ConfigPath()), Config("10.10.0.1/24"));
}

TEST_F(Verbs, AWindowOutsideTheBoxsRangeIsRefusedByTheDaemon) {
  Write(RulesPath(), "confirm-max: 10\n");
  const auto session = Staged(Config("10.10.0.9/24"));
  const auto wide = Ask("commit_confirmed", {"30"}, session);
  ASSERT_EQ(wide.status, proto::ResponseStatus::Error);
  EXPECT_EQ(wide.error->code, "change_rule");
  EXPECT_EQ(Ask("commit_confirmed", {"10"}, session).status,
            proto::ResponseStatus::Ok);
}

TEST_F(Verbs, AClientCannotSayItsApplyHasAWindowWhenItHasNone) {
  Write(RulesPath(), "confirm-required: on\n");
  const auto session = Staged(Config("10.10.0.9/24"));
  // The evidence claims a window; the request is a plain commit.
  const auto lied = Ask(
      "commit", {}, session,
      {{f::confd::kEvidenceFlag,
        R"({"document":"policy","confirmed":true,"minutes":5})"}});
  ASSERT_EQ(lied.status, proto::ResponseStatus::Error);
  EXPECT_EQ(lied.error->code, "change_rule");
}

TEST_F(Verbs, ARulesFileInErrorLetsNothingThrough) {
  Write(RulesPath(), "review: perhaps\n");
  const auto session = Staged(Config("10.10.0.9/24"));
  const auto r = Ask("commit_confirmed", {"3"}, session);
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_EQ(r.error->code, "change_rule");
  EXPECT_EQ(Read(ConfigPath()), Config("10.10.0.1/24"));
}

TEST_F(Verbs, ACandidateStartedFromAnOlderConfigurationIsRefused) {
  const auto started_from = sc::BodyDigest(Read(ConfigPath()));
  const auto session = Staged(Config("10.10.0.9/24"));
  // Somebody else changed the box meanwhile.
  Write(ConfigPath(), Config("10.10.0.2/24"));
  const auto stale = Ask("commit_confirmed", {"3"}, session,
                         {{f::confd::kBaseFlag, started_from}});
  ASSERT_EQ(stale.status, proto::ResponseStatus::Error);
  EXPECT_EQ(stale.error->code, "stale");
  EXPECT_EQ(Read(ConfigPath()), Config("10.10.0.2/24"));
  // From what runs now, it goes through.
  const auto ok = Ask(
      "commit_confirmed", {"3"}, session,
      {{f::confd::kBaseFlag, sc::BodyDigest(Config("10.10.0.2/24"))}});
  EXPECT_EQ(ok.status, proto::ResponseStatus::Ok);
}

}  // namespace
