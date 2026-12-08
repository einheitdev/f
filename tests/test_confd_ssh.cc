/// @file test_confd_ssh.cc
/// @brief SSH through f-confd: the key verbs (who may do what, a
/// private key never kept, the last way in never taken), the drop-in an
/// apply writes and checks, the lockout guard and its exception for the
/// way back, and ssh.service brought into the state the document asks.

#include <gtest/gtest.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "einheit/ui/auth/user_store.h"
#include "f/confd/ssh_verbs.h"
#include "f/confd/system_backend.h"
#include "f/ssh/keystore.h"
#include "f/sysconfig/artifact.h"

namespace {

namespace fs = std::filesystem;
namespace proto = einheit::cli::protocol;
namespace cc = einheit::cli::confd;
namespace auth = einheit::ui::auth;
using json = nlohmann::json;

constexpr const char* kEd =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF4NmmSRWKOMPUFYr+0zBoal5cLTcK95oq"
    "v6XglhJjF/ vec-ed25519@test";
constexpr const char* kEdFp =
    "SHA256:H35oW4s0MmDdKQ7iUo8cWvDs6WqwK4LkgIrjNrHinrs";
constexpr const char* kEc =
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAA"
    "BBBFDv7g4mO2LE1vB0suSaCkTHdOOC/O57QV6fJx79pfOWhHmmg9g78+3Yqjf5sghLzfnm"
    "pg99Qb/9KujbOQnMyi8= vec-ecdsa256@test";
constexpr const char* kEcFp =
    "SHA256:WzbRBFng+9RlOQ65/L+K/fPZVyX4JhXkqUU+h/ohxEk";
constexpr const char* kPrivate =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gt\n"
    "-----END OPENSSH PRIVATE KEY-----\n";

constexpr const char* kSystem =
    "zones:\n"
    "  lan:\n"
    "interfaces:\n"
    "  lan0:\n"
    "    mac: \"52:54:00:aa:bb:02\"\n"
    "    address: 10.10.0.1/24\n"
    "    zone: lan\n";

auto ReadFile(const fs::path& p) -> std::string {
  std::ifstream in(p);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

auto WriteFile(const fs::path& p, const std::string& text) -> void {
  fs::create_directories(p.parent_path());
  std::ofstream(p) << text;
}

class Box {
 public:
  Box() {
    root_ = fs::temp_directory_path() /
            ("f_confd_ssh_" + std::to_string(::getpid()) + "_" +
             std::to_string(++counter_));
    fs::remove_all(root_);
    fs::create_directories(root_);
    WriteFile(root_ / "system.yaml", kSystem);
    Users({{"karl", auth::Role::Admin},
           {"ana", auth::Role::Operator},
           {"vic", auth::Role::Viewer}});
    deps.store_path = (root_ / "ssh" / "keys.json").string();
    deps.users_file = (root_ / "ui-users").string();
    deps.system_config = (root_ / "system.yaml").string();
    deps.root_authorized = (root_ / "root-authorized_keys").string();
    deps.sync_report = (root_ / "sync.json").string();
    deps.features.etc = (root_ / "features.yaml").string();
    deps.features.packaged = (root_ / "packaged-features.yaml").string();
    deps.now = [] { return std::string("2026-12-08T10:00:00Z"); };
    deps.log = [this](const std::string& line) { log.push_back(line); };
    deps.sync = [this]() -> std::optional<std::string> {
      ++syncs;
      return std::nullopt;
    };
  }
  ~Box() {
    std::error_code ec;
    fs::remove_all(root_, ec);
  }

  auto Users(const std::vector<std::pair<std::string, auth::Role>>& list)
      -> void {
    std::vector<auth::UserRecord> users;
    for (const auto& [name, role] : list) {
      // The verbs read names and roles; the hash only has to look like
      // one for the file to be read.
      users.push_back({name, role,
                       "$argon2id$v=19$m=65536,t=2,p=1$c2FsdHNhbHQ$"
                       "aGFzaGhhc2hoYXNoaGFzaGhhc2g"});
    }
    ASSERT_TRUE(auth::WriteUsersFile((root_ / "ui-users").string(), users)
                    .has_value());
  }

  auto Store() -> f::ssh::KeyStore {
    auto s = f::ssh::LoadKeyStore(deps.store_path);
    EXPECT_TRUE(s.has_value());
    return s ? *s : f::ssh::KeyStore{};
  }

  auto root() const -> const fs::path& { return root_; }

  f::confd::SshVerbDeps deps;
  std::vector<std::string> log;
  int syncs = 0;

 private:
  fs::path root_;
  static inline int counter_ = 0;
};

auto Req(const std::string& user, const std::string& role,
         const std::string& command, std::vector<std::string> args)
    -> proto::Request {
  proto::Request r;
  r.id = "t";
  r.user = user;
  r.role = role;
  r.command = command;
  r.args = std::move(args);
  return r;
}

auto Body(const proto::Response& r) -> json {
  return json::parse(std::string(r.data.begin(), r.data.end()), nullptr,
                     false);
}

auto ErrorOf(const proto::Response& r) -> std::string {
  return r.error ? r.error->code + ": " + r.error->message : std::string();
}

// -- the verbs -----------------------------------------------------------

TEST(SshKeyVerbs, AnOperatorAddsTheirOwnKeyAndItIsLoggedWithoutItsText) {
  Box box;
  f::confd::SshVerbs verbs(box.deps);
  const auto r = verbs.AddVerb()(
      Req("ana", "operator", "ssh_key_add", {"ana", kEd}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok) << ErrorOf(r);
  const auto j = Body(r);
  ASSERT_EQ(j["added"].size(), 1u);
  EXPECT_EQ(j["added"][0]["fingerprint"], kEdFp);
  EXPECT_EQ(box.Store().Of("ana")[0].added_by, "ana");
  EXPECT_EQ(box.syncs, 1);
  ASSERT_EQ(box.log.size(), 1u);
  EXPECT_NE(box.log[0].find(kEdFp), std::string::npos) << box.log[0];
  EXPECT_NE(box.log[0].find("by ana"), std::string::npos);
  EXPECT_EQ(box.log[0].find("AAAAC3Nza"), std::string::npos) << box.log[0];
}

TEST(SshKeyVerbs, AnOperatorTouchesNobodyElsesKeysAndAViewerNone) {
  Box box;
  f::confd::SshVerbs verbs(box.deps);
  auto r = verbs.AddVerb()(
      Req("ana", "operator", "ssh_key_add", {"karl", kEd}));
  EXPECT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_EQ(r.error->code, "forbidden");
  r = verbs.AddVerb()(Req("ana", "operator", "ssh_key_add", {"root", kEd}));
  EXPECT_EQ(r.error->code, "forbidden");
  r = verbs.AddVerb()(Req("vic", "viewer", "ssh_key_add", {"vic", kEd}));
  EXPECT_EQ(r.error->code, "forbidden");
  r = verbs.KeysVerb()(Req("vic", "viewer", "ssh_keys", {}));
  EXPECT_EQ(r.error->code, "forbidden");
  EXPECT_EQ(box.Store().Count(), 0u);
}

TEST(SshKeyVerbs, AnAdminAddsForAnybodyButAViewerHasNoSsh) {
  Box box;
  f::confd::SshVerbs verbs(box.deps);
  auto r = verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"ana", kEd}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok) << ErrorOf(r);
  EXPECT_EQ(box.Store().Of("ana")[0].added_by, "karl");
  r = verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"vic", kEc}));
  EXPECT_EQ(r.error->code, "viewer");
  r = verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"nobody", kEc}));
  EXPECT_EQ(r.error->code, "not_found");
  r = verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"root", kEc}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok) << ErrorOf(r);
  EXPECT_EQ(box.Store().root[0].fingerprint, kEcFp);
}

TEST(SshKeyVerbs, APrivateKeyIsRefusedAsOneAndNeverKept) {
  Box box;
  f::confd::SshVerbs verbs(box.deps);
  const auto r = verbs.AddVerb()(
      Req("ana", "operator", "ssh_key_add", {"ana", kPrivate}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_EQ(r.error->code, "private_key");
  EXPECT_FALSE(fs::exists(box.deps.store_path));
  for (const auto& line : box.log) {
    EXPECT_EQ(line.find("b3BlbnNzaC1"), std::string::npos) << line;
  }
  EXPECT_EQ(box.syncs, 0);
}

// The CLI hands f-confd whatever bytes were typed. A comment that is not
// UTF-8 is kept as text, never a daemon that throws.
TEST(SshKeyVerbs, ACommentThatIsNotUtf8DoesNotStopTheDaemon) {
  Box box;
  f::confd::SshVerbs verbs(box.deps);
  std::string line = kEd;
  line = line.substr(0, line.rfind(' ')) + " caf\xe9\xff";
  const auto r =
      verbs.AddVerb()(Req("ana", "operator", "ssh_key_add", {"ana", line}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok) << ErrorOf(r);
  EXPECT_EQ(box.Store().Of("ana").size(), 1u);
  const auto listed =
      verbs.KeysVerb()(Req("ana", "operator", "ssh_keys", {}));
  EXPECT_EQ(listed.status, proto::ResponseStatus::Ok);
}

TEST(SshKeyVerbs, AKeyWithOptionsIsRefusedInTheFieldsWords) {
  Box box;
  f::confd::SshVerbs verbs(box.deps);
  const std::string line = std::string("command=\"/bin/sh\" ") + kEd;
  const auto r =
      verbs.AddVerb()(Req("ana", "operator", "ssh_key_add", {"ana", line}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_EQ(r.error->code, "bad_key");
  EXPECT_NE(r.error->message.find("Options before the key"),
            std::string::npos);
}

TEST(SshKeyVerbs, AnOperatorSeesTheirOwnListAndAnAdminEverybodys) {
  Box box;
  f::confd::SshVerbs verbs(box.deps);
  ASSERT_EQ(verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"ana", kEd}))
                .status,
            proto::ResponseStatus::Ok);
  ASSERT_EQ(verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"karl", kEc}))
                .status,
            proto::ResponseStatus::Ok);
  auto j = Body(verbs.KeysVerb()(Req("ana", "operator", "ssh_keys", {})));
  EXPECT_TRUE(j["users"].contains("ana"));
  EXPECT_FALSE(j["users"].contains("karl"));
  EXPECT_FALSE(j.contains("root_file"));
  j = Body(verbs.KeysVerb()(Req("karl", "admin", "ssh_keys", {})));
  EXPECT_TRUE(j["users"].contains("ana"));
  EXPECT_TRUE(j["users"].contains("karl"));
  EXPECT_TRUE(j["users"].contains("vic"));
  EXPECT_EQ(j["users"]["ana"]["role"], "operator");
}

TEST(SshKeyVerbs, TheLastWayInIsNotTakenAway) {
  Box box;
  WriteFile(box.deps.system_config,
            std::string(kSystem) + "ssh:\n  password: off\n");
  f::confd::SshVerbs verbs(box.deps);
  ASSERT_EQ(verbs.AddVerb()(Req("ana", "operator", "ssh_key_add", {"ana", kEd}))
                .status,
            proto::ResponseStatus::Ok);
  auto r = verbs.DeleteVerb()(
      Req("ana", "operator", "ssh_key_delete", {"ana", kEdFp}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_EQ(r.error->code, "last_way_in");
  EXPECT_EQ(box.Store().Of("ana").size(), 1u);
  // With another way in, it goes, by its fingerprint with or without
  // the prefix.
  ASSERT_EQ(verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"root", kEc}))
                .status,
            proto::ResponseStatus::Ok);
  r = verbs.DeleteVerb()(Req("ana", "operator", "ssh_key_delete",
                             {"ana", std::string(kEdFp).substr(7)}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok) << ErrorOf(r);
  EXPECT_TRUE(box.Store().Of("ana").empty());
  EXPECT_NE(box.log.back().find("removed from ana by ana"), std::string::npos);
}

TEST(SshKeyVerbs, AreRefusedWhenTheFeatureIsOff) {
  Box box;
  WriteFile(box.deps.features.etc, "profile: host\n");
  f::confd::SshVerbs verbs(box.deps);
  const auto r =
      verbs.AddVerb()(Req("ana", "operator", "ssh_key_add", {"ana", kEd}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Error);
  EXPECT_EQ(r.error->code, "feature_off");
}

TEST(SshKeyVerbs, AFailedSyncIsSaidAndTheKeyIsKept) {
  Box box;
  box.deps.sync = [] {
    return std::optional<std::string>("f-ssh-sync failed (1): useradd");
  };
  f::confd::SshVerbs verbs(box.deps);
  const auto r =
      verbs.AddVerb()(Req("ana", "operator", "ssh_key_add", {"ana", kEd}));
  ASSERT_EQ(r.status, proto::ResponseStatus::Ok);
  EXPECT_NE(Body(r).value("sync_error", std::string()).find("useradd"),
            std::string::npos);
  EXPECT_EQ(box.Store().Of("ana").size(), 1u);
}

// -- an apply ------------------------------------------------------------

class ApplyBox : public Box {
 public:
  ApplyBox() {
    opts.config_path = (root() / "system.yaml").string();
    opts.snapshot_dir = (root() / "snapshots").string();
    opts.networkd_dir = (root() / "network").string();
    opts.sysctl_dir = (root() / "sysctl.d").string();
    opts.sysctl_proc_dir = (root() / "proc-sys").string();
    opts.dnsmasq_conf = (root() / "dnsmasq.conf").string();
    opts.chrony_conf = (root() / "chrony.conf").string();
    opts.rsyslog_conf = (root() / "rsyslog.conf").string();
    opts.sshd_conf = (root() / "sshd_config.d" / "10-f.conf").string();
    opts.features = deps.features;
    opts.activate = [this](const f::confd::Activation& act)
        -> std::expected<std::string, std::string> {
      activations.push_back(act);
      return "test";
    };
    opts.sshd_check = [this] {
      ++checks;
      return std::pair<int, std::string>{check_rc, "sshd says no"};
    };
    opts.ssh_any_key = [this] {
      const auto a = Access();
      return a.account_keys + a.root_keys > 0;
    };
    opts.ssh_lockout = [this](const f::sysconfig::SshService& ssh) {
      return f::sysconfig::SshLockout(ssh, Access());
    };
  }

  auto Access() -> f::sysconfig::SshAccess {
    return f::confd::AccessOf(Store(),
                              f::ssh::LoadConsoleUsers(deps.users_file), 0,
                              0);
  }

  auto Apply(f::confd::SystemBackend* b, const std::string& text)
      -> std::expected<cc::CommitId, einheit::cli::Error<cc::ApplyError>> {
    const auto digest = b->Snapshot(text);
    EXPECT_TRUE(digest.has_value());
    cc::Candidate c;
    c.values[f::confd::kConfigKey] = *digest;
    return b->Apply(c);
  }

  f::confd::SystemBackendOptions opts;
  std::vector<f::confd::Activation> activations;
  int checks = 0;
  int check_rc = 0;
};

TEST(SshApply, WritesTheDropInChecksItAndTellsTheActivator) {
  ApplyBox box;
  f::confd::SshVerbs verbs(box.deps);
  ASSERT_EQ(verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"karl", kEd}))
                .status,
            proto::ResponseStatus::Ok);
  f::confd::SystemBackend backend(box.opts);
  const auto r =
      box.Apply(&backend, std::string(kSystem) + "ssh:\n  port: 2222\n");
  ASSERT_TRUE(r.has_value()) << r.error().message;
  EXPECT_EQ(box.checks, 1);
  const auto dropin = ReadFile(box.opts.sshd_conf);
  EXPECT_NE(dropin.find("Port 2222\n"), std::string::npos);
  // karl has a key: passwords are off by default.
  EXPECT_NE(dropin.find("PasswordAuthentication no\n"), std::string::npos);
  ASSERT_EQ(box.activations.size(), 1u);
  EXPECT_TRUE(box.activations[0].ssh_managed);
  EXPECT_TRUE(box.activations[0].ssh_enabled);
  EXPECT_TRUE(box.activations[0].ssh_changed);
}

TEST(SshApply, ADropInSshdRefusesFailsTheApplyAndLeavesTheDocument) {
  ApplyBox box;
  f::confd::SshVerbs verbs(box.deps);
  ASSERT_EQ(verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"karl", kEd}))
                .status,
            proto::ResponseStatus::Ok);
  box.check_rc = 255;
  f::confd::SystemBackend backend(box.opts);
  const auto r = box.Apply(&backend, std::string(kSystem) + "ssh:\n");
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().message.find("sshd says no"), std::string::npos);
  EXPECT_EQ(ReadFile(box.root() / "system.yaml"), kSystem);
  EXPECT_FALSE(fs::exists(box.opts.sshd_conf));
  EXPECT_TRUE(box.activations.empty());
}

TEST(SshApply, NobodyLockedOutByAChangeButTheWayBackIsNeverRefused) {
  ApplyBox box;
  f::confd::SystemBackend backend(box.opts);
  // Nobody has a key: passwords off is refused, by name.
  auto r = backend.Apply([&] {
    cc::Candidate c;
    c.values[f::confd::kConfigKey] =
        *backend.Snapshot(std::string(kSystem) + "ssh:\n  password: off\n");
    return c;
  }());
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().message.find("no account has an SSH key"),
            std::string::npos);
  EXPECT_FALSE(fs::exists(box.opts.sshd_conf));

  // A key, and the change goes through.
  f::confd::SshVerbs verbs(box.deps);
  ASSERT_EQ(verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"karl", kEd}))
                .status,
            proto::ResponseStatus::Ok);
  const std::string managed = std::string(kSystem) + "ssh:\n  password: off\n";
  ASSERT_TRUE(box.Apply(&backend, managed).has_value());
  const std::string port = std::string(kSystem) +
                           "ssh:\n  password: off\n  port: 2222\n";
  ASSERT_TRUE(box.Apply(&backend, port).has_value());

  // The key goes while the window is open (by hand, under the store).
  auto store = box.Store();
  ASSERT_TRUE(f::ssh::RemoveKey(&store, "karl", kEdFp).has_value());
  ASSERT_TRUE(f::ssh::SaveKeyStore(store, box.deps.store_path).has_value());
  // A new change that would lock everybody out is refused...
  const std::string other = std::string(kSystem) +
                            "ssh:\n  password: off\n  port: 2200\n";
  EXPECT_FALSE(box.Apply(&backend, other).has_value());
  // ...and the way back to what ran before is not.
  const auto back = box.Apply(&backend, managed);
  ASSERT_TRUE(back.has_value()) << back.error().message;
  EXPECT_NE(ReadFile(box.opts.sshd_conf).find("Port 22\n"),
            std::string::npos);
}

TEST(SshApply, LeavingSshToTheSystemTakesTheDropInAway) {
  ApplyBox box;
  f::confd::SshVerbs verbs(box.deps);
  ASSERT_EQ(verbs.AddVerb()(Req("karl", "admin", "ssh_key_add", {"karl", kEd}))
                .status,
            proto::ResponseStatus::Ok);
  f::confd::SystemBackend backend(box.opts);
  ASSERT_TRUE(box.Apply(&backend, std::string(kSystem) + "ssh:\n").has_value());
  ASSERT_TRUE(fs::exists(box.opts.sshd_conf));
  ASSERT_TRUE(box.Apply(&backend, kSystem).has_value());
  EXPECT_FALSE(fs::exists(box.opts.sshd_conf));
  EXPECT_FALSE(box.activations.back().ssh_managed);
  EXPECT_TRUE(box.activations.back().ssh_changed);
}

// -- ssh.service ---------------------------------------------------------

class UnitTable {
 public:
  UnitTable(fs::path path, const char* json) : path_(std::move(path)) {
    WriteFile(path_, json);
    ::setenv("FAKE_SYSTEMCTL_STATE", path_.c_str(), 1);
  }
  ~UnitTable() { ::unsetenv("FAKE_SYSTEMCTL_STATE"); }
  auto Unit(const std::string& unit) const -> json {
    return json::parse(ReadFile(path_)).value(unit, json::object());
  }

 private:
  fs::path path_;
};

auto Activate(const f::confd::Activation& act, int* syncs)
    -> std::expected<std::string, std::string> {
  auto a = act;
  a.ssh_sync = [syncs]() -> std::optional<std::string> {
    ++*syncs;
    return std::nullopt;
  };
  return f::confd::DefaultActivator(F_FAKE_SYSTEMCTL)(a);
}

TEST(SshActivation, StartsSshdThatIsDownAndSyncsTheAccountsFirst) {
  Box box;
  UnitTable units(box.root() / "units.json",
                  R"({"ssh.service": {"active": "inactive"}})");
  f::confd::Activation act;
  act.ssh_managed = true;
  act.ssh_enabled = true;
  act.ssh_changed = true;
  int syncs = 0;
  const auto r = Activate(act, &syncs);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(syncs, 1);
  EXPECT_EQ(units.Unit("ssh.service")["active"], "active");
  EXPECT_EQ(units.Unit("ssh.service")["enabled"], "enabled");
}

TEST(SshActivation, ReloadsARunningSshdWhoseDropInChanged) {
  Box box;
  UnitTable units(box.root() / "units.json",
                  R"({"ssh.service": {"active": "active", "sub": "running",
                                      "enabled": "enabled"}})");
  f::confd::Activation act;
  act.ssh_managed = true;
  act.ssh_enabled = true;
  act.ssh_changed = true;
  int syncs = 0;
  const auto r = Activate(act, &syncs);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(units.Unit("ssh.service").value("reloads", 0), 1);
  // Nothing changed: no reload.
  act.ssh_changed = false;
  ASSERT_TRUE(Activate(act, &syncs).has_value());
  EXPECT_EQ(units.Unit("ssh.service").value("reloads", 0), 1);
}

TEST(SshActivation, SshOffStopsAndDisablesIt) {
  Box box;
  UnitTable units(box.root() / "units.json",
                  R"({"ssh.service": {"active": "active", "sub": "running",
                                      "enabled": "enabled"}})");
  f::confd::Activation act;
  act.ssh_managed = true;
  act.ssh_enabled = false;
  act.ssh_changed = true;
  int syncs = 0;
  const auto r = Activate(act, &syncs);
  ASSERT_TRUE(r.has_value()) << r.error();
  EXPECT_EQ(units.Unit("ssh.service")["active"], "inactive");
  EXPECT_EQ(units.Unit("ssh.service")["enabled"], "disabled");
}

TEST(SshActivation, ASshdThatWillNotStartFailsTheApply) {
  Box box;
  UnitTable units(box.root() / "units.json",
                  R"({"ssh.service": {"active": "inactive",
                                      "on_start": "fail"}})");
  f::confd::Activation act;
  act.ssh_managed = true;
  act.ssh_enabled = true;
  act.ssh_changed = true;
  int syncs = 0;
  const auto r = Activate(act, &syncs);
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("ssh.service"), std::string::npos) << r.error();
}

TEST(SshActivation, AFailedAccountSyncFailsTheApply) {
  Box box;
  UnitTable units(box.root() / "units.json",
                  R"({"ssh.service": {"active": "active"}})");
  f::confd::Activation act;
  act.ssh_managed = true;
  act.ssh_enabled = true;
  act.ssh_changed = true;
  act.ssh_sync = [] { return std::optional<std::string>("useradd: no"); };
  const auto r = f::confd::DefaultActivator(F_FAKE_SYSTEMCTL)(act);
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("useradd: no"), std::string::npos);
}

}  // namespace
