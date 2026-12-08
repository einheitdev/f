/// @file test_ssh_keys.cc
/// @brief SSH public keys, the key store and the accounts of console
/// users (f/ssh/).
///
/// The keys are judged by einheit-ui's typed field `ssh-pubkey`, which
/// the browser runs too; its vectors (tests/widget_vectors.json in the
/// framework) are run through `ParsePublicKeys` here, so the CLI, the
/// console and f-confd refuse what the page refuses, in its words.

#include <gtest/gtest.h>
#include <sys/stat.h>

#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

#include <nlohmann/json.hpp>

#include "f/ssh/accounts.h"
#include "f/ssh/files.h"
#include "f/ssh/keystore.h"
#include "f/ssh/pubkey.h"

namespace {

namespace fs = std::filesystem;
namespace ss = f::ssh;
using json = nlohmann::json;

// Made with `ssh-keygen -t ed25519|rsa -b 3072|ecdsa -b 256`; the
// fingerprints are what `ssh-keygen -l -E sha256` printed for them.
constexpr const char* kEd =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF4NmmSRWKOMPUFYr+0zBoal5cLTcK95oq"
    "v6XglhJjF/ vec-ed25519@test";
constexpr const char* kEdFp =
    "SHA256:H35oW4s0MmDdKQ7iUo8cWvDs6WqwK4LkgIrjNrHinrs";
constexpr const char* kRsa =
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCy4MxDYwO0qTMoSnzG1qrO8N9CXEHy0R"
    "XGQSQHCrJbCamMolb8+1aTyfhMhv1UbQLYgDccF+0Dn9KD+xvJb5fwnNvawIvAYeYOgJ6y"
    "8BCgAhHQqdkBfRKGjGLr0a7w9OhZx0pjLj+Tw/XzSkDs1qsPqB1oZGspVn21kG9IsKELlX"
    "YrQ7KfsxbCKmSctuYElh13rS6gkdfx369uItaTJs2rCB4zbPNAp7N/LbBVcyx2SHRSo1Oa"
    "JU4y/5mOQ7ByLCzqJowJpVWSIpfy5y0o2KxaJ76ld/e427TOouA/w9qmWSoFbC2lfBqPDI"
    "39PZZLSU0PKWKSOxLEErG3OBMrrk/zfxfgER1v9p+M6G6QSP9+l2muQpWktPq+rDrEo0Ck"
    "t53RHkDaUEK9BVpljJgOlgL7Ejioz0xPNCUhgR2yrz9gXjA46y8ARzhvPpEBdWJrUm/BRg"
    "FOrhDiW3qchNbdJT6aPCJwihlwWtSirdYTE+ndUiI6U3fWFlBvPtPjxebzsmM= "
    "vec-rsa3072@test";
constexpr const char* kRsaFp =
    "SHA256:teGv13xxOaR3bT23+8XnRX8TU/DVdXe4yyBb6gfT/do";
constexpr const char* kEc =
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAA"
    "BBBFDv7g4mO2LE1vB0suSaCkTHdOOC/O57QV6fJx79pfOWhHmmg9g78+3Yqjf5sghLzfnm"
    "pg99Qb/9KujbOQnMyi8= vec-ecdsa256@test";
constexpr const char* kEcFp =
    "SHA256:WzbRBFng+9RlOQ65/L+K/fPZVyX4JhXkqUU+h/ohxEk";

auto ReadFile(const fs::path& p) -> std::string {
  std::ifstream in(p);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

auto ModeOf(const fs::path& p) -> unsigned {
  struct stat st {};
  ::stat(p.c_str(), &st);
  return st.st_mode & 07777;
}

class TempDir {
 public:
  TempDir() {
    path_ = fs::temp_directory_path() /
            ("f-ssh-test-" + std::to_string(::getpid()) + "-" +
             std::to_string(counter_++));
    fs::create_directories(path_);
  }
  ~TempDir() {
    std::error_code ec;
    fs::remove_all(path_, ec);
  }
  auto path() const -> const fs::path& { return path_; }

 private:
  fs::path path_;
  static inline int counter_ = 0;
};

// -- the keys ------------------------------------------------------------

TEST(SshPublicKey, EveryVectorOfTheTypedFieldIsJudgedTheSameHere) {
  const auto vectors = json::parse(ReadFile(F_UI_WIDGET_VECTORS));
  int seen = 0;
  for (const auto& v : vectors) {
    if (v["type"] != "ssh-pubkey") continue;
    // `required` is the field's, not a key's: an empty text is never a
    // key here.
    if (v.contains("opts")) continue;
    ++seen;
    const auto value = v["value"].get<std::string>();
    const auto got = ss::ParsePublicKeys(value);
    if (value.empty()) {
      EXPECT_FALSE(got.has_value());
      continue;
    }
    EXPECT_EQ(got.has_value(), v["ok"].get<bool>())
        << value.substr(0, 60) << ": "
        << (got ? std::string("taken") : got.error());
    if (!got && v.contains("why")) {
      EXPECT_EQ(got.error(), v["why"].get<std::string>());
    }
  }
  EXPECT_GT(seen, 30);
}

TEST(SshPublicKey, FingerprintsAreWhatSshKeygenPrints) {
  for (const auto& [line, fp, bits, family] :
       std::vector<std::tuple<std::string, std::string, int, std::string>>{
           {kEd, kEdFp, 256, "ED25519"},
           {kRsa, kRsaFp, 3072, "RSA"},
           {kEc, kEcFp, 256, "ECDSA"}}) {
    const auto keys = ss::ParsePublicKeys(line);
    ASSERT_TRUE(keys.has_value()) << keys.error();
    ASSERT_EQ(keys->size(), 1u);
    EXPECT_EQ((*keys)[0].fingerprint, fp);
    EXPECT_EQ((*keys)[0].bits, bits);
    EXPECT_EQ((*keys)[0].Family(), family);
    EXPECT_EQ((*keys)[0].Line(), line);
  }
}

TEST(SshPublicKey, SeveralLinesAreSeveralKeys) {
  const auto keys = ss::ParsePublicKeys(std::string(kEd) + "\r\n\r\n" + kEc);
  ASSERT_TRUE(keys.has_value()) << keys.error();
  ASSERT_EQ(keys->size(), 2u);
  EXPECT_EQ((*keys)[1].comment, "vec-ecdsa256@test");
}

TEST(SshPublicKey, APrivateKeyIsNamedAsOneAndItsTextIsNotRepeated) {
  const std::string priv =
      "-----BEGIN OPENSSH PRIVATE KEY-----\n"
      "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gt\n"
      "-----END OPENSSH PRIVATE KEY-----\n";
  EXPECT_TRUE(ss::LooksPrivate(priv));
  const auto got = ss::ParsePublicKeys(priv);
  ASSERT_FALSE(got.has_value());
  EXPECT_NE(got.error().find("private key"), std::string::npos);
  EXPECT_EQ(got.error().find("b3BlbnNzaC1rZXkt"), std::string::npos);
  EXPECT_FALSE(ss::LooksPrivate(kEd));
}

TEST(SshPublicKey, AFingerprintIsTakenWithOrWithoutItsPrefix) {
  EXPECT_EQ(ss::NormalizeFingerprint(kEdFp), kEdFp);
  EXPECT_EQ(ss::NormalizeFingerprint(std::string(kEdFp).substr(7)), kEdFp);
  EXPECT_EQ(ss::NormalizeFingerprint(" " + std::string(kEdFp) + " "), kEdFp);
  EXPECT_EQ(ss::NormalizeFingerprint("SHA256:short"), "");
  EXPECT_EQ(ss::NormalizeFingerprint("MD5:aa:bb"), "");
}

TEST(SshHostKeys, AreReadFromThePubFilesInOrder) {
  TempDir dir;
  std::ofstream(dir.path() / "ssh_host_rsa_key.pub") << kRsa << "\n";
  std::ofstream(dir.path() / "ssh_host_ed25519_key.pub") << kEd << "\n";
  std::ofstream(dir.path() / "ssh_host_ecdsa_key.pub") << kEc << "\n";
  std::ofstream(dir.path() / "ssh_host_ed25519_key") << "secret\n";
  std::ofstream(dir.path() / "ssh_host_junk_key.pub") << "not a key\n";
  const auto keys = ss::ReadHostKeys(dir.path().string());
  ASSERT_EQ(keys.size(), 3u);
  EXPECT_EQ(keys[0].family, "ED25519");
  EXPECT_EQ(keys[0].fingerprint, kEdFp);
  EXPECT_EQ(keys[1].family, "ECDSA");
  EXPECT_EQ(keys[2].family, "RSA");
  EXPECT_EQ(keys[2].bits, 3072);
}

// -- the store -----------------------------------------------------------

auto Parsed(const char* line) -> std::vector<ss::PublicKey> {
  auto k = ss::ParsePublicKeys(line);
  EXPECT_TRUE(k.has_value());
  return k ? *k : std::vector<ss::PublicKey>{};
}

TEST(SshKeyStore, AddsRemembersWhoAndWhenAndSkipsADuplicate) {
  ss::KeyStore s;
  auto r = ss::AddKeys(&s, "ana", Parsed(kEd), "karl", "2026-12-08T10:00:00Z");
  ASSERT_TRUE(r.has_value()) << r.error();
  ASSERT_EQ(r->added.size(), 1u);
  EXPECT_EQ(s.Of("ana")[0].added_by, "karl");
  EXPECT_EQ(s.Of("ana")[0].added, "2026-12-08T10:00:00Z");
  r = ss::AddKeys(&s, "ana", Parsed(kEd), "ana", "later");
  ASSERT_TRUE(r.has_value());
  EXPECT_TRUE(r->added.empty());
  EXPECT_EQ(r->already, std::vector<std::string>{kEdFp});
  EXPECT_EQ(s.Count(), 1u);
}

TEST(SshKeyStore, OneKeyIsOnePersons) {
  ss::KeyStore s;
  ASSERT_TRUE(ss::AddKeys(&s, "ana", Parsed(kEd), "ana", "t").has_value());
  const auto r = ss::AddKeys(&s, "bo", Parsed(kEd), "bo", "t");
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("already ana's"), std::string::npos);
  // root's break-glass list may hold an admin's own key.
  EXPECT_TRUE(ss::AddKeys(&s, "root", Parsed(kEd), "ana", "t").has_value());
  EXPECT_EQ(s.root.size(), 1u);
}

TEST(SshKeyStore, KeepsAtMostThirtyTwoKeysForOneAccount) {
  ss::KeyStore s;
  for (std::size_t i = 0; i < ss::kMaxKeysPerAccount; ++i) {
    ss::StoredKey k;
    k.fingerprint = "SHA256:" + std::to_string(i);
    s.users["ana"].push_back(k);
  }
  const auto r = ss::AddKeys(&s, "ana", Parsed(kEd), "ana", "t");
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("at most 32"), std::string::npos);
}

TEST(SshKeyStore, RemovesByFingerprintAndSaysWhenThereIsNone) {
  ss::KeyStore s;
  ASSERT_TRUE(ss::AddKeys(&s, "ana", Parsed(kEd), "ana", "t").has_value());
  EXPECT_FALSE(ss::RemoveKey(&s, "ana", kRsaFp).has_value());
  EXPECT_FALSE(ss::RemoveKey(&s, "bo", kEdFp).has_value());
  const auto gone = ss::RemoveKey(&s, "ana", kEdFp);
  ASSERT_TRUE(gone.has_value());
  EXPECT_EQ(gone->comment, "vec-ed25519@test");
  EXPECT_FALSE(s.users.contains("ana"));
}

TEST(SshKeyStore, IsWrittenForRootAloneAndReadBack) {
  TempDir dir;
  const auto path = (dir.path() / "ssh" / "keys.json").string();
  ss::KeyStore s;
  ASSERT_TRUE(ss::AddKeys(&s, "ana", Parsed(kEd), "ana", "t").has_value());
  ASSERT_TRUE(ss::AddKeys(&s, "root", Parsed(kRsa), "ana", "t").has_value());
  ASSERT_TRUE(ss::SaveKeyStore(s, path).has_value());
  EXPECT_EQ(ModeOf(path), 0600u);
  EXPECT_EQ(ModeOf(dir.path() / "ssh"), 0755u);
  const auto back = ss::LoadKeyStore(path);
  ASSERT_TRUE(back.has_value()) << back.error();
  EXPECT_EQ(back->Of("ana")[0].fingerprint, kEdFp);
  EXPECT_EQ(back->root[0].bits, 3072);
  // A store that does not exist is an empty one; one that is broken is
  // an error, never an empty store.
  EXPECT_TRUE(ss::LoadKeyStore((dir.path() / "none.json").string())
                  .has_value());
  std::ofstream(dir.path() / "bad.json") << "{\"version\": 7}";
  EXPECT_FALSE(
      ss::LoadKeyStore((dir.path() / "bad.json").string()).has_value());
}

TEST(SshKeyStore, ListsOfAccountsThatAreGoneAreDropped) {
  ss::KeyStore s;
  ASSERT_TRUE(ss::AddKeys(&s, "ana", Parsed(kEd), "ana", "t").has_value());
  ASSERT_TRUE(ss::AddKeys(&s, "bo", Parsed(kEc), "bo", "t").has_value());
  ASSERT_TRUE(ss::AddKeys(&s, "root", Parsed(kRsa), "ana", "t").has_value());
  const auto said = ss::PruneOrphans(&s, {"ana"});
  ASSERT_EQ(said.size(), 1u);
  EXPECT_NE(said[0].find("of bo"), std::string::npos);
  EXPECT_FALSE(s.users.contains("bo"));
  EXPECT_EQ(s.root.size(), 1u);
}

// -- the accounts --------------------------------------------------------

/// The OS, as a table a test can read before and after.
struct FakeOs {
  std::map<std::string, ss::OsUser> users;
  std::set<std::string> groups = {"f-control"};
  std::vector<std::string> commands;
  std::set<std::string> fail;

  auto Ops() -> ss::AccountOps {
    ss::AccountOps ops;
    ops.observe = [this](const std::string& name) {
      const auto it = users.find(name);
      return it == users.end() ? ss::OsUser{} : it->second;
    };
    ops.group_exists = [this](const std::string& g) {
      return groups.contains(g);
    };
    ops.run = [this](const std::vector<std::string>& argv)
        -> std::pair<int, std::string> {
      std::string line;
      for (const auto& a : argv) line += (line.empty() ? "" : " ") + a;
      commands.push_back(line);
      if (fail.contains(argv[0])) return {1, "refused"};
      const auto& name = argv.back();
      if (argv[0] == "groupadd") groups.insert(name);
      if (argv[0] == "useradd") {
        ss::OsUser u;
        u.exists = true;
        for (std::size_t i = 1; i + 1 < argv.size(); ++i) {
          if (argv[i] == "--gid") u.group = argv[i + 1];
          if (argv[i] == "--groups") u.groups = {argv[i + 1]};
          if (argv[i] == "--shell") u.shell = argv[i + 1];
        }
        users[name] = u;
      }
      if (argv[0] == "usermod") {
        for (std::size_t i = 1; i + 1 < argv.size(); ++i) {
          if (argv[i] == "--gid") users[name].group = argv[i + 1];
          if (argv[i] == "--groups") users[name].groups = {argv[i + 1]};
          if (argv[i] == "--shell") users[name].shell = argv[i + 1];
        }
      }
      if (argv[0] == "userdel") users.erase(name);
      return {0, ""};
    };
    return ops;
  }

  auto Ran(const std::string& prefix) const -> bool {
    return std::any_of(commands.begin(), commands.end(),
                       [&](const std::string& c) {
                         return c.starts_with(prefix);
                       });
  }
};

struct SyncBox {
  TempDir dir;
  FakeOs os;
  ss::SyncInputs in;

  SyncBox() { in.managed = true; }

  auto Opts() -> ss::SyncOptions {
    ss::SyncOptions o;
    o.authorized_dir = (dir.path() / "authorized_keys").string();
    o.registry_path = (dir.path() / "accounts.json").string();
    o.ops = os.Ops();
    return o;
  }
  auto Sync() -> ss::SyncReport { return ss::SyncAccounts(in, Opts()); }
  auto Keys(const std::string& name) -> std::string {
    return ReadFile(dir.path() / "authorized_keys" / name);
  }
};

TEST(SshAccounts, AConsoleOperatorWithAKeyGetsAnAccountInTheirRoleGroup) {
  SyncBox box;
  box.in.users = {{"ana", "operator"}};
  ASSERT_TRUE(
      ss::AddKeys(&box.in.store, "ana", Parsed(kEd), "ana", "t").has_value());
  const auto r = box.Sync();
  ASSERT_TRUE(r.Ok()) << r.errors.front();
  ASSERT_TRUE(box.os.users.contains("ana"));
  EXPECT_EQ(box.os.users["ana"].group, "f-operator");
  EXPECT_EQ(box.os.users["ana"].groups,
            std::vector<std::string>{"f-control"});
  EXPECT_EQ(box.os.users["ana"].shell, "/usr/bin/einheit-f");
  EXPECT_TRUE(box.os.Ran("groupadd --system f-admin"));
  EXPECT_TRUE(box.os.Ran("usermod --password * ana"));
  ASSERT_EQ(r.accounts.size(), 1u);
  EXPECT_EQ(r.accounts[0].state, "active");
  // Its keys say what sshd_config says for the group, and who added
  // each key, when.
  const auto keys = box.Keys("ana");
  EXPECT_NE(keys.find(std::string("restrict,pty ") + kEd), std::string::npos)
      << keys;
  EXPECT_NE(keys.find(std::string("# ") + kEdFp + " 256 ssh-ed25519, added t"),
            std::string::npos)
      << keys;
  EXPECT_EQ(ModeOf(box.dir.path() / "authorized_keys" / "ana"), 0644u);
  // Run again, nothing changes.
  box.os.commands.clear();
  EXPECT_TRUE(box.Sync().done.empty());
  EXPECT_TRUE(box.os.commands.empty());
}

TEST(SshAccounts, AnAdminsKeysCarryNoRestriction) {
  SyncBox box;
  box.in.users = {{"karl", "admin"}};
  ASSERT_TRUE(ss::AddKeys(&box.in.store, "karl", Parsed(kRsa), "karl", "t")
                  .has_value());
  ASSERT_TRUE(box.Sync().Ok());
  EXPECT_EQ(box.os.users["karl"].group, "f-admin");
  EXPECT_EQ(box.Keys("karl").find("restrict"), std::string::npos);
}

TEST(SshAccounts, ADemotionChangesTheGroupAndEndsTheSessions) {
  SyncBox box;
  box.in.users = {{"karl", "admin"}};
  ASSERT_TRUE(ss::AddKeys(&box.in.store, "karl", Parsed(kRsa), "karl", "t")
                  .has_value());
  ASSERT_TRUE(box.Sync().Ok());
  box.in.users = {{"karl", "operator"}};
  box.os.commands.clear();
  const auto r = box.Sync();
  ASSERT_TRUE(r.Ok());
  EXPECT_EQ(box.os.users["karl"].group, "f-operator");
  EXPECT_TRUE(box.os.Ran("pkill -KILL -u karl"));
  EXPECT_NE(box.Keys("karl").find("restrict,pty"), std::string::npos);
}

TEST(SshAccounts, AViewerAUserWithNoKeyAndAUserWhoIsGoneHaveNoAccount) {
  SyncBox box;
  box.in.users = {{"ana", "operator"}, {"bo", "admin"}, {"cy", "operator"}};
  for (const auto& [name, line] :
       std::vector<std::pair<std::string, const char*>>{
           {"ana", kEd}, {"bo", kRsa}, {"cy", kEc}}) {
    ASSERT_TRUE(ss::AddKeys(&box.in.store, name, Parsed(line), name, "t")
                    .has_value());
  }
  ASSERT_TRUE(box.Sync().Ok());
  ASSERT_EQ(box.os.users.size(), 3u);

  // ana becomes a viewer, bo's last key goes, cy's console account goes.
  box.in.users = {{"ana", "viewer"}, {"bo", "admin"}};
  ASSERT_TRUE(ss::RemoveKey(&box.in.store, "bo", kRsaFp).has_value());
  box.os.commands.clear();
  const auto r = box.Sync();
  ASSERT_TRUE(r.Ok());
  EXPECT_TRUE(box.os.users.empty());
  for (const auto* name : {"ana", "bo", "cy"}) {
    EXPECT_TRUE(box.os.Ran(std::string("pkill -KILL -u ") + name)) << name;
    EXPECT_TRUE(box.os.Ran(std::string("userdel -r ") + name)) << name;
    EXPECT_FALSE(fs::exists(box.dir.path() / "authorized_keys" / name));
  }
  EXPECT_EQ(r.accounts[0].state, "viewer");
  EXPECT_EQ(r.accounts[1].state, "no-keys");
}

TEST(SshAccounts, AnAccountFDidNotMakeIsNeverTouched) {
  SyncBox box;
  box.os.users["operator"] = {true, "operator", {}, "/usr/bin/einheit-f", ""};
  box.in.users = {{"operator", "admin"}};
  ASSERT_TRUE(ss::AddKeys(&box.in.store, "operator", Parsed(kEd), "karl", "t")
                  .has_value());
  const auto r = box.Sync();
  ASSERT_EQ(r.accounts.size(), 1u);
  EXPECT_EQ(r.accounts[0].state, "refused");
  EXPECT_NE(r.accounts[0].detail.find("did not make"), std::string::npos);
  EXPECT_FALSE(box.os.Ran("usermod"));
  EXPECT_FALSE(box.os.Ran("pkill"));
  EXPECT_FALSE(fs::exists(box.dir.path() / "authorized_keys" / "operator"));
  // Nor is it removed when the console user goes.
  box.in.users.clear();
  box.Sync();
  EXPECT_TRUE(box.os.users.contains("operator"));
  EXPECT_FALSE(box.os.Ran("userdel"));
}

TEST(SshAccounts, RootsBreakGlassListIsWrittenAndAConsoleRootIsRefused) {
  SyncBox box;
  box.in.users = {{"root", "admin"}};
  ASSERT_TRUE(ss::AddKeys(&box.in.store, "root", Parsed(kRsa), "karl", "t")
                  .has_value());
  const auto r = box.Sync();
  EXPECT_EQ(r.accounts[0].state, "refused");
  const auto keys = box.Keys("root");
  EXPECT_NE(keys.find(std::string("\n") + kRsa + "\n"), std::string::npos)
      << keys;
  EXPECT_NE(keys.find("break-glass"), std::string::npos);
  EXPECT_FALSE(box.os.Ran("useradd"));
}

TEST(SshAccounts, WhenFDoesNotRunSshdItsAccountsAndKeyFilesGo) {
  SyncBox box;
  box.in.users = {{"ana", "operator"}};
  ASSERT_TRUE(
      ss::AddKeys(&box.in.store, "ana", Parsed(kEd), "ana", "t").has_value());
  ASSERT_TRUE(ss::AddKeys(&box.in.store, "root", Parsed(kRsa), "ana", "t")
                  .has_value());
  ASSERT_TRUE(box.Sync().Ok());
  box.in.managed = false;
  const auto r = box.Sync();
  ASSERT_TRUE(r.Ok());
  EXPECT_FALSE(box.os.users.contains("ana"));
  EXPECT_TRUE(fs::is_empty(box.dir.path() / "authorized_keys"));
  EXPECT_EQ(r.accounts[0].state, "unmanaged");
}

TEST(SshAccounts, AFailedCommandIsReportedAndTheRegistryKeepsNothingFalse) {
  SyncBox box;
  box.os.fail = {"useradd"};
  box.in.users = {{"ana", "operator"}};
  ASSERT_TRUE(
      ss::AddKeys(&box.in.store, "ana", Parsed(kEd), "ana", "t").has_value());
  const auto r = box.Sync();
  EXPECT_FALSE(r.Ok());
  EXPECT_EQ(r.accounts[0].state, "error");
  EXPECT_TRUE(ss::LoadRegistry(box.Opts().registry_path).empty());
  EXPECT_FALSE(fs::exists(box.dir.path() / "authorized_keys" / "ana"));
}

}  // namespace
