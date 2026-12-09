/// @file ssh_verbs.cc
/// @brief SSH keys through f-confd.

#include "f/confd/ssh_verbs.h"

#include <algorithm>
#include <format>
#include <fstream>
#include <sstream>
#include <utility>

#include "f/ssh/files.h"
#include "f/ssh/keystore.h"
#include "f/ssh/pubkey.h"
#include "f/sysconfig/parse.h"

namespace f::confd {
namespace {

namespace proto = einheit::cli::protocol;
namespace sc = ::f::sysconfig;
namespace ss = ::f::ssh;
using json = nlohmann::json;

auto Refusal(std::string code, std::string message, std::string hint = "")
    -> proto::Response {
  proto::Response r;
  r.status = proto::ResponseStatus::Error;
  r.error = proto::ResponseError{std::move(code), std::move(message),
                                 std::move(hint)};
  return r;
}

auto Reply(const json& body) -> proto::Response {
  proto::Response r;
  const auto text =
      body.dump(-1, ' ', false, json::error_handler_t::replace);
  r.data.assign(text.begin(), text.end());
  return r;
}

auto KeysJson(const std::vector<ss::StoredKey>& keys) -> json {
  auto out = json::array();
  for (const auto& k : keys) out.push_back(k.ToJson());
  return out;
}

auto RunningSsh(const std::string& path) -> sc::SshService {
  const auto text = ss::ReadText(path);
  if (text.empty()) return {};
  const auto parsed = sc::ParseSystemConfigString(text);
  return parsed ? parsed->ssh : sc::SshService{};
}

}  // namespace

auto CountKeyLines(const std::string& path) -> int {
  std::istringstream in(ss::ReadText(path));
  int n = 0;
  for (std::string line; std::getline(in, line);) {
    const auto at = line.find_first_not_of(" \t");
    if (at == std::string::npos || line[at] == '#') continue;
    ++n;
  }
  return n;
}

auto AccessOf(const ss::KeyStore& store,
              const std::vector<ss::ConsoleUser>& users, int root_file_keys,
              int password_accounts) -> sc::SshAccess {
  sc::SshAccess a;
  for (const auto& u : users) {
    if (u.role == "admin" || u.role == "operator") {
      if (u.name != ss::kRootList) {
        a.account_keys += static_cast<int>(store.Of(u.name).size());
      }
    }
  }
  a.root_keys = static_cast<int>(store.root.size()) + root_file_keys;
  a.password_accounts = password_accounts;
  return a;
}

SshVerbs::SshVerbs(SshVerbDeps deps) : deps_(std::move(deps)) {
  if (!deps_.now) deps_.now = [] { return ss::NowIso(); };
  if (!deps_.log) deps_.log = [](const std::string&) {};
  if (!deps_.password_accounts) deps_.password_accounts = [] { return 0; };
}

auto SshVerbs::KeysVerb() -> einheit::cli::confd::ProductVerb {
  return [this](const proto::Request& req) { return Keys(req); };
}
auto SshVerbs::AddVerb() -> einheit::cli::confd::ProductVerb {
  return [this](const proto::Request& req) { return Add(req); };
}
auto SshVerbs::DeleteVerb() -> einheit::cli::confd::ProductVerb {
  return [this](const proto::Request& req) { return Delete(req); };
}

auto SshVerbs::FeatureOff() const -> std::optional<std::string> {
  const auto features = sc::LoadFeatures(deps_.features);
  if (features.Enabled(sc::Feature::kSsh)) return std::nullopt;
  return features.WhyOff(sc::Feature::kSsh);
}

auto SshVerbs::Denied(const proto::Request& req, const std::string& who) const
    -> std::optional<std::string> {
  if (req.role == "admin") return std::nullopt;
  if (req.role == "operator") {
    if (who == req.user && who != ss::kRootList) return std::nullopt;
    return who == ss::kRootList
               ? std::string("root's break-glass list is an admin's")
               : std::format(
                     "an operator changes their own SSH keys, not {}'s",
                     who);
  }
  return std::string("a viewer has no SSH access and no SSH keys");
}

auto SshVerbs::SyncState() const -> json {
  const auto j = json::parse(ss::ReadText(deps_.sync_report), nullptr, false);
  return j.is_object() ? j : json::object();
}

auto SshVerbs::Sync() -> std::optional<std::string> {
  if (!deps_.sync) return std::nullopt;
  return deps_.sync();
}

auto SshVerbs::Keys(const proto::Request& req) -> proto::Response {
  if (auto off = FeatureOff()) return Refusal("feature_off", *off);
  if (req.role != "admin" && req.role != "operator") {
    return Refusal("forbidden",
                   Denied(req, req.user).value_or("forbidden"));
  }
  std::lock_guard<std::mutex> lock(mu_);
  auto store = ss::LoadKeyStore(deps_.store_path);
  if (!store) return Refusal("store_unreadable", store.error());
  const auto users = ss::LoadConsoleUsers(deps_.users_file);
  const auto ssh = RunningSsh(deps_.system_config);
  json out = {{"managed", ssh.stated && ssh.enabled},
              {"stated", ssh.stated},
              {"users", json::object()},
              {"root", json::array()}};
  const std::string only = req.args.empty() ? std::string() : req.args[0];
  for (const auto& u : users) {
    if (req.role != "admin" && u.name != req.user) continue;
    if (!only.empty() && u.name != only) continue;
    out["users"][u.name] = {{"role", u.role},
                            {"keys", KeysJson(store->Of(u.name))}};
  }
  if (req.role == "admin") {
    out["root"] = KeysJson(store->root);
    out["root_file_keys"] = CountKeyLines(deps_.root_authorized);
    out["root_file"] = deps_.root_authorized;
  }
  const auto sync = SyncState();
  auto accounts = json::array();
  for (const auto& a : sync.value("accounts", json::array())) {
    if (req.role == "admin" || a.value("name", "") == req.user) {
      accounts.push_back(a);
    }
  }
  out["accounts"] = accounts;
  if (req.role == "admin") {
    out["sync_errors"] = sync.value("errors", json::array());
  }
  const auto access = AccessOf(*store, users,
                               CountKeyLines(deps_.root_authorized),
                               deps_.password_accounts());
  out["password_effective"] =
      sc::ResolvePassword(ssh, access.account_keys + access.root_keys > 0);
  return Reply(out);
}

auto SshVerbs::Add(const proto::Request& req) -> proto::Response {
  if (auto off = FeatureOff()) return Refusal("feature_off", *off);
  if (req.args.size() != 2) {
    return Refusal("missing_args", "Usage: ssh_key_add <who> <key>");
  }
  const auto& who = req.args[0];
  const auto& text = req.args[1];
  if (auto no = Denied(req, who)) return Refusal("forbidden", *no);
  // Before anything else is said about it: a private key is named as
  // one, and goes no further than this frame.
  if (ss::LooksPrivate(text)) {
    deps_.log(std::format("ssh key refused for {} by {}: a private key was "
                          "pasted; it was not kept",
                          who, req.user));
    return Refusal("private_key",
                   "This is a private key: paste the public key instead, "
                   "the line in the .pub file. A private key is never kept");
  }
  auto keys = ss::ParsePublicKeys(text);
  if (!keys) return Refusal("bad_key", keys.error());

  std::lock_guard<std::mutex> lock(mu_);
  const auto users = ss::LoadConsoleUsers(deps_.users_file);
  if (who != ss::kRootList) {
    const auto it = std::find_if(users.begin(), users.end(),
                                 [&](const auto& u) { return u.name == who; });
    if (it == users.end()) {
      return Refusal("not_found",
                     std::format("there is no console account '{}'", who),
                     "keys belong to a console account: `show ui users`");
    }
    if (it->role != "admin" && it->role != "operator") {
      return Refusal("viewer",
                     std::format("{} is a viewer, and a viewer has no SSH "
                                 "access",
                                 who));
    }
  }
  ss::AddResult added;
  {
    ss::StoreLock file_lock(deps_.store_path);
    auto store = ss::LoadKeyStore(deps_.store_path);
    if (!store) return Refusal("store_unreadable", store.error());
    auto r = ss::AddKeys(&*store, who, *keys, req.user, deps_.now());
    if (!r) return Refusal("refused", r.error());
    added = std::move(*r);
    if (!added.added.empty()) {
      if (auto w = ss::SaveKeyStore(*store, deps_.store_path); !w) {
        return Refusal("write_failed", w.error());
      }
    }
  }
  for (const auto& k : added.added) {
    deps_.log(std::format("ssh key added to {} by {}: {} {} {}", who,
                          req.user, k.fingerprint, k.bits, k.type));
  }
  json out = {{"who", who},
              {"added", KeysJson(added.added)},
              {"already", added.already}};
  if (!added.added.empty()) {
    if (auto failed = Sync()) out["sync_error"] = *failed;
  }
  out["sync"] = SyncState();
  return Reply(out);
}

auto SshVerbs::Delete(const proto::Request& req) -> proto::Response {
  if (auto off = FeatureOff()) return Refusal("feature_off", *off);
  if (req.args.size() != 2) {
    return Refusal("missing_args",
                   "Usage: ssh_key_delete <who> <fingerprint>");
  }
  const auto& who = req.args[0];
  if (auto no = Denied(req, who)) return Refusal("forbidden", *no);
  const auto fp = ss::NormalizeFingerprint(req.args[1]);
  if (fp.empty()) {
    return Refusal("bad_fingerprint",
                   std::format("'{}' is not a key's fingerprint",
                               req.args[1]),
                   "SHA256:... as `show ssh keys` lists it");
  }
  std::lock_guard<std::mutex> lock(mu_);
  ss::StoredKey gone;
  {
    ss::StoreLock file_lock(deps_.store_path);
    auto store = ss::LoadKeyStore(deps_.store_path);
    if (!store) return Refusal("store_unreadable", store.error());
    auto removed = ss::RemoveKey(&*store, who, fp);
    if (!removed) return Refusal("not_found", removed.error());
    gone = *removed;
    // The last way in is not taken away from here: the confirm window
    // that protects a settings change does not cover a key.
    const auto ssh = RunningSsh(deps_.system_config);
    const auto users = ss::LoadConsoleUsers(deps_.users_file);
    const auto access =
        AccessOf(*store, users, CountKeyLines(deps_.root_authorized),
                 deps_.password_accounts());
    if (auto no = sc::SshLockout(ssh, access)) {
      return Refusal(
          "last_way_in",
          "this is the last key anybody could sign in over SSH with, and "
          "removing it would leave nobody able to",
          "add another key first, turn passwords on, or turn SSH off "
          "(Settings, Access, SSH)");
    }
    if (auto w = ss::SaveKeyStore(*store, deps_.store_path); !w) {
      return Refusal("write_failed", w.error());
    }
  }
  deps_.log(std::format("ssh key removed from {} by {}: {} {} {}", who,
                        req.user, gone.fingerprint, gone.bits, gone.type));
  json out = {{"who", who}, {"removed", gone.ToJson()}};
  if (auto failed = Sync()) out["sync_error"] = *failed;
  out["sync"] = SyncState();
  return Reply(out);
}

}  // namespace f::confd
