/// @file keystore.cc
/// @brief The SSH key store: one JSON file, root's alone.

#include "f/ssh/keystore.h"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>

#include "f/ssh/files.h"

namespace f::ssh {

auto StoredKey::Line() const -> std::string {
  return comment.empty() ? type + " " + data
                         : type + " " + data + " " + comment;
}

auto StoredKey::ToJson() const -> nlohmann::json {
  return {{"type", type},       {"key", data},
          {"comment", comment}, {"fingerprint", fingerprint},
          {"bits", bits},       {"added", added},
          {"added_by", added_by}};
}

auto StoredKey::FromJson(const nlohmann::json& j) -> StoredKey {
  StoredKey k;
  k.type = j.value("type", "");
  k.data = j.value("key", "");
  k.comment = j.value("comment", "");
  k.fingerprint = j.value("fingerprint", "");
  k.bits = j.value("bits", 0);
  k.added = j.value("added", "");
  k.added_by = j.value("added_by", "");
  return k;
}

auto KeyStore::Of(const std::string& who) const
    -> const std::vector<StoredKey>& {
  static const std::vector<StoredKey> kNone;
  if (who == kRootList) return root;
  const auto it = users.find(who);
  return it == users.end() ? kNone : it->second;
}

auto KeyStore::Count() const -> std::size_t {
  std::size_t n = root.size();
  for (const auto& [name, keys] : users) n += keys.size();
  return n;
}

auto KeyStore::ToJson() const -> nlohmann::json {
  nlohmann::json j = {{"version", 1},
                      {"users", nlohmann::json::object()},
                      {"root", nlohmann::json::array()}};
  for (const auto& [name, keys] : users) {
    if (keys.empty()) continue;
    auto list = nlohmann::json::array();
    for (const auto& k : keys) list.push_back(k.ToJson());
    j["users"][name] = list;
  }
  for (const auto& k : root) j["root"].push_back(k.ToJson());
  return j;
}

auto KeyStore::FromJson(const nlohmann::json& j)
    -> std::expected<KeyStore, std::string> {
  if (!j.is_object() || j.value("version", 0) != 1) {
    return std::unexpected("not a key store of version 1");
  }
  KeyStore s;
  const auto users = j.value("users", nlohmann::json::object());
  if (!users.is_object()) return std::unexpected("`users` is not a map");
  for (const auto& [name, list] : users.items()) {
    if (!list.is_array()) {
      return std::unexpected(std::format("`users.{}` is not a list", name));
    }
    auto& keys = s.users[name];
    for (const auto& k : list) keys.push_back(StoredKey::FromJson(k));
  }
  const auto root = j.value("root", nlohmann::json::array());
  if (!root.is_array()) return std::unexpected("`root` is not a list");
  for (const auto& k : root) s.root.push_back(StoredKey::FromJson(k));
  return s;
}

auto LoadKeyStore(const std::string& path)
    -> std::expected<KeyStore, std::string> {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) return KeyStore{};
    return std::unexpected(std::format("cannot read {}", path));
  }
  const std::string text((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
  const auto j = nlohmann::json::parse(text, nullptr, false);
  if (j.is_discarded()) {
    return std::unexpected(std::format("{} is not JSON", path));
  }
  auto s = KeyStore::FromJson(j);
  if (!s) return std::unexpected(std::format("{}: {}", path, s.error()));
  return s;
}

auto SaveKeyStore(const KeyStore& store, const std::string& path)
    -> std::expected<void, std::string> {
  // A comment is the key owner's text and may be any bytes; it never
  // makes the store unwritable.
  return WriteFileAtomic(
      path,
      store.ToJson().dump(1, ' ', false,
                          nlohmann::json::error_handler_t::replace) +
          "\n",
      0600, 0755);
}

auto AddKeys(KeyStore* store, const std::string& who,
             const std::vector<PublicKey>& keys, const std::string& actor,
             const std::string& now_iso)
    -> std::expected<AddResult, std::string> {
  const bool root = who == kRootList;
  auto& list = root ? store->root : store->users[who];
  AddResult r;
  std::vector<StoredKey> fresh;
  for (const auto& k : keys) {
    const auto same = [&](const StoredKey& s) {
      return s.fingerprint == k.fingerprint;
    };
    if (std::any_of(list.begin(), list.end(), same) ||
        std::any_of(fresh.begin(), fresh.end(), same)) {
      r.already.push_back(k.fingerprint);
      continue;
    }
    // One key, one person. root's list may hold an admin's own key:
    // that is somebody keeping a way in, not two people sharing one.
    if (!root) {
      for (const auto& [name, other] : store->users) {
        if (name == who) continue;
        if (std::any_of(other.begin(), other.end(), same)) {
          return std::unexpected(std::format(
              "the key {} is already {}'s: one key is one person's, so "
              "that the log can say who signed in",
              k.fingerprint, name));
        }
      }
    }
    StoredKey s;
    s.type = k.type;
    s.data = k.data;
    s.comment = k.comment;
    s.fingerprint = k.fingerprint;
    s.bits = k.bits;
    s.added = now_iso;
    s.added_by = actor;
    fresh.push_back(std::move(s));
  }
  if (list.size() + fresh.size() > kMaxKeysPerAccount) {
    return std::unexpected(std::format(
        "{} would have {} keys: at most {} are kept for one account",
        root ? std::string("root's list") : who, list.size() + fresh.size(),
        kMaxKeysPerAccount));
  }
  for (auto& s : fresh) {
    r.added.push_back(s);
    list.push_back(std::move(s));
  }
  if (!root && list.empty()) store->users.erase(who);
  return r;
}

auto RemoveKey(KeyStore* store, const std::string& who,
               const std::string& fingerprint)
    -> std::expected<StoredKey, std::string> {
  const bool root = who == kRootList;
  auto it_user = store->users.find(who);
  if (!root && it_user == store->users.end()) {
    return std::unexpected(std::format("{} has no SSH key", who));
  }
  auto& list = root ? store->root : it_user->second;
  const auto it =
      std::find_if(list.begin(), list.end(), [&](const StoredKey& k) {
        return k.fingerprint == fingerprint;
      });
  if (it == list.end()) {
    return std::unexpected(std::format(
        "{} has no key {}", root ? std::string("root's list") : who,
        fingerprint));
  }
  StoredKey out = *it;
  list.erase(it);
  if (!root && list.empty()) store->users.erase(it_user);
  return out;
}

auto PruneOrphans(KeyStore* store, const std::vector<std::string>& accounts)
    -> std::vector<std::string> {
  std::vector<std::string> said;
  for (auto it = store->users.begin(); it != store->users.end();) {
    if (std::find(accounts.begin(), accounts.end(), it->first) !=
        accounts.end()) {
      ++it;
      continue;
    }
    said.push_back(std::format(
        "dropped {} SSH key{} of {}, who has no console account any more",
        it->second.size(), it->second.size() == 1 ? "" : "s", it->first));
    it = store->users.erase(it);
  }
  return said;
}

StoreLock::StoreLock(const std::string& path) {
  std::error_code ec;
  std::filesystem::create_directories(
      std::filesystem::path(path).parent_path(), ec);
  const auto lock = path + ".lock";
  fd_ = ::open(lock.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (fd_ >= 0) ::flock(fd_, LOCK_EX);
}

StoreLock::~StoreLock() {
  if (fd_ >= 0) {
    ::flock(fd_, LOCK_UN);
    ::close(fd_);
  }
}

auto NowIso() -> std::string {
  const auto t = std::chrono::system_clock::to_time_t(
      std::chrono::system_clock::now());
  std::tm tm{};
  ::gmtime_r(&t, &tm);
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
  return buf;
}

}  // namespace f::ssh
