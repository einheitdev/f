/// @file keystore.h
/// @brief The SSH keys this box admits, and who added each.
///
/// One file, `/etc/f/ssh/keys.json`, root's alone (0600), written only
/// by f-confd: the console runs as `www-data` and may write nothing
/// under `/etc/f`, so it hands a key to f-confd as the certificate is
/// handed (`f/confd/ssh_verbs.h`). Two lists live in it:
///
///  - **Each console account's keys**, under its name. A key is for
///    the person whose account it is under, and it lets them in with
///    that account's role (`f/ssh/accounts.h`).
///  - **root's**, kept apart: the break-glass list. An admin's to
///    change, and a full shell when used.
///
/// Every key carries what `ssh-keygen -l` would say of it and when and
/// by whom it was added; the `authorized_keys` files are generated from
/// this file and never edited. Only public keys are ever in it.
#ifndef INCLUDE_F_SSH_KEYSTORE_H_
#define INCLUDE_F_SSH_KEYSTORE_H_

#include <expected>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/ssh/pubkey.h"

namespace f::ssh {

/// Where the store and what it generates live.
inline constexpr const char* kKeyStorePath = "/etc/f/ssh/keys.json";
inline constexpr const char* kAuthorizedDir = "/etc/f/ssh/authorized_keys";

/// The name root's list is kept under on the wire and in messages.
inline constexpr const char* kRootList = "root";

/// The most keys one account (or root) may have.
inline constexpr std::size_t kMaxKeysPerAccount = 32;

/// One admitted key.
struct StoredKey {
  std::string type;
  std::string data;
  std::string comment;
  std::string fingerprint;
  int bits = 0;
  /// ISO 8601, UTC: `2026-12-08T10:15:00Z`.
  std::string added;
  /// The name of whoever added it: a console account, or a CLI user.
  std::string added_by;

  auto Line() const -> std::string;
  auto ToJson() const -> nlohmann::json;
  static auto FromJson(const nlohmann::json& j) -> StoredKey;
};

/// The whole store.
struct KeyStore {
  /// Console account name to its keys.
  std::map<std::string, std::vector<StoredKey>> users;
  /// root's break-glass list.
  std::vector<StoredKey> root;

  /// The keys of `who` (`root` for root's list).
  auto Of(const std::string& who) const -> const std::vector<StoredKey>&;
  /// Every key, of everybody.
  auto Count() const -> std::size_t;

  auto ToJson() const -> nlohmann::json;
  static auto FromJson(const nlohmann::json& j)
      -> std::expected<KeyStore, std::string>;
};

/// Read the store. A file that does not exist is an empty store.
auto LoadKeyStore(const std::string& path = kKeyStorePath)
    -> std::expected<KeyStore, std::string>;

/// Write it atomically, 0600, the directory 0755.
auto SaveKeyStore(const KeyStore& store,
                  const std::string& path = kKeyStorePath)
    -> std::expected<void, std::string>;

/// What an add did.
struct AddResult {
  std::vector<StoredKey> added;
  /// Keys already on this list: not added twice, and not an error.
  std::vector<std::string> already;
};

/// Add `keys` to `who`'s list (`root` for root's). Refused whole when
/// one of them is another console account's (one key, one person: the
/// log could not say who signed in otherwise), or when the list would
/// pass kMaxKeysPerAccount.
/// @param now_iso When, for `added`.
auto AddKeys(KeyStore* store, const std::string& who,
             const std::vector<PublicKey>& keys, const std::string& actor,
             const std::string& now_iso)
    -> std::expected<AddResult, std::string>;

/// Take the key with `fingerprint` off `who`'s list.
/// @returns The key removed.
auto RemoveKey(KeyStore* store, const std::string& who,
               const std::string& fingerprint)
    -> std::expected<StoredKey, std::string>;

/// Drop the lists of console accounts that no longer exist, so that a
/// new account that happens to get an old name gets none of the old
/// keys. @returns One line per list dropped.
auto PruneOrphans(KeyStore* store, const std::vector<std::string>& accounts)
    -> std::vector<std::string>;

/// An exclusive lock on the store, held by f-confd while it changes the
/// file and by the account sync while it prunes it.
class StoreLock {
 public:
  explicit StoreLock(const std::string& path = kKeyStorePath);
  ~StoreLock();
  StoreLock(const StoreLock&) = delete;
  auto operator=(const StoreLock&) -> StoreLock& = delete;

 private:
  int fd_ = -1;
};

/// The current time as `added` holds it.
auto NowIso() -> std::string;

}  // namespace f::ssh

#endif  // INCLUDE_F_SSH_KEYSTORE_H_
