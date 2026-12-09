/// @file console_setup.cc
/// @brief The console's setup code and certificate. See
/// console_setup.h.

#include "f/confd/console_setup.h"

#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <sstream>
#include <utility>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <nlohmann/json.hpp>

#include "einheit/ui/auth/user_store.h"

namespace f::confd {
namespace {

namespace proto = einheit::cli::protocol;
namespace fs = std::filesystem;
namespace auth = einheit::ui::auth;

// No 0/O, 1/I/L, or U: nothing a person reads off a screen as
// something else.
constexpr std::string_view kAlphabet = "ABCDEFGHJKMNPQRSTVWXYZ23456789";
constexpr std::size_t kCodeChars = 20;

struct BioFree {
  void operator()(BIO* b) const { BIO_free_all(b); }
};
struct X509Free {
  void operator()(X509* x) const { X509_free(x); }
};
struct KeyFree {
  void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); }
};
using BioPtr = std::unique_ptr<BIO, BioFree>;
using X509Ptr = std::unique_ptr<X509, X509Free>;
using KeyPtr = std::unique_ptr<EVP_PKEY, KeyFree>;

auto Refusal(std::string code, std::string message, std::string hint = "")
    -> proto::Response {
  proto::Response r;
  r.status = proto::ResponseStatus::Error;
  r.error = proto::ResponseError{std::move(code), std::move(message),
                                 std::move(hint)};
  return r;
}

auto Reply(const std::string& body) -> proto::Response {
  proto::Response r;
  r.data.assign(body.begin(), body.end());
  return r;
}

auto ReadFile(const std::string& path) -> std::optional<std::string> {
  std::ifstream in(path, std::ios::binary);
  if (!in) return std::nullopt;
  std::ostringstream out;
  out << in.rdbuf();
  return out.str();
}

// Whole or not at all, with its mode and group from the first byte:
// a key is never on disk readable by more than it will be.
auto WriteFile(const std::string& path, const std::string& text, mode_t mode,
               std::optional<gid_t> group) -> std::string {
  std::error_code ec;
  fs::create_directories(fs::path(path).parent_path(), ec);
  const auto tmp = std::format("{}.new.{}", path,
                               static_cast<long>(::getpid()));
  ::unlink(tmp.c_str());
  const int fd = ::open(tmp.c_str(),
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0) return std::strerror(errno);
  auto fail = [&](const char* what) {
    const std::string why = std::format("{}: {}", what, std::strerror(errno));
    ::close(fd);
    ::unlink(tmp.c_str());
    return why;
  };
  if (group && ::fchown(fd, static_cast<uid_t>(-1), *group) != 0) {
    return fail("chgrp");
  }
  if (::fchmod(fd, mode) != 0) return fail("chmod");
  std::size_t done = 0;
  while (done < text.size()) {
    const auto n = ::write(fd, text.data() + done, text.size() - done);
    if (n < 0) {
      if (errno == EINTR) continue;
      return fail("write");
    }
    done += static_cast<std::size_t>(n);
  }
  if (::fsync(fd) != 0) return fail("fsync");
  ::close(fd);
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    const std::string why = std::strerror(errno);
    ::unlink(tmp.c_str());
    return why;
  }
  return {};
}

auto KernelRandom(std::size_t n) -> std::string {
  std::string out(n, '\0');
  std::size_t got = 0;
  while (got < n) {
    const auto r = ::getrandom(out.data() + got, n - got, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      return {};
    }
    got += static_cast<std::size_t>(r);
  }
  return out;
}

auto ReadCert(std::string_view pem) -> X509Ptr {
  BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio) return nullptr;
  return X509Ptr(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
}

// A key that asks for a passphrase is refused, not waited for.
auto NoPassphrase(char*, int, int, void*) -> int { return 0; }

auto ReadKey(std::string_view pem) -> KeyPtr {
  BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio) return nullptr;
  return KeyPtr(
      PEM_read_bio_PrivateKey(bio.get(), nullptr, NoPassphrase, nullptr));
}

auto BioText(BIO* bio) -> std::string {
  char* data = nullptr;
  const long n = BIO_get_mem_data(bio, &data);
  return n > 0 ? std::string(data, static_cast<std::size_t>(n))
               : std::string();
}

auto Asn1Epoch(const ASN1_TIME* t) -> std::int64_t {
  struct tm tm {};
  if (t == nullptr || ASN1_TIME_to_tm(t, &tm) != 1) return 0;
  return static_cast<std::int64_t>(::timegm(&tm));
}

// A host name as a certificate's subject may hold it.
auto SafeHost(const std::string& name) -> std::string {
  std::string out;
  for (const unsigned char c : name) {
    if (std::isalnum(c) != 0 || c == '-' || c == '.') {
      out.push_back(static_cast<char>(c));
    }
  }
  if (out.empty() || out.size() > 63) return "f";
  return out;
}

// What the accounts file holds: the accounts, or nothing when the
// file is absent. An unreadable or malformed file is not "no
// account": nobody is let in to create one over it.
enum class Accounts { kNone, kSome, kBroken };

auto AccountsOf(const std::string& path) -> Accounts {
  std::error_code ec;
  if (!fs::exists(path, ec)) return Accounts::kNone;
  const auto users = auth::LoadUsersFile(path);
  if (!users) {
    return users.error().code == auth::UserStoreError::NotFound
               ? Accounts::kNone
               : Accounts::kBroken;
  }
  return users->empty() ? Accounts::kNone : Accounts::kSome;
}

// An argon2id string as HashPassword encodes one, and nothing that
// could be a second field or a second line of the accounts file.
auto LooksLikeHash(std::string_view h) -> bool {
  if (!h.starts_with("$argon2id$") || h.size() < 40 || h.size() > 256) {
    return false;
  }
  return std::all_of(h.begin(), h.end(), [](unsigned char c) {
    return std::isalnum(c) != 0 || c == '$' || c == '=' || c == ',' ||
           c == '+' || c == '/';
  });
}

}  // namespace

auto MakeSelfSigned(const std::string& hostname, std::int64_t now_s)
    -> std::expected<std::pair<std::string, std::string>, std::string> {
  KeyPtr key(EVP_EC_gen("P-256"));
  if (!key) return std::unexpected("could not make a P-256 key");
  X509Ptr cert(X509_new());
  if (!cert) return std::unexpected("could not make a certificate");
  const auto host = SafeHost(hostname);
  X509_set_version(cert.get(), 2);
  // A random serial: two boxes with the same name are not the same
  // certificate to a browser that remembers an exception.
  const auto serial = KernelRandom(8);
  std::uint64_t n = 1;
  if (serial.size() == 8) std::memcpy(&n, serial.data(), 8);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert.get()), n >> 1);
  const time_t from = static_cast<time_t>(now_s) - 3600;
  X509_time_adj_ex(X509_getm_notBefore(cert.get()), 0, 0,
                   const_cast<time_t*>(&from));
  X509_time_adj_ex(X509_getm_notAfter(cert.get()), 3650, 0,
                   const_cast<time_t*>(&from));
  X509_set_pubkey(cert.get(), key.get());
  auto* name = X509_get_subject_name(cert.get());
  X509_NAME_add_entry_by_txt(
      name, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>(host.c_str()), -1, -1, 0);
  X509_NAME_add_entry_by_txt(
      name, "O", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>("einheit f (self-signed)"), -1,
      -1, 0);
  X509_set_issuer_name(cert.get(), name);
  X509V3_CTX ctx;
  X509V3_set_ctx_nodb(&ctx);
  X509V3_set_ctx(&ctx, cert.get(), cert.get(), nullptr, nullptr, 0);
  for (const auto& [nid, value] :
       {std::pair<int, std::string>{NID_subject_alt_name, "DNS:" + host},
        std::pair<int, std::string>{NID_basic_constraints,
                                    "critical,CA:FALSE"},
        std::pair<int, std::string>{NID_ext_key_usage, "serverAuth"}}) {
    auto* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str());
    if (ext == nullptr) return std::unexpected("could not add an extension");
    X509_add_ext(cert.get(), ext, -1);
    X509_EXTENSION_free(ext);
  }
  if (X509_sign(cert.get(), key.get(), EVP_sha256()) == 0) {
    return std::unexpected("could not sign the certificate");
  }
  BioPtr cert_bio(BIO_new(BIO_s_mem()));
  BioPtr key_bio(BIO_new(BIO_s_mem()));
  if (!cert_bio || !key_bio ||
      PEM_write_bio_X509(cert_bio.get(), cert.get()) != 1 ||
      PEM_write_bio_PrivateKey(key_bio.get(), key.get(), nullptr, nullptr, 0,
                               nullptr, nullptr) != 1) {
    return std::unexpected("could not encode the certificate");
  }
  return std::pair{BioText(cert_bio.get()), BioText(key_bio.get())};
}

auto DescribeCert(std::string_view cert_pem)
    -> std::expected<CertInfo, std::string> {
  const auto cert = ReadCert(cert_pem);
  if (!cert) return std::unexpected("not a PEM certificate");
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  if (X509_digest(cert.get(), EVP_sha256(), md, &len) != 1) {
    return std::unexpected("the certificate could not be digested");
  }
  CertInfo out;
  for (unsigned int i = 0; i < len; ++i) {
    out.fingerprint += std::format("{}{:02X}", i == 0 ? "" : ":", md[i]);
  }
  BioPtr bio(BIO_new(BIO_s_mem()));
  if (bio) {
    X509_NAME_print_ex(bio.get(), X509_get_subject_name(cert.get()), 0,
                       XN_FLAG_ONELINE & ~ASN1_STRFLGS_ESC_MSB);
    out.subject = BioText(bio.get());
  }
  out.not_after = Asn1Epoch(X509_get0_notAfter(cert.get()));
  return out;
}

auto CheckCertAndKey(std::string_view cert_pem, std::string_view key_pem,
                     std::int64_t now_s) -> std::optional<std::string> {
  if (cert_pem.empty() || key_pem.empty()) {
    return "a certificate and a key are both needed";
  }
  if (cert_pem.size() > kMaxPemBytes || key_pem.size() > kMaxPemBytes) {
    return std::format("a certificate or key of more than {} bytes is not "
                       "taken",
                       kMaxPemBytes);
  }
  const auto cert = ReadCert(cert_pem);
  if (!cert) {
    return "the certificate is not PEM (it starts with -----BEGIN "
           "CERTIFICATE-----)";
  }
  const auto key = ReadKey(key_pem);
  if (!key) {
    return "the key is not an unencrypted PEM private key (a key with a "
           "passphrase cannot be used: the console starts unattended)";
  }
  if (X509_check_private_key(cert.get(), key.get()) != 1) {
    return "the key is not the key of this certificate";
  }
  const auto until = Asn1Epoch(X509_get0_notAfter(cert.get()));
  if (until != 0 && until < now_s) {
    return "the certificate has expired";
  }
  const auto from = Asn1Epoch(X509_get0_notBefore(cert.get()));
  if (from != 0 && from > now_s + 86400) {
    return "the certificate is not valid yet";
  }
  return std::nullopt;
}

auto FormatSetupCode(std::string_view random_bytes) -> std::string {
  std::string out;
  for (std::size_t i = 0; i < kCodeChars; ++i) {
    // Rejection-free: 30 symbols from a byte has a small bias, which
    // costs under a bit of the hundred; the bytes are not reused.
    const auto b = i < random_bytes.size()
                       ? static_cast<unsigned char>(random_bytes[i])
                       : 0;
    if (i != 0 && i % 5 == 0) out.push_back('-');
    out.push_back(kAlphabet[b % kAlphabet.size()]);
  }
  return out;
}

auto NormalizeSetupCode(std::string_view typed) -> std::string {
  std::string out;
  for (const unsigned char c : typed) {
    if (c == '-' || c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
    out.push_back(static_cast<char>(std::toupper(c)));
  }
  return out;
}

ConsoleSetup::ConsoleSetup(ConsolePaths paths, ConsoleDeps deps)
    : paths_(std::move(paths)), deps_(std::move(deps)) {
  if (!deps_.random) deps_.random = KernelRandom;
  if (!deps_.now_s) {
    deps_.now_s = [] { return static_cast<std::int64_t>(::time(nullptr)); };
  }
}

auto ConsoleSetup::SetupPending() const -> bool {
  return AccountsOf(paths_.users_file) == Accounts::kNone;
}

auto ConsoleSetup::InstallPair(const std::string& cert,
                               const std::string& key,
                               const std::string& origin)
    -> std::expected<CertInfo, std::string> {
  const auto info = DescribeCert(cert);
  if (!info) return std::unexpected(info.error());
  const auto dir = fs::path(paths_.tls_dir);
  std::error_code ec;
  fs::create_directories(dir, ec);
  ::chmod(dir.c_str(), 0755);
  // The key first: a certificate whose key is not there yet would
  // stop the console's next start, and the other order would not.
  if (auto why = WriteFile((dir / "console.key").string(), key, 0640,
                           deps_.group);
      !why.empty()) {
    return std::unexpected("the key could not be written: " + why);
  }
  for (const auto& [name, text] :
       {std::pair<std::string, std::string>{"console.crt", cert},
        std::pair<std::string, std::string>{"console.fingerprint",
                                            info->fingerprint + "\n"},
        std::pair<std::string, std::string>{"console.origin",
                                            origin + "\n"}}) {
    if (auto why = WriteFile((dir / name).string(), text, 0644, std::nullopt);
        !why.empty()) {
      return std::unexpected(
          std::format("{} could not be written: {}", name, why));
    }
  }
  return *info;
}

auto ConsoleSetup::Prepare() -> std::vector<std::string> {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<std::string> said;
  const auto dir = fs::path(paths_.tls_dir);
  std::error_code ec;
  if (!fs::exists(dir / "console.crt", ec) ||
      !fs::exists(dir / "console.key", ec)) {
    const auto made = MakeSelfSigned(deps_.hostname, deps_.now_s());
    if (!made) {
      said.push_back("console certificate: " + made.error());
    } else if (const auto put =
                   InstallPair(made->first, made->second, "self-signed");
               !put) {
      said.push_back("console certificate: " + put.error());
    } else {
      said.push_back(std::format(
          "console certificate: made a self-signed one for {}, SHA-256 {}",
          deps_.hostname, put->fingerprint));
    }
  }
  const auto accounts = AccountsOf(paths_.users_file);
  const bool have_code = fs::exists(paths_.code_file, ec);
  if (accounts == Accounts::kSome && have_code) {
    ::unlink(paths_.code_file.c_str());
    said.push_back("console setup: the box has an account, so the unused "
                   "setup code was removed");
  } else if (accounts == Accounts::kNone && !have_code) {
    const auto bytes = deps_.random(kCodeChars);
    if (bytes.size() != kCodeChars) {
      said.push_back("console setup: no random bytes, so no setup code");
    } else if (auto why = WriteFile(paths_.code_file,
                                    FormatSetupCode(bytes) + "\n", 0600,
                                    std::nullopt);
               !why.empty()) {
      said.push_back("console setup: the code could not be kept: " + why);
    } else {
      said.push_back(std::format(
          "console setup: no account yet; a setup code is in {} "
          "(`einheit-f show setup-code`)",
          paths_.code_file));
    }
  } else if (accounts == Accounts::kBroken) {
    said.push_back(std::format(
        "console setup: {} cannot be read as accounts, so no setup is "
        "offered over it",
        paths_.users_file));
  }
  return said;
}

auto ConsoleSetup::Setup(const proto::Request& req) -> proto::Response {
  std::lock_guard<std::mutex> lk(mu_);
  if (req.args.size() != 3) {
    return Refusal("bad_args",
                   "ui_setup takes the setup code, a name and a password "
                   "hash");
  }
  const auto now = deps_.now_s();
  if (AccountsOf(paths_.users_file) != Accounts::kNone) {
    return Refusal("already_set_up",
                   "this box already has a console account; the setup code "
                   "creates the first one only",
                   "an admin adds accounts with `einheit-f set ui user`");
  }
  if (now < locked_until_s_) {
    return Refusal(
        "locked",
        std::format("too many wrong setup codes; nothing is accepted for "
                    "another {} minute(s)",
                    (locked_until_s_ - now + 59) / 60));
  }
  const auto stored = ReadFile(paths_.code_file);
  if (!stored) {
    return Refusal("no_code",
                   "this box has no setup code; restarting f-confd makes "
                   "one (`systemctl restart f-confd`)");
  }
  const auto want = NormalizeSetupCode(*stored);
  const auto got = NormalizeSetupCode(req.args[0]);
  // In constant time, and over a fixed length whatever was typed.
  std::string a(64, '\0'), b(64, '\0');
  std::copy_n(want.begin(), std::min<std::size_t>(want.size(), 64),
              a.begin());
  std::copy_n(got.begin(), std::min<std::size_t>(got.size(), 64), b.begin());
  const bool same = CRYPTO_memcmp(a.data(), b.data(), 64) == 0 &&
                    want.size() == got.size() && want.size() == kCodeChars;
  if (!same) {
    if (++failures_ >= kSetupTries) {
      failures_ = 0;
      locked_until_s_ = now + kSetupLockoutS;
    }
    return Refusal("wrong_code", "that is not this box's setup code");
  }
  const auto& name = req.args[1];
  if (!auth::ValidUserName(name)) {
    return Refusal("bad_name",
                   "that is not a name an account can have: letters, "
                   "digits, `.`, `-` and `_`, starting with a letter");
  }
  if (!LooksLikeHash(req.args[2])) {
    return Refusal("bad_hash", "the password hash is not an argon2id hash");
  }
  auth::UserRecord rec;
  rec.name = name;
  rec.role = auth::Role::Admin;
  rec.hash = req.args[2];
  auth::WriteOptions opts;
  opts.mode = 0640;
  opts.group = deps_.group;
  if (const auto wrote = auth::WriteUsersFile(paths_.users_file, {rec}, opts);
      !wrote) {
    return Refusal("write_failed",
                   "the account could not be written: " +
                       wrote.error().message);
  }
  // Used: it opens nothing again.
  ::unlink(paths_.code_file.c_str());
  failures_ = 0;
  return Reply("created=" + name + "\nrole=admin\n");
}

auto ConsoleSetup::TlsInstall(const proto::Request& req) -> proto::Response {
  std::lock_guard<std::mutex> lk(mu_);
  if (req.args.size() != 2) {
    return Refusal("bad_args",
                   "ui_tls_install takes a certificate and a key, as PEM");
  }
  if (const auto no = CheckCertAndKey(req.args[0], req.args[1],
                                      deps_.now_s())) {
    return Refusal("invalid", *no, "nothing was replaced");
  }
  const auto put = InstallPair(req.args[0], req.args[1], "installed");
  if (!put) return Refusal("write_failed", put.error());
  return Reply(std::format("fingerprint={}\nsubject={}\nnot_after={}\n",
                           put->fingerprint, put->subject, put->not_after));
}

auto ConsoleSetup::SetupVerb() -> einheit::cli::confd::ProductVerb {
  return [this](const proto::Request& req) { return Setup(req); };
}

auto ConsoleSetup::TlsInstallVerb() -> einheit::cli::confd::ProductVerb {
  return [this](const proto::Request& req) { return TlsInstall(req); };
}

auto ConsoleSetup::StatusVerb() -> einheit::cli::confd::ProductVerb {
  return [this](const proto::Request&) {
    std::lock_guard<std::mutex> lk(mu_);
    const auto dir = fs::path(paths_.tls_dir);
    auto word = [](std::optional<std::string> text) {
      std::string out = text.value_or("");
      while (!out.empty() && (out.back() == '\n' || out.back() == ' ')) {
        out.pop_back();
      }
      return out;
    };
    std::string body = std::format(
        "setup_pending={}\ntls_origin={}\ntls_fingerprint={}\n",
        AccountsOf(paths_.users_file) == Accounts::kNone ? "yes" : "no",
        word(ReadFile((dir / "console.origin").string())),
        word(ReadFile((dir / "console.fingerprint").string())));
    if (const auto cert = ReadFile((dir / "console.crt").string())) {
      if (const auto info = DescribeCert(*cert)) {
        body += std::format("tls_not_after={}\n", info->not_after);
      }
    }
    return Reply(body);
  };
}

namespace {

auto AdminsIn(const std::vector<auth::UserRecord>& users) -> int {
  return static_cast<int>(
      std::count_if(users.begin(), users.end(), [](const auto& u) {
        return u.role == auth::Role::Admin;
      }));
}

auto JsonReply(const nlohmann::json& body) -> proto::Response {
  return Reply(body.dump());
}

}  // namespace

auto ConsoleSetup::UsersRefused(const proto::Request& req,
                                bool admin_only) const
    -> std::optional<proto::Response> {
  if (deps_.users_off) {
    if (auto off = deps_.users_off()) return Refusal("feature_off", *off);
  }
  if (admin_only && req.role != "admin") {
    return Refusal("forbidden", "the console's accounts are an admin's");
  }
  if (AccountsOf(paths_.users_file) == Accounts::kBroken) {
    return Refusal("users_unreadable",
                   std::format("{} cannot be read as accounts",
                               paths_.users_file),
                   "fix or remove the line it names, at the box");
  }
  return std::nullopt;
}

auto ConsoleSetup::WriteUsers(const std::vector<auth::UserRecord>& users)
    -> std::optional<proto::Response> {
  auth::WriteOptions opts;
  opts.mode = 0640;
  opts.group = deps_.group;
  if (const auto wrote = auth::WriteUsersFile(paths_.users_file, users, opts);
      !wrote) {
    return Refusal("write_failed", "the accounts could not be written: " +
                                       wrote.error().message);
  }
  return std::nullopt;
}

auto ConsoleSetup::Users(const proto::Request& req) -> proto::Response {
  std::lock_guard<std::mutex> lk(mu_);
  if (auto no = UsersRefused(req, true)) return *no;
  const auto users = auth::LoadUsersFile(paths_.users_file);
  nlohmann::json list = nlohmann::json::array();
  if (users) {
    for (const auto& u : *users) {
      list.push_back(
          {{"user", u.name}, {"role", std::string(auth::RoleName(u.role))}});
    }
  }
  return JsonReply({{"users", list}});
}

auto ConsoleSetup::UserSet(const proto::Request& req) -> proto::Response {
  std::lock_guard<std::mutex> lk(mu_);
  if (auto no = UsersRefused(req, true)) return *no;
  if (req.args.size() != 3) {
    return Refusal("bad_args",
                   "ui_account_set takes a name, a role and a password hash "
                   "or -");
  }
  const auto& name = req.args[0];
  if (!auth::ValidUserName(name)) {
    return Refusal("bad_name",
                   "that is not a name an account can have: letters, "
                   "digits, `.`, `-` and `_`, starting with a letter");
  }
  const auto role = auth::ParseRoleName(req.args[1]);
  if (!role) {
    return Refusal("bad_role", "a role is admin, operator or viewer");
  }
  const bool keep = req.args[2] == "-";
  if (!keep && !LooksLikeHash(req.args[2])) {
    return Refusal("bad_hash", "the password hash is not an argon2id hash");
  }
  auto users = auth::LoadUsersFile(paths_.users_file);
  std::vector<auth::UserRecord> list =
      users ? std::move(*users) : std::vector<auth::UserRecord>{};
  if (list.empty()) {
    return Refusal("no_accounts",
                   "this box has no console account yet; the first is "
                   "made with the setup code");
  }
  const auto* had = auth::FindUser(list, name);
  if (had == nullptr && keep) {
    return Refusal("not_found",
                   std::format("there is no console account '{}'", name),
                   "a new account needs a password");
  }
  auth::UserRecord rec{.name = name,
                       .role = *role,
                       .hash = keep ? had->hash : req.args[2]};
  const bool existed = auth::UpsertUser(list, std::move(rec));
  if (AdminsIn(list) == 0) {
    return Refusal("last_admin",
                   std::format("{} is the box's only admin; make another "
                               "admin first",
                               name));
  }
  if (auto no = WriteUsers(list)) return *no;
  return JsonReply({{"user", name},
                    {"role", std::string(auth::RoleName(*role))},
                    {"action", existed ? "changed" : "created"},
                    {"password", !keep}});
}

auto ConsoleSetup::UserDelete(const proto::Request& req) -> proto::Response {
  std::lock_guard<std::mutex> lk(mu_);
  if (auto no = UsersRefused(req, true)) return *no;
  if (req.args.size() != 1) {
    return Refusal("bad_args", "ui_account_delete takes a name");
  }
  const auto& name = req.args[0];
  auto users = auth::LoadUsersFile(paths_.users_file);
  std::vector<auth::UserRecord> list =
      users ? std::move(*users) : std::vector<auth::UserRecord>{};
  if (!auth::RemoveUser(list, name)) {
    return Refusal("not_found",
                   std::format("there is no console account '{}'", name));
  }
  if (AdminsIn(list) == 0) {
    return Refusal("last_admin",
                   std::format("{} is the box's only admin; make another "
                               "admin first",
                               name));
  }
  if (auto no = WriteUsers(list)) return *no;
  return JsonReply({{"user", name}, {"action", "removed"}});
}

auto ConsoleSetup::Password(const proto::Request& req) -> proto::Response {
  std::lock_guard<std::mutex> lk(mu_);
  if (auto no = UsersRefused(req, false)) return *no;
  if (req.args.size() != 2) {
    return Refusal("bad_args", "ui_password takes a name and a hash");
  }
  const auto& name = req.args[0];
  if (req.role != "admin" && name != req.user) {
    return Refusal("forbidden", "a password is its own account's to change");
  }
  if (!LooksLikeHash(req.args[1])) {
    return Refusal("bad_hash", "the password hash is not an argon2id hash");
  }
  auto users = auth::LoadUsersFile(paths_.users_file);
  std::vector<auth::UserRecord> list =
      users ? std::move(*users) : std::vector<auth::UserRecord>{};
  const auto* had = auth::FindUser(list, name);
  if (had == nullptr) {
    return Refusal("not_found",
                   std::format("there is no console account '{}'", name));
  }
  auth::UpsertUser(list, {.name = name, .role = had->role,
                          .hash = req.args[1]});
  if (auto no = WriteUsers(list)) return *no;
  return JsonReply({{"user", name}, {"action", "password"}});
}

auto ConsoleSetup::UsersVerb() -> einheit::cli::confd::ProductVerb {
  return [this](const proto::Request& req) { return Users(req); };
}

auto ConsoleSetup::UserSetVerb() -> einheit::cli::confd::ProductVerb {
  return [this](const proto::Request& req) { return UserSet(req); };
}

auto ConsoleSetup::UserDeleteVerb() -> einheit::cli::confd::ProductVerb {
  return [this](const proto::Request& req) { return UserDelete(req); };
}

auto ConsoleSetup::PasswordVerb() -> einheit::cli::confd::ProductVerb {
  return [this](const proto::Request& req) { return Password(req); };
}

}  // namespace f::confd
