/// @file pubkey.cc
/// @brief SSH public keys: the typed field's verdict, then what a key is.

#include "f/ssh/pubkey.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>

#include "einheit/ui/widgets/validate.h"
#include "f/sha256.h"

namespace f::ssh {
namespace {

constexpr std::string_view kB64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

auto Decode64(std::string_view s) -> std::string {
  std::string out;
  std::uint32_t acc = 0;
  int have = 0;
  for (const char c : s) {
    if (c == '=') break;
    const auto at = kB64.find(c);
    if (at == std::string_view::npos) return {};
    acc = (acc << 6) | static_cast<std::uint32_t>(at);
    have += 6;
    if (have >= 8) {
      have -= 8;
      out.push_back(static_cast<char>((acc >> have) & 0xff));
    }
  }
  return out;
}

/// Unpadded base64, as OpenSSH prints a fingerprint.
auto Encode64(std::string_view bytes) -> std::string {
  std::string out;
  std::uint32_t acc = 0;
  int have = 0;
  for (const char c : bytes) {
    acc = (acc << 8) | static_cast<unsigned char>(c);
    have += 8;
    while (have >= 6) {
      have -= 6;
      out.push_back(kB64[(acc >> have) & 0x3f]);
    }
  }
  if (have > 0) out.push_back(kB64[(acc << (6 - have)) & 0x3f]);
  return out;
}

auto HexToBytes(std::string_view hex) -> std::string {
  std::string out;
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
  };
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<char>(nibble(hex[i]) << 4 | nibble(hex[i + 1])));
  }
  return out;
}

/// The SSH `string` at the front of `blob`, or nothing.
auto Take(std::string_view* blob) -> std::string_view {
  if (blob->size() < 4) return {};
  const auto* b = reinterpret_cast<const unsigned char*>(blob->data());
  const std::uint32_t len = (std::uint32_t{b[0]} << 24) |
                            (std::uint32_t{b[1]} << 16) |
                            (std::uint32_t{b[2]} << 8) | b[3];
  if (len > blob->size() - 4) return {};
  auto out = blob->substr(4, len);
  blob->remove_prefix(4 + len);
  return out;
}

/// The size of a key the field has already taken.
auto BitsOf(std::string_view type, std::string_view blob) -> int {
  if (type == "ssh-ed25519" || type == "sk-ssh-ed25519@openssh.com") {
    return 256;
  }
  if (type.ends_with("nistp256") ||
      type == "sk-ecdsa-sha2-nistp256@openssh.com") {
    return 256;
  }
  if (type.ends_with("nistp384")) return 384;
  if (type.ends_with("nistp521")) return 521;
  if (type == "ssh-rsa") {
    (void)Take(&blob);
    (void)Take(&blob);
    auto n = Take(&blob);
    while (!n.empty() && n.front() == '\0') n.remove_prefix(1);
    if (n.empty()) return 0;
    int top = 0;
    for (auto c = static_cast<unsigned char>(n.front()); c; c >>= 1) ++top;
    return static_cast<int>((n.size() - 1) * 8) + top;
  }
  return 0;
}

auto Split(std::string_view line) -> std::array<std::string, 3> {
  std::array<std::string, 3> out;
  const auto a = line.find(' ');
  out[0] = std::string(line.substr(0, a));
  if (a == std::string_view::npos) return out;
  const auto rest = line.substr(a + 1);
  const auto b = rest.find(' ');
  out[1] = std::string(rest.substr(0, b));
  if (b != std::string_view::npos) out[2] = std::string(rest.substr(b + 1));
  return out;
}

}  // namespace

auto PublicKey::Line() const -> std::string {
  return comment.empty() ? type + " " + data : type + " " + data + " " +
                                                   comment;
}

auto PublicKey::Family() const -> std::string {
  if (type == "ssh-ed25519") return "ED25519";
  if (type == "sk-ssh-ed25519@openssh.com") return "ED25519-SK";
  if (type == "sk-ecdsa-sha2-nistp256@openssh.com") return "ECDSA-SK";
  if (type.starts_with("ecdsa-")) return "ECDSA";
  if (type == "ssh-rsa") return "RSA";
  return type;
}

auto LooksPrivate(std::string_view text) -> bool {
  return text.find("PRIVATE KEY-----") != std::string_view::npos ||
         text.find("PuTTY-User-Key-File") != std::string_view::npos;
}

auto FingerprintOf(std::string_view blob) -> std::string {
  return "SHA256:" + Encode64(HexToBytes(::f::Sha256Hex(blob)));
}

auto NormalizeFingerprint(std::string_view typed) -> std::string {
  std::string_view v = typed;
  while (!v.empty() && v.front() == ' ') v.remove_prefix(1);
  while (!v.empty() && v.back() == ' ') v.remove_suffix(1);
  if (v.starts_with("SHA256:")) v.remove_prefix(7);
  // 32 bytes are 43 characters of unpadded base64.
  if (v.size() != 43) return {};
  for (const char c : v) {
    if (kB64.find(c) == std::string_view::npos) return {};
  }
  return "SHA256:" + std::string(v);
}

auto ParsePublicKeys(std::string_view text)
    -> std::expected<std::vector<PublicKey>, std::string> {
  namespace w = einheit::ui::widgets;
  const auto tidy = w::Tidy("ssh-pubkey", text);
  if (tidy.empty()) return std::unexpected("no key was given");
  if (auto why = w::Validate("ssh-pubkey", tidy); !why.empty()) {
    return std::unexpected(why);
  }
  std::vector<PublicKey> out;
  std::istringstream in(tidy);
  for (std::string line; std::getline(in, line);) {
    if (line.empty()) continue;
    const auto parts = Split(line);
    PublicKey k;
    k.type = parts[0];
    k.data = parts[1];
    k.comment = parts[2];
    const auto blob = Decode64(k.data);
    k.fingerprint = FingerprintOf(blob);
    k.bits = BitsOf(k.type, blob);
    out.push_back(std::move(k));
  }
  return out;
}

auto ReadHostKeys(const std::string& dir) -> std::vector<HostKey> {
  std::vector<HostKey> out;
  std::error_code ec;
  for (const auto& e : std::filesystem::directory_iterator(dir, ec)) {
    const auto name = e.path().filename().string();
    if (!name.starts_with("ssh_host_") || !name.ends_with("_key.pub")) {
      continue;
    }
    std::ifstream in(e.path());
    std::string line;
    if (!in || !std::getline(in, line)) continue;
    const auto parts = Split(line);
    // A host key need not be one a user may log in with (an RSA host
    // key of 2048 bits is still the box's), so it is read, not judged.
    const auto blob = Decode64(parts[1]);
    if (blob.empty()) continue;
    std::string_view view = blob;
    if (Take(&view) != parts[0]) continue;
    PublicKey k;
    k.type = parts[0];
    HostKey h;
    h.type = parts[0];
    h.family = k.Family();
    h.fingerprint = FingerprintOf(blob);
    h.bits = BitsOf(h.type, blob);
    h.path = e.path().string();
    out.push_back(std::move(h));
  }
  auto rank = [](const HostKey& h) {
    if (h.family == "ED25519") return 0;
    if (h.family == "ECDSA") return 1;
    if (h.family == "RSA") return 2;
    return 3;
  };
  std::sort(out.begin(), out.end(), [&](const HostKey& a, const HostKey& b) {
    return std::pair(rank(a), a.path) < std::pair(rank(b), b.path);
  });
  return out;
}

}  // namespace f::ssh
