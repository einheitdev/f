/// @file quic.cc
/// @brief A QUIC client's Initial packets, read (quic.h).
///
/// The cryptography is OpenSSL's libcrypto (HMAC-SHA256 for HKDF,
/// AES-128-ECB for the header protection mask, AES-128-GCM for the
/// payload), the system library Debian already ships fwd's
/// dependencies against. Each thread keeps its own cipher contexts.

#include "f/l7/quic.h"

#include <openssl/evp.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
#include <utility>

#include "f/l7/bytes.h"

namespace f::l7::quic {

namespace {

// RFC 9001 § 5.2 and RFC 9369 § 3.3.1.
constexpr std::array<uint8_t, 20> kSaltV1 = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
constexpr std::array<uint8_t, 20> kSaltV2 = {
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9};
constexpr size_t kSha256Bytes = 32;
constexpr uint8_t kLongHeader = 0x80;
constexpr uint8_t kTypeShift = 4;
constexpr uint8_t kTypeMask = 0x03;
constexpr uint8_t kPnLengthMask = 0x03;
constexpr uint8_t kLongProtectedBits = 0x0f;
constexpr size_t kPnMaxBytes = 4;
constexpr size_t kVersionAt = 1;
constexpr size_t kDcidLenAt = 5;
// The bytes of a long header before its DCID: the first byte, the
// version and the DCID's length.
constexpr size_t kLongFixed = 6;
constexpr uint8_t kVarintLenShift = 6;
constexpr uint8_t kVarintValueMask = 0x3f;
// Frame types an Initial may carry (RFC 9000 Table 3).
constexpr uint64_t kFramePadding = 0x00;
constexpr uint64_t kFramePing = 0x01;
constexpr uint64_t kFrameAck = 0x02;
constexpr uint64_t kFrameAckEcn = 0x03;
constexpr uint64_t kFrameCrypto = 0x06;
constexpr uint64_t kFrameClose = 0x1c;
// ECN counts of an ACK_ECN frame.
constexpr int kEcnCounts = 3;

/// A long header's type bits, by version (RFC 9369 § 3.2).
// The version is a u32 and the bits a byte: not swapped by mistake.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
auto TypeOf(uint32_t version, uint8_t bits) -> PacketType {
  constexpr std::array<PacketType, 4> kV1 = {
      PacketType::kInitial, PacketType::kZeroRtt, PacketType::kHandshake,
      PacketType::kRetry};
  constexpr std::array<PacketType, 4> kV2 = {
      PacketType::kRetry, PacketType::kInitial, PacketType::kZeroRtt,
      PacketType::kHandshake};
  if (version == kVersion1) {
    return kV1.at(bits & kTypeMask);
  }
  if (version == kVersion2) {
    return kV2.at(bits & kTypeMask);
  }
  return PacketType::kOtherVersion;
}

/// The algorithms, fetched from the default provider once: an implicit
/// fetch on every call costs more than the work. Kept for the
/// process's life; fetched before f-l7's seccomp filter (`Warm`).
struct Algorithms {
  EVP_MD* sha256 = EVP_MD_fetch(nullptr, "SHA256", nullptr);
  EVP_CIPHER* ecb = EVP_CIPHER_fetch(nullptr, "AES-128-ECB", nullptr);
  EVP_CIPHER* gcm = EVP_CIPHER_fetch(nullptr, "AES-128-GCM", nullptr);
};

auto Algos() -> const Algorithms& {
  static const Algorithms kAlgorithms;
  return kAlgorithms;
}

struct MdCtxFree {
  void operator()(EVP_MD_CTX* c) const { EVP_MD_CTX_free(c); }
};

/// SHA-256 of `a` then `b`, into `out`, on this thread's context.
auto Sha256(std::span<const uint8_t> a, std::span<const uint8_t> b,
            std::span<uint8_t, kSha256Bytes> out) -> bool {
  thread_local std::unique_ptr<EVP_MD_CTX, MdCtxFree> ctx{EVP_MD_CTX_new()};
  unsigned int len = 0;
  return ctx && Algos().sha256 != nullptr &&
         EVP_DigestInit_ex(ctx.get(), Algos().sha256, nullptr) == 1 &&
         EVP_DigestUpdate(ctx.get(), a.data(), a.size()) == 1 &&
         EVP_DigestUpdate(ctx.get(), b.data(), b.size()) == 1 &&
         EVP_DigestFinal_ex(ctx.get(), out.data(), &len) == 1 &&
         len == kSha256Bytes;
}

/// HMAC-SHA256 (RFC 2104) of `data` under `key`, into `out`. Written
/// over the digest rather than OpenSSL's HMAC(), which looks the MAC
/// up again on every call: a key derivation is five of these. Every
/// key here is a salt or a secret of at most 32 bytes.
// The key and the data are both bytes; the names say which.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
auto Hmac(std::span<const uint8_t> key, std::span<const uint8_t> data,
          std::span<uint8_t, kSha256Bytes> out) -> bool {
  constexpr size_t kBlock = 64;
  constexpr uint8_t kIpad = 0x36;
  constexpr uint8_t kOpad = 0x5c;
  if (key.size() > kBlock) {
    return false;
  }
  std::array<uint8_t, kBlock> pad{};
  std::ranges::copy(key, pad.begin());
  for (auto& b : pad) {
    b ^= kIpad;
  }
  std::array<uint8_t, kSha256Bytes> inner{};
  if (!Sha256(pad, data, inner)) {
    return false;
  }
  for (auto& b : pad) {
    b ^= kIpad ^ kOpad;
  }
  return Sha256(pad, inner, out);
}

/// HKDF-Expand-Label (RFC 8446 § 7.1) with an empty context, for an
/// output of at most one SHA-256 block.
auto ExpandLabel(std::span<const uint8_t> secret, std::string_view label,
                 std::span<uint8_t> out) -> bool {
  constexpr std::string_view kPrefix = "tls13 ";
  // The label's longest form here, with its lengths and the counter.
  constexpr size_t kInfoMax = 64;
  std::array<uint8_t, kInfoMax> info{};
  size_t n = 0;
  info.at(n++) = static_cast<uint8_t>(out.size() >> kByteBits);
  info.at(n++) = static_cast<uint8_t>(out.size());
  info.at(n++) = static_cast<uint8_t>(kPrefix.size() + label.size());
  for (char c : kPrefix) {
    info.at(n++) = static_cast<uint8_t>(c);
  }
  for (char c : label) {
    info.at(n++) = static_cast<uint8_t>(c);
  }
  info.at(n++) = 0;
  // HKDF-Expand's T(1) = HMAC(PRK, info | 0x01).
  info.at(n++) = 1;
  std::array<uint8_t, kSha256Bytes> t{};
  if (out.size() > t.size() ||
      !Hmac(secret, std::span<const uint8_t>(info).first(n), t)) {
    return false;
  }
  std::copy_n(t.begin(), out.size(), out.begin());
  return true;
}

struct CtxFree {
  void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); }
};
using CtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CtxFree>;

/// This thread's cipher contexts, made once.
struct Ciphers {
  CtxPtr ecb{EVP_CIPHER_CTX_new()};
  CtxPtr gcm{EVP_CIPHER_CTX_new()};
};

auto ThreadCiphers() -> Ciphers& {
  thread_local Ciphers ciphers;
  return ciphers;
}

/// AES-128 of one block: the header protection mask (RFC 9001 § 5.4.3).
auto Mask(std::span<const uint8_t, kKeyBytes> hp,
          std::span<const uint8_t> sample,
          std::array<uint8_t, kSampleBytes>* mask) -> bool {
  EVP_CIPHER_CTX* c = ThreadCiphers().ecb.get();
  int len = 0;
  int fin = 0;
  return c != nullptr && Algos().ecb != nullptr &&
         EVP_EncryptInit_ex(c, Algos().ecb, nullptr, hp.data(),
                            nullptr) == 1 &&
         EVP_CIPHER_CTX_set_padding(c, 0) == 1 &&
         EVP_EncryptUpdate(c, mask->data(), &len, sample.data(),
                           static_cast<int>(kSampleBytes)) == 1 &&
         EVP_EncryptFinal_ex(c, mask->data() + len, &fin) == 1 &&
         len + fin == static_cast<int>(kSampleBytes);
}

/// AES-128-GCM open: `ciphertext` (its tag the last 16 bytes) into
/// `out`, with `aad`. kDecrypt when the tag does not verify.
auto Open(const InitialKeys& keys, std::span<const uint8_t, kIvBytes> nonce,
          std::span<const uint8_t> aad, std::span<const uint8_t> ciphertext,
          std::span<uint8_t> out) -> QuicError {
  if (ciphertext.size() < kTagBytes ||
      ciphertext.size() - kTagBytes > out.size()) {
    return QuicError::kBadLength;
  }
  size_t n = ciphertext.size() - kTagBytes;
  EVP_CIPHER_CTX* c = ThreadCiphers().gcm.get();
  int len = 0;
  int fin = 0;
  // The tag is const in meaning; OpenSSL's control call takes void*.
  std::array<uint8_t, kTagBytes> tag{};
  std::copy_n(ciphertext.begin() + static_cast<std::ptrdiff_t>(n), kTagBytes,
              tag.begin());
  if (c == nullptr || Algos().gcm == nullptr ||
      EVP_DecryptInit_ex(c, Algos().gcm, nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(kIvBytes), nullptr) != 1 ||
      EVP_DecryptInit_ex(c, nullptr, nullptr, keys.key.data(),
                         nonce.data()) != 1 ||
      EVP_DecryptUpdate(c, nullptr, &len, aad.data(),
                        static_cast<int>(aad.size())) != 1 ||
      EVP_DecryptUpdate(c, out.data(), &len, ciphertext.data(),
                        static_cast<int>(n)) != 1 ||
      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG,
                          static_cast<int>(kTagBytes), tag.data()) != 1) {
    return QuicError::kCrypto;
  }
  if (EVP_DecryptFinal_ex(c, out.data() + len, &fin) != 1) {
    return QuicError::kDecrypt;
  }
  return QuicError::kNone;
}

/// Skips an ACK frame's fields after its type.
auto SkipAck(std::span<const uint8_t> b, size_t* at, bool ecn) -> bool {
  // Largest acknowledged, delay, range count, first range.
  constexpr size_t kFields = 4;
  constexpr size_t kRangeCount = 2;
  std::array<uint64_t, kFields> v{};
  for (auto& x : v) {
    auto read = ReadVarint(b, at);
    if (!read) {
      return false;
    }
    x = *read;
  }
  uint64_t ranges = v[kRangeCount];
  // Each range is two varints of at least one byte: a count the bytes
  // left cannot hold is short, whatever it says.
  if (ranges > (b.size() - *at) / 2) {
    return false;
  }
  for (uint64_t i = 0; i < ranges * 2; ++i) {
    if (!ReadVarint(b, at)) {
      return false;
    }
  }
  for (int i = 0; ecn && i < kEcnCounts; ++i) {
    if (!ReadVarint(b, at)) {
      return false;
    }
  }
  return true;
}

}  // namespace

auto Warm() -> bool {
  std::array<uint8_t, kCidMax> dcid{};
  auto keys = DeriveInitialKeys(kVersion1, dcid);
  std::array<uint8_t, kSampleBytes> mask{};
  std::array<uint8_t, kSampleBytes> sample{};
  return keys && Mask(keys->hp, sample, &mask);
}

auto ReadVarint(std::span<const uint8_t> b, size_t* at)
    -> std::optional<uint64_t> {
  if (*at >= b.size()) {
    return std::nullopt;
  }
  size_t len = size_t{1} << (b[*at] >> kVarintLenShift);
  if (b.size() - *at < len) {
    return std::nullopt;
  }
  uint64_t v = b[*at] & kVarintValueMask;
  for (size_t i = 1; i < len; ++i) {
    v = (v << kByteBits) | b[*at + i];
  }
  *at += len;
  return v;
}

auto DeriveInitialKeys(uint32_t version, std::span<const uint8_t> dcid,
                       Side side) -> std::optional<InitialKeys> {
  if ((version != kVersion1 && version != kVersion2) ||
      dcid.size() > kCidMax) {
    return std::nullopt;
  }
  bool v2 = version == kVersion2;
  std::span<const uint8_t> salt = v2 ? kSaltV2 : kSaltV1;
  std::array<uint8_t, kSha256Bytes> initial{};
  std::array<uint8_t, kSha256Bytes> secret{};
  // HKDF-Extract(salt, cid) is HMAC(salt, cid).
  if (!Hmac(salt, dcid, initial) ||
      !ExpandLabel(initial,
                   side == Side::kClient ? "client in" : "server in",
                   secret)) {
    return std::nullopt;
  }
  InitialKeys keys;
  if (!ExpandLabel(secret, v2 ? "quicv2 key" : "quic key", keys.key) ||
      !ExpandLabel(secret, v2 ? "quicv2 iv" : "quic iv", keys.iv) ||
      !ExpandLabel(secret, v2 ? "quicv2 hp" : "quic hp", keys.hp)) {
    return std::nullopt;
  }
  return keys;
}

auto ReadLongHeader(std::span<const uint8_t> packet)
    -> std::pair<LongHeader, QuicError> {
  LongHeader h;
  h.end = packet.size();
  if (packet.empty()) {
    return {h, QuicError::kShort};
  }
  if ((packet[0] & kLongHeader) == 0) {
    h.type = PacketType::kShort;
    return {h, QuicError::kNone};
  }
  if (packet.size() < kLongFixed) {
    return {h, QuicError::kShort};
  }
  h.version = Load32(packet, kVersionAt);
  h.type = TypeOf(h.version, packet[0] >> kTypeShift);
  size_t at = kDcidLenAt;
  size_t dcid_len = packet[at++];
  // Versions 1 and 2 cap a CID at 20 bytes; another version's long
  // header only promises the two lengths (RFC 8999 § 5.1), up to 255.
  bool known = h.type != PacketType::kOtherVersion;
  if (known && dcid_len > kCidMax) {
    return {h, QuicError::kBadCid};
  }
  if (packet.size() - at < dcid_len + 1) {
    return {h, QuicError::kShort};
  }
  h.dcid = packet.subspan(at, dcid_len);
  at += dcid_len;
  size_t scid_len = packet[at++];
  if (known && scid_len > kCidMax) {
    return {h, QuicError::kBadCid};
  }
  if (packet.size() - at < scid_len) {
    return {h, QuicError::kShort};
  }
  h.scid = packet.subspan(at, scid_len);
  at += scid_len;
  if (!known || h.type == PacketType::kRetry) {
    return {h, QuicError::kNone};
  }
  if (h.type == PacketType::kInitial) {
    auto token_len = ReadVarint(packet, &at);
    if (!token_len) {
      return {h, QuicError::kShort};
    }
    if (*token_len > packet.size() - at) {
      return {h, QuicError::kBadLength};
    }
    h.token = packet.subspan(at, static_cast<size_t>(*token_len));
    at += static_cast<size_t>(*token_len);
  }
  auto length = ReadVarint(packet, &at);
  if (!length) {
    return {h, QuicError::kShort};
  }
  if (*length > packet.size() - at) {
    return {h, QuicError::kBadLength};
  }
  h.pn_offset = at;
  h.end = at + static_cast<size_t>(*length);
  return {h, QuicError::kNone};
}

auto OpenInitial(std::span<const uint8_t> packet, const LongHeader& header,
                 const InitialKeys& keys, std::span<uint8_t> buffer)
    -> std::pair<Opened, QuicError> {
  Opened opened;
  // The sample starts 4 bytes after the packet number's start, as if
  // the number took 4 bytes (RFC 9001 § 5.4.2).
  if (header.end > packet.size() ||
      header.end < header.pn_offset + kPnMaxBytes + kSampleBytes) {
    return {opened, QuicError::kNoSample};
  }
  std::array<uint8_t, kSampleBytes> mask{};
  if (!Mask(keys.hp, packet.subspan(header.pn_offset + kPnMaxBytes,
                                     kSampleBytes),
            &mask)) {
    return {opened, QuicError::kCrypto};
  }
  uint8_t first = packet[0] ^ (mask[0] & kLongProtectedBits);
  size_t pn_len = (first & kPnLengthMask) + 1;
  // The header with protection removed is the AEAD's associated data:
  // it goes at the buffer's start, the plaintext right after it.
  size_t aad_len = header.pn_offset + pn_len;
  if (buffer.size() < header.end) {
    return {opened, QuicError::kBadLength};
  }
  std::copy_n(packet.begin(), aad_len, buffer.begin());
  buffer[0] = first;
  uint64_t pn = 0;
  for (size_t i = 0; i < pn_len; ++i) {
    buffer[header.pn_offset + i] ^= mask.at(1 + i);
    pn = (pn << kByteBits) | buffer[header.pn_offset + i];
  }
  // An Initial's number is small: the truncated number is the number
  // when nothing was acknowledged yet (RFC 9000 § A.3).
  std::array<uint8_t, kIvBytes> nonce = keys.iv;
  for (size_t i = 0; i < sizeof(uint64_t); ++i) {
    nonce.at(kIvBytes - 1 - i) ^= static_cast<uint8_t>(pn >> (kByteBits * i));
  }
  auto ciphertext = packet.subspan(aad_len, header.end - aad_len);
  auto plain = buffer.subspan(aad_len);
  QuicError e = Open(keys, nonce, buffer.first(aad_len), ciphertext, plain);
  if (e != QuicError::kNone) {
    return {opened, e};
  }
  opened.packet_number = pn;
  opened.frames = plain.first(ciphertext.size() - kTagBytes);
  return {opened, QuicError::kNone};
}

auto ReadFrames(std::span<const uint8_t> frames,
                std::vector<CryptoFrame>* out) -> QuicError {
  size_t at = 0;
  while (at < frames.size()) {
    // PADDING fills most of a client's Initial: a run of zero bytes,
    // each a frame of its own.
    if (frames[at] == kFramePadding) {
      ++at;
      continue;
    }
    auto type = ReadVarint(frames, &at);
    if (!type) {
      return QuicError::kBadFrame;
    }
    switch (*type) {
      case kFramePadding:
      case kFramePing:
        break;
      case kFrameAck:
      case kFrameAckEcn:
        if (!SkipAck(frames, &at, *type == kFrameAckEcn)) {
          return QuicError::kBadFrame;
        }
        break;
      case kFrameCrypto: {
        auto offset = ReadVarint(frames, &at);
        auto length = offset ? ReadVarint(frames, &at) : std::nullopt;
        if (!length || *length > frames.size() - at) {
          return QuicError::kBadFrame;
        }
        auto n = static_cast<size_t>(*length);
        out->push_back({*offset, frames.subspan(at, n)});
        at += n;
        break;
      }
      case kFrameClose: {
        // Error code, frame type, reason phrase.
        auto code = ReadVarint(frames, &at);
        auto ftype = code ? ReadVarint(frames, &at) : std::nullopt;
        auto reason = ftype ? ReadVarint(frames, &at) : std::nullopt;
        if (!reason || *reason > frames.size() - at) {
          return QuicError::kBadFrame;
        }
        at += static_cast<size_t>(*reason);
        break;
      }
      default:
        return QuicError::kBadFrame;
    }
  }
  return QuicError::kNone;
}

auto CryptoStream::Agrees(uint64_t offset,
                          std::span<const uint8_t> data) const -> bool {
  for (size_t i = 0; i < data.size(); ++i) {
    uint64_t at = offset + i;
    if (at >= kQuicCryptoMax) {
      break;
    }
    auto p = static_cast<size_t>(at);
    if (have_.test(p) && bytes_[p] != data[i]) {
      return false;
    }
  }
  return true;
}

auto CryptoStream::Place(uint64_t offset, std::span<const uint8_t> data)
    -> Placed {
  Placed r;
  if (!Agrees(offset, data)) {
    r.conflict = true;
    return r;
  }
  // Past the bound: some byte beyond it (an empty frame right at it is
  // not).
  if (offset > kQuicCryptoMax || data.size() > kQuicCryptoMax - offset) {
    r.too_long = true;
  }
  if (offset >= kQuicCryptoMax) {
    return r;
  }
  auto from = static_cast<size_t>(offset);
  size_t n = std::min(data.size(), kQuicCryptoMax - from);
  if (bytes_.size() < from + n) {
    bytes_.resize(from + n);
  }
  for (size_t i = 0; i < n; ++i) {
    if (!have_.test(from + i)) {
      have_.set(from + i);
      bytes_[from + i] = data[i];
    }
  }
  size_t before = contiguous_;
  while (contiguous_ < kQuicCryptoMax && have_.test(contiguous_)) {
    ++contiguous_;
  }
  r.grew = contiguous_ > before;
  return r;
}

auto CryptoStream::Prefix() const -> std::span<const uint8_t> {
  return std::span<const uint8_t>(bytes_).first(contiguous_);
}

auto InitialReader::Read(std::span<const uint8_t> datagram,
                         std::vector<CryptoFrame>* frames,
                         std::vector<std::vector<uint8_t>>* plains,
                         QuicError* error) const -> DatagramKind {
  bool initial = false;
  size_t at = 0;
  // Coalesced packets (RFC 9000 § 12.2): each Initial is opened; the
  // others are walked past by their Length. A short header packet, a
  // Retry or another version's packet runs to the datagram's end.
  while (at < datagram.size()) {
    auto rest = datagram.subspan(at);
    auto [h, e] = ReadLongHeader(rest);
    if (e != QuicError::kNone) {
      // Bytes after the last packet that are none: ignored, as a
      // server ignores them. Only a datagram that is none is malformed.
      if (at == 0) {
        *error = e;
        return DatagramKind::kMalformed;
      }
      break;
    }
    if (h.type == PacketType::kShort || h.type == PacketType::kOtherVersion ||
        h.type == PacketType::kRetry) {
      break;
    }
    if (h.type == PacketType::kInitial) {
      if (!keys_ || h.version != version_) {
        return DatagramKind::kForeign;
      }
      // One buffer per packet: the frames point into it.
      plains->emplace_back(h.end);
      auto [opened, oe] = OpenInitial(rest, h, *keys_, plains->back());
      if (!std::ranges::equal(h.dcid, Dcid())) {
        // Another DCID: the server's, which the client takes after the
        // server's first answer while its Initial keys stay the first
        // DCID's (RFC 9001 § 5.2), if the connection's keys open it;
        // else another connection.
        if (oe != QuicError::kNone) {
          return DatagramKind::kForeign;
        }
      }
      QuicError fe = oe;
      if (oe == QuicError::kNone) {
        fe = ReadFrames(opened.frames, frames);
      }
      if (fe != QuicError::kNone) {
        *error = fe;
        return DatagramKind::kMalformed;
      }
      initial = true;
    }
    at += h.end;
  }
  return initial ? DatagramKind::kInitial : DatagramKind::kOther;
}

auto InitialReader::Check(std::span<const uint8_t> datagram) const
    -> DatagramKind {
  std::vector<CryptoFrame> frames;
  std::vector<std::vector<uint8_t>> plains;
  QuicError error = QuicError::kNone;
  auto kind = Read(datagram, &frames, &plains, &error);
  if (kind != DatagramKind::kInitial) {
    return kind;
  }
  // Placed one after another on a copy, so that two frames of the one
  // datagram that disagree are a conflict too.
  CryptoStream trial = stream_;
  for (const auto& f : frames) {
    if (trial.Place(f.offset, f.data).conflict) {
      return DatagramKind::kConflict;
    }
  }
  return kind;
}

auto InitialReader::Add(std::span<const uint8_t> datagram) -> DatagramKind {
  ++datagrams_;
  if (Done()) {
    return Check(datagram);
  }
  if (!keys_) {
    // No Initial seen yet: this one names the connection, or says the
    // flow is not QUIC that can be read.
    auto [h, e] = ReadLongHeader(datagram);
    if (e != QuicError::kNone || h.type == PacketType::kShort ||
        h.type == PacketType::kOtherVersion) {
      status_ = HelloStatus::kNotQuic;
      error_ = e;
      // Another version's long header still says its version
      // (`quic.version == other`).
      if (e == QuicError::kNone && h.type == PacketType::kOtherVersion) {
        version_ = h.version;
      }
      return e == QuicError::kNone ? DatagramKind::kOther
                                   : DatagramKind::kMalformed;
    }
    if (h.type != PacketType::kInitial) {
      // A 0-RTT or Handshake packet before any Initial (reordered on
      // the way): wait for the Initial.
      return DatagramKind::kOther;
    }
    keys_ = DeriveInitialKeys(h.version, h.dcid);
    if (!keys_) {
      status_ = HelloStatus::kMalformed;
      error_ = QuicError::kCrypto;
      return DatagramKind::kMalformed;
    }
    version_ = h.version;
    std::ranges::copy(h.dcid, dcid_.begin());
    dcid_len_ = h.dcid.size();
  }
  std::vector<CryptoFrame> frames;
  std::vector<std::vector<uint8_t>> plains;
  QuicError error = QuicError::kNone;
  auto kind = Read(datagram, &frames, &plains, &error);
  if (kind == DatagramKind::kMalformed) {
    error_ = error;
    // The connection's first Initial does not read: there is no hello
    // to read. A later one that does not read is not sent on, and the
    // hello may still come whole from the others.
    if (!read_initial_) {
      status_ = HelloStatus::kMalformed;
    }
    return kind;
  }
  if (kind != DatagramKind::kInitial) {
    return kind;
  }
  read_initial_ = true;
  // Every frame placed, one after another, or none: a datagram whose
  // frames disagree with the stream, or with each other, is a conflict
  // and changes nothing.
  CryptoStream trial = stream_;
  bool grew = false;
  bool too_long = false;
  for (const auto& f : frames) {
    auto placed = trial.Place(f.offset, f.data);
    if (placed.conflict) {
      return DatagramKind::kConflict;
    }
    grew = grew || placed.grew;
    too_long = too_long || placed.too_long;
  }
  stream_ = std::move(trial);
  if (too_long) {
    status_ = HelloStatus::kMalformed;
    error_ = QuicError::kCryptoTooLong;
  }
  if (grew && status_ == HelloStatus::kNeedMore) {
    Parse();
  }
  return DatagramKind::kInitial;
}

void InitialReader::Parse() {
  tls_ = ParseClientHelloMessage(stream_.Prefix());
  if (tls_.status == TlsStatus::kHello) {
    status_ = HelloStatus::kHello;
  } else if (tls_.status != TlsStatus::kNeedMore) {
    status_ = HelloStatus::kMalformed;
  }
}

void InitialReader::Finish() {
  if (status_ == HelloStatus::kNeedMore) {
    status_ = keys_ ? HelloStatus::kMalformed : HelloStatus::kNotQuic;
  }
}

auto PacketTypeName(PacketType type) -> std::string_view {
  switch (type) {
    case PacketType::kInitial:
      return "initial";
    case PacketType::kZeroRtt:
      return "0rtt";
    case PacketType::kHandshake:
      return "handshake";
    case PacketType::kRetry:
      return "retry";
    case PacketType::kShort:
      return "short";
    case PacketType::kOtherVersion:
      return "other_version";
  }
  return "?";
}

auto QuicErrorName(QuicError error) -> std::string_view {
  switch (error) {
    case QuicError::kNone:
      return "none";
    case QuicError::kShort:
      return "short";
    case QuicError::kBadCid:
      return "bad_cid";
    case QuicError::kBadLength:
      return "bad_length";
    case QuicError::kNoSample:
      return "no_sample";
    case QuicError::kDecrypt:
      return "decrypt";
    case QuicError::kBadFrame:
      return "bad_frame";
    case QuicError::kCryptoTooLong:
      return "crypto_too_long";
    case QuicError::kCrypto:
      return "crypto";
  }
  return "?";
}

auto HelloStatusName(HelloStatus status) -> std::string_view {
  switch (status) {
    case HelloStatus::kNeedMore:
      return "need-more";
    case HelloStatus::kHello:
      return "hello";
    case HelloStatus::kNotQuic:
      return "not-quic";
    case HelloStatus::kMalformed:
      return "malformed";
  }
  return "?";
}

auto DatagramKindName(DatagramKind kind) -> std::string_view {
  switch (kind) {
    case DatagramKind::kInitial:
      return "initial";
    case DatagramKind::kOther:
      return "other";
    case DatagramKind::kForeign:
      return "foreign";
    case DatagramKind::kConflict:
      return "conflict";
    case DatagramKind::kMalformed:
      return "malformed";
  }
  return "?";
}

}  // namespace f::l7::quic
