/// @file quic_seal.h
/// @brief QUIC client Initials for f-l7's tests: sealed as a client
/// seals them (RFC 9001 § 5), with OpenSSL, from plaintext frames.
///
/// f-l7 only ever opens Initials; this is the other half, for tests and
/// the fuzz target, so that a frame layout a test or the fuzzer chooses
/// reaches the reader through real packet protection. Keys come from
/// the reader's own `DeriveInitialKeys`, which RFC 9001's and RFC
/// 9369's vectors hold to the published values.

#ifndef TESTS_SUPPORT_QUIC_SEAL_H_
#define TESTS_SUPPORT_QUIC_SEAL_H_

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "f/l7/quic.h"

namespace f::l7::testing {

using QuicBytes = std::vector<uint8_t>;

/// A variable-length integer (RFC 9000 § 16), shortest form.
inline void PutVarint(QuicBytes* b, uint64_t v) {
  if (v < (1U << 6)) {
    b->push_back(static_cast<uint8_t>(v));
  } else if (v < (1U << 14)) {
    b->push_back(static_cast<uint8_t>(0x40 | (v >> 8)));
    b->push_back(static_cast<uint8_t>(v));
  } else if (v < (1UL << 30)) {
    for (int i = 3; i >= 0; --i) {
      auto byte = static_cast<uint8_t>(v >> (8 * i));
      b->push_back(i == 3 ? static_cast<uint8_t>(0x80 | byte) : byte);
    }
  } else {
    for (int i = 7; i >= 0; --i) {
      auto byte = static_cast<uint8_t>(v >> (8 * i));
      b->push_back(i == 7 ? static_cast<uint8_t>(0xc0 | byte) : byte);
    }
  }
}

/// A CRYPTO frame carrying `data` at `offset`.
inline auto CryptoFrameOf(uint64_t offset, std::span<const uint8_t> data)
    -> QuicBytes {
  QuicBytes f = {0x06};
  PutVarint(&f, offset);
  PutVarint(&f, data.size());
  f.insert(f.end(), data.begin(), data.end());
  return f;
}

/// One block of AES-128.
inline auto AesBlock(std::span<const uint8_t, 16> key,
                     std::span<const uint8_t> in) -> std::array<uint8_t, 16> {
  std::array<uint8_t, 16> out{};
  EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
  int len = 0;
  EVP_EncryptInit_ex(c, EVP_aes_128_ecb(), nullptr, key.data(), nullptr);
  EVP_CIPHER_CTX_set_padding(c, 0);
  EVP_EncryptUpdate(c, out.data(), &len, in.data(), 16);
  EVP_CIPHER_CTX_free(c);
  return out;
}

/// What a sealed Initial is made of.
struct InitialSpec {
  uint32_t version = quic::kVersion1;
  QuicBytes dcid = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
  QuicBytes scid = {0x01, 0x02, 0x03, 0x04};
  QuicBytes token;
  uint32_t pn = 0;
  /// 1 to 4.
  size_t pn_len = 4;
  /// PADDING frames are added so the packet is at least this long.
  size_t pad_to = 1200;
  /// The keys to seal with; derived from `dcid` when empty.
  std::optional<quic::InitialKeys> keys;
};

/// A protected client Initial whose payload is `frames`.
inline auto SealInitial(const InitialSpec& s, std::span<const uint8_t> frames)
    -> QuicBytes {
  auto keys = s.keys ? *s.keys : *quic::DeriveInitialKeys(s.version, s.dcid);
  uint8_t type = s.version == quic::kVersion2 ? 1 : 0;
  QuicBytes head = {static_cast<uint8_t>(0xc0 | (type << 4) | (s.pn_len - 1))};
  for (int i = 3; i >= 0; --i) {
    head.push_back(static_cast<uint8_t>(s.version >> (8 * i)));
  }
  head.push_back(static_cast<uint8_t>(s.dcid.size()));
  head.insert(head.end(), s.dcid.begin(), s.dcid.end());
  head.push_back(static_cast<uint8_t>(s.scid.size()));
  head.insert(head.end(), s.scid.begin(), s.scid.end());
  PutVarint(&head, s.token.size());
  head.insert(head.end(), s.token.begin(), s.token.end());
  QuicBytes plain(frames.begin(), frames.end());
  size_t fixed = head.size() + 2 + s.pn_len + 16;
  if (fixed + plain.size() < s.pad_to) {
    plain.resize(s.pad_to - fixed, 0);
  }
  // The sample needs 16 bytes, 4 after the packet number's start.
  if (plain.size() + s.pn_len < 4) {
    plain.resize(4 - s.pn_len, 0);
  }
  size_t length = s.pn_len + plain.size() + 16;
  head.push_back(static_cast<uint8_t>(0x40 | (length >> 8)));
  head.push_back(static_cast<uint8_t>(length));
  size_t pn_offset = head.size();
  for (size_t i = s.pn_len; i > 0; --i) {
    head.push_back(static_cast<uint8_t>(s.pn >> (8 * (i - 1))));
  }
  std::array<uint8_t, 12> nonce = keys.iv;
  for (size_t i = 0; i < 4; ++i) {
    nonce.at(11 - i) ^= static_cast<uint8_t>(s.pn >> (8 * i));
  }
  QuicBytes out = head;
  out.resize(head.size() + plain.size() + 16);
  EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
  int len = 0;
  EVP_EncryptInit_ex(c, EVP_aes_128_gcm(), nullptr, nullptr, nullptr);
  EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr);
  EVP_EncryptInit_ex(c, nullptr, nullptr, keys.key.data(), nonce.data());
  EVP_EncryptUpdate(c, nullptr, &len, head.data(),
                    static_cast<int>(head.size()));
  EVP_EncryptUpdate(c, out.data() + head.size(), &len, plain.data(),
                    static_cast<int>(plain.size()));
  EVP_EncryptFinal_ex(c, out.data() + head.size() + len, &len);
  EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16,
                      out.data() + head.size() + plain.size());
  EVP_CIPHER_CTX_free(c);
  auto mask = AesBlock(keys.hp, std::span<const uint8_t>(out).subspan(
                                    pn_offset + 4, 16));
  out[0] ^= mask[0] & 0x0f;
  for (size_t i = 0; i < s.pn_len; ++i) {
    out[pn_offset + i] ^= mask.at(1 + i);
  }
  return out;
}

/// The datagrams of a fuzz input or a capture: each behind its 2-byte
/// big-endian length (tests/fuzz/capture_quic.py).
inline auto Unframe(std::span<const uint8_t> in) -> std::vector<QuicBytes> {
  std::vector<QuicBytes> out;
  size_t at = 0;
  while (at + 2 <= in.size()) {
    size_t n = (size_t{in[at]} << 8) | in[at + 1];
    at += 2;
    n = std::min(n, in.size() - at);
    out.emplace_back(in.begin() + static_cast<std::ptrdiff_t>(at),
                     in.begin() + static_cast<std::ptrdiff_t>(at + n));
    at += n;
  }
  return out;
}

}  // namespace f::l7::testing

#endif  // TESTS_SUPPORT_QUIC_SEAL_H_
