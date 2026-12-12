/// @file l7_builders.h
/// @brief Bytes for f-l7's tests: ClientHellos, request heads, packets.
///
/// Written from the RFCs, independently of the parsers they test: a
/// ClientHello is assembled field by field (RFC 8446 § 4.1.2) so each
/// named case can change exactly one field or length.

#ifndef TESTS_SUPPORT_L7_BUILDERS_H_
#define TESTS_SUPPORT_L7_BUILDERS_H_

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "f/l7_abi.h"

namespace f::l7::testing {

using Bytes = std::vector<uint8_t>;

inline void Put8(Bytes* b, size_t v) {
  b->push_back(static_cast<uint8_t>(v));
}

inline void Put16(Bytes* b, size_t v) {
  b->push_back(static_cast<uint8_t>(v >> 8));
  b->push_back(static_cast<uint8_t>(v));
}

inline void Put24(Bytes* b, size_t v) {
  b->push_back(static_cast<uint8_t>(v >> 16));
  Put16(b, v);
}

inline void Put32(Bytes* b, uint32_t v) {
  Put16(b, v >> 16);
  Put16(b, v & 0xffff);
}

inline void Append(Bytes* b, std::span<const uint8_t> more) {
  b->insert(b->end(), more.begin(), more.end());
}

inline void Append(Bytes* b, std::string_view more) {
  b->insert(b->end(), more.begin(), more.end());
}

inline auto Text(std::string_view s) -> Bytes {
  return {s.begin(), s.end()};
}

/// A vector with a length prefix of `width` bytes.
inline auto Vec(int width, std::span<const uint8_t> body) -> Bytes {
  Bytes out;
  if (width == 1)
    Put8(&out, body.size());
  if (width == 2)
    Put16(&out, body.size());
  if (width == 3)
    Put24(&out, body.size());
  Append(&out, body);
  return out;
}

struct Extension {
  uint16_t type = 0;
  Bytes data;
};

inline auto ServerNameExt(std::string_view name) -> Extension {
  Bytes entry;
  Put8(&entry, 0);
  Append(&entry, Vec(2, Text(name)));
  return {0, Vec(2, entry)};
}

inline auto AlpnExt(const std::vector<std::string>& names) -> Extension {
  Bytes list;
  for (const auto& n : names)
    Append(&list, Vec(1, Text(n)));
  return {16, Vec(2, list)};
}

inline auto VersionsExt(const std::vector<uint16_t>& versions) -> Extension {
  Bytes list;
  for (auto v : versions)
    Put16(&list, v);
  return {43, Vec(1, list)};
}

inline auto EchExt(uint8_t type, size_t payload) -> Extension {
  Bytes d;
  Put8(&d, type);
  d.resize(1 + payload, 0x42);
  return {0xfe0d, d};
}

/// A key share of one group with a key of `len` bytes (X25519MLKEM768
/// is 1,216).
inline auto KeyShareExt(uint16_t group, size_t len) -> Extension {
  Bytes entry;
  Put16(&entry, group);
  Bytes key(len, 0x5a);
  Append(&entry, Vec(2, key));
  return {51, Vec(2, entry)};
}

struct HelloSpec {
  uint16_t legacy_version = 0x0303;
  Bytes session_id = Bytes(32, 0x11);
  std::vector<uint16_t> suites = {0x1301, 0x1302, 0x1303};
  Bytes compression = {0};
  bool has_extensions = true;
  std::vector<Extension> extensions;
};

/// The ClientHello handshake message: type, length, body.
inline auto HandshakeOf(const HelloSpec& spec) -> Bytes {
  Bytes body;
  Put16(&body, spec.legacy_version);
  body.resize(body.size() + 32, 0x77);
  Append(&body, Vec(1, spec.session_id));
  Bytes suites;
  for (auto s : spec.suites)
    Put16(&suites, s);
  Append(&body, Vec(2, suites));
  Append(&body, Vec(1, spec.compression));
  if (spec.has_extensions) {
    Bytes exts;
    for (const auto& e : spec.extensions) {
      Put16(&exts, e.type);
      Append(&exts, Vec(2, e.data));
    }
    Append(&body, Vec(2, exts));
  }
  Bytes msg;
  Put8(&msg, 1);
  Append(&msg, Vec(3, body));
  return msg;
}

/// `message` in handshake records of at most `sizes[i]` bytes each,
/// the last size repeated; record version 3.1.
inline auto Records(std::span<const uint8_t> message,
                    std::vector<size_t> sizes = {16384},
                    uint16_t version = 0x0301) -> Bytes {
  Bytes out;
  size_t off = 0;
  size_t i = 0;
  while (off < message.size()) {
    const size_t n =
        std::min(sizes[std::min(i, sizes.size() - 1)], message.size() - off);
    Put8(&out, 22);
    Put16(&out, version);
    Put16(&out, n);
    Append(&out, message.subspan(off, n));
    off += n;
    ++i;
  }
  return out;
}

/// A typical hello: SNI, ALPN h2 and http/1.1, TLS 1.3 and 1.2.
inline auto TypicalSpec(std::string_view sni = "www.example.com") -> HelloSpec {
  HelloSpec spec;
  spec.extensions = {ServerNameExt(sni), AlpnExt({"h2", "http/1.1"}),
                     VersionsExt({0x0304, 0x0303}), KeyShareExt(0x001d, 32)};
  return spec;
}

inline auto TypicalHello(std::string_view sni = "www.example.com") -> Bytes {
  return Records(HandshakeOf(TypicalSpec(sni)));
}

/// Packets: an IPv4 or IPv6 header and a TCP header, then payload.
struct PacketSpec {
  uint8_t family = kFamilyIpv4;
  std::array<uint8_t, 16> src{};
  std::array<uint8_t, 16> dst{};
  uint16_t sport = 40000;
  uint16_t dport = 443;
  uint32_t seq = 0;
  uint32_t ack = 0;
  uint8_t flags = 0x18;
  uint8_t ttl = 64;
  uint16_t id = 0x1234;
  bool df = true;
  uint8_t tos = 0;
  uint32_t flow_label = 0;
  Bytes ip_options;
  Bytes tcp_options;
  uint16_t window = 502;
};

inline auto V4(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
    -> std::array<uint8_t, 16> {
  return {a, b, c, d};
}

inline auto V6(uint16_t first, uint16_t last) -> std::array<uint8_t, 16> {
  std::array<uint8_t, 16> out{};
  out[0] = static_cast<uint8_t>(first >> 8);
  out[1] = static_cast<uint8_t>(first);
  out[14] = static_cast<uint8_t>(last >> 8);
  out[15] = static_cast<uint8_t>(last);
  return out;
}

/// Headers only (the checksums left 0: the park's copy may carry a
/// partial one, and the builders must not rely on them).
inline auto Headers(const PacketSpec& p, size_t payload_len) -> Bytes {
  Bytes tcp;
  Put16(&tcp, p.sport);
  Put16(&tcp, p.dport);
  Put32(&tcp, p.seq);
  Put32(&tcp, p.ack);
  Put8(&tcp, ((20 + p.tcp_options.size()) / 4) << 4);
  Put8(&tcp, p.flags);
  Put16(&tcp, p.window);
  Put16(&tcp, 0);
  Put16(&tcp, 0);
  Append(&tcp, p.tcp_options);
  Bytes ip;
  if (p.family == kFamilyIpv4) {
    const size_t ihl = 20 + p.ip_options.size();
    Put8(&ip, 0x40 | (ihl / 4));
    Put8(&ip, p.tos);
    Put16(&ip, ihl + tcp.size() + payload_len);
    Put16(&ip, p.id);
    Put16(&ip, p.df ? 0x4000 : 0);
    Put8(&ip, p.ttl);
    Put8(&ip, 6);
    Put16(&ip, 0);
    Append(&ip, std::span<const uint8_t>(p.src.data(), 4));
    Append(&ip, std::span<const uint8_t>(p.dst.data(), 4));
    Append(&ip, p.ip_options);
  } else {
    Put32(&ip, (6u << 28) | (uint32_t{p.tos} << 20) | p.flow_label);
    Put16(&ip, tcp.size() + payload_len);
    Put8(&ip, 6);
    Put8(&ip, p.ttl);
    Append(&ip, std::span<const uint8_t>(p.src.data(), 16));
    Append(&ip, std::span<const uint8_t>(p.dst.data(), 16));
  }
  Append(&ip, tcp);
  return ip;
}

}  // namespace f::l7::testing

#endif  // TESTS_SUPPORT_L7_BUILDERS_H_
