/// @file proxy_v2.cc
/// @brief The PROXY protocol v2 header (f/l7/proxy_v2.h).

#include "f/l7/proxy_v2.h"

#include <algorithm>
#include <cstring>

namespace f::l7 {

namespace {

constexpr size_t kIpv4Block = 12;
constexpr size_t kIpv6Block = 36;
constexpr size_t kTlvHead = 3;
constexpr unsigned kByteBits = 8;
constexpr uint8_t kByteMask = 0xFF;
constexpr size_t kFamilyAt = 13;
constexpr size_t kLengthAt = 14;

void Put16(std::vector<uint8_t>* out, uint16_t v) {
  out->push_back(static_cast<uint8_t>(v >> kByteBits));
  out->push_back(static_cast<uint8_t>(v & kByteMask));
}

auto Get16(std::span<const uint8_t> b, size_t at) -> uint16_t {
  return static_cast<uint16_t>((b[at] << kByteBits) | b[at + 1]);
}

}  // namespace

auto EncodeProxyV2(const Tuple& flow, std::string_view authority)
    -> std::vector<uint8_t> {
  bool v4 = flow.family == kFamilyIpv4;
  if (!v4 && flow.family != kFamilyIpv6) {
    return {};
  }
  size_t addrs = v4 ? 4 : 16;
  bool named = !authority.empty() && authority.size() <= kAuthorityMax;
  size_t body = (v4 ? kIpv4Block : kIpv6Block) +
                (named ? kTlvHead + authority.size() : 0);
  std::vector<uint8_t> out(kProxyV2Signature.begin(),
                           kProxyV2Signature.end());
  out.reserve(kProxyV2Fixed + body);
  out.push_back(kProxyV2Command);
  out.push_back(v4 ? kProxyV2Inet : kProxyV2Inet6);
  Put16(&out, static_cast<uint16_t>(body));
  out.insert(out.end(), flow.saddr.begin(),
             flow.saddr.begin() + static_cast<std::ptrdiff_t>(addrs));
  out.insert(out.end(), flow.daddr.begin(),
             flow.daddr.begin() + static_cast<std::ptrdiff_t>(addrs));
  Put16(&out, flow.sport);
  Put16(&out, flow.dport);
  if (named) {
    out.push_back(kPp2TypeAuthority);
    Put16(&out, static_cast<uint16_t>(authority.size()));
    out.insert(out.end(), authority.begin(), authority.end());
  }
  return out;
}

auto DecodeProxyV2(std::span<const uint8_t> bytes)
    -> std::optional<ProxyV2> {
  if (bytes.size() < kProxyV2Fixed ||
      !std::equal(kProxyV2Signature.begin(), kProxyV2Signature.end(),
                  bytes.begin()) ||
      bytes[kProxyV2Signature.size()] != kProxyV2Command) {
    return std::nullopt;
  }
  uint8_t fam = bytes[kFamilyAt];
  if (fam != kProxyV2Inet && fam != kProxyV2Inet6) {
    return std::nullopt;
  }
  bool v4 = fam == kProxyV2Inet;
  size_t body = Get16(bytes, kLengthAt);
  size_t block = v4 ? kIpv4Block : kIpv6Block;
  if (body < block || bytes.size() < kProxyV2Fixed + body) {
    return std::nullopt;
  }
  ProxyV2 h;
  h.size = kProxyV2Fixed + body;
  h.flow.family = v4 ? kFamilyIpv4 : kFamilyIpv6;
  size_t addrs = v4 ? 4 : 16;
  auto a = bytes.subspan(kProxyV2Fixed);
  std::copy_n(a.begin(), addrs, h.flow.saddr.begin());
  std::copy_n(a.begin() + static_cast<std::ptrdiff_t>(addrs), addrs,
              h.flow.daddr.begin());
  h.flow.sport = Get16(a, 2 * addrs);
  h.flow.dport = Get16(a, (2 * addrs) + 2);
  size_t at = block;
  while (at + kTlvHead <= body) {
    uint8_t type = a[at];
    size_t len = Get16(a, at + 1);
    if (at + kTlvHead + len > body) {
      return std::nullopt;
    }
    if (type == kPp2TypeAuthority) {
      auto v = a.subspan(at + kTlvHead, len);
      h.authority.assign(v.begin(), v.end());
    }
    at += kTlvHead + len;
  }
  if (at != body) {
    return std::nullopt;
  }
  return h;
}

}  // namespace f::l7
