/// @file segments.cc
/// @brief Re-injected segments, guard resends and RSTs.

#include "f/l7/segments.h"

#include <algorithm>
#include <array>

#include "f/l7/bounds.h"
#include "f/l7/bytes.h"

namespace f::l7 {

namespace {

// IPv4 (RFC 791), IPv6 (RFC 8200) and TCP (RFC 9293) header fields,
// by their offset in the header.
constexpr size_t kIp4TotalLen = 2;
constexpr size_t kIp4Id = 4;
constexpr size_t kIp4Frag = 6;
constexpr size_t kIp4Ttl = 8;
constexpr size_t kIp4Proto = 9;
constexpr size_t kIp4Check = 10;
constexpr size_t kIp4Src = 12;
constexpr size_t kIp4Dst = 16;
constexpr size_t kIp4AddrLen = 4;
constexpr uint16_t kIp4FragMask = 0x3fff;
constexpr uint8_t kIp4Version = 4;
constexpr uint8_t kIhlMask = 0x0f;
constexpr size_t kIp6PayloadLen = 4;
constexpr size_t kIp6Next = 6;
constexpr size_t kIp6Hop = 7;
constexpr size_t kIp6Src = 8;
constexpr size_t kIp6Dst = 24;
constexpr size_t kIp6AddrLen = 16;
constexpr uint8_t kIp6Version = 6;
constexpr size_t kTcpSport = 0;
constexpr size_t kTcpDport = 2;
constexpr size_t kTcpSeq = 4;
constexpr size_t kTcpAck = 8;
constexpr size_t kTcpOff = 12;
constexpr size_t kTcpFlags = 13;
constexpr size_t kTcpCheck = 16;
/// Header lengths are counted in 32-bit words.
constexpr size_t kWordBytes = 4;

constexpr uint8_t kTcpFin = 0x01;
constexpr uint8_t kTcpSyn = 0x02;
constexpr uint8_t kTcpRst = 0x04;
constexpr uint8_t kTcpPsh = 0x08;
constexpr uint8_t kTcpCwr = 0x80;
constexpr uint8_t kProtoTcp = 6;
constexpr size_t kIpv4Min = 20;
constexpr size_t kIpv6Len = 40;
constexpr size_t kTcpMin = 20;
constexpr uint8_t kRstTtl = 64;
constexpr uint64_t kSumMask = 0xffff;
constexpr unsigned kSumBits = 16;

/// The unfolded sum of `data` as big-endian 16-bit words.
auto Sum(std::span<const uint8_t> data, uint64_t acc) -> uint64_t {
  size_t i = 0;
  for (; i + 1 < data.size(); i += 2) {
    acc += Load16(data, i);
  }
  if (i < data.size()) {
    acc += uint32_t{data[i]} << kByteBits;
  }
  return acc;
}

auto Fold(uint64_t sum) -> uint16_t {
  while ((sum >> kSumBits) != 0) {
    sum = (sum & kSumMask) + (sum >> kSumBits);
  }
  return static_cast<uint16_t>(~sum & kSumMask);
}

/// The TCP checksum of `packet` (headers `info`), the checksum field
/// counted as it is.
auto TcpSum(std::span<const uint8_t> packet, const HeaderInfo& info)
    -> uint16_t {
  uint64_t acc = 0;
  if (info.family == kFamilyIpv4) {
    acc = Sum(packet.subspan(kIp4Src, 2 * kIp4AddrLen), acc);
  } else {
    acc = Sum(packet.subspan(kIp6Src, 2 * kIp6AddrLen), acc);
  }
  acc += kProtoTcp;
  acc += packet.size() - info.l3_len;
  acc = Sum(packet.subspan(info.l3_len), acc);
  return Fold(acc);
}

void FillChecksums(std::span<uint8_t> packet, const HeaderInfo& info) {
  Store16(packet, info.l3_len + kTcpCheck, 0);
  Store16(packet, info.l3_len + kTcpCheck, TcpSum(packet, info));
  if (info.family == kFamilyIpv4) {
    Store16(packet, kIp4Check, 0);
    Store16(packet, kIp4Check, Fold(Sum(packet.first(info.l3_len), 0)));
  }
}

/// Where one piece goes: its sequence number, its index among its
/// segment's GSO pieces, and whether it ends the segment.
struct Piece {
  uint32_t seq = 0;
  size_t index = 0;
  bool last = false;
};

/// Writes one piece: `tmpl`'s headers, then `payload`.
auto EmitPiece(std::span<const uint8_t> tmpl, const HeaderInfo& info,
               const Piece& piece, std::span<const uint8_t> payload,
               PacketSink& sink, BuildResult* result) -> bool {
  std::array<uint8_t, kHeaderMax + kPacketMax> buf{};
  auto packet = std::span<uint8_t>(buf).first(info.len + payload.size());
  std::ranges::copy(tmpl.first(info.len), packet.begin());
  std::ranges::copy(payload, packet.begin() + static_cast<ptrdiff_t>(info.len));
  if (info.family == kFamilyIpv4) {
    if (packet[kIp4Ttl] <= 1) {
      result->error = BuildError::kTtlExpired;
      return false;
    }
    --packet[kIp4Ttl];
    Store16(packet, kIp4TotalLen, static_cast<uint16_t>(packet.size()));
    // A GSO skb's segments carry consecutive IDs; an ID of 0 the
    // kernel fills in itself.
    if (auto id = Load16(packet, kIp4Id); id != 0) {
      Store16(packet, kIp4Id, static_cast<uint16_t>(id + piece.index));
    }
  } else {
    if (packet[kIp6Hop] <= 1) {
      result->error = BuildError::kTtlExpired;
      return false;
    }
    --packet[kIp6Hop];
    Store16(packet, kIp6PayloadLen,
            static_cast<uint16_t>(packet.size() - kIpv6Len));
  }
  Store32(packet, info.l3_len + kTcpSeq, piece.seq);
  auto flags = static_cast<uint8_t>(packet[info.l3_len + kTcpFlags] & ~kTcpSyn);
  if (!piece.last) {
    flags &= static_cast<uint8_t>(~(kTcpFin | kTcpPsh | kTcpRst));
  }
  if (piece.index != 0) {
    flags &= static_cast<uint8_t>(~kTcpCwr);
  }
  packet[info.l3_len + kTcpFlags] = flags;
  FillChecksums(packet, info);
  sink.Send(packet);
  ++result->packets;
  result->bytes += payload.size();
  return true;
}

/// A run of bytes one shape owns, `[from, to)` from the base, and where
/// they are: `bytes[b - origin]`.
struct Run {
  int64_t from = 0;
  int64_t to = 0;
  std::span<const uint8_t> bytes;
  int64_t origin = 0;
};

/// Sends a run in its shape's headers, cut where its GSO pieces are
/// cut.
auto EmitRun(const SegmentShape& shape, const HeaderInfo& info, uint32_t base,
             const Run& run, PacketSink& sink, BuildResult* result) -> bool {
  auto room = static_cast<int64_t>(kPacketMax - info.len);
  int64_t mss = shape.gso_size != 0 ? shape.gso_size : shape.length;
  mss = std::clamp<int64_t>(mss, 1, room);
  int64_t cur = run.from;
  while (cur < run.to) {
    int64_t index = (cur - shape.start) / mss;
    int64_t piece_end =
        std::min(shape.start + ((index + 1) * mss), shape.End());
    int64_t stop = std::min(piece_end, run.to);
    Piece piece;
    piece.seq = base + static_cast<uint32_t>(cur);
    piece.index = static_cast<size_t>(index);
    piece.last = stop == shape.End();
    auto payload = run.bytes.subspan(static_cast<size_t>(cur - run.origin),
                                     static_cast<size_t>(stop - cur));
    if (!EmitPiece(shape.Header(), info, piece, payload, sink, result)) {
      return false;
    }
    cur = stop;
  }
  return true;
}

}  // namespace

auto ReadHeader(std::span<const uint8_t> header) -> std::optional<HeaderInfo> {
  if (header.empty()) {
    return std::nullopt;
  }
  HeaderInfo info;
  auto version = static_cast<uint8_t>(header[0] >> kNibbleBits);
  if (version == kIp4Version) {
    if (header.size() < kIpv4Min) {
      return std::nullopt;
    }
    info.family = kFamilyIpv4;
    info.l3_len = static_cast<size_t>(header[0] & kIhlMask) * kWordBytes;
    if (info.l3_len < kIpv4Min || header[kIp4Proto] != kProtoTcp) {
      return std::nullopt;
    }
    // A fragment is never held (the park drops a first fragment).
    if ((Load16(header, kIp4Frag) & kIp4FragMask) != 0) {
      return std::nullopt;
    }
  } else if (version == kIp6Version) {
    if (header.size() < kIpv6Len || header[kIp6Next] != kProtoTcp) {
      return std::nullopt;
    }
    info.family = kFamilyIpv6;
    info.l3_len = kIpv6Len;
  } else {
    return std::nullopt;
  }
  if (header.size() < info.l3_len + kTcpMin) {
    return std::nullopt;
  }
  size_t doff =
      static_cast<size_t>(header[info.l3_len + kTcpOff] >> kNibbleBits) *
      kWordBytes;
  if (doff < kTcpMin) {
    return std::nullopt;
  }
  info.len = info.l3_len + doff;
  if (header.size() < info.len || info.len > kHeaderMax) {
    return std::nullopt;
  }
  return info;
}

auto SeqOf(std::span<const uint8_t> header) -> std::optional<uint32_t> {
  auto info = ReadHeader(header);
  if (!info) {
    return std::nullopt;
  }
  return Load32(header, info->l3_len + kTcpSeq);
}

auto AckOf(std::span<const uint8_t> header) -> std::optional<uint32_t> {
  auto info = ReadHeader(header);
  if (!info) {
    return std::nullopt;
  }
  return Load32(header, info->l3_len + kTcpAck);
}

auto BuildSegments(const Reassembler& flow, ByteRange range, PacketSink& sink)
    -> BuildResult {
  BuildResult result;
  auto shapes = flow.Segments();
  auto bytes = flow.Bytes();
  auto cur = static_cast<int64_t>(range.from);
  auto end = static_cast<int64_t>(std::min(range.to, bytes.size()));
  while (cur < end) {
    // The first held segment covering this byte owns it.
    size_t owner = shapes.size();
    for (size_t i = 0; i < shapes.size(); ++i) {
      if (shapes[i].start <= cur && cur < shapes[i].End()) {
        owner = i;
        break;
      }
    }
    if (owner == shapes.size() || !flow.Has(static_cast<size_t>(cur))) {
      ++result.gaps;
      ++cur;
      continue;
    }
    const SegmentShape& shape = shapes[owner];
    // It owns the bytes up to its end, or to where an earlier one
    // starts.
    int64_t stop = std::min(shape.End(), end);
    for (size_t i = 0; i < owner; ++i) {
      if (shapes[i].start > cur) {
        stop = std::min(stop, shapes[i].start);
      }
    }
    auto info = ReadHeader(shape.Header());
    if (!info) {
      result.error = BuildError::kHeader;
      return result;
    }
    Run run;
    run.from = cur;
    run.to = stop;
    run.bytes = bytes;
    if (!EmitRun(shape, *info, flow.Base(), run, sink, &result)) {
      return result;
    }
    cur = stop;
  }
  return result;
}

auto BuildResend(uint32_t base, std::span<const uint8_t> decided,
                 const HeldCopy& copy, PacketSink& sink) -> BuildResult {
  BuildResult result;
  auto info = ReadHeader(copy.header);
  if (!info) {
    result.error = BuildError::kHeader;
    return result;
  }
  auto payload = copy.payload.first(std::min(copy.payload.size(), kPacketMax));
  SegmentShape shape;
  shape.start = static_cast<int32_t>(copy.seq - base);
  shape.length = static_cast<uint32_t>(payload.size());
  shape.gso_size = copy.gso_size;
  shape.header_len = static_cast<uint16_t>(info->len);
  std::ranges::copy(copy.header.first(info->len), shape.header.begin());
  int64_t lo = std::max<int64_t>(shape.start, 0);
  int64_t hi = shape.End();
  if (hi <= lo) {
    return result;
  }
  // The bytes as they go out: the decided ones where the copy overlaps
  // them, its own past them.
  std::array<uint8_t, kPacketMax> buf{};
  auto out = std::span<uint8_t>(buf).first(static_cast<size_t>(hi - lo));
  for (int64_t b = lo; b < hi; ++b) {
    auto at = static_cast<size_t>(b);
    out[at - static_cast<size_t>(lo)] =
        at < decided.size() ? decided[at]
                            : payload[static_cast<size_t>(b - shape.start)];
  }
  Run run;
  run.from = lo;
  run.to = hi;
  run.bytes = out;
  run.origin = lo;
  EmitRun(shape, *info, base, run, sink, &result);
  return result;
}

auto BuildRst(const Tuple& from, uint32_t seq, std::span<uint8_t> out)
    -> size_t {
  HeaderInfo info;
  info.family = from.family;
  if (from.family == kFamilyIpv4) {
    info.l3_len = kIpv4Min;
  } else if (from.family == kFamilyIpv6) {
    info.l3_len = kIpv6Len;
  } else {
    return 0;
  }
  info.len = info.l3_len + kTcpMin;
  if (out.size() < info.len) {
    return 0;
  }
  auto packet = out.first(info.len);
  std::ranges::fill(packet, uint8_t{0});
  if (info.family == kFamilyIpv4) {
    packet[0] = static_cast<uint8_t>((kIp4Version << kNibbleBits) |
                                     (kIpv4Min / kWordBytes));
    Store16(packet, kIp4TotalLen, static_cast<uint16_t>(info.len));
    packet[kIp4Ttl] = kRstTtl;
    packet[kIp4Proto] = kProtoTcp;
    std::ranges::copy(std::span(from.saddr).first(kIp4AddrLen),
                      packet.begin() + kIp4Src);
    std::ranges::copy(std::span(from.daddr).first(kIp4AddrLen),
                      packet.begin() + kIp4Dst);
  } else {
    packet[0] = static_cast<uint8_t>(kIp6Version << kNibbleBits);
    Store16(packet, kIp6PayloadLen, static_cast<uint16_t>(kTcpMin));
    packet[kIp6Next] = kProtoTcp;
    packet[kIp6Hop] = kRstTtl;
    std::ranges::copy(from.saddr, packet.begin() + kIp6Src);
    std::ranges::copy(from.daddr, packet.begin() + kIp6Dst);
  }
  Store16(packet, info.l3_len + kTcpSport, from.sport);
  Store16(packet, info.l3_len + kTcpDport, from.dport);
  Store32(packet, info.l3_len + kTcpSeq, seq);
  packet[info.l3_len + kTcpOff] =
      static_cast<uint8_t>((kTcpMin / kWordBytes) << kNibbleBits);
  packet[info.l3_len + kTcpFlags] = kTcpRst;
  FillChecksums(packet, info);
  return info.len;
}

auto Reversed(const Tuple& tuple) -> Tuple {
  Tuple r = tuple;
  r.saddr = tuple.daddr;
  r.daddr = tuple.saddr;
  r.sport = tuple.dport;
  r.dport = tuple.sport;
  return r;
}

auto BuildDenyRsts(const DenyRsts& deny, PacketSink& sink) -> BuildResult {
  BuildResult result;
  std::array<uint8_t, kIpv6Len + kTcpMin> buf{};
  auto send = [&](const Tuple& from, uint32_t seq) {
    size_t n = BuildRst(from, seq, buf);
    if (n == 0) {
      result.error = BuildError::kFamily;
      return;
    }
    sink.Send(std::span<const uint8_t>(buf).first(n));
    ++result.packets;
  };
  send(deny.key, deny.base);
  if (deny.frozen > 0) {
    send(deny.key, deny.base + static_cast<uint32_t>(deny.frozen));
  }
  send(Reversed(deny.wire), deny.client_ack);
  return result;
}

auto InternetChecksum(std::span<const uint8_t> data, uint32_t initial)
    -> uint16_t {
  return Fold(Sum(data, initial));
}

auto ChecksumsOk(std::span<const uint8_t> packet) -> bool {
  auto info = ReadHeader(packet);
  if (!info) {
    return false;
  }
  if (info->family == kFamilyIpv4) {
    if (Load16(packet, kIp4TotalLen) != packet.size()) {
      return false;
    }
    if (Fold(Sum(packet.first(info->l3_len), 0)) != 0) {
      return false;
    }
  } else if (Load16(packet, kIp6PayloadLen) != packet.size() - kIpv6Len) {
    return false;
  }
  return TcpSum(packet, *info) == 0;
}

auto ReadDatagram(std::span<const uint8_t> packet)
    -> std::optional<DatagramInfo> {
  constexpr size_t kUdpHeader = 8;
  constexpr size_t kUdpLen = 4;
  constexpr uint8_t kProtoUdp = 17;
  if (packet.empty()) {
    return std::nullopt;
  }
  DatagramInfo info;
  size_t ip_end = 0;
  auto version = static_cast<uint8_t>(packet[0] >> kNibbleBits);
  if (version == kIp4Version) {
    if (packet.size() < kIpv4Min) {
      return std::nullopt;
    }
    info.family = kFamilyIpv4;
    info.l3_len = static_cast<size_t>(packet[0] & kIhlMask) * kWordBytes;
    if (info.l3_len < kIpv4Min || packet[kIp4Proto] != kProtoUdp ||
        (Load16(packet, kIp4Frag) & kIp4FragMask) != 0) {
      return std::nullopt;
    }
    ip_end = Load16(packet, kIp4TotalLen);
  } else if (version == kIp6Version) {
    if (packet.size() < kIpv6Len || packet[kIp6Next] != kProtoUdp) {
      return std::nullopt;
    }
    info.family = kFamilyIpv6;
    info.l3_len = kIpv6Len;
    ip_end = kIpv6Len + Load16(packet, kIp6PayloadLen);
  } else {
    return std::nullopt;
  }
  if (ip_end > packet.size() || ip_end < info.l3_len + kUdpHeader) {
    return std::nullopt;
  }
  size_t udp_len = Load16(packet, info.l3_len + kUdpLen);
  if (udp_len < kUdpHeader || info.l3_len + udp_len > ip_end) {
    return std::nullopt;
  }
  info.payload_at = info.l3_len + kUdpHeader;
  info.payload_len = udp_len - kUdpHeader;
  return info;
}

namespace {

constexpr size_t kUdpCheck = 6;
constexpr uint8_t kProtoUdpNumber = 17;

/// The UDP checksum of the datagram `packet` (`info`), its field
/// counted as it is.
auto UdpSum(std::span<const uint8_t> packet, const DatagramInfo& info)
    -> uint16_t {
  uint64_t acc = 0;
  if (info.family == kFamilyIpv4) {
    acc = Sum(packet.subspan(kIp4Src, 2 * kIp4AddrLen), acc);
  } else {
    acc = Sum(packet.subspan(kIp6Src, 2 * kIp6AddrLen), acc);
  }
  size_t udp_len = info.payload_at - info.l3_len + info.payload_len;
  acc += kProtoUdpNumber;
  acc += udp_len;
  acc = Sum(packet.subspan(info.l3_len, udp_len), acc);
  return Fold(acc);
}

}  // namespace

auto ForwardDatagram(std::span<const uint8_t> packet, std::span<uint8_t> out)
    -> size_t {
  auto info = ReadDatagram(packet);
  if (!info) {
    return 0;
  }
  size_t n = info->payload_at + info->payload_len;
  if (out.size() < n) {
    return 0;
  }
  auto dg = out.first(n);
  std::ranges::copy(packet.first(n), dg.begin());
  if (info->family == kFamilyIpv4) {
    if (dg[kIp4Ttl] <= 1) {
      return 0;
    }
    --dg[kIp4Ttl];
    // The datagram ends where UDP says: what padding a copy carried
    // after it is not sent on.
    Store16(dg, kIp4TotalLen, static_cast<uint16_t>(n));
    Store16(dg, kIp4Check, 0);
    Store16(dg, kIp4Check, Fold(Sum(dg.first(info->l3_len), 0)));
  } else {
    if (dg[kIp6Hop] <= 1) {
      return 0;
    }
    --dg[kIp6Hop];
    Store16(dg, kIp6PayloadLen, static_cast<uint16_t>(n - kIpv6Len));
  }
  size_t check = info->l3_len + kUdpCheck;
  if (info->family == kFamilyIpv4 && Load16(dg, check) == 0) {
    return n;
  }
  Store16(dg, check, 0);
  uint16_t sum = UdpSum(dg, *info);
  // A computed 0 is sent as all ones (RFC 768).
  Store16(dg, check, sum == 0 ? static_cast<uint16_t>(kSumMask) : sum);
  return n;
}

auto DatagramChecksumsOk(std::span<const uint8_t> packet) -> bool {
  auto info = ReadDatagram(packet);
  if (!info) {
    return false;
  }
  if (info->family == kFamilyIpv4) {
    if (Fold(Sum(packet.first(info->l3_len), 0)) != 0) {
      return false;
    }
    if (Load16(packet, info->l3_len + kUdpCheck) == 0) {
      return true;
    }
  }
  return UdpSum(packet, *info) == 0;
}

auto BuildErrorName(BuildError error) -> std::string_view {
  switch (error) {
    case BuildError::kNone:
      return "none";
    case BuildError::kHeader:
      return "header";
    case BuildError::kTtlExpired:
      return "ttl-expired";
    case BuildError::kFamily:
      return "family";
  }
  return "?";
}

}  // namespace f::l7
