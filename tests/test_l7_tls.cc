/// @file test_l7_tls.cc
/// @brief f-l7's ClientHello parser against named cases.
///
/// Each extension it reads, every length boundary, hellos over several
/// records, GREASE, ECH, a post-quantum key share, and a malformed case
/// for every field (LAYER7_REDESIGN.md § 10, § 11). The prefix property
/// (every prefix of a hello needs more) is checked byte by byte.

#include "f/l7/tls.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "f/l7/bounds.h"
#include "support/l7_builders.h"

namespace f::l7 {
namespace {

// Packets, records and their offsets are the subject here, so their
// numbers are literals.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using testing::AlpnExt;
using testing::Bytes;
using testing::EchExt;
using testing::Extension;
using testing::HandshakeOf;
using testing::HelloSpec;
using testing::KeyShareExt;
using testing::Records;
using testing::ServerNameExt;
using testing::TypicalHello;
using testing::TypicalSpec;
using testing::Vec;
using testing::VersionsExt;

auto Parse(const Bytes& b) -> TlsResult {
  return ParseClientHello(b);
}

auto WithExtensions(std::vector<Extension> exts) -> Bytes {
  HelloSpec spec;
  spec.extensions = std::move(exts);
  return Records(HandshakeOf(spec));
}

TEST(L7TlsTest, ATypicalHello) {
  Bytes b = TypicalHello();
  auto r = Parse(b);
  ASSERT_EQ(r.status, TlsStatus::kHello) << TlsErrorName(r.error);
  EXPECT_EQ(r.hello.sni_status, FieldStatus::kValid);
  EXPECT_EQ(r.hello.sni, "www.example.com");
  EXPECT_EQ(r.hello.alpn_status, FieldStatus::kValid);
  EXPECT_EQ(r.hello.alpn, (std::vector<std::string>{"h2", "http/1.1"}));
  EXPECT_EQ(r.hello.versions, (std::vector<uint16_t>{0x0304, 0x0303}));
  EXPECT_FALSE(r.hello.ech);
  EXPECT_FALSE(r.hello.grease);
  EXPECT_EQ(r.hello.records, 1U);
  EXPECT_EQ(r.hello.length, b.size());
  EXPECT_EQ(r.hello.record_version, 0x0301);
  EXPECT_EQ(r.hello.legacy_version, 0x0303);
  EXPECT_EQ(r.hello.cipher_suites, 3U);
  EXPECT_EQ(r.hello.extensions, 4U);
}

// Every proper prefix needs more, whatever byte it stops at: record
// header, handshake header, each length, each extension.
TEST(L7TlsTest, EveryPrefixNeedsMore) {
  Bytes b = TypicalHello();
  for (size_t n = 0; n < b.size(); ++n) {
    auto r = ParseClientHello(std::span<const uint8_t>(b.data(), n));
    ASSERT_EQ(r.status, TlsStatus::kNeedMore) << "prefix " << n;
  }
  // Bytes after the hello are not the parser's: the answer stays.
  Bytes more = b;
  more.push_back(0x17);
  EXPECT_EQ(Parse(more).status, TlsStatus::kHello);
}

TEST(L7TlsTest, SplitAcrossRecords) {
  Bytes msg = HandshakeOf(TypicalSpec("split.example"));
  for (size_t size : {1U, 2U, 3U, 4U, 5U, 100U, 200U}) {
    Bytes b = Records(msg, {size});
    auto r = Parse(b);
    ASSERT_EQ(r.status, TlsStatus::kHello) << "records of " << size;
    EXPECT_EQ(r.hello.sni, "split.example");
    EXPECT_EQ(r.hello.records, (msg.size() + size - 1) / size);
    EXPECT_EQ(r.hello.length, b.size());
    for (size_t n = 0; n < b.size(); n += 7) {
      ASSERT_EQ(ParseClientHello(std::span<const uint8_t>(b.data(), n)).status,
                TlsStatus::kNeedMore)
          << "records of " << size << ", prefix " << n;
    }
  }
}

TEST(L7TlsTest, TwoAndThreeRecordsOfAPostQuantumHello) {
  HelloSpec spec = TypicalSpec("pq.example");
  spec.extensions[3] = KeyShareExt(0x11ec, 1216);
  Bytes msg = HandshakeOf(spec);
  ASSERT_GT(msg.size(), 1300U);
  for (size_t parts : {2U, 3U}) {
    Bytes b = Records(msg, {(msg.size() + parts - 1) / parts});
    auto r = Parse(b);
    ASSERT_EQ(r.status, TlsStatus::kHello);
    EXPECT_EQ(r.hello.records, parts);
    EXPECT_EQ(r.hello.sni, "pq.example");
  }
}

TEST(L7TlsTest, GreaseEverywhere) {
  HelloSpec spec = TypicalSpec();
  spec.suites.insert(spec.suites.begin(), 0x2a2a);
  spec.extensions.insert(spec.extensions.begin(),
                         Extension{.type = 0x3a3a, .data = {}});
  spec.extensions.push_back(Extension{.type = 0xfafa, .data = {0}});
  spec.extensions[3] = VersionsExt({0x5a5a, 0x0304});
  auto r = Parse(Records(HandshakeOf(spec)));
  ASSERT_EQ(r.status, TlsStatus::kHello);
  EXPECT_TRUE(r.hello.grease);
  EXPECT_EQ(r.hello.versions.front(), 0x5a5a);
}

TEST(L7TlsTest, EchOuterAndInner) {
  auto outer = Parse(
      WithExtensions({ServerNameExt("cloudflare-ech.com"), EchExt(0, 200)}));
  ASSERT_EQ(outer.status, TlsStatus::kHello);
  EXPECT_TRUE(outer.hello.ech);
  EXPECT_EQ(outer.hello.ech_type, 0);
  EXPECT_EQ(outer.hello.sni, "cloudflare-ech.com");
  auto inner = Parse(WithExtensions({EchExt(1, 0)}));
  ASSERT_EQ(inner.status, TlsStatus::kHello);
  EXPECT_EQ(inner.hello.ech_type, 1);
  auto empty = Parse(WithExtensions({Extension{.type = 0xfe0d, .data = {}}}));
  ASSERT_EQ(empty.status, TlsStatus::kHello);
  EXPECT_TRUE(empty.hello.ech);
  EXPECT_EQ(empty.hello.ech_type, 0xff);
}

TEST(L7TlsTest, NoExtensionsAtAll) {
  HelloSpec spec;
  spec.legacy_version = 0x0301;
  spec.has_extensions = false;
  auto r = Parse(Records(HandshakeOf(spec)));
  ASSERT_EQ(r.status, TlsStatus::kHello);
  EXPECT_EQ(r.hello.sni_status, FieldStatus::kAbsent);
  EXPECT_EQ(r.hello.alpn_status, FieldStatus::kAbsent);
  EXPECT_EQ(r.hello.extensions, 0U);
  // An empty extensions block is a block.
  spec.has_extensions = true;
  EXPECT_EQ(Parse(Records(HandshakeOf(spec))).status, TlsStatus::kHello);
}

TEST(L7TlsTest, SniIsNormalised) {
  auto upper = Parse(TypicalHello("WWW.Example.COM."));
  ASSERT_EQ(upper.status, TlsStatus::kHello);
  EXPECT_EQ(upper.hello.sni, "www.example.com");
  for (const char* bad : {"a..b", ".a", "a b", "a/b", "x\xc3\xa9.com", "a.b..",
                          ".", "10.0.0.1", "[::1]"}) {
    auto r = Parse(TypicalHello(bad));
    ASSERT_EQ(r.status, TlsStatus::kHello) << bad;
    EXPECT_EQ(r.hello.sni_status, FieldStatus::kMalformed) << bad;
    EXPECT_TRUE(r.hello.sni.empty());
  }
  EXPECT_EQ(Parse(TypicalHello("under_score-1.example")).hello.sni_status,
            FieldStatus::kValid);
  // An empty host_name is not a name entry at all (RFC 6066 § 3).
  EXPECT_EQ(Parse(TypicalHello("")).error, TlsError::kBadServerName);
}

TEST(L7TlsTest, SniLengthBoundaries) {
  std::string l63(63, 'a');
  std::string l64(64, 'a');
  EXPECT_EQ(Parse(TypicalHello(l63 + ".x")).hello.sni_status,
            FieldStatus::kValid);
  EXPECT_EQ(Parse(TypicalHello(l64 + ".x")).hello.sni_status,
            FieldStatus::kMalformed);
  // 253 bytes is the most a name has; one more is not a name.
  std::string n253 = l63 + "." + l63 + "." + l63 + "." + std::string(61, 'b');
  ASSERT_EQ(n253.size(), kNameMax);
  EXPECT_EQ(Parse(TypicalHello(n253)).hello.sni_status, FieldStatus::kValid);
  EXPECT_EQ(Parse(TypicalHello(n253 + ".")).hello.sni_status,
            FieldStatus::kValid);
  EXPECT_EQ(Parse(TypicalHello(n253 + "b")).hello.sni_status,
            FieldStatus::kMalformed);
}

TEST(L7TlsTest, ServerNameListShapes) {
  auto sni = [](Bytes data) {
    return Parse(
        WithExtensions({Extension{.type = 0, .data = std::move(data)}}));
  };
  auto entry = [](uint8_t type, std::string_view name) {
    Bytes e;
    testing::Put8(&e, type);
    testing::Append(&e, Vec(2, testing::Text(name)));
    return e;
  };
  // The first host_name; other name types are skipped.
  Bytes two = entry(1, "other");
  testing::Append(&two, entry(0, "a.example"));
  testing::Append(&two, entry(0, "b.example"));
  auto r = sni(Vec(2, two));
  ASSERT_EQ(r.status, TlsStatus::kHello);
  EXPECT_EQ(r.hello.sni, "a.example");
  auto other = sni(Vec(2, entry(1, "x")));
  ASSERT_EQ(other.status, TlsStatus::kHello);
  EXPECT_EQ(other.hello.sni_status, FieldStatus::kAbsent);
  // Every shape the extension may not have makes the hello invalid.
  Bytes list = ServerNameExt("a.example").data;
  Bytes longer = list;
  longer.push_back(0);
  Bytes cut = list;
  cut[1] = static_cast<uint8_t>(cut[1] + 1);
  for (const Bytes& bad :
       {Bytes{}, Vec(2, Bytes{}), longer, cut, Vec(2, entry(0, ""))}) {
    auto b = sni(bad);
    EXPECT_EQ(b.status, TlsStatus::kMalformed);
    EXPECT_EQ(b.error, TlsError::kBadServerName);
  }
}

TEST(L7TlsTest, AlpnShapes) {
  std::vector<std::string> names;
  names.reserve(kAlpnEntriesMax + 1);
  for (size_t i = 0; i < kAlpnEntriesMax; ++i) {
    names.push_back("p" + std::to_string(i));
  }
  auto full = Parse(WithExtensions({AlpnExt(names)}));
  EXPECT_EQ(full.hello.alpn_status, FieldStatus::kValid);
  EXPECT_EQ(full.hello.alpn.size(), kAlpnEntriesMax);
  // A longer list is well formed; the protocols after the 32nd drop.
  names.emplace_back("one-more");
  auto longer = Parse(WithExtensions({AlpnExt(names)}));
  ASSERT_EQ(longer.status, TlsStatus::kHello);
  EXPECT_EQ(longer.hello.alpn.size(), kAlpnEntriesMax);
  EXPECT_EQ(longer.hello.alpn.back(), "p31");
  EXPECT_EQ(Parse(WithExtensions({AlpnExt({""})})).error, TlsError::kBadAlpn);
  EXPECT_EQ(
      Parse(WithExtensions({Extension{.type = 16, .data = Vec(2, Bytes{})}}))
          .error,
      TlsError::kBadAlpn);
  std::string longest(255, 'z');
  auto big = Parse(WithExtensions({AlpnExt({longest})}));
  EXPECT_EQ(big.hello.alpn_status, FieldStatus::kValid);
  EXPECT_EQ(big.hello.alpn.front(), longest);
}

TEST(L7TlsTest, SupportedVersionsShapes) {
  EXPECT_EQ(
      Parse(WithExtensions({Extension{.type = 43, .data = Vec(1, Bytes{3})}}))
          .error,
      TlsError::kBadSupportedVersions);
  EXPECT_EQ(
      Parse(WithExtensions({Extension{.type = 43, .data = Vec(1, Bytes{})}}))
          .error,
      TlsError::kBadSupportedVersions);
  std::vector<uint16_t> many(kVersionsMax, 0x0304);
  auto r = Parse(WithExtensions({VersionsExt(many)}));
  EXPECT_EQ(r.hello.versions_status, FieldStatus::kValid);
  EXPECT_EQ(r.hello.versions.size(), kVersionsMax);
}

TEST(L7TlsTest, NotTls) {
  for (const char* s :
       {"GET / HTTP/1.1\r\n", "SSH-2.0-OpenSSH\r\n", "\x17\x03\x03\x00\x10"}) {
    EXPECT_EQ(Parse(testing::Text(s)).status, TlsStatus::kNotTls) << s;
  }
  // One byte is enough to say no.
  EXPECT_EQ(Parse(Bytes{0x47}).status, TlsStatus::kNotTls);
  EXPECT_EQ(Parse(Bytes{0x16}).status, TlsStatus::kNeedMore);
  EXPECT_EQ(Parse(Bytes{}).status, TlsStatus::kNeedMore);
  // A handshake byte, then not TLS's version: TLS that is wrong.
  EXPECT_EQ(Parse(Bytes{0x16, 0x02}).error, TlsError::kBadRecordVersion);
  EXPECT_EQ(Parse(Bytes{0x16, 0x03, 0x05}).error, TlsError::kBadRecordVersion);
}

TEST(L7TlsTest, MalformedRecords) {
  Bytes good = TypicalHello();
  EXPECT_EQ(Parse(Bytes{22, 3, 1, 0, 0}).error, TlsError::kEmptyRecord);
  EXPECT_EQ(Parse(Bytes{22, 3, 1, 0x40, 0x01}).error, TlsError::kRecordTooLong);
  // A second record that is not a handshake's, or of another version.
  Bytes msg = HandshakeOf(TypicalSpec());
  Bytes two = Records(msg, {10});
  two[15] = 23;
  EXPECT_EQ(Parse(two).error, TlsError::kNotHandshake);
  two = Records(msg, {10});
  two[16] = 4;
  EXPECT_EQ(Parse(two).error, TlsError::kBadRecordVersion);
  // Seen in a second record's header before it is whole.
  two = Records(msg, {10});
  two[15] = 23;
  EXPECT_EQ(Parse(Bytes(two.begin(), two.begin() + 16)).error,
            TlsError::kNotHandshake);
  // Something other than a ClientHello, said by the first byte.
  Bytes server = good;
  server[5] = 2;
  EXPECT_EQ(Parse(server).error, TlsError::kNotClientHello);
  EXPECT_EQ(Parse(Bytes(server.begin(), server.begin() + 6)).error,
            TlsError::kNotClientHello);
}

TEST(L7TlsTest, MalformedHandshakeLengths) {
  Bytes b = TypicalHello();
  // The handshake longer than its record: a next record is awaited.
  Bytes longer = b;
  longer[8] = static_cast<uint8_t>(longer[8] + 1);
  EXPECT_EQ(Parse(longer).status, TlsStatus::kNeedMore);
  // Shorter than its record: the body ends early, its extensions short.
  Bytes shorter = b;
  shorter[8] = static_cast<uint8_t>(shorter[8] - 1);
  EXPECT_EQ(Parse(shorter).error, TlsError::kBadExtensionsLength);
  // Past 16 KiB, seen from the handshake header alone.
  Bytes big = {22, 3, 1, 0x10, 0x00, 1, 0x00, 0x40, 0x01};
  EXPECT_EQ(Parse(big).error, TlsError::kHandshakeTooLong);
  // Too short to hold the random.
  Bytes tiny = {22, 3, 1, 0, 8, 1, 0, 0, 4, 3, 3, 0, 0};
  EXPECT_EQ(Parse(tiny).error, TlsError::kBadLength);
}

TEST(L7TlsTest, TooLongForTheBuffer) {
  // A hello whose records would end past 16 KiB + 5: never decidable.
  HelloSpec spec = TypicalSpec();
  spec.extensions.push_back(Extension{.type = 0xff01, .data = Bytes(16200, 0)});
  Bytes msg = HandshakeOf(spec);
  ASSERT_LT(msg.size(), kTlsHandshakeMax);
  auto r = Parse(Records(msg, {8000}));
  EXPECT_EQ(r.error, TlsError::kReassemblyTooLong);
  // As one record it fits.
  EXPECT_EQ(Parse(Records(msg)).status, TlsStatus::kHello);
  // A next record header that could only end past the bound.
  Bytes payload(16380, 0);
  payload[0] = 1;
  payload[2] = 0x40;
  Bytes edge = Records(payload);
  ASSERT_EQ(edge.size(), 16385U);
  EXPECT_EQ(Parse(edge).error, TlsError::kReassemblyTooLong);
}

TEST(L7TlsTest, MalformedBodyFields) {
  struct Case {
    const char* name;
    HelloSpec spec;
    TlsError error;
  };

  std::vector<Case> cases;
  {
    HelloSpec s = TypicalSpec();
    s.session_id = Bytes(33, 1);
    cases.push_back({"session id 33", s, TlsError::kBadSessionId});
  }
  {
    HelloSpec s = TypicalSpec();
    s.suites.clear();
    cases.push_back({"no suites", s, TlsError::kBadCipherSuites});
  }
  {
    HelloSpec s = TypicalSpec();
    s.compression.clear();
    cases.push_back({"no compression", s, TlsError::kBadCompression});
  }
  {
    HelloSpec s = TypicalSpec();
    s.extensions.push_back(s.extensions[0]);
    cases.push_back({"duplicate", s, TlsError::kDuplicateExtension});
  }
  for (const auto& c : cases) {
    auto r = Parse(Records(HandshakeOf(c.spec)));
    EXPECT_EQ(r.status, TlsStatus::kMalformed) << c.name;
    EXPECT_EQ(r.error, c.error) << c.name << ": " << TlsErrorName(r.error);
  }
  // legacy_version is kept, not judged (RFC 8446 § 4.1.2).
  for (uint16_t v : {0x0304, 0x0203, 0x0000}) {
    HelloSpec s = TypicalSpec();
    s.legacy_version = v;
    auto r = Parse(Records(HandshakeOf(s)));
    EXPECT_EQ(r.status, TlsStatus::kHello);
    EXPECT_EQ(r.hello.legacy_version, v);
  }
}

// Byte surgery on a well-formed hello, at each length field: an odd
// suites length, an extensions block that runs past the body or stops
// short of it, an extension that runs past the block.
TEST(L7TlsTest, MalformedLengthsInTheBody) {
  Bytes msg = HandshakeOf(TypicalSpec());
  // Offsets in the handshake message: 4 header, 2 version, 32 random,
  // then the session id's length.
  size_t sid = 4 + 2 + 32;
  size_t suites = sid + 1 + msg[sid];
  Bytes odd = msg;
  odd[suites + 1] = static_cast<uint8_t>(odd[suites + 1] + 1);
  EXPECT_EQ(Parse(Records(odd)).status, TlsStatus::kMalformed);
  size_t comp = suites + 2 + ((msg[suites] << 8) | msg[suites + 1]);
  size_t exts = comp + 1 + msg[comp];
  Bytes over = msg;
  over[exts + 1] = static_cast<uint8_t>(over[exts + 1] + 1);
  EXPECT_EQ(Parse(Records(over)).error, TlsError::kBadExtensionsLength);
  Bytes under = msg;
  under[exts + 1] = static_cast<uint8_t>(under[exts + 1] - 1);
  EXPECT_EQ(Parse(Records(under)).error, TlsError::kBadExtensionsLength);
  // The first extension's own length, one past the block.
  Bytes ext = msg;
  size_t first = exts + 2;
  size_t past = ((msg[exts] << 8) | msg[exts + 1]) - 4 + 1;
  ext[first + 2] = static_cast<uint8_t>(past >> 8);
  ext[first + 3] = static_cast<uint8_t>(past);
  EXPECT_EQ(Parse(Records(ext)).error, TlsError::kBadExtension);
  // A body cut inside the random.
  Bytes cut(msg.begin(), msg.begin() + 20);
  cut[1] = 0;
  cut[2] = 0;
  cut[3] = 16;
  EXPECT_EQ(Parse(Records(cut)).error, TlsError::kBadLength);
}

// Bytes after the hello in its last record are not the hello's: they
// are ignored, as the reference ignores them.
TEST(L7TlsTest, BytesAfterTheHelloInItsRecord) {
  Bytes msg = HandshakeOf(TypicalSpec());
  msg.push_back(0);
  Bytes b = Records(msg);
  auto r = Parse(b);
  ASSERT_EQ(r.status, TlsStatus::kHello);
  EXPECT_EQ(r.hello.length, b.size());
}

TEST(L7TlsTest, Names) {
  EXPECT_EQ(TlsStatusName(TlsStatus::kHello), "hello");
  EXPECT_EQ(TlsErrorName(TlsError::kDuplicateExtension), "duplicate_extension");
  EXPECT_TRUE(IsGrease(0x0a0a));
  EXPECT_TRUE(IsGrease(0xfafa));
  EXPECT_FALSE(IsGrease(0x0a1a));
  EXPECT_FALSE(IsGrease(0x1301));
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
