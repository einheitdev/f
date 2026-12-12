/// @file test_l7_facts.cc
/// @brief A flow's L7 fields from its opening bytes: TLS, then HTTP,
/// then neither, and the reassembled prefix they are read from.

#include "f/l7/facts.h"

#include <gtest/gtest.h>

#include <string>

#include "f/l7/reassembly.h"
#include "support/l7_builders.h"

namespace f::l7 {
namespace {

// Packets, records and their offsets are the subject here, so their
// numbers are literals.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

using testing::Bytes;

TEST(L7FactsTest, Tls) {
  auto r = ExtractFacts(testing::TypicalHello("a.example"));
  ASSERT_EQ(r.status, Extraction::kDone);
  EXPECT_TRUE(r.facts.tls_present);
  EXPECT_FALSE(r.facts.http_present);
  EXPECT_EQ(r.facts.sni, "a.example");
  EXPECT_EQ(r.facts.alpn.size(), 2U);
  EXPECT_EQ(r.facts.ech, Ech::kNone);
  EXPECT_EQ(r.tls, TlsStatus::kHello);
}

TEST(L7FactsTest, Http) {
  auto r =
      ExtractFacts(testing::Text("GET / HTTP/1.1\r\nHost: h.example\r\n\r\n"));
  ASSERT_EQ(r.status, Extraction::kDone);
  EXPECT_FALSE(r.facts.tls_present);
  EXPECT_TRUE(r.facts.http_present);
  EXPECT_EQ(r.facts.host, "h.example");
  EXPECT_EQ(r.parsed, 35U);
}

TEST(L7FactsTest, NeitherIsAbsentAtOnce) {
  auto r = ExtractFacts(testing::Text("SSH-2.0-OpenSSH_9.9\r\n"));
  EXPECT_EQ(r.status, Extraction::kDone);
  EXPECT_FALSE(r.facts.tls_present);
  EXPECT_FALSE(r.facts.http_present);
  EXPECT_EQ(r.tls, TlsStatus::kNotTls);
  EXPECT_EQ(r.reason, "not_tls_or_http");
  // A malformed hello is not then read as HTTP.
  Bytes bad = testing::TypicalHello();
  bad[5] = 2;
  auto m = ExtractFacts(bad);
  EXPECT_EQ(m.status, Extraction::kDone);
  EXPECT_EQ(m.tls, TlsStatus::kMalformed);
  EXPECT_EQ(m.reason, "not_client_hello");
  EXPECT_EQ(m.http, HttpStatus::kNeedMore);
  // A method's start needs more; a wrong head says why.
  EXPECT_EQ(ExtractFacts(testing::Text("GE")).reason, "short");
  EXPECT_EQ(ExtractFacts(testing::Text("GE")).status, Extraction::kNeedMore);
  EXPECT_EQ(ExtractFacts(testing::Text("GET / HTTP/3.0\r\n")).reason,
            "bad_version");
}

TEST(L7FactsTest, PrefixesNeedMoreUntilTheDeadline) {
  Bytes hello = testing::TypicalHello();
  auto half = std::span<const uint8_t>(hello.data(), 100);
  EXPECT_EQ(ExtractFacts(half).status, Extraction::kNeedMore);
  EXPECT_EQ(ExtractFacts({}).status, Extraction::kNeedMore);
  auto final = FinalFacts(half);
  EXPECT_EQ(final.status, Extraction::kDone);
  EXPECT_FALSE(final.facts.tls_present);
  EXPECT_EQ(FinalFacts({}).status, Extraction::kDone);
  EXPECT_EQ(FinalFacts(testing::Text("GET / HT")).status, Extraction::kDone);
}

// The path f-l7 takes: copies placed out of order, the facts read from
// the contiguous prefix each time it grows.
TEST(L7FactsTest, FromReassembledCopies) {
  Bytes msg = testing::HandshakeOf(testing::TypicalSpec("r.example"));
  Bytes stream = testing::Records(msg, {60});
  Bytes hdr = testing::Headers(testing::PacketSpec{}, 0);
  Reassembler r(7);
  size_t cut = stream.size() / 2;
  r.Place(7 + static_cast<uint32_t>(cut),
          std::span<const uint8_t>(stream).subspan(cut), hdr, 0);
  EXPECT_EQ(ExtractFacts(r.Prefix()).status, Extraction::kNeedMore);
  auto p = r.Place(7, std::span<const uint8_t>(stream).first(cut), hdr, 0);
  ASSERT_TRUE(p.grew);
  auto f = ExtractFacts(r.Prefix());
  ASSERT_EQ(f.status, Extraction::kDone);
  EXPECT_EQ(f.facts.sni, "r.example");
  EXPECT_EQ(f.parsed, stream.size());
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
