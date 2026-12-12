/// @file test_l7_http.cc
/// @brief f-l7's request-head parser against named cases.

#include "f/l7/http.h"

#include <gtest/gtest.h>

#include <string>
#include <string_view>
#include <vector>

#include "f/l7/bounds.h"
#include "support/l7_builders.h"

namespace f::l7 {
namespace {

// Packets, records and their offsets are the subject here, so their
// numbers are literals.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

auto Parse(std::string_view s) -> HttpResult {
  testing::Bytes bytes(s.begin(), s.end());
  return ParseRequestHead(bytes);
}

TEST(L7HttpTest, AGetWithAHost) {
  std::string head =
      "GET /index.html HTTP/1.1\r\nHost: www.Example.com\r\n"
      "User-Agent: t\r\n\r\n";
  auto r = Parse(head + "body");
  ASSERT_EQ(r.status, HttpStatus::kRequest) << HttpErrorName(r.error);
  EXPECT_EQ(r.head.method, "GET");
  EXPECT_EQ(r.head.version_minor, 1);
  EXPECT_EQ(r.head.headers, 2U);
  EXPECT_EQ(r.head.length, head.size());
  EXPECT_EQ(r.head.host_status, FieldStatus::kValid);
  EXPECT_EQ(r.head.host, "www.example.com");
}

TEST(L7HttpTest, EveryPrefixNeedsMore) {
  std::string head =
      "POST /a HTTP/1.0\r\nhOsT:\t a.example:8080 \r\nX: y\r\n\r\n";
  for (size_t n = 0; n < head.size(); ++n) {
    ASSERT_EQ(Parse(head.substr(0, n)).status, HttpStatus::kNeedMore) << n;
  }
  auto r = Parse(head);
  ASSERT_EQ(r.status, HttpStatus::kRequest);
  EXPECT_EQ(r.head.host, "a.example");
  EXPECT_EQ(r.head.version_minor, 0);
}

TEST(L7HttpTest, HostForms) {
  auto host = [](std::string_view value) {
    return Parse("GET / HTTP/1.1\r\nHost: " + std::string(value) + "\r\n\r\n");
  };
  EXPECT_EQ(host("a.example.").head.host, "a.example");
  EXPECT_EQ(host("a.example:").head.host, "a.example");
  EXPECT_EQ(host("A.Example:8080").head.host, "a.example");
  // Address literals are not names.
  EXPECT_EQ(host("10.0.0.1:80").head.host_status, FieldStatus::kMalformed);
  EXPECT_EQ(host("[::1]:80").head.host_status, FieldStatus::kMalformed);
  EXPECT_EQ(host("user@a.example").head.host_status, FieldStatus::kMalformed);
  EXPECT_EQ(host("a.example:8x").head.host_status, FieldStatus::kMalformed);
  EXPECT_EQ(host("a:b:80").head.host_status, FieldStatus::kMalformed);
  EXPECT_EQ(host("a..example").head.host_status, FieldStatus::kMalformed);
  EXPECT_EQ(host("").head.host_status, FieldStatus::kMalformed);
  EXPECT_EQ(host("a.example").status, HttpStatus::kRequest);
}

TEST(L7HttpTest, NoHost) {
  auto r = Parse("GET / HTTP/1.0\r\n\r\n");
  ASSERT_EQ(r.status, HttpStatus::kRequest);
  EXPECT_EQ(r.head.host_status, FieldStatus::kAbsent);
  EXPECT_EQ(r.head.headers, 0U);
}

// The first Host is the one read, as the reference reads it.
TEST(L7HttpTest, TheFirstHost) {
  auto r = Parse(
      "GET / HTTP/1.1\r\nHost: allowed.example\r\nhost: denied.example\r\n"
      "\r\n");
  ASSERT_EQ(r.status, HttpStatus::kRequest);
  EXPECT_EQ(r.head.host, "allowed.example");
}

// An absolute-form target's authority is the host a server routes by
// (RFC 9112 § 3.2.2); a Host naming another host is not judged at all.
TEST(L7HttpTest, AbsoluteFormIsTheHost) {
  auto mismatch = Parse(
      "GET http://target.example/x HTTP/1.1\r\nHost: other.example\r\n\r\n");
  EXPECT_EQ(mismatch.status, HttpStatus::kNotHttp);
  EXPECT_EQ(mismatch.error, HttpError::kHostMismatch);
  auto same = Parse(
      "GET HTTP://Target.Example:8080?q HTTP/1.1\r\nHost: target.example.:80"
      "\r\n\r\n");
  ASSERT_EQ(same.status, HttpStatus::kRequest) << HttpErrorName(same.error);
  EXPECT_TRUE(same.head.absolute);
  EXPECT_EQ(same.head.authority, "Target.Example:8080");
  EXPECT_EQ(same.head.host, "target.example");
  auto alone = Parse("GET http://blocked.example/ HTTP/1.0\r\n\r\n");
  ASSERT_EQ(alone.status, HttpStatus::kRequest);
  EXPECT_EQ(alone.head.host_status, FieldStatus::kValid);
  EXPECT_EQ(alone.head.host, "blocked.example");
  auto userinfo =
      Parse("GET http://allowed.example@blocked.example/ HTTP/1.1\r\n\r\n");
  EXPECT_EQ(userinfo.error, HttpError::kBadTarget);
  // Decided at the request line, before the head is whole.
  auto early = Parse("GET http://a@b/ HTTP/1.1\r\n");
  EXPECT_EQ(early.error, HttpError::kBadTarget);
  auto literal = Parse(
      "GET http://[2001:db8::1]/ HTTP/1.1\r\nHost: [2001:DB8::1]:80\r\n\r\n");
  ASSERT_EQ(literal.status, HttpStatus::kRequest);
  EXPECT_EQ(literal.head.host_status, FieldStatus::kMalformed);
  // Not absolute-form: no `//`, or a scheme that is not one.
  EXPECT_EQ(Parse("GET http:b.example HTTP/1.1\r\nHost: a.example\r\n\r\n")
                .head.host,
            "a.example");
  EXPECT_EQ(Parse("GET 1h://b.example HTTP/1.1\r\nHost: a.example\r\n\r\n")
                .head.host,
            "a.example");
  // CONNECT's authority-form is not read.
  auto conn = Parse("CONNECT tunnel.example:443 HTTP/1.1\r\n\r\n");
  ASSERT_EQ(conn.status, HttpStatus::kRequest);
  EXPECT_EQ(conn.head.host_status, FieldStatus::kAbsent);
}

// A bare LF ends a line (RFC 9112 § 2.2 lets a recipient take it).
TEST(L7HttpTest, BareLf) {
  auto r = Parse("GET / HTTP/1.1\nHost: lf.example\n\n");
  ASSERT_EQ(r.status, HttpStatus::kRequest);
  EXPECT_EQ(r.head.host, "lf.example");
  EXPECT_EQ(r.head.length, 33U);
}

TEST(L7HttpTest, NotHttp) {
  struct Case {
    const char* text;
    HttpError error;
  };

  std::vector<Case> cases = {
      {.text = "get / HTTP/1.1\r\n\r\n", .error = HttpError::kBadRequestLine},
      {.text = " GET / HTTP/1.1\r\n\r\n", .error = HttpError::kBadRequestLine},
      {.text = "M-SEARCH * HTTP/1.1\r\n\r\n",
       .error = HttpError::kBadRequestLine},
      {.text = "GET  / HTTP/1.1\r\n\r\n", .error = HttpError::kBadRequestLine},
      {.text = "GET /\x01 HTTP/1.1\r\n\r\n",
       .error = HttpError::kBadRequestLine},
      {.text = "GET / HTTP/1.1 \r\n\r\n", .error = HttpError::kBadRequestLine},
      {.text = "GET / HTTP/1.1\r\r\n\r\n", .error = HttpError::kBadRequestLine},
      {.text = "GET / HTTP/2.0\r\n\r\n", .error = HttpError::kBadVersion},
      {.text = "GET / HTTP/1.2\r\n\r\n", .error = HttpError::kBadVersion},
      {.text = "GET / HTTP/1.1\r\nHost: a\r\r\n\r\n",
       .error = HttpError::kBadHeader},
      {.text = "GET / HTTP/1.1\r\nX: a\r\n b\r\n\r\n",
       .error = HttpError::kBadHeader},
      {.text = "GET / HTTP/1.1\r\nHost : a\r\n\r\n",
       .error = HttpError::kBadHeader},
      {.text = "GET / HTTP/1.1\r\n:a\r\n\r\n", .error = HttpError::kBadHeader},
      {.text = "GET / HTTP/1.1\r\nnocolon\r\n\r\n",
       .error = HttpError::kBadHeader},
      {.text = "GET / HTTP/1.1\r\nX: a\x01\r\n\r\n",
       .error = HttpError::kBadHeader},
      {.text = "GET / HTTP/1.1\r\nX: a\x7f\r\n\r\n",
       .error = HttpError::kBadHeader},
      {.text = "\x16\x03\x01", .error = HttpError::kBadRequestLine},
      {.text = "SSH-2.0-x\r\n", .error = HttpError::kBadRequestLine},
      {.text = "ABCDEFGHIJKLMNOPQRSTU / HTTP/1.1\r\n\r\n",
       .error = HttpError::kBadRequestLine},
  };
  for (const auto& c : cases) {
    auto r = Parse(c.text);
    EXPECT_EQ(r.status, HttpStatus::kNotHttp) << c.text;
    EXPECT_EQ(r.error, c.error) << c.text << ": " << HttpErrorName(r.error);
  }
}

// A request line is judged when its line is whole.
TEST(L7HttpTest, AWrongLineIsJudgedWhole) {
  EXPECT_EQ(Parse("GET  /").status, HttpStatus::kNeedMore);
  EXPECT_EQ(Parse("GET  /\r\n").status, HttpStatus::kNotHttp);
  EXPECT_EQ(Parse("GETX").status, HttpStatus::kNeedMore);
  EXPECT_EQ(StartsLikeRequest(testing::Text("GETX")), RequestStart::kMaybe);
  EXPECT_EQ(StartsLikeRequest(testing::Text("GET ")), RequestStart::kYes);
  EXPECT_EQ(StartsLikeRequest(testing::Text("get ")), RequestStart::kNo);
  EXPECT_EQ(StartsLikeRequest(testing::Text(std::string(21, 'A'))),
            RequestStart::kNo);
  EXPECT_EQ(StartsLikeRequest(testing::Text(std::string(20, 'A'))),
            RequestStart::kMaybe);
}

TEST(L7HttpTest, ObsTextInAValueIsAValue) {
  auto r = Parse("GET / HTTP/1.1\r\nX: caf\xc3\xa9\r\nHost: a.b\r\n\r\n");
  ASSERT_EQ(r.status, HttpStatus::kRequest);
  EXPECT_EQ(r.head.host, "a.b");
}

TEST(L7HttpTest, TheHeadIsBounded) {
  std::string head = "GET / HTTP/1.1\r\nHost: a.b\r\nX: ";
  head += std::string(kHttpHeadMax - head.size() - 4, 'x');
  head += "\r\n\r\n";
  ASSERT_EQ(head.size(), kHttpHeadMax);
  EXPECT_EQ(Parse(head).status, HttpStatus::kRequest);
  std::string longer = head;
  longer.insert(30, "x");
  EXPECT_EQ(Parse(longer).status, HttpStatus::kNotHttp);
  EXPECT_EQ(Parse(longer).error, HttpError::kHeadTooLong);
  EXPECT_EQ(Parse(longer.substr(0, kHttpHeadMax - 1)).status,
            HttpStatus::kNeedMore);
}

TEST(L7HttpTest, Methods) {
  for (const char* m : {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH",
                        "OPTIONS", "PROPFIND", "A", "ABCDEFGHIJKLMNOPQRST"}) {
    auto r = Parse(std::string(m) + " / HTTP/1.1\r\n\r\n");
    EXPECT_EQ(r.status, HttpStatus::kRequest) << m;
    EXPECT_EQ(r.head.method, m);
  }
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
