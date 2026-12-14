/// @file test_l7_broker.cc
/// @brief f-l7's requests to fwd for `proxy to` (f/l7/broker.h), and
/// fwd's answers (f/l7_term.h `AnswerBroker`), over a real
/// SOCK_SEQPACKET pair.

#include "f/l7/broker.h"

#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <array>
#include <cerrno>
#include <thread>

#include "support/l7_builders.h"

namespace f::l7 {
namespace {

// Ports and ids are the subject here.
// NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers)

auto Flow(uint8_t family = kFamilyIpv4) -> Tuple {
  Tuple t;
  t.family = family;
  if (family == kFamilyIpv4) {
    t.saddr = testing::V4(192, 168, 1, 20);
    t.daddr = testing::V4(203, 0, 113, 9);
  } else {
    t.saddr = testing::V6(0x2001, 2);
    t.daddr = testing::V6(0x2001, 9);
  }
  t.sport = 51000;
  t.dport = 443;
  return t;
}

TEST(L7Broker, RequestsAndRepliesRoundTrip) {
  for (auto family : {kFamilyIpv4, kFamilyIpv6}) {
    BrokerRequest req{.op = BrokerOp::kDestroy, .id = 77, .flow = Flow(family)};
    auto back = DecodeBrokerRequest(EncodeBrokerRequest(req));
    ASSERT_TRUE(back);
    EXPECT_EQ(back->op, BrokerOp::kDestroy);
    EXPECT_EQ(back->id, 77U);
    EXPECT_EQ(back->flow.family, family);
    EXPECT_EQ(back->flow.saddr, req.flow.saddr);
    EXPECT_EQ(back->flow.daddr, req.flow.daddr);
    EXPECT_EQ(back->flow.sport, 51000);
    EXPECT_EQ(back->flow.dport, 443);
  }
  BrokerReply r{.op = BrokerOp::kTransparent, .id = 9, .error = EPERM};
  auto rb = DecodeBrokerReply(EncodeBrokerReply(r));
  ASSERT_TRUE(rb);
  EXPECT_EQ(rb->id, 9U);
  EXPECT_EQ(rb->error, EPERM);
}

TEST(L7Broker, MalformedRecordsAreRefused) {
  auto req = EncodeBrokerRequest(
      {.op = BrokerOp::kTransparent, .id = 1, .flow = Flow()});
  auto bad = req;
  bad[0] ^= 1;
  EXPECT_FALSE(DecodeBrokerRequest(bad));
  bad = req;
  bad[4] = 9;
  EXPECT_FALSE(DecodeBrokerRequest(bad));
  bad = req;
  bad[5] = 5;
  EXPECT_FALSE(DecodeBrokerRequest(bad));
  EXPECT_FALSE(DecodeBrokerRequest(std::span(req).first(20)));
  auto reply = EncodeBrokerReply({.op = BrokerOp::kDestroy, .id = 1});
  EXPECT_FALSE(DecodeBrokerReply(std::span(reply).first(8)));
}

class BrokerPair : public ::testing::Test {
 protected:
  void SetUp() override {
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
                           fds_.data()),
              0);
  }
  void TearDown() override {
    for (int fd : fds_) {
      if (fd >= 0) {
        ::close(fd);
      }
    }
  }
  /// fwd's end, answering one request with `error` and, for a socket
  /// request answered 0, a socket.
  auto Serve(int error, bool stale_first = false) -> std::thread {
    return std::thread([this, error, stale_first] {
      int err = 0;
      auto req = RecvBrokerRequest(fds_[0], &err);
      if (!req) {
        return;
      }
      seen_ = *req;
      if (stale_first) {
        // A reply to an earlier request, which timed out: thrown away.
        int s = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        SendBrokerReply(fds_[0], {.op = req->op, .id = req->id + 1000}, s);
        ::close(s);
      }
      int s = -1;
      if (req->op == BrokerOp::kTransparent && error == 0) {
        s = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
      }
      SendBrokerReply(fds_[0],
                      {.op = req->op, .id = req->id, .error = error}, s);
      if (s >= 0) {
        ::close(s);
      }
    });
  }
  std::array<int, 2> fds_{-1, -1};
  BrokerRequest seen_;
};

TEST_F(BrokerPair, ASocketComesWithItsReply) {
  FdBroker broker(fds_[1]);
  auto server = Serve(0, /*stale_first=*/true);
  auto fd = broker.Transparent(Flow());
  server.join();
  ASSERT_TRUE(fd) << fd.error();
  int type = 0;
  socklen_t len = sizeof(type);
  EXPECT_EQ(::getsockopt(*fd, SOL_SOCKET, SO_TYPE, &type, &len), 0);
  EXPECT_EQ(type, SOCK_STREAM);
  ::close(*fd);
  EXPECT_EQ(seen_.op, BrokerOp::kTransparent);
  EXPECT_EQ(seen_.flow.sport, 51000);
}

TEST_F(BrokerPair, ARefusalIsItsErrno) {
  FdBroker broker(fds_[1]);
  auto server = Serve(EPERM);
  auto fd = broker.Transparent(Flow());
  server.join();
  ASSERT_FALSE(fd);
  EXPECT_EQ(fd.error(), EPERM);
  auto destroy = Serve(ENOENT);
  EXPECT_EQ(broker.DestroyTimeWait(Flow(kFamilyIpv6)), ENOENT);
  destroy.join();
  EXPECT_EQ(seen_.op, BrokerOp::kDestroy);
  EXPECT_EQ(seen_.flow.family, kFamilyIpv6);
}

TEST_F(BrokerPair, NoFwdNoSocket) {
  FdBroker none(-1);
  EXPECT_EQ(none.Transparent(Flow()).error(), ENOTCONN);
  // fwd's end gone: the request fails at once, not at the timeout.
  ::close(fds_[0]);
  fds_[0] = -1;
  FdBroker broker(fds_[1]);
  auto fd = broker.Transparent(Flow());
  ASSERT_FALSE(fd);
  EXPECT_NE(fd.error(), ETIMEDOUT);
}

// NOLINTEND(cppcoreguidelines-avoid-magic-numbers)

}  // namespace
}  // namespace f::l7
