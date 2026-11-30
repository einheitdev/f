/// @file test_cni_zmtp.cc
/// @brief f-cni's ZMTP client against a real libzmq REP socket, the
/// socket type `fd` serves.

#include <gtest/gtest.h>

#include <unistd.h>

#include <filesystem>
#include <string>
#include <thread>

#include <zmq.hpp>

#include "f/cni/zmtp.h"

namespace f::cni {
namespace {

namespace fs = std::filesystem;

auto SocketPath(const char* tag) -> std::string {
  return (fs::temp_directory_path() /
          ("f_zmtp_" + std::to_string(::getpid()) + "_" + tag + ".sock"))
      .string();
}

/// A REP socket that answers `n` requests with `reply(request)`.
template <typename F>
auto Serve(zmq::context_t& ctx, const std::string& path, int n, F reply)
    -> std::thread {
  auto rep = std::make_shared<zmq::socket_t>(ctx, zmq::socket_type::rep);
  // Not 0. The socket is destroyed as soon as the thread has sent its
  // last reply, and linger 0 discards whatever is not yet flushed: under
  // load a 70,000-byte reply was cut off and the client, correctly, saw
  // the peer close the connection (CI on 110d554, about 1 run in 300
  // here). fd's own socket stays open; only this test server closed early.
  rep->set(zmq::sockopt::linger, 2000);
  rep->bind("ipc://" + path);
  return std::thread([rep, n, reply] {
    for (int i = 0; i < n; ++i) {
      zmq::message_t req;
      if (!rep->recv(req, zmq::recv_flags::none)) return;
      const std::string body = reply(req.to_string());
      rep->send(zmq::buffer(body), zmq::send_flags::none);
    }
  });
}

TEST(Zmtp, OneRequestOneReplyAgainstLibzmq) {
  zmq::context_t ctx(1);
  const auto path = SocketPath("basic");
  auto t = Serve(ctx, path, 1, [](const std::string& r) {
    return "got " + std::to_string(r.size()) + ":" + r.substr(1);
  });
  std::string req(1, static_cast<char>(27));
  req += R"({"x":1})";
  auto reply = ZmtpRequest(path, req, 2000);
  t.join();
  ASSERT_TRUE(reply.has_value()) << reply.error().message;
  EXPECT_EQ(*reply, std::string("got 8:") + R"({"x":1})");
  fs::remove(path);
}

TEST(Zmtp, LongFramesBothWays) {
  zmq::context_t ctx(1);
  const auto path = SocketPath("long");
  auto t = Serve(ctx, path, 1, [](const std::string& r) {
    return std::string(100000, 'y') + std::to_string(r.size());
  });
  auto reply = ZmtpRequest(path, std::string(70000, 'x'), 2000);
  t.join();
  ASSERT_TRUE(reply.has_value()) << reply.error().message;
  EXPECT_EQ(reply->size(), 100005u);
  EXPECT_TRUE(reply->ends_with("70000"));
  fs::remove(path);
}

TEST(Zmtp, ManySequentialConnections) {
  zmq::context_t ctx(1);
  const auto path = SocketPath("many");
  auto t = Serve(ctx, path, 20, [](const std::string& r) { return r; });
  for (int i = 0; i < 20; ++i) {
    const auto msg = "request " + std::to_string(i);
    auto reply = ZmtpRequest(path, msg, 2000);
    ASSERT_TRUE(reply.has_value()) << i << ": " << reply.error().message;
    EXPECT_EQ(*reply, msg);
  }
  t.join();
  fs::remove(path);
}

TEST(Zmtp, NoDaemonIsUnreachable) {
  auto reply = ZmtpRequest(SocketPath("nobody"), "x", 500);
  ASSERT_FALSE(reply.has_value());
  EXPECT_TRUE(reply.error().unreachable);
}

TEST(Zmtp, ADaemonThatDoesNotAnswerTimesOut) {
  zmq::context_t ctx(1);
  const auto path = SocketPath("silent");
  zmq::socket_t rep(ctx, zmq::socket_type::rep);
  rep.set(zmq::sockopt::linger, 0);
  rep.bind("ipc://" + path);
  auto reply = ZmtpRequest(path, "x", 300);
  ASSERT_FALSE(reply.has_value());
  EXPECT_TRUE(reply.error().unreachable);
  fs::remove(path);
}

}  // namespace
}  // namespace f::cni
