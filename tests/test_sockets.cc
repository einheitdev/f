/// @file test_sockets.cc
/// @brief Socket-level Services: attaching the cgroup programs.
///
/// Against a fake cgroup kernel: the namespace cookie goes in before
/// any program, a previous bundle's (or a previous fd's) programs are
/// replaced in place, a foreign program refuses the attach before
/// anything changed, a refusal half way puts the earlier hooks back,
/// and a bundle without a socket object takes fd's programs off and
/// nobody else's. The real attach is tests/system/test_socklb.py.

#include <gtest/gtest.h>

#include <map>
#include <string>
#include <utility>
#include <vector>

#include "f/sockets.h"

namespace f {
namespace {

/// A program's fd in these tests is its id plus this.
constexpr int kFdBase = 1000;

class FakeCgroup final : public CgroupKernel {
 public:
  std::map<SockHook, std::vector<SockAttached>> hooks;
  std::vector<std::string> log;
  /// Refuse attaches on this hook (-EPERM).
  std::optional<SockHook> refuse;
  int opens = 0;
  std::string opened;

  auto Open(const std::string& path) -> int override {
    ++opens;
    opened = path;
    return 7;
  }
  auto Close(int) -> void override {}
  auto Query(int, SockHook hook)
      -> std::expected<std::vector<SockAttached>, int> override {
    return hooks[hook];
  }
  auto Attach(int, SockHook hook, int prog_fd, uint32_t replace_id)
      -> int override {
    return Put(hook, static_cast<uint32_t>(prog_fd - kFdBase), replace_id);
  }
  auto AttachId(int, SockHook hook, uint32_t id, uint32_t replace_id)
      -> int override {
    return Put(hook, id, replace_id);
  }
  auto Detach(int, SockHook hook, uint32_t id) -> int override {
    auto& h = hooks[hook];
    for (auto it = h.begin(); it != h.end(); ++it) {
      if (it->id == id) {
        h.erase(it);
        log.push_back(std::format("detach {} {}", SockHookName(hook), id));
        return 0;
      }
    }
    return -ENOENT;
  }

 private:
  auto Put(SockHook hook, uint32_t id, uint32_t replace_id) -> int {
    if (refuse && *refuse == hook) return -EPERM;
    auto& h = hooks[hook];
    const std::string name = Name(id);
    log.push_back(std::format("attach {} {} replace {}",
                              SockHookName(hook), id, replace_id));
    if (replace_id == 0) {
      h.push_back(SockAttached{id, name});
      return 0;
    }
    for (auto& a : h) {
      if (a.id == replace_id) {
        a = SockAttached{id, name};
        return 0;
      }
    }
    return -ENOENT;
  }
  static auto Name(uint32_t id) -> std::string {
    return id >= 900 ? "cil_sock4_conn" : "fwl_sock_conn4";
  }
};

/// A bundle whose socket programs have ids base+0..base+7, one per hook
/// (IPv4 and IPv6); with `v6` false the IPv4 four only.
auto Bundle(uint32_t base, bool v6 = true) -> ZoneBundleHandles {
  ZoneBundleHandles b;
  uint32_t i = 0;
  for (auto hook : kSockHooks) {
    if (!v6 && IsSockHook6(hook)) continue;
    SockProgram p;
    p.hook = hook;
    p.prog_id = base + i++;
    p.prog_fd = static_cast<int>(p.prog_id) + kFdBase;
    p.name = "fwl_sock_x";
    b.sock_programs.push_back(p);
  }
  b.sock_zone = "pods";
  b.sock_cfg_fd = 55;
  return b;
}

struct Fixture {
  SocketMgr mgr;
  FakeCgroup* k = nullptr;
  std::vector<std::pair<int, uint64_t>> cookies;
  std::vector<std::string>* log = nullptr;

  Fixture() {
    auto fake = std::make_unique<FakeCgroup>();
    k = fake.get();
    log = &fake->log;
    mgr.kernel = std::move(fake);
    mgr.cgroup_path = "/run/f/cgroup";
    mgr.netns_cookie = [] { return std::optional<uint64_t>(4242); };
    mgr.write_config = [this](int fd, uint64_t c) {
      cookies.emplace_back(fd, c);
      log->push_back("cookie");
      return 0;
    };
  }
};

TEST(SocketsTest, FreshAttachWritesTheCookieFirst) {
  Fixture f;
  auto b = Bundle(100);
  ASSERT_TRUE(AttachSockets(f.mgr, b).has_value());
  ASSERT_EQ(f.cookies.size(), 1u);
  EXPECT_EQ(f.cookies[0], (std::pair<int, uint64_t>{55, 4242}));
  ASSERT_FALSE(f.log->empty());
  EXPECT_EQ(f.log->front(), "cookie");
  EXPECT_EQ(f.k->opened, "/run/f/cgroup");
  for (const auto& p : b.sock_programs) {
    ASSERT_EQ(f.k->hooks[p.hook].size(), 1u);
    EXPECT_EQ(f.k->hooks[p.hook][0].id, p.prog_id);
    EXPECT_EQ(f.mgr.attached[p.hook], p.prog_id);
  }
  EXPECT_EQ(f.mgr.netns, 4242u);
  auto st = SocketStatus(f.mgr, b);
  EXPECT_TRUE(st["attached"].get<bool>());
  EXPECT_TRUE(st["hooks"]["recvmsg4"].get<bool>());
  EXPECT_EQ(st["zone"], "pods");
}

TEST(SocketsTest, AReloadReplacesInPlace) {
  Fixture f;
  ASSERT_TRUE(AttachSockets(f.mgr, Bundle(100)).has_value());
  f.log->clear();
  auto next = Bundle(200);
  ASSERT_TRUE(AttachSockets(f.mgr, next).has_value());
  for (const auto& p : next.sock_programs) {
    ASSERT_EQ(f.k->hooks[p.hook].size(), 1u);
    EXPECT_EQ(f.k->hooks[p.hook][0].id, p.prog_id);
  }
  // Every change was a replace: there was no instant with no program.
  for (const auto& line : *f.log) {
    if (line.starts_with("attach")) {
      EXPECT_EQ(line.find("replace 0"), std::string::npos) << line;
    }
    EXPECT_FALSE(line.starts_with("detach")) << line;
  }
}

TEST(SocketsTest, AttachingTheSameBundleAgainChangesNothing) {
  Fixture f;
  auto b = Bundle(100);
  ASSERT_TRUE(AttachSockets(f.mgr, b).has_value());
  f.log->clear();
  ASSERT_TRUE(AttachSockets(f.mgr, b).has_value());
  EXPECT_EQ(*f.log, std::vector<std::string>{"cookie"});
}

TEST(SocketsTest, AForeignProgramRefusesBeforeAnythingChanges) {
  Fixture f;
  f.k->hooks[SockHook::kGetpeername4].push_back({901, "cil_sock4_peer"});
  auto r = AttachSockets(f.mgr, Bundle(100));
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("cil_sock4_peer"), std::string::npos);
  EXPECT_NE(r.error().find("getpeername4"), std::string::npos);
  EXPECT_TRUE(f.k->hooks[SockHook::kConnect4].empty());
  EXPECT_TRUE(f.mgr.attached.empty());
}

TEST(SocketsTest, ARefusalHalfWayPutsTheEarlierHooksBack) {
  Fixture f;
  ASSERT_TRUE(AttachSockets(f.mgr, Bundle(100)).has_value());
  f.k->refuse = SockHook::kRecvmsg4;
  auto r = AttachSockets(f.mgr, Bundle(200));
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("recvmsg4"), std::string::npos);
  // connect4 and sendmsg4 were replaced and are put back; the rest
  // never changed.
  uint32_t want = 100;
  for (auto hook : kSockHooks) {
    ASSERT_EQ(f.k->hooks[hook].size(), 1u) << SockHookName(hook);
    EXPECT_EQ(f.k->hooks[hook][0].id, want++) << SockHookName(hook);
  }
}

TEST(SocketsTest, ARefusedFreshAttachLeavesNothingBehind) {
  Fixture f;
  f.k->refuse = SockHook::kSendmsg4;
  ASSERT_FALSE(AttachSockets(f.mgr, Bundle(100)).has_value());
  for (auto hook : kSockHooks) {
    EXPECT_TRUE(f.k->hooks[hook].empty()) << SockHookName(hook);
  }
}

TEST(SocketsTest, ExtraCopiesOfOursAreTakenOff) {
  // A previous fd attached without replacing, or two raced: one
  // translation per connect.
  Fixture f;
  f.k->hooks[SockHook::kConnect4] = {{50, "fwl_sock_conn4"},
                                     {51, "fwl_sock_conn4"}};
  ASSERT_TRUE(AttachSockets(f.mgr, Bundle(100)).has_value());
  ASSERT_EQ(f.k->hooks[SockHook::kConnect4].size(), 1u);
  EXPECT_EQ(f.k->hooks[SockHook::kConnect4][0].id, 100u);
}

TEST(SocketsTest, NoCookieNoAttach) {
  Fixture f;
  f.mgr.netns_cookie = [] { return std::optional<uint64_t>(); };
  auto r = AttachSockets(f.mgr, Bundle(100));
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("SO_NETNS_COOKIE"), std::string::npos);
  EXPECT_EQ(f.k->opens, 0);
}

TEST(SocketsTest, ABundleWithoutSocketsTakesOnlyOursOff) {
  Fixture f;
  ASSERT_TRUE(AttachSockets(f.mgr, Bundle(100)).has_value());
  f.k->hooks[SockHook::kConnect4].push_back({950, "systemd_bind"});
  ZoneBundleHandles none;
  ASSERT_TRUE(AttachSockets(f.mgr, none).has_value());
  ASSERT_EQ(f.k->hooks[SockHook::kConnect4].size(), 1u);
  EXPECT_EQ(f.k->hooks[SockHook::kConnect4][0].name, "systemd_bind");
  for (auto hook : {SockHook::kSendmsg4, SockHook::kRecvmsg4,
                    SockHook::kGetpeername4}) {
    EXPECT_TRUE(f.k->hooks[hook].empty()) << SockHookName(hook);
  }
  EXPECT_TRUE(f.mgr.attached.empty());
  EXPECT_FALSE(SocketStatus(f.mgr, none)["declared"].get<bool>());
}

TEST(SocketsTest, StatusAsksTheKernel) {
  Fixture f;
  auto b = Bundle(100);
  ASSERT_TRUE(AttachSockets(f.mgr, b).has_value());
  // Somebody took one off behind fd's back.
  f.k->hooks[SockHook::kSendmsg4].clear();
  auto st = SocketStatus(f.mgr, b);
  EXPECT_FALSE(st["attached"].get<bool>());
  EXPECT_FALSE(st["hooks"]["sendmsg4"].get<bool>());
  EXPECT_TRUE(st["hooks"]["connect4"].get<bool>());
}

TEST(SocketsTest, AnIpv4OnlyBundleTakesOursOffTheIpv6Hooks) {
  // After a bundle with IPv6 Services, one without: the IPv6 hooks must
  // not keep programs whose maps nothing writes any more.
  Fixture f;
  ASSERT_TRUE(AttachSockets(f.mgr, Bundle(100)).has_value());
  ASSERT_EQ(f.k->hooks[SockHook::kConnect6].size(), 1u);
  f.k->hooks[SockHook::kRecvmsg6].push_back({960, "systemd_v6"});
  ASSERT_TRUE(AttachSockets(f.mgr, Bundle(200, false)).has_value());
  for (auto hook : kSockHooks) {
    if (IsSockHook6(hook)) {
      for (const auto& a : f.k->hooks[hook]) {
        EXPECT_FALSE(IsFwlSockProgramName(a.name)) << SockHookName(hook);
      }
      EXPECT_FALSE(f.mgr.attached.contains(hook));
    } else {
      ASSERT_EQ(f.k->hooks[hook].size(), 1u);
      EXPECT_GE(f.k->hooks[hook][0].id, 200u);
    }
  }
  // Somebody else's program on an IPv6 hook is left alone.
  ASSERT_EQ(f.k->hooks[SockHook::kRecvmsg6].size(), 1u);
  EXPECT_EQ(f.k->hooks[SockHook::kRecvmsg6][0].name, "systemd_v6");
}

TEST(SocketsTest, AForeignProgramOnAnIpv6HookRefusesADualStackAttach) {
  Fixture f;
  f.k->hooks[SockHook::kSendmsg6].push_back({901, "cil_sock6_send"});
  auto r = AttachSockets(f.mgr, Bundle(100));
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("sendmsg6"), std::string::npos);
  EXPECT_TRUE(f.k->hooks[SockHook::kConnect4].empty());
  // An IPv4-only bundle does not touch the IPv6 hooks' owners.
  EXPECT_TRUE(AttachSockets(f.mgr, Bundle(200, false)).has_value());
  ASSERT_EQ(f.k->hooks[SockHook::kSendmsg6].size(), 1u);
}

TEST(SocketsTest, NamesAndAttachTypes) {
  EXPECT_TRUE(IsFwlSockProgramName("fwl_sock_conn4"));
  EXPECT_FALSE(IsFwlSockProgramName("fwl_tc_ingress"));
  EXPECT_FALSE(IsFwlSockProgramName("cil_sock4_connect"));
  EXPECT_EQ(SockHookName(SockHook::kGetpeername4), "getpeername4");
  // <linux/bpf.h> enum bpf_attach_type: the oracle names the same.
  EXPECT_EQ(SockAttachType(SockHook::kConnect4), 10);
  EXPECT_EQ(SockAttachType(SockHook::kSendmsg4), 14);
  EXPECT_EQ(SockAttachType(SockHook::kRecvmsg4), 19);
  EXPECT_EQ(SockAttachType(SockHook::kGetpeername4), 29);
  EXPECT_EQ(SockAttachType(SockHook::kConnect6), 11);
  EXPECT_EQ(SockAttachType(SockHook::kSendmsg6), 15);
  EXPECT_EQ(SockAttachType(SockHook::kRecvmsg6), 20);
  EXPECT_EQ(SockAttachType(SockHook::kGetpeername6), 30);
  EXPECT_EQ(SockHookName(SockHook::kSendmsg6), "sendmsg6");
  EXPECT_TRUE(IsSockHook6(SockHook::kGetpeername6));
  EXPECT_FALSE(IsSockHook6(SockHook::kGetpeername4));
}

}  // namespace
}  // namespace f
