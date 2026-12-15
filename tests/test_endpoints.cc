/// @file test_endpoints.cc
/// @brief The endpoint lifecycle (IV-A4) against a fake kernel.
///
/// Everything here runs without root: the tc hooks are a fake that
/// keeps what the kernel would and logs each operation in order, beside
/// a fake endpoint map writing into the same log, so the ORDER of the
/// two -- identity before programs on attach, programs before identity
/// on detach -- is checked rather than assumed. The real kernel path is
/// tests/system/test_endpoints.py.

#include "f/endpoints.h"

#include <linux/netdev.h>

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <format>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace f {
namespace {

using Log = std::vector<std::string>;

/// The tc hooks of a few interfaces, as the kernel would keep them.
class FakeTc final : public TcKernel {
 public:
  FakeTc(TcMode mode, Log* log) : mode_(mode), log_(log) {}

  auto Mode() const -> TcMode override { return mode_; }
  auto Prepare(int ifindex, bool* created) -> int override {
    bool made = mode_ == TcMode::kClsact && !qdisc_.contains(ifindex);
    if (mode_ == TcMode::kClsact) qdisc_.insert(ifindex);
    if (created != nullptr) *created = made;
    return 0;
  }
  auto Release(int ifindex) -> void override {
    qdisc_.erase(ifindex);
    log_->push_back(std::format("release {}", ifindex));
  }
  auto Query(int ifindex, TcHook hook)
      -> std::expected<TcHookState, int> override {
    TcHookState st;
    st.progs = hooks_[{ifindex, hook}];
    st.revision = revision_[{ifindex, hook}];
    return st;
  }
  auto Attach(int ifindex, TcHook hook, int prog_fd, uint32_t replace_id,
              uint64_t revision) -> int override {
    if (fail_attach_) return -EPERM;
    auto& on = hooks_[{ifindex, hook}];
    if (replace_id == 0 && revision != revision_[{ifindex, hook}]) {
      return -ESTALE;
    }
    const auto& prog = progs_.at(prog_fd);
    if (replace_id != 0) {
      for (auto& p : on) {
        if (p.id == replace_id) p = prog;
      }
      log_->push_back(std::format("replace {} {} {}->{}", ifindex,
                                  TcHookName(hook), replace_id, prog.id));
    } else {
      on.push_back(prog);
      log_->push_back(std::format("attach {} {} {}", ifindex,
                                  TcHookName(hook), prog.id));
    }
    ++revision_[{ifindex, hook}];
    return 0;
  }
  auto Detach(int ifindex, TcHook hook, uint32_t id) -> int override {
    auto& on = hooks_[{ifindex, hook}];
    std::erase_if(on, [id](const TcAttached& p) { return p.id == id; });
    ++revision_[{ifindex, hook}];
    log_->push_back(
        std::format("detach {} {} {}", ifindex, TcHookName(hook), id));
    return 0;
  }

  /// Make `fd` stand for a loaded program with this id and name.
  void Register(int fd, uint32_t id, std::string name) {
    progs_[fd] = TcAttached{id, std::move(name)};
  }
  /// Put a program on a hook as somebody else would.
  void Plant(int ifindex, TcHook hook, uint32_t id, std::string name) {
    hooks_[{ifindex, hook}].push_back(TcAttached{id, std::move(name)});
  }
  auto On(int ifindex, TcHook hook) -> std::vector<uint32_t> {
    std::vector<uint32_t> ids;
    for (const auto& p : hooks_[{ifindex, hook}]) ids.push_back(p.id);
    return ids;
  }
  auto HasQdisc(int ifindex) const -> bool { return qdisc_.contains(ifindex); }

  bool fail_attach_ = false;

 private:
  TcMode mode_;
  Log* log_;
  std::map<std::pair<int, TcHook>, std::vector<TcAttached>> hooks_;
  std::map<std::pair<int, TcHook>, uint64_t> revision_;
  std::map<int, TcAttached> progs_;
  std::set<int> qdisc_;
};

class FakeMap final : public EndpointIdentityMap {
 public:
  explicit FakeMap(Log* log) : log_(log) {}
  auto Set(int ifindex, uint32_t ident) -> int override {
    entries[ifindex] = ident;
    log_->push_back(std::format("map set {}={}", ifindex, ident));
    return 0;
  }
  auto Erase(int ifindex) -> int override {
    entries.erase(ifindex);
    log_->push_back(std::format("map erase {}", ifindex));
    return 0;
  }
  std::map<int, uint32_t> entries;

 private:
  Log* log_;
};

/// The address maps (IV-A3), writing into the same log.
class FakeAddrMap final : public EndpointAddressMap {
 public:
  explicit FakeAddrMap(Log* log) : log_(log) {}
  auto Set(const EndpointAddr& addr, const EndpointAddrValue& v)
      -> int override {
    if (fail_next) {
      fail_next = false;
      return -E2BIG;
    }
    entries[addr.Text()] = v;
    log_->push_back(std::format("addr set {}={}/{}", addr.Text(), v.ifindex,
                                v.ident));
    return 0;
  }
  auto Erase(const EndpointAddr& addr) -> int override {
    entries.erase(addr.Text());
    log_->push_back(std::format("addr erase {}", addr.Text()));
    return 0;
  }
  std::map<std::string, EndpointAddrValue> entries;
  bool fail_next = false;

 private:
  Log* log_;
};

/// A bundle with one endpoints zone and both its programs.
auto Bundle(uint32_t ingress_id = 101, uint32_t egress_id = 102)
    -> ZoneBundleHandles {
  ZoneBundleHandles b;
  b.endpoint_zones = {"pods"};
  b.endpoint_map_max = 4096;
  b.endpoint_addr_max = 8192;
  b.endpoint_zone_ids = {{"pods", 0x8EC19E4Du}};
  b.endpoint_programs.push_back(EndpointProgram{
      "pods", TcHook::kIngress, static_cast<int>(ingress_id),
      ingress_id, "fwl_tc_ingress"});
  b.endpoint_programs.push_back(EndpointProgram{
      "pods", TcHook::kEgress, static_cast<int>(egress_id), egress_id,
      "fwl_tc_egress"});
  return b;
}

class EndpointsTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto tcx = std::make_unique<FakeTc>(TcMode::kTcx, &log_);
    auto clsact = std::make_unique<FakeTc>(TcMode::kClsact, &log_);
    tc_ = tcx.get();
    cls_ = clsact.get();
    mgr_.tcx = std::move(tcx);
    mgr_.clsact = std::move(clsact);
    mgr_.tcx_available = [] { return true; };
    mgr_.ifindex_of = [this](const std::string& name) {
      auto it = ifaces_.find(name);
      return it == ifaces_.end() ? 0 : it->second;
    };
    mgr_.mac_of = [this](const std::string& name) -> std::optional<Mac> {
      auto it = ifaces_.find(name);
      if (it == ifaces_.end()) return std::nullopt;
      return Mac{0x02, 0, 0, 0, static_cast<uint8_t>(it->second), 0x01};
    };
    for (FakeTc* k : {tc_, cls_}) {
      for (uint32_t id : {101u, 102u, 201u, 202u}) {
        k->Register(static_cast<int>(id), id,
                    id % 2 ? "fwl_tc_ingress" : "fwl_tc_egress");
      }
    }
  }

  auto Attach(const std::string& ifname, uint64_t ident,
              const ZoneBundleHandles& b, std::string zone = "")
      -> nlohmann::json {
    EndpointRequest r;
    r.ifname = ifname;
    r.ident = ident;
    r.zone = std::move(zone);
    return AttachEndpoint(mgr_, b, &map_, r, &addrs_);
  }

  /// An attach with addresses (IV-A3).
  auto AttachAt(const std::string& ifname, uint64_t ident,
                std::vector<std::string> addrs, const ZoneBundleHandles& b,
                std::optional<std::string> mac = "02:00:00:00:00:99")
      -> nlohmann::json {
    EndpointRequest r;
    r.ifname = ifname;
    r.ident = ident;
    std::vector<EndpointAddr> parsed;
    for (const auto& a : addrs) parsed.push_back(*ParseEndpointAddr(a));
    r.addrs = parsed;
    if (mac) r.mac = ParseMac(*mac);
    return AttachEndpoint(mgr_, b, &map_, r, &addrs_);
  }

  Log log_;
  FakeTc* tc_ = nullptr;
  FakeTc* cls_ = nullptr;
  FakeMap map_{&log_};
  FakeAddrMap addrs_{&log_};
  EndpointMgr mgr_;
  std::map<std::string, int> ifaces_{{"vfe", 11}, {"vapi", 12},
                                     {"vthird", 13}, {"up0", 2}};
};

TEST(EndpointParse, ModePreference) {
  EXPECT_EQ(*ParseTcModePreference("auto"), std::nullopt);
  EXPECT_EQ(*ParseTcModePreference("tcx"), TcMode::kTcx);
  EXPECT_EQ(*ParseTcModePreference("clsact"), TcMode::kClsact);
  EXPECT_FALSE(ParseTcModePreference("netlink").has_value());
}

TEST(EndpointParse, OurProgramNames) {
  EXPECT_TRUE(IsFwlTcProgramName("fwl_tc_ingress"));
  EXPECT_TRUE(IsFwlTcProgramName("fwl_stage_0"));
  EXPECT_TRUE(IsFwlTcProgramName("fwl_egress_ct"));
  EXPECT_FALSE(IsFwlTcProgramName("cil_from_contai"));
  EXPECT_FALSE(IsFwlTcProgramName(""));
}

TEST(EndpointParse, Requests) {
  auto ok = ParseEndpointRequest(R"({"ifname":"vfe","ident":1234})", true);
  ASSERT_TRUE(ok.has_value());
  EXPECT_EQ(ok->ifname, "vfe");
  EXPECT_EQ(*ok->ident, 1234u);
  EXPECT_TRUE(ParseEndpointRequest(R"({"ifname":"vfe"})", false));
  // An attach needs an identity, and 0 is what a miss reads as.
  EXPECT_FALSE(ParseEndpointRequest(R"({"ifname":"vfe"})", true));
  auto zero = ParseEndpointRequest(R"({"ifname":"vfe","ident":0})", true);
  ASSERT_FALSE(zero.has_value());
  EXPECT_NE(zero.error().find("world"), std::string::npos);
  EXPECT_FALSE(
      ParseEndpointRequest(R"({"ifname":"vfe","ident":4294967296})", true));
  EXPECT_FALSE(ParseEndpointRequest(R"({"ifname":"vfe","ident":-1})", true));
  EXPECT_FALSE(ParseEndpointRequest(R"({"ident":5})", true));
  EXPECT_FALSE(ParseEndpointRequest("not json", true));
  EXPECT_FALSE(ParseEndpointRequest(
      R"({"ifname":"a-name-longer-than-ifnamsiz","ident":5})", true));
}

TEST_F(EndpointsTest, AttachWritesTheIdentityBeforeAnyProgram) {
  auto r = Attach("vapi", 2000, Bundle());
  ASSERT_TRUE(r.value("ok", false)) << r.dump();
  ASSERT_GE(log_.size(), 3u);
  EXPECT_EQ(log_[0], "map set 12=2000");
  EXPECT_EQ(log_[1], "attach 12 tc_ingress 101");
  EXPECT_EQ(log_[2], "attach 12 tc_egress 102");
  EXPECT_EQ(tc_->On(12, TcHook::kIngress), std::vector<uint32_t>{101});
  EXPECT_EQ(tc_->On(12, TcHook::kEgress), std::vector<uint32_t>{102});
  EXPECT_EQ(r["mode"], "tcx");
  EXPECT_EQ(mgr_.endpoints.at("vapi").ident, 2000u);
}

TEST_F(EndpointsTest, ThreeEndpointsShareOneProgramPerHook) {
  auto b = Bundle();
  for (const auto& [name, ident] :
       std::vector<std::pair<std::string, uint64_t>>{
           {"vfe", 1234}, {"vapi", 2000}, {"vthird", 3000}}) {
    ASSERT_TRUE(Attach(name, ident, b).value("ok", false));
  }
  for (int idx : {11, 12, 13}) {
    EXPECT_EQ(tc_->On(idx, TcHook::kIngress), std::vector<uint32_t>{101});
    EXPECT_EQ(tc_->On(idx, TcHook::kEgress), std::vector<uint32_t>{102});
  }
  EXPECT_EQ(map_.entries,
            (std::map<int, uint32_t>{{11, 1234}, {12, 2000}, {13, 3000}}));
}

TEST_F(EndpointsTest, ReattachIsARelabelInPlace) {
  auto b = Bundle();
  ASSERT_TRUE(Attach("vapi", 2000, b).value("ok", false));
  log_.clear();
  auto r = Attach("vapi", 2001, b);
  ASSERT_TRUE(r.value("ok", false)) << r.dump();
  EXPECT_TRUE(r["relabelled"].get<bool>());
  EXPECT_EQ(r["previous_ident"], 2000);
  // One map write and nothing on the hooks.
  EXPECT_EQ(log_, Log{"map set 12=2001"});
}

TEST_F(EndpointsTest, AForeignProgramIsRefusedAndTheAttachUndone) {
  // Another CNI's program on the egress hook. The ingress hook was
  // already done by the time it is found; it must come back off, and
  // the identity with it.
  tc_->Plant(12, TcHook::kEgress, 777, "cil_to_contain");
  auto r = Attach("vapi", 2000, Bundle());
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_NE(r["error"].get<std::string>().find("777"), std::string::npos);
  EXPECT_NE(r["error"].get<std::string>().find("cil_to_contain"),
            std::string::npos);
  EXPECT_TRUE(tc_->On(12, TcHook::kIngress).empty());
  EXPECT_EQ(tc_->On(12, TcHook::kEgress), std::vector<uint32_t>{777});
  EXPECT_TRUE(map_.entries.empty());
  EXPECT_TRUE(mgr_.endpoints.empty());
}

TEST_F(EndpointsTest, OurOwnLeftoverIsReplacedAtomically) {
  // A previous fd's program, still attached after a crash.
  tc_->Plant(12, TcHook::kIngress, 55, "fwl_tc_ingress");
  auto r = Attach("vapi", 2000, Bundle());
  ASSERT_TRUE(r.value("ok", false)) << r.dump();
  EXPECT_NE(std::find(log_.begin(), log_.end(),
                      "replace 12 tc_ingress 55->101"),
            log_.end());
  EXPECT_EQ(tc_->On(12, TcHook::kIngress), std::vector<uint32_t>{101});
}

TEST_F(EndpointsTest, TheLinkGuardIsLeftWhereItIs) {
  // fwd's Layer 7 link guard, first at the veth's egress by a link of
  // its own (and so cut to the kernel's 15 bytes): an attach puts the
  // policy beside it, and a detach leaves it.
  tc_->Plant(12, TcHook::kEgress, 66, "fwl_l7_link_gua");
  auto r = Attach("vapi", 2000, Bundle());
  ASSERT_TRUE(r.value("ok", false)) << r.dump();
  EXPECT_EQ(tc_->On(12, TcHook::kEgress), (std::vector<uint32_t>{66, 102}));
  EXPECT_EQ(tc_->On(12, TcHook::kIngress), std::vector<uint32_t>{101});
  DetachEndpoint(mgr_, &map_, "vapi");
  EXPECT_EQ(tc_->On(12, TcHook::kEgress), std::vector<uint32_t>{66});
}

TEST(EndpointsNames, TheLinkGuardByItsKeptName) {
  EXPECT_TRUE(IsL7LinkGuardProgramName("fwl_l7_link_gua"));
  EXPECT_TRUE(IsL7LinkGuardProgramName("fwl_l7_link_guard"));
  EXPECT_FALSE(IsL7LinkGuardProgramName("fwl_l7_link"));
  EXPECT_FALSE(IsL7LinkGuardProgramName("fwl_tc_egress"));
  EXPECT_FALSE(IsL7LinkGuardProgramName(""));
}

TEST_F(EndpointsTest, RefusalsChangeNothing) {
  auto b = Bundle();
  EXPECT_TRUE(Attach("nosuch0", 5, b).contains("error"));
  EXPECT_TRUE(Attach("vapi", 5, b, "lan").contains("error"));
  ZoneBundleHandles none;
  EXPECT_TRUE(Attach("vapi", 5, none).contains("error"));
  ZoneBundleHandles two = b;
  two.endpoint_zones.push_back("system");
  auto ambiguous = Attach("vapi", 5, two);
  ASSERT_TRUE(ambiguous.contains("error"));
  EXPECT_NE(ambiguous["error"].get<std::string>().find("several"),
            std::string::npos);
  // An interface of an XDP zone is not an endpoint.
  ZoneBundleHandles xdp = b;
  ZoneProgramHandle up;
  up.zone = "up";
  up.ifindexes = {2};
  xdp.programs.push_back(up);
  EXPECT_TRUE(Attach("up0", 5, xdp).contains("error"));
  EXPECT_TRUE(log_.empty()) << log_.front();
  EXPECT_TRUE(mgr_.endpoints.empty());
}

TEST_F(EndpointsTest, AFullMapRefusesRatherThanEvicts) {
  auto b = Bundle();
  b.endpoint_map_max = 2;
  ASSERT_TRUE(Attach("vfe", 1, b).value("ok", false));
  ASSERT_TRUE(Attach("vapi", 2, b).value("ok", false));
  auto r = Attach("vthird", 3, b);
  ASSERT_TRUE(r.contains("error"));
  EXPECT_EQ(mgr_.endpoints.size(), 2u);
  // A relabel takes no room.
  EXPECT_TRUE(Attach("vapi", 9, b).value("ok", false));
}

TEST_F(EndpointsTest, DetachTakesTheProgramsOffBeforeTheIdentity) {
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  log_.clear();
  auto r = DetachEndpoint(mgr_, &map_, "vapi");
  ASSERT_TRUE(r["detached"].get<bool>()) << r.dump();
  ASSERT_EQ(log_.size(), 3u);
  EXPECT_EQ(log_[0], "detach 12 tc_ingress 101");
  EXPECT_EQ(log_[1], "detach 12 tc_egress 102");
  EXPECT_EQ(log_[2], "map erase 12");
  EXPECT_TRUE(mgr_.endpoints.empty());
  // Again: not an error, so a feeder can resend its state.
  auto again = DetachEndpoint(mgr_, &map_, "vapi");
  EXPECT_TRUE(again["ok"].get<bool>());
  EXPECT_FALSE(again["detached"].get<bool>());
}

TEST_F(EndpointsTest, DetachLeavesSomebodyElsesProgram) {
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  tc_->Plant(12, TcHook::kIngress, 900, "theirs");
  DetachEndpoint(mgr_, &map_, "vapi");
  EXPECT_EQ(tc_->On(12, TcHook::kIngress), std::vector<uint32_t>{900});
}

TEST_F(EndpointsTest, AVethMadeAgainUnderItsNameIsANewEndpoint) {
  auto b = Bundle();
  ASSERT_TRUE(Attach("vapi", 2000, b).value("ok", false));
  ifaces_["vapi"] = 40;
  auto r = Attach("vapi", 2002, b);
  ASSERT_TRUE(r["attached"].get<bool>()) << r.dump();
  EXPECT_EQ(mgr_.endpoints.at("vapi").ifindex, 40);
  EXPECT_FALSE(map_.entries.contains(12));
  EXPECT_EQ(map_.entries.at(40), 2002u);
}

TEST_F(EndpointsTest, RebindMovesEveryEndpointOntoTheNewPrograms) {
  ASSERT_TRUE(Attach("vfe", 1234, Bundle()).value("ok", false));
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  FakeMap next(&log_);
  log_.clear();
  auto report = RebindEndpoints(mgr_, Bundle(201, 202), &next);
  EXPECT_EQ(report.moved, 2u);
  EXPECT_TRUE(report.dropped.empty());
  for (int idx : {11, 12}) {
    EXPECT_EQ(tc_->On(idx, TcHook::kIngress), std::vector<uint32_t>{201});
    EXPECT_EQ(tc_->On(idx, TcHook::kEgress), std::vector<uint32_t>{202});
  }
  // Each identity is in the new map before its programs are replaced.
  // The set iterates by interface name, so vapi (12) comes first.
  EXPECT_EQ(next.entries, (std::map<int, uint32_t>{{11, 1234}, {12, 2000}}));
  ASSERT_GE(log_.size(), 3u);
  EXPECT_EQ(log_[0], "map set 12=2000");
  EXPECT_EQ(log_[1], "replace 12 tc_ingress 101->201");
  EXPECT_EQ(log_[2], "replace 12 tc_egress 102->202");
}

TEST_F(EndpointsTest, RebindDropsWhatCannotBeMoved) {
  ASSERT_TRUE(Attach("vfe", 1234, Bundle()).value("ok", false));
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  ASSERT_TRUE(Attach("vthird", 3000, Bundle()).value("ok", false));
  // vfe's pod went away while fd was not looking; vthird's hook now
  // holds somebody else's program.
  ifaces_.erase("vfe");
  tc_->Plant(13, TcHook::kEgress, 999, "theirs");
  auto report = RebindEndpoints(mgr_, Bundle(201, 202), &map_);
  EXPECT_EQ(report.moved, 1u);
  EXPECT_EQ(report.dropped.size(), 2u);
  EXPECT_EQ(mgr_.endpoints.size(), 1u);
  EXPECT_TRUE(mgr_.endpoints.contains("vapi"));
  EXPECT_TRUE(tc_->On(13, TcHook::kIngress).empty());
}

TEST_F(EndpointsTest, RebindOntoABundleWithoutTheZoneTakesThemOff) {
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  ZoneBundleHandles none;
  auto report = RebindEndpoints(mgr_, none, nullptr);
  EXPECT_EQ(report.dropped.size(), 1u);
  EXPECT_TRUE(tc_->On(12, TcHook::kIngress).empty());
  EXPECT_TRUE(tc_->On(12, TcHook::kEgress).empty());
}

TEST_F(EndpointsTest, RebindOntoABundleWithOneHookDropsTheOther) {
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  auto b = Bundle(201, 202);
  b.endpoint_programs.pop_back();
  auto report = RebindEndpoints(mgr_, b, &map_);
  EXPECT_EQ(report.moved, 1u);
  EXPECT_EQ(tc_->On(12, TcHook::kIngress), std::vector<uint32_t>{201});
  EXPECT_TRUE(tc_->On(12, TcHook::kEgress).empty());
}

TEST_F(EndpointsTest, StoppingDetachesEveryEndpointAndTheRecord) {
  auto dir = std::filesystem::temp_directory_path() /
             std::format("f-endpoints-{}", ::getpid());
  std::filesystem::create_directories(dir);
  mgr_.record_path = (dir / "endpoints.json").string();
  ASSERT_TRUE(Attach("vfe", 1234, Bundle()).value("ok", false));
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  ASSERT_TRUE(std::filesystem::exists(mgr_.record_path));
  DetachAllEndpoints(mgr_, &map_);
  for (int idx : {11, 12}) {
    EXPECT_TRUE(tc_->On(idx, TcHook::kIngress).empty());
    EXPECT_TRUE(tc_->On(idx, TcHook::kEgress).empty());
  }
  EXPECT_TRUE(map_.entries.empty());
  EXPECT_TRUE(mgr_.endpoints.empty());
  EXPECT_FALSE(std::filesystem::exists(mgr_.record_path));
  std::filesystem::remove_all(dir);
}

TEST_F(EndpointsTest, TheRecordRoundTrips) {
  auto dir = std::filesystem::temp_directory_path() /
             std::format("f-endpoints-rt-{}", ::getpid());
  std::filesystem::create_directories(dir);
  mgr_.record_path = (dir / "endpoints.json").string();
  ASSERT_TRUE(Attach("vfe", 1234, Bundle()).value("ok", false));
  EndpointMgr fresh;
  fresh.record_path = mgr_.record_path;
  ASSERT_TRUE(ReadEndpointRecord(fresh));
  ASSERT_EQ(fresh.endpoints.size(), 1u);
  const auto& ep = fresh.endpoints.at("vfe");
  EXPECT_EQ(ep.ifindex, 11);
  EXPECT_EQ(ep.ident, 1234u);
  EXPECT_EQ(ep.zone, "pods");
  EXPECT_EQ(ep.mode, TcMode::kTcx);
  std::filesystem::remove_all(dir);
}

TEST_F(EndpointsTest, ClsactWhenTheKernelHasNoTcx) {
  mgr_.tcx_available = [] { return false; };
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  EXPECT_EQ(mgr_.endpoints.at("vapi").mode, TcMode::kClsact);
  EXPECT_TRUE(mgr_.endpoints.at("vapi").created_qdisc);
  EXPECT_EQ(cls_->On(12, TcHook::kIngress), std::vector<uint32_t>{101});
  EXPECT_TRUE(tc_->On(12, TcHook::kIngress).empty());
  // The qdisc fd made goes at detach.
  DetachEndpoint(mgr_, &map_, "vapi");
  EXPECT_FALSE(cls_->HasQdisc(12));
}

TEST_F(EndpointsTest, AConfiguredModeWinsOverTheKernel) {
  mgr_.preference = TcMode::kClsact;
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  EXPECT_EQ(mgr_.endpoints.at("vapi").mode, TcMode::kClsact);
}

TEST_F(EndpointsTest, ListAsksTheKernel) {
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  auto before = ListEndpoints(mgr_, Bundle());
  EXPECT_TRUE(
      before["endpoints"][0]["hooks"]["tc_ingress"]["attached"].get<bool>());
  // Removed out of band: the record still says attached, the list must
  // not.
  tc_->Detach(12, TcHook::kIngress, 101);
  auto after = ListEndpoints(mgr_, Bundle());
  EXPECT_FALSE(
      after["endpoints"][0]["hooks"]["tc_ingress"]["attached"].get<bool>());
  EXPECT_TRUE(
      after["endpoints"][0]["hooks"]["tc_egress"]["attached"].get<bool>());
}

// --- IV-A3: where a pod lives ---------------------------------------

TEST(EndpointParse, AddressesAndMacs) {
  auto v4 = ParseEndpointAddr("10.244.0.20");
  ASSERT_TRUE(v4.has_value());
  EXPECT_EQ(v4->family, AF_INET);
  EXPECT_EQ(v4->bytes[0], 10);
  EXPECT_EQ(v4->bytes[3], 20);
  EXPECT_EQ(v4->Text(), "10.244.0.20");
  auto v6 = ParseEndpointAddr("fd00::20");
  ASSERT_TRUE(v6.has_value());
  EXPECT_EQ(v6->family, AF_INET6);
  EXPECT_EQ(v6->Text(), "fd00::20");
  EXPECT_FALSE(ParseEndpointAddr("10.244.0.0/24"));
  EXPECT_FALSE(ParseEndpointAddr("pod"));
  auto mac = ParseMac("02:00:00:00:02:0A");
  ASSERT_TRUE(mac.has_value());
  EXPECT_EQ(MacText(*mac), "02:00:00:00:02:0a");
  EXPECT_FALSE(ParseMac("02:00:00:00:02"));
  EXPECT_FALSE(ParseMac("02-00-00-00-02-02"));
  EXPECT_FALSE(ParseMac("02:00:00:00:02:0g"));
}

TEST(EndpointParse, RequestsWithAddresses) {
  auto ok = ParseEndpointRequest(
      R"({"ifname":"vapi","ident":2000,"addrs":["10.244.0.20","fd00::20"],)"
      R"("mac":"02:00:00:00:02:02"})", true);
  ASSERT_TRUE(ok.has_value()) << ok.error();
  ASSERT_TRUE(ok->addrs.has_value());
  EXPECT_EQ(ok->addrs->size(), 2u);
  EXPECT_TRUE(ok->mac.has_value());
  // A relabel without addresses keeps them: absent is not empty.
  auto plain = ParseEndpointRequest(R"({"ifname":"v","ident":5})", true);
  EXPECT_FALSE(plain->addrs.has_value());
  // Addresses need the pod's MAC.
  auto no_mac = ParseEndpointRequest(
      R"({"ifname":"v","ident":5,"addrs":["10.0.0.1"]})", true);
  ASSERT_FALSE(no_mac.has_value());
  EXPECT_NE(no_mac.error().find("mac"), std::string::npos);
  // One per family.
  EXPECT_FALSE(ParseEndpointRequest(
      R"({"ifname":"v","ident":5,"addrs":["10.0.0.1","10.0.0.2"],)"
      R"("mac":"02:00:00:00:00:01"})", true));
  EXPECT_FALSE(ParseEndpointRequest(
      R"({"ifname":"v","ident":5,"addrs":["nope"],)"
      R"("mac":"02:00:00:00:00:01"})", true));
  EXPECT_FALSE(ParseEndpointRequest(
      R"({"ifname":"v","ident":5,"addrs":"10.0.0.1",)"
      R"("mac":"02:00:00:00:00:01"})", true));
  EXPECT_FALSE(ParseEndpointRequest(
      R"({"ifname":"v","ident":5,"mac":"zz"})", true));
}

TEST_F(EndpointsTest, AddressesGoInAfterTheProgramsAreOn) {
  auto r = AttachAt("vapi", 2000, {"10.244.0.20", "fd00::20"}, Bundle(),
                    "02:00:00:00:02:02");
  ASSERT_TRUE(r.value("ok", false)) << r.dump();
  ASSERT_EQ(log_.size(), 5u);
  EXPECT_EQ(log_[0], "map set 12=2000");
  EXPECT_EQ(log_[1], "attach 12 tc_ingress 101");
  EXPECT_EQ(log_[2], "attach 12 tc_egress 102");
  EXPECT_EQ(log_[3], "addr set 10.244.0.20=12/2000");
  EXPECT_EQ(log_[4], "addr set fd00::20=12/2000");
  const auto& v = addrs_.entries.at("10.244.0.20");
  EXPECT_EQ(v.zone, 0x8EC19E4Du);
  EXPECT_EQ(v.mac[5], 0x02);
  EXPECT_EQ(v.mac[4], 0x02);
  // The node's side, read by fd: the fake gives ifindex 12 in byte 4.
  EXPECT_EQ(v.host_mac[4], 12);
  EXPECT_EQ(r["addrs"], nlohmann::json::array({"10.244.0.20", "fd00::20"}));
  EXPECT_EQ(r["host_mac"], "02:00:00:00:0c:01");
}

TEST_F(EndpointsTest, DetachTakesTheAddressesOutFirst) {
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20"}, Bundle())
                  .value("ok", false));
  log_.clear();
  auto r = DetachEndpoint(mgr_, &map_, "vapi", &addrs_);
  ASSERT_TRUE(r["detached"].get<bool>());
  ASSERT_EQ(log_.size(), 4u);
  EXPECT_EQ(log_[0], "addr erase 10.244.0.20");
  EXPECT_EQ(log_[1], "detach 12 tc_ingress 101");
  EXPECT_EQ(log_[3], "map erase 12");
  EXPECT_TRUE(addrs_.entries.empty());
}

TEST_F(EndpointsTest, AnAddressBelongsToOneEndpoint) {
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20"}, Bundle())
                  .value("ok", false));
  log_.clear();
  auto r = AttachAt("vfe", 1234, {"10.244.0.20"}, Bundle());
  ASSERT_TRUE(r.contains("error"));
  EXPECT_NE(r["error"].get<std::string>().find("vapi"), std::string::npos);
  // Refused before anything was written.
  EXPECT_TRUE(log_.empty());
  EXPECT_FALSE(mgr_.endpoints.contains("vfe"));
}

TEST_F(EndpointsTest, ARelabelRewritesEveryAddressEntry) {
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20", "fd00::20"}, Bundle())
                  .value("ok", false));
  log_.clear();
  // Without addresses in the request: the ones it has are kept.
  auto r = Attach("vapi", 2001, Bundle());
  ASSERT_TRUE(r.value("relabelled", false)) << r.dump();
  EXPECT_EQ(log_, (Log{"map set 12=2001", "addr set 10.244.0.20=12/2001",
                       "addr set fd00::20=12/2001"}));
  EXPECT_EQ(mgr_.endpoints.at("vapi").addrs.size(), 2u);
}

TEST_F(EndpointsTest, AReaddressReplacesTheSet) {
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20", "fd00::20"}, Bundle())
                  .value("ok", false));
  log_.clear();
  auto r = AttachAt("vapi", 2000, {"10.244.0.21"}, Bundle());
  ASSERT_TRUE(r.value("readdressed", false)) << r.dump();
  EXPECT_FALSE(r.value("relabelled", true));
  // New in, then old out.
  EXPECT_EQ(log_, (Log{"addr set 10.244.0.21=12/2000",
                       "addr erase 10.244.0.20", "addr erase fd00::20"}));
  EXPECT_EQ(addrs_.entries.size(), 1u);
}

TEST_F(EndpointsTest, AFailedAddressWriteUndoesTheAttach) {
  addrs_.fail_next = true;
  auto r = AttachAt("vapi", 2000, {"10.244.0.20"}, Bundle());
  ASSERT_TRUE(r.contains("error")) << r.dump();
  EXPECT_TRUE(tc_->On(12, TcHook::kIngress).empty());
  EXPECT_TRUE(tc_->On(12, TcHook::kEgress).empty());
  EXPECT_FALSE(map_.entries.contains(12));
  EXPECT_FALSE(mgr_.endpoints.contains("vapi"));
}

TEST_F(EndpointsTest, AddressesAreRecordedWhenNothingDelivers) {
  // A policy with no delivery has no address maps; the addresses are
  // still fd's to remember, for the reload that brings one.
  EndpointRequest r;
  r.ifname = "vapi";
  r.ident = 2000;
  r.addrs = std::vector<EndpointAddr>{*ParseEndpointAddr("10.244.0.20")};
  r.mac = ParseMac("02:00:00:00:02:02");
  auto reply = AttachEndpoint(mgr_, Bundle(), &map_, r, nullptr);
  ASSERT_TRUE(reply.value("ok", false)) << reply.dump();
  EXPECT_FALSE(reply["deliverable"].get<bool>());
  EXPECT_EQ(mgr_.endpoints.at("vapi").addrs.size(), 1u);
  FakeAddrMap next(&log_);
  log_.clear();
  auto report = RebindEndpoints(mgr_, Bundle(201, 202), &map_, &next);
  EXPECT_EQ(report.moved, 1u);
  EXPECT_TRUE(next.entries.contains("10.244.0.20"));
  // Into the new maps BEFORE the new programs replace the old: a new
  // ingress program checks the pod's source against them from its
  // first packet.
  auto at = [&](const std::string& line) {
    return std::find(log_.begin(), log_.end(), line) - log_.begin();
  };
  EXPECT_LT(at("addr set 10.244.0.20=12/2000"),
            at("replace 12 tc_ingress 101->201"));
  EXPECT_LT(at("addr set 10.244.0.20=12/2000"),
            at("replace 12 tc_egress 102->202"));
}

TEST_F(EndpointsTest, AFailedRebindReplaceTakesTheNewAddressesOut) {
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20"}, Bundle())
                  .value("ok", false));
  tc_->Plant(12, TcHook::kEgress, 999, "theirs");
  FakeAddrMap next(&log_);
  auto report = RebindEndpoints(mgr_, Bundle(201, 202), &map_, &next);
  EXPECT_EQ(report.moved, 0u);
  EXPECT_TRUE(next.entries.empty());
  EXPECT_FALSE(mgr_.endpoints.contains("vapi"));
}

TEST_F(EndpointsTest, AVanishedVethIsDroppedAddressesFirst) {
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20"}, Bundle())
                  .value("ok", false));
  ASSERT_TRUE(AttachAt("vfe", 1234, {"10.244.0.10"}, Bundle(),
                       "02:00:00:00:00:98").value("ok", false));
  ifaces_.erase("vapi");
  log_.clear();
  auto dropped = DropEndpointsOnIfindex(mgr_, &map_, &addrs_, 12);
  EXPECT_EQ(dropped, std::vector<std::string>{"vapi"});
  // Nothing is detached: the programs went with the device.
  EXPECT_EQ(log_, (Log{"addr erase 10.244.0.20", "map erase 12"}));
  EXPECT_FALSE(addrs_.entries.contains("10.244.0.20"));
  EXPECT_TRUE(addrs_.entries.contains("10.244.0.10"));
  // Its address is free for the next pod.
  EXPECT_TRUE(AttachAt("vthird", 3000, {"10.244.0.20"}, Bundle(),
                       "02:00:00:00:00:97").value("ok", false));
}

TEST_F(EndpointsTest, ADeletionUnderAnotherIfindexIsNotThisEndpoint) {
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  EXPECT_TRUE(DropEndpointsOnIfindex(mgr_, &map_, &addrs_, 99).empty());
  EXPECT_TRUE(mgr_.endpoints.contains("vapi"));
}

TEST_F(EndpointsTest, PruneDropsOnlyWhatTheKernelNoLongerHas) {
  ASSERT_TRUE(Attach("vfe", 1234, Bundle()).value("ok", false));
  ASSERT_TRUE(Attach("vapi", 2000, Bundle()).value("ok", false));
  ASSERT_TRUE(Attach("vthird", 3000, Bundle()).value("ok", false));
  ifaces_.erase("vfe");
  // Made again under its name: a new ifindex.
  ifaces_["vthird"] = 33;
  auto dropped = PruneVanishedEndpoints(mgr_, &map_, &addrs_);
  std::sort(dropped.begin(), dropped.end());
  EXPECT_EQ(dropped, (std::vector<std::string>{"vfe", "vthird"}));
  EXPECT_EQ(mgr_.endpoints.size(), 1u);
  EXPECT_EQ(map_.entries, (std::map<int, uint32_t>{{12, 2000}}));
}

TEST_F(EndpointsTest, UnpolicedNamesAHookWithoutFdsProgram) {
  auto b = Bundle();
  ASSERT_TRUE(Attach("vfe", 1234, b).value("ok", false));
  ASSERT_TRUE(Attach("vapi", 2000, b).value("ok", false));
  EXPECT_TRUE(UnpolicedEndpoints(mgr_, b).empty());
  // Removed out of band.
  tc_->Detach(12, TcHook::kEgress, 102);
  EXPECT_EQ(UnpolicedEndpoints(mgr_, b),
            std::vector<std::string>{"vapi tc_egress"});
  // A vanished veth is the link watch's, not unpoliced.
  ifaces_.erase("vapi");
  EXPECT_TRUE(UnpolicedEndpoints(mgr_, b).empty());
  auto st = EndpointStatus(mgr_, b);
  EXPECT_EQ(st["programs"], 2);
  EXPECT_EQ(st["attached"], 2);
}

TEST_F(EndpointsTest, ASourceCheckedZoneWarnsOfAnAttachWithoutAddresses) {
  auto b = Bundle();
  b.endpoint_source_checked = {"pods"};
  auto bare = Attach("vapi", 2000, b);
  ASSERT_TRUE(bare.value("ok", false)) << bare.dump();
  EXPECT_TRUE(bare["source_check"].get<bool>());
  ASSERT_TRUE(bare.contains("warning"));
  EXPECT_NE(bare["warning"].get<std::string>().find("dropped"),
            std::string::npos);
  auto addressed = AttachAt("vfe", 1234, {"10.244.0.10"}, b);
  ASSERT_TRUE(addressed.value("ok", false));
  EXPECT_FALSE(addressed.contains("warning"));
  auto list = ListEndpoints(mgr_, b);
  EXPECT_EQ(list["source_check"], nlohmann::json::array({"pods"}));
}

TEST_F(EndpointsTest, RebindWithoutAZoneIdDropsTheEndpoint) {
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20"}, Bundle())
                  .value("ok", false));
  auto old = Bundle(201, 202);
  old.endpoint_zone_ids.clear();
  FakeAddrMap next(&log_);
  auto report = RebindEndpoints(mgr_, old, &map_, &next);
  EXPECT_EQ(report.moved, 0u);
  ASSERT_EQ(report.dropped.size(), 1u);
  EXPECT_NE(report.dropped[0].find("zone id"), std::string::npos);
  EXPECT_TRUE(tc_->On(12, TcHook::kIngress).empty());
}

TEST_F(EndpointsTest, AFullAddressMapRefuses) {
  auto b = Bundle();
  b.endpoint_addr_max = 1;
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20"}, b).value("ok", false));
  auto r = AttachAt("vfe", 1234, {"10.244.0.10"}, b, "02:00:00:00:01:02");
  ASSERT_TRUE(r.contains("error"));
  EXPECT_FALSE(mgr_.endpoints.contains("vfe"));
}

TEST_F(EndpointsTest, StoppingTakesTheAddressesOut) {
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20"}, Bundle())
                  .value("ok", false));
  DetachAllEndpoints(mgr_, &map_, &addrs_);
  EXPECT_TRUE(addrs_.entries.empty());
}

TEST_F(EndpointsTest, TheRecordKeepsTheAddresses) {
  auto dir = std::filesystem::temp_directory_path() /
             std::format("f-endpoints-addr-{}", ::getpid());
  std::filesystem::create_directories(dir);
  mgr_.record_path = (dir / "endpoints.json").string();
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20", "fd00::20"}, Bundle(),
                       "02:00:00:00:02:02").value("ok", false));
  EndpointMgr fresh;
  fresh.record_path = mgr_.record_path;
  ASSERT_TRUE(ReadEndpointRecord(fresh));
  const auto& ep = fresh.endpoints.at("vapi");
  ASSERT_EQ(ep.addrs.size(), 2u);
  EXPECT_EQ(ep.addrs[1].Text(), "fd00::20");
  EXPECT_EQ(MacText(ep.mac), "02:00:00:00:02:02");
  EXPECT_EQ(MacText(ep.host_mac), "02:00:00:00:0c:01");
  std::filesystem::remove_all(dir);
}

TEST_F(EndpointsTest, ListShowsTheAddresses) {
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20"}, Bundle(),
                       "02:00:00:00:02:02").value("ok", false));
  auto list = ListEndpoints(mgr_, Bundle());
  EXPECT_EQ(list["endpoints"][0]["addrs"],
            nlohmann::json::array({"10.244.0.20"}));
  EXPECT_EQ(list["endpoints"][0]["mac"], "02:00:00:00:02:02");
}

TEST_F(EndpointsTest, ARelabelWithoutAZoneKeepsItsOwnAmongSeveral) {
  // Services: a pods zone and the node's uplink. A pod is attached into
  // pods; its relabel, which names no zone, stays there, and a fresh
  // attach with no zone is still refused as ambiguous.
  auto b = Bundle();
  b.endpoint_zones = {"pods", "uplink"};
  b.endpoint_zone_ids["uplink"] = 0x1234u;
  ASSERT_EQ(Attach("vfe", 3, b, "pods")["ok"], true);
  auto relabel = Attach("vfe", 1234, b);
  EXPECT_EQ(relabel["ok"], true) << relabel.dump();
  EXPECT_EQ(relabel["zone"], "pods");
  EXPECT_EQ(relabel["relabelled"], true);
  auto fresh = Attach("vapi", 2000, b);
  EXPECT_TRUE(fresh.contains("error")) << fresh.dump();
}

// Masquerade: a translating zone's address is the IPv4 address recorded
// for the endpoint attached to it, written into the address slot of
// each of its objects.
class ZoneAddressTest : public EndpointsTest {
 protected:
  void SetUp() override {
    EndpointsTest::SetUp();
    mgr_.write_zone_addr = [this](int fd, uint32_t addr) {
      char text[INET_ADDRSTRLEN] = {};
      inet_ntop(AF_INET, &addr, text, sizeof(text));
      writes_.push_back(std::format("{}={}", fd, text));
      return 0;
    };
  }

  /// A pods zone, and an uplink zone whose two objects translate.
  static auto UplinkBundle() -> ZoneBundleHandles {
    auto b = Bundle();
    b.endpoint_zones = {"pods", "uplink"};
    b.endpoint_zone_ids["uplink"] = 0x1234u;
    b.endpoint_nat_cfg["uplink"] = {41, 42};
    return b;
  }

  std::vector<std::string> writes_;
};

TEST_F(ZoneAddressTest, AnAttachWithAnAddressGivesTheZoneIt) {
  auto b = UplinkBundle();
  EndpointRequest r;
  r.ifname = "up0";
  r.ident = 1;
  r.zone = "uplink";
  r.addrs = std::vector<EndpointAddr>{*ParseEndpointAddr("172.18.0.3")};
  r.mac = ParseMac("02:42:ac:12:00:03");
  auto reply = AttachEndpoint(mgr_, b, &map_, r, &addrs_);
  ASSERT_TRUE(reply.value("ok", false)) << reply.dump();
  EXPECT_EQ(writes_, (std::vector<std::string>{"41=172.18.0.3",
                                               "42=172.18.0.3"}));
  uint32_t want = 0;
  std::memcpy(&want, r.addrs->front().bytes.data(), sizeof(want));
  EXPECT_EQ(ZoneAddress(mgr_, "uplink"), want);
  EXPECT_EQ(ListEndpoints(mgr_, b)["zone_addresses"]["uplink"],
            "172.18.0.3");
}

TEST_F(ZoneAddressTest, APodsAddressIsNotTheUplinksAndNoAddressIsZero) {
  auto b = UplinkBundle();
  EndpointRequest r;
  r.ifname = "vapi";
  r.ident = 2000;
  r.zone = "pods";
  r.addrs = std::vector<EndpointAddr>{*ParseEndpointAddr("10.244.0.20")};
  r.mac = ParseMac("02:00:00:00:02:02");
  ASSERT_TRUE(AttachEndpoint(mgr_, b, &map_, r, &addrs_).value("ok", false));
  // The pods zone translates nothing; the uplink has no endpoint yet.
  EXPECT_EQ(writes_, (std::vector<std::string>{"41=0.0.0.0",
                                               "42=0.0.0.0"}));
  EXPECT_EQ(ZoneAddress(mgr_, "uplink"), 0u);
  EXPECT_EQ(ListEndpoints(mgr_, b)["zone_addresses"]["uplink"], "");
}

TEST_F(ZoneAddressTest, ARebindWritesTheNewSlotsBeforeAnyProgram) {
  auto b = UplinkBundle();
  EndpointRequest r;
  r.ifname = "up0";
  r.ident = 1;
  r.zone = "uplink";
  r.addrs = std::vector<EndpointAddr>{*ParseEndpointAddr("172.18.0.3")};
  r.mac = ParseMac("02:42:ac:12:00:03");
  ASSERT_TRUE(AttachEndpoint(mgr_, b, &map_, r, &addrs_).value("ok", false));
  writes_.clear();
  log_.clear();
  auto next = Bundle(201, 202);
  next.endpoint_zones = {"pods", "uplink"};
  next.endpoint_zone_ids["uplink"] = 0x1234u;
  next.endpoint_nat_cfg["uplink"] = {51, 52};
  mgr_.write_zone_addr = [this](int fd, uint32_t addr) {
    char text[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &addr, text, sizeof(text));
    log_.push_back(std::format("zone addr {}={}", fd, text));
    return 0;
  };
  auto report = RebindEndpoints(mgr_, next, &map_, &addrs_);
  EXPECT_EQ(report.moved, 1u);
  ASSERT_GE(log_.size(), 2u);
  EXPECT_EQ(log_[0], "zone addr 51=172.18.0.3");
  EXPECT_EQ(log_[1], "zone addr 52=172.18.0.3");
}

// IPv6 source NAT: a zone that translates IPv6 has its IPv6 address
// written into its IPv6 slots too, from the same endpoint.
class ZoneAddress6Test : public ZoneAddressTest {
 protected:
  void SetUp() override {
    ZoneAddressTest::SetUp();
    mgr_.write_zone_addr6 = [this](int fd,
                                   const std::array<uint8_t, 16>& addr) {
      char text[INET6_ADDRSTRLEN] = {};
      inet_ntop(AF_INET6, addr.data(), text, sizeof(text));
      writes_.push_back(std::format("{}={}", fd, text));
      return 0;
    };
  }

  /// The uplink of UplinkBundle, translating IPv6 too.
  static auto DualBundle() -> ZoneBundleHandles {
    auto b = UplinkBundle();
    b.endpoint_nat6_cfg["uplink"] = {61, 62};
    return b;
  }

  /// Attach the uplink with `addrs`.
  auto AttachUplink(const std::vector<std::string>& addrs,
                    const ZoneBundleHandles& b) -> nlohmann::json {
    EndpointRequest r;
    r.ifname = "up0";
    r.ident = 1;
    r.zone = "uplink";
    std::vector<EndpointAddr> parsed;
    for (const auto& a : addrs) parsed.push_back(*ParseEndpointAddr(a));
    r.addrs = parsed;
    r.mac = ParseMac("02:42:ac:12:00:03");
    return AttachEndpoint(mgr_, b, &map_, r, &addrs_);
  }
};

TEST_F(ZoneAddress6Test, AnAttachWithBothFamiliesFillsBothSlots) {
  auto b = DualBundle();
  ASSERT_TRUE(AttachUplink({"172.18.0.3", "fc00:f853:ccd:e793::3"}, b)
                  .value("ok", false));
  EXPECT_EQ(writes_, (std::vector<std::string>{
                         "41=172.18.0.3", "42=172.18.0.3",
                         "61=fc00:f853:ccd:e793::3",
                         "62=fc00:f853:ccd:e793::3"}));
  const auto list = ListEndpoints(mgr_, b);
  EXPECT_EQ(list["zone_addresses"]["uplink"], "172.18.0.3");
  EXPECT_EQ(list["zone_addresses6"]["uplink"], "fc00:f853:ccd:e793::3");
}

TEST_F(ZoneAddress6Test, NoIpv6AddressIsAllZero) {
  auto b = DualBundle();
  ASSERT_TRUE(AttachUplink({"172.18.0.3"}, b).value("ok", false));
  EXPECT_EQ(writes_, (std::vector<std::string>{
                         "41=172.18.0.3", "42=172.18.0.3", "61=::",
                         "62=::"}));
  EXPECT_EQ(ZoneAddress6(mgr_, "uplink"), (std::array<uint8_t, 16>{}));
  EXPECT_EQ(ListEndpoints(mgr_, b)["zone_addresses6"]["uplink"], "");
}

TEST_F(ZoneAddress6Test, AnIpv4OnlyBundleWritesNoIpv6Slot) {
  auto b = UplinkBundle();
  ASSERT_TRUE(AttachUplink({"172.18.0.3", "fc00:f853:ccd:e793::3"}, b)
                  .value("ok", false));
  EXPECT_EQ(writes_, (std::vector<std::string>{"41=172.18.0.3",
                                               "42=172.18.0.3"}));
  EXPECT_FALSE(ListEndpoints(mgr_, b).contains("zone_addresses6"));
}

TEST_F(ZoneAddressTest, AZoneThatDoesNotTranslateIsNeverWritten) {
  ASSERT_TRUE(AttachAt("vapi", 2000, {"10.244.0.20"}, Bundle())
                  .value("ok", false));
  EXPECT_TRUE(writes_.empty());
  EXPECT_TRUE(ListEndpoints(mgr_, Bundle())["zone_addresses"].empty());
}


// XDP NodePort acceleration: the uplink zone's XDP object, beside its
// tc programs, in driver mode only.
class FakeXdp final : public XdpKernel {
 public:
  explicit FakeXdp(Log* log) : log_(log) {}
  auto Query(int ifindex) -> std::expected<XdpAttached, int> override {
    ++queries;
    auto it = on.find(ifindex);
    return it == on.end() ? XdpAttached{} : it->second;
  }
  auto Attach(int ifindex, int prog_fd, uint32_t replace_id)
      -> int override {
    if (no_native.contains(ifindex)) return -EOPNOTSUPP;
    auto& cur = on[ifindex];
    if (replace_id == 0 && cur.id != 0) return -EBUSY;
    if (replace_id != 0 && cur.id != replace_id) return -EEXIST;
    const uint32_t id = static_cast<uint32_t>(prog_fd);
    if (replace_id != 0) {
      log_->push_back(
          std::format("xdp replace {} {}->{}", ifindex, replace_id, id));
    } else {
      log_->push_back(std::format("xdp attach {} {}", ifindex, id));
    }
    cur = XdpAttached{id, kAccelProgramName, true, cur.features, cur.veth};
    return 0;
  }
  auto Detach(int ifindex, uint32_t id) -> int override {
    auto it = on.find(ifindex);
    if (it == on.end() || it->second.id != id) return -EEXIST;
    if (it->second.features != 0 || it->second.veth) {
      it->second.id = 0;
      it->second.name.clear();
    } else {
      on.erase(it);
    }
    log_->push_back(std::format("xdp detach {} {}", ifindex, id));
    return 0;
  }

  std::map<int, XdpAttached> on;
  std::set<int> no_native;
  int queries = 0;

 private:
  Log* log_;
};

class AccelTest : public EndpointsTest {
 protected:
  void SetUp() override {
    EndpointsTest::SetUp();
    auto xdp = std::make_unique<FakeXdp>(&log_);
    xdp_ = xdp.get();
    mgr_.xdp = std::move(xdp);
  }

  /// Pods, and an uplink zone with its two tc programs and, unless
  /// `accel_id` is 0, its XDP object.
  static auto UplinkBundle(uint32_t accel_id = 301) -> ZoneBundleHandles {
    auto b = Bundle();
    b.endpoint_zones = {"pods", "uplink"};
    b.endpoint_zone_ids["uplink"] = 0x1234u;
    b.endpoint_programs.push_back(EndpointProgram{
        "uplink", TcHook::kIngress, 201, 201, "fwl_tc_ingress"});
    b.endpoint_programs.push_back(EndpointProgram{
        "uplink", TcHook::kEgress, 202, 202, "fwl_tc_egress"});
    if (accel_id != 0) {
      b.accel_programs.push_back(AccelProgram{
          "uplink", static_cast<int>(accel_id), accel_id,
          kAccelProgramName, -1});
    }
    return b;
  }

  FakeXdp* xdp_ = nullptr;
};

TEST_F(AccelTest, TheXdpObjectGoesOnAfterTheTcPrograms) {
  auto r = Attach("up0", 1, UplinkBundle(), "uplink");
  ASSERT_EQ(r["ok"], true) << r.dump();
  EXPECT_EQ(r["xdp"], "driver");
  auto at = [this](const std::string& what) {
    return std::find(log_.begin(), log_.end(), what) - log_.begin();
  };
  EXPECT_LT(at("attach 2 tc_ingress 201"), at("xdp attach 2 301"));
  EXPECT_LT(at("attach 2 tc_egress 202"), at("xdp attach 2 301"));
  EXPECT_EQ(xdp_->on[2].id, 301u);
  EXPECT_EQ(mgr_.endpoints.at("up0").accel_id, 301u);
}

TEST_F(AccelTest, ADriverWithoutNativeXdpLeavesTheTcProgramsDoingIt) {
  xdp_->no_native.insert(2);
  auto r = Attach("up0", 1, UplinkBundle(), "uplink");
  ASSERT_EQ(r["ok"], true) << r.dump();
  EXPECT_TRUE(r["xdp"].get<std::string>().starts_with("unsupported: "))
      << r.dump();
  EXPECT_EQ(tc_->On(2, TcHook::kIngress), std::vector<uint32_t>{201});
  EXPECT_FALSE(xdp_->on.contains(2));
  EXPECT_EQ(mgr_.endpoints.at("up0").accel_id, 0u);
}

TEST_F(AccelTest, AVethIsNotAcceleratedUnlessAsked) {
  // Whatever its peer: its frames may carry a partial checksum.
  xdp_->on[2] = XdpAttached{
      0, "", false, NETDEV_XDP_ACT_BASIC | NETDEV_XDP_ACT_NDO_XMIT, true};
  auto r = Attach("up0", 1, UplinkBundle(), "uplink");
  ASSERT_EQ(r["ok"], true) << r.dump();
  EXPECT_TRUE(r["xdp"].get<std::string>().starts_with(
      "unsupported: a veth, whose frames may carry"))
      << r.dump();
  EXPECT_EQ(xdp_->on[2].id, 0u);
}

TEST_F(AccelTest, AVethWhosePeerTakesNoXdpFramesIsNotAccelerated) {
  // kind's node uplink: the host-side peer has neither GRO nor XDP.
  mgr_.accel_on_veth = true;
  xdp_->on[2] = XdpAttached{0, "", false, NETDEV_XDP_ACT_BASIC, true};
  auto r = Attach("up0", 1, UplinkBundle(), "uplink");
  ASSERT_EQ(r["ok"], true) << r.dump();
  EXPECT_TRUE(r["xdp"].get<std::string>().starts_with(
      "unsupported: a veth whose peer"))
      << r.dump();
  EXPECT_EQ(xdp_->on[2].id, 0u);
  // With NAPI on the peer, the same veth takes it.
  xdp_->on[2].features |= NETDEV_XDP_ACT_NDO_XMIT;
  RebindEndpoints(mgr_, UplinkBundle(), &map_, &addrs_);
  EXPECT_EQ(xdp_->on[2].id, 301u);
  EXPECT_EQ(mgr_.endpoints.at("up0").accel, "driver");
  // And when the peer loses it, ours comes off at the next rebind.
  xdp_->on[2].features &= ~uint64_t{NETDEV_XDP_ACT_NDO_XMIT};
  RebindEndpoints(mgr_, UplinkBundle(), &map_, &addrs_);
  EXPECT_FALSE(xdp_->on.contains(2) && xdp_->on[2].id != 0);
}

TEST_F(AccelTest, SomebodyElsesXdpProgramIsLeftAlone) {
  xdp_->on[2] = XdpAttached{999, "cil_xdp_entry", true};
  auto r = Attach("up0", 1, UplinkBundle(), "uplink");
  ASSERT_EQ(r["ok"], true) << r.dump();
  EXPECT_EQ(r["xdp"], "foreign: cil_xdp_entry");
  EXPECT_EQ(xdp_->on[2].id, 999u);
}

TEST_F(AccelTest, OurOwnLeftoverIsReplacedAtomically) {
  xdp_->on[2] = XdpAttached{300, kAccelProgramName, true};
  auto r = Attach("up0", 1, UplinkBundle(), "uplink");
  ASSERT_EQ(r["xdp"], "driver") << r.dump();
  EXPECT_NE(std::find(log_.begin(), log_.end(), "xdp replace 2 300->301"),
            log_.end());
}

TEST_F(AccelTest, DetachTakesTheXdpObjectOffBeforeTheTcPrograms) {
  ASSERT_EQ(Attach("up0", 1, UplinkBundle(), "uplink")["ok"], true);
  log_.clear();
  auto r = DetachEndpoint(mgr_, &map_, "up0", &addrs_);
  ASSERT_EQ(r["detached"], true);
  ASSERT_FALSE(log_.empty());
  EXPECT_EQ(log_.front(), "xdp detach 2 301");
  EXPECT_FALSE(xdp_->on.contains(2));
}

TEST_F(AccelTest, AZoneThatDoesNotAskNeverAsksTheKernel) {
  ASSERT_EQ(Attach("vfe", 3, UplinkBundle(), "pods")["ok"], true);
  ASSERT_EQ(DetachEndpoint(mgr_, &map_, "vfe", &addrs_)["detached"], true);
  auto plain = Bundle();
  ASSERT_EQ(Attach("vapi", 4, plain)["ok"], true);
  EXPECT_EQ(xdp_->queries, 0);
}

TEST_F(AccelTest, AnInactiveZoneSaysWhyAndAttachesNothing) {
  auto b = UplinkBundle(0);
  b.accel_inactive["uplink"] = "the zone's @tc_egress block does more";
  auto r = Attach("up0", 1, b, "uplink");
  ASSERT_EQ(r["ok"], true) << r.dump();
  EXPECT_EQ(r["xdp"], "inactive: the zone's @tc_egress block does more");
  EXPECT_EQ(xdp_->queries, 0);
  auto st = AccelStatus(mgr_, b);
  EXPECT_EQ(st["uplink"]["active"], false);
  EXPECT_EQ(st["uplink"]["endpoints"]["up0"], r["xdp"]);
}

TEST_F(AccelTest, RebindReplacesTheXdpObjectWithTheNewBundles) {
  ASSERT_EQ(Attach("up0", 1, UplinkBundle(301), "uplink")["ok"], true);
  auto report = RebindEndpoints(mgr_, UplinkBundle(311), &map_, &addrs_);
  EXPECT_EQ(report.moved, 1u);
  EXPECT_EQ(xdp_->on[2].id, 311u);
  EXPECT_EQ(mgr_.endpoints.at("up0").accel, "driver");
}

TEST_F(AccelTest, RebindOntoABundleWithoutOneTakesOursOff) {
  ASSERT_EQ(Attach("up0", 1, UplinkBundle(301), "uplink")["ok"], true);
  auto report = RebindEndpoints(mgr_, UplinkBundle(0), &map_, &addrs_);
  EXPECT_EQ(report.moved, 1u);
  EXPECT_FALSE(xdp_->on.contains(2));
  EXPECT_EQ(mgr_.endpoints.at("up0").accel, "");
  EXPECT_EQ(mgr_.endpoints.at("up0").accel_id, 0u);
}

TEST_F(AccelTest, ARestartIntoABundleWithoutOneTakesTheRecordedOneOff) {
  const auto dir = std::filesystem::temp_directory_path() /
                   std::format("f-accel-{}", ::getpid());
  std::filesystem::create_directories(dir);
  mgr_.record_path = (dir / "endpoints.json").string();
  ASSERT_EQ(Attach("up0", 1, UplinkBundle(301), "uplink")["ok"], true);
  EndpointMgr next;
  next.record_path = mgr_.record_path;
  next.tcx = std::move(mgr_.tcx);
  next.tcx_available = [] { return true; };
  next.ifindex_of = mgr_.ifindex_of;
  next.mac_of = mgr_.mac_of;
  next.xdp = std::move(mgr_.xdp);
  ASSERT_TRUE(ReadEndpointRecord(next));
  EXPECT_EQ(next.endpoints.at("up0").accel_id, 301u);
  RebindEndpoints(next, UplinkBundle(0), &map_, &addrs_);
  EXPECT_FALSE(xdp_->on.contains(2));
  std::filesystem::remove_all(dir);
}

TEST_F(AccelTest, TheListingAndStatusCarryTheZonesState) {
  auto b = UplinkBundle();
  ASSERT_EQ(Attach("up0", 1, b, "uplink")["ok"], true);
  auto list = ListEndpoints(mgr_, b);
  ASSERT_TRUE(list.contains("accelerate")) << list.dump();
  EXPECT_EQ(list["accelerate"]["uplink"]["active"], true);
  EXPECT_EQ(list["accelerate"]["uplink"]["endpoints"]["up0"], "driver");
  bool row = false;
  for (const auto& r : list["endpoints"]) {
    if (r["endpoint"] == "up0") row = r["xdp"] == "driver";
  }
  EXPECT_TRUE(row) << list.dump();
  EXPECT_EQ(EndpointStatus(mgr_, b)["accelerate"]["uplink"]["mode"],
            "driver");
  EXPECT_FALSE(EndpointStatus(mgr_, Bundle()).contains("accelerate"));
}

}  // namespace
}  // namespace f
