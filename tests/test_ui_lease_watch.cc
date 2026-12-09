// Copyright (c) 2026 Einheit Networks
// Traffic, Leases: what happens to a lease, the history that keeps it,
// the watch that notices it, and the page made of it.

#include <gtest/gtest.h>

#include <unistd.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "adapters/fw/lease_watch.h"
#include "adapters/fw/leases_page.h"
#include "f/lease/lease.h"

namespace einheit::adapters::fw {
namespace {

using f::lease::Lease;

auto L(const char* mac, const char* address, std::int64_t expiry,
       const char* hostname = "") -> Lease {
  Lease l;
  l.mac = mac;
  l.address = address;
  l.expiry = expiry;
  l.hostname = hostname;
  return l;
}

auto Kinds(const std::vector<LeaseEvent>& events) -> std::string {
  std::string out;
  for (const auto& e : events) {
    out += (out.empty() ? "" : " ") + e.kind + ":" + e.mac;
  }
  return out;
}

class TempDir {
 public:
  TempDir() {
    char tmpl[] = "/tmp/f-lease-test-XXXXXX";
    path_ = ::mkdtemp(tmpl);
  }
  ~TempDir() { std::filesystem::remove_all(path_); }
  auto operator/(const char* name) const -> std::string {
    return path_ + "/" + name;
  }

 private:
  std::string path_;
};

TEST(DiffLeases, ANewDeviceARenewalAReleaseAndAnExpiry) {
  const std::vector<Lease> before = {L("aa:01", "10.9.0.10", 1000),
                                     L("aa:02", "10.9.0.11", 1000),
                                     L("aa:03", "10.9.0.12", 1000),
                                     L("aa:04", "10.9.0.13", 400)};
  const std::vector<Lease> after = {L("aa:01", "10.9.0.10", 1000),
                                    L("aa:02", "10.9.0.11", 2000),
                                    L("aa:05", "10.9.0.14", 1500)};
  const auto events = DiffLeases(before, after, 500);
  EXPECT_EQ(Kinds(events),
            "renewed:aa:02 new:aa:05 released:aa:03 expired:aa:04");
  // An expiry is dated when the lease ran out, not when it was noticed.
  EXPECT_EQ(events.back().at, 400);
  EXPECT_EQ(events.front().address, "10.9.0.11");
}

TEST(DiffLeases, AnotherAddressForADeviceIsNewAndSaysTheOld) {
  const auto events = DiffLeases({L("aa:01", "10.9.0.10", 1000)},
                                 {L("aa:01", "10.9.0.20", 1000)}, 500);
  ASSERT_EQ(events.size(), 1u);
  EXPECT_EQ(events[0].kind, "new");
  EXPECT_EQ(events[0].was, "10.9.0.10");
}

TEST(DiffLeases, AnAddressAnotherDeviceHeldIsAConflict) {
  // aa:01's lease still had time left when aa:02 was given its address.
  const auto taken = DiffLeases({L("aa:01", "10.9.0.10", 1000)},
                                {L("aa:02", "10.9.0.10", 1000)}, 500);
  EXPECT_EQ(Kinds(taken), "conflict:aa:02 new:aa:02 released:aa:01");
  EXPECT_EQ(taken[0].was, "aa:01");
  // Two devices in one file with one address.
  const auto twice = DiffLeases(
      {}, {L("aa:01", "10.9.0.10", 900), L("aa:02", "10.9.0.10", 900)},
      500);
  EXPECT_EQ(Kinds(twice), "new:aa:01 conflict:aa:02 new:aa:02");
  // An address handed on after its lease ran out is no conflict.
  const auto handed = DiffLeases({L("aa:01", "10.9.0.10", 400)},
                                 {L("aa:02", "10.9.0.10", 1000)}, 500);
  EXPECT_EQ(Kinds(handed), "new:aa:02 expired:aa:01");
}

TEST(DiffLeases, AnInfiniteLeaseIsNeverRenewedNorExpired) {
  EXPECT_TRUE(DiffLeases({L("aa:01", "10.9.0.10", 0)},
                         {L("aa:01", "10.9.0.10", 0)}, 500)
                  .empty());
  EXPECT_EQ(Kinds(DiffLeases({L("aa:01", "10.9.0.10", 0)}, {}, 500)),
            "released:aa:01");
  EXPECT_TRUE(ExpiredBetween({L("aa:01", "10.9.0.10", 0)}, 0, 1000)
                  .empty());
}

TEST(ExpiredBetween, OnlyWhatRanOutInTheWindow) {
  const std::vector<Lease> held = {L("aa:01", "10.9.0.10", 100),
                                   L("aa:02", "10.9.0.11", 150),
                                   L("aa:03", "10.9.0.12", 200)};
  EXPECT_EQ(Kinds(ExpiredBetween(held, 100, 150)), "expired:aa:02");
}

TEST(LeaseEventJson, RoundTripsAndRefusesWhatIsNotOne) {
  const LeaseEvent e{42, "conflict", "aa:02", "10.9.0.10", "nas", "aa:01"};
  const auto back = EventFromJson(EventJson(e));
  ASSERT_TRUE(back);
  EXPECT_EQ(back->at, 42);
  EXPECT_EQ(back->kind, "conflict");
  EXPECT_EQ(back->was, "aa:01");
  EXPECT_EQ(back->hostname, "nas");
  EXPECT_FALSE(EventFromJson(nlohmann::json::parse(R"({"kind": "new"})")));
  EXPECT_FALSE(EventFromJson(nlohmann::json("text")));
}

TEST(LeaseHistory, KeepsWhatHappensInItsFileAndReadsItBack) {
  TempDir dir;
  const auto path = dir / "lease-events.jsonl";
  {
    LeaseHistory h(path);
    h.Load(1000);
    EXPECT_EQ(h.Size(), 0u);
    h.Append({{100, "new", "aa:01", "10.9.0.10", "", ""},
              {200, "new", "aa:02", "10.9.0.11", "", ""}},
             1000);
    h.Append({{300, "renewed", "aa:01", "10.9.0.10", "", ""},
              {400, "released", "aa:01", "10.9.0.10", "", ""}},
             1000);
    EXPECT_EQ(h.Error(), "");
  }
  // A line that is not an event, as a torn write leaves one.
  { std::ofstream(path, std::ios::app) << "{\"at\": 5\n"; }
  LeaseHistory h(path);
  h.Load(1000);
  EXPECT_EQ(h.Size(), 4u);
  EXPECT_EQ(h.FirstSeen("aa:01"), 100);
  EXPECT_EQ(h.LastRenewed("aa:01"), 300);
  EXPECT_EQ(h.LastRenewed("aa:09"), 0);
  const auto mine = h.Recent(10, "aa:01");
  ASSERT_EQ(mine.size(), 3u);
  EXPECT_EQ(mine[0].kind, "released");
  EXPECT_EQ(h.Recent(1)[0].at, 400);
}

TEST(LeaseHistory, ForgetsWhatIsOlderOrMoreThanItKeeps) {
  TempDir dir;
  const auto path = dir / "lease-events.jsonl";
  LeaseHistory h(path, {.most = 3, .keep_s = 1000});
  for (int i = 0; i < 6; ++i) {
    h.Append({{1000 + i, "new", "aa:0" + std::to_string(i), "", "", ""}},
             1010);
  }
  EXPECT_EQ(h.Size(), 3u);
  EXPECT_EQ(h.Recent(10).back().at, 1003);
  // Read back, a month later: everything is too old.
  LeaseHistory later(path, {.most = 3, .keep_s = 1000});
  later.Load(5000);
  EXPECT_EQ(later.Size(), 0u);
  LeaseHistory again(path, {.most = 3, .keep_s = 1000});
  again.Load(5000);
  EXPECT_EQ(again.Size(), 0u) << "the file was written without them";
}

TEST(LeaseWatch, TheFirstLookLearnsAndTheNextSayWhatChanged) {
  std::vector<Lease> file = {L("aa:01", "10.9.0.10", 1000)};
  std::int64_t now = 500;
  LeaseHistory history("");
  LeaseWatch w(
      "/nowhere/dnsmasq.leases",
      [&]() -> std::optional<std::vector<Lease>> { return file; },
      [&] { return now; }, &history);
  EXPECT_TRUE(w.Step().empty());
  EXPECT_EQ(w.Version(), 0u);
  file.push_back(L("aa:02", "10.9.0.11", 900));
  now = 510;
  EXPECT_EQ(Kinds(w.Step()), "new:aa:02");
  EXPECT_EQ(w.Version(), 1u);
  // aa:02 runs out with nobody writing the file...
  now = 950;
  EXPECT_EQ(Kinds(w.Step()), "expired:aa:02");
  // ... and dnsmasq dropping it later is not said again.
  file.pop_back();
  now = 960;
  EXPECT_TRUE(w.Step().empty());
  EXPECT_EQ(history.Size(), 2u);
  EXPECT_EQ(w.Version(), 2u);
}

TEST(LeaseWatch, AFileThatCannotBeReadIsNotAFileWithNoLease) {
  bool readable = true;
  std::int64_t now = 500;
  LeaseWatch w(
      "/nowhere/dnsmasq.leases",
      [&]() -> std::optional<std::vector<Lease>> {
        if (!readable) return std::nullopt;
        return std::vector<Lease>{L("aa:01", "10.9.0.10", 1000)};
      },
      [&] { return now; }, nullptr);
  w.Step();
  readable = false;
  EXPECT_TRUE(w.Step().empty());
  readable = true;
  EXPECT_TRUE(w.Step().empty());
}

TEST(LeaseWatch, InotifyNoticesTheFileBeingWrittenWithinASecond) {
  TempDir dir;
  const auto path = dir / "dnsmasq.leases";
  { std::ofstream(path) << "1000 52:54:00:00:00:01 10.9.0.10 alpha *\n"; }
  const auto read = [&]() -> std::optional<std::vector<Lease>> {
    auto got = f::lease::ReadLeases(path);
    if (!got) return std::nullopt;
    return got->leases;
  };
  const auto clock = [] {
    return static_cast<std::int64_t>(std::time(nullptr));
  };
  LeaseHistory history("");
  LeaseWatch w(path, read, clock, &history);
  std::atomic<std::uint64_t> told{0};
  w.Start([&](std::uint64_t v) { told = v; });
  EXPECT_EQ(w.Source(), "inotify");
  const auto far = clock() + 3600;
  const auto wrote = std::chrono::steady_clock::now();
  {
    // In place, as dnsmasq writes it.
    std::fstream f(path, std::ios::in | std::ios::out);
    f << std::to_string(far) << " 52:54:00:00:00:02 10.9.0.11 bravo *\n";
  }
  while (told == 0 &&
         std::chrono::steady_clock::now() - wrote < std::chrono::seconds(3)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  const auto took = std::chrono::steady_clock::now() - wrote;
  EXPECT_EQ(told.load(), 1u);
  // Woken by the write, not by the once-a-second look.
  EXPECT_LT(took, std::chrono::milliseconds(900));
  EXPECT_EQ(Kinds(history.Recent(10)),
            "expired:52:54:00:00:00:01 new:52:54:00:00:00:02");
}

// ---- the page ------------------------------------------------------------

TEST(OuiTable, ReadsTheIeeeListAndFindsAMaker) {
  const auto t = OuiTable::Parse(
      "OUI/MA-L                                                    "
      "Organization\n"
      "52-54-00   (hex)\t\tQEMU virtual NIC\n"
      "525400     (base 16)\t\tQEMU virtual NIC\n"
      "\t\t\t\tSomewhere\n"
      "00-00-0C   (hex)\t\tCisco Systems, Inc\n");
  EXPECT_EQ(t.Size(), 2u);
  EXPECT_EQ(t.Vendor("52:54:00:f1:00:aa"), "QEMU virtual NIC");
  EXPECT_EQ(t.Vendor("00-00-0c-12-34-56"), "Cisco Systems, Inc");
  EXPECT_EQ(t.Vendor("de:ad:be:ef:00:01"), "");
  EXPECT_EQ(OuiTable::LoadFirst({"/nowhere/oui.txt"}).Size(), 0u);
}

auto Device(const char* mac, const char* address, const char* zone,
            bool active, std::int64_t expiry, const char* hostname = "")
    -> f::lease::Device {
  f::lease::Device d;
  d.mac = mac;
  d.address = address;
  d.zone = zone;
  d.active = active;
  d.expiry = expiry;
  d.hostname = hostname;
  d.first_seen = 100;
  return d;
}

auto Input() -> LeasesPageInput {
  LeasesPageInput in;
  in.now_s = 10000;
  in.report.devices = {
      Device("52:54:00:00:00:01", "10.9.0.50", "lan", true, 12000, "alpha"),
      Device("52:54:00:00:00:02", "10.9.0.51", "lan", true, 12000, "bravo"),
      Device("de:ad:00:00:00:03", "10.8.0.9", "lab", false, 9000, "charlie"),
  };
  in.report.devices[1].reserved = true;
  in.report.devices[0].first_seen = 9500;
  in.neighbours = nlohmann::json::parse(R"([
    {"address": "10.9.0.50", "mac": "52:54:00:00:00:01", "dev": "lan0",
     "state": "reachable"},
    {"address": "10.9.0.51", "mac": "", "dev": "lan0", "state": "failed"}])");
  in.neighbours_read = true;
  return in;
}

auto Macs(const nlohmann::json& view) -> std::string {
  std::string out;
  for (const auto& r : view["rows"]) {
    out += (out.empty() ? "" : " ") + r["mac"].get<std::string>().substr(15);
  }
  return out;
}

TEST(LeasesPage, EachRowSaysWhereTheDeviceIsAndWhetherItAnswers) {
  static const auto oui = OuiTable::Parse("52-54-00   (hex)\t\tQEMU\n");
  auto in = Input();
  in.oui = &oui;
  const auto v = LeasesPageView(in);
  EXPECT_EQ(Macs(v), "01 02 03") << "held leases first, by address";
  const auto& a = v["rows"][0];
  EXPECT_EQ(a["vendor"], "QEMU");
  EXPECT_EQ(a["online"], "yes");
  EXPECT_EQ(a["port"], "lan0");
  EXPECT_EQ(a["state"], "active");
  EXPECT_EQ(a["expires"], "33m 20s");
  EXPECT_EQ(a["href_ping"], "/network/diagnostics?tool=ping&target=10.9.0.50");
  EXPECT_EQ(a["href_reserve"],
            "/network/dhcp?reserve=52:54:00:00:00:01&address=10.9.0.50"
            "&hostname=alpha");
  EXPECT_TRUE(a["new"].get<bool>()) << "first seen 500 s ago";
  EXPECT_EQ(v["rows"][1]["online"], "no");
  EXPECT_EQ(v["rows"][1]["state"], "offline");
  EXPECT_EQ(v["rows"][2]["state"], "expired");
  EXPECT_EQ(v["rows"][2]["vendor"], "");
  EXPECT_EQ(v["active"], 2);
  EXPECT_TRUE(v["vendors_known"].get<bool>());
}

TEST(LeasesPage, TheSearchAndEveryFilterNarrowIt) {
  auto in = Input();
  const auto with = [&](auto set) {
    auto i = Input();
    set(i);
    return Macs(LeasesPageView(i));
  };
  EXPECT_EQ(with([](auto& i) { i.q = "BRAVO"; }), "02");
  EXPECT_EQ(with([](auto& i) { i.q = "10.8."; }), "03");
  EXPECT_EQ(with([](auto& i) { i.q = "de:ad"; }), "03");
  EXPECT_EQ(with([](auto& i) { i.q = "lab"; }), "03");
  EXPECT_EQ(with([](auto& i) { i.zone = "lan"; }), "01 02");
  EXPECT_EQ(with([](auto& i) { i.state = "active"; }), "01 02");
  EXPECT_EQ(with([](auto& i) { i.state = "expired"; }), "03");
  EXPECT_EQ(with([](auto& i) { i.state = "static"; }), "02");
  EXPECT_EQ(with([](auto& i) { i.state = "offline"; }), "02");
  EXPECT_EQ(with([](auto& i) { i.new_only = true; }), "01");
  const auto none = LeasesPageView([&] {
    auto i = Input();
    i.q = "nothing";
    return i;
  }());
  EXPECT_EQ(none["state"]["headline"], "No device matches");
  EXPECT_TRUE(none["filtered"].get<bool>());
}

TEST(LeasesPage, ADeviceOnlyTheHistoryKnowsIsGone) {
  LeaseHistory h("");
  h.Append({{9000, "new", "52:54:00:00:00:09", "10.9.0.60", "delta", ""},
            {9500, "released", "52:54:00:00:00:09", "10.9.0.60", "delta",
             ""},
            {9600, "new", "52:54:00:00:00:0a", "10.9.0.61", "echo", ""}},
           10000);
  auto in = Input();
  in.history = &h;
  in.system_live =
      "zones:\n  lan:\ninterfaces:\n  lan0:\n    address: 10.9.0.1/24\n"
      "    zone: lan\n";
  const auto v = LeasesPageView(in);
  // The one that let its address go is a row; the one whose last word
  // is that it took one, and is not in the lease view, is not invented.
  EXPECT_EQ(Macs(v), "01 02 03 09");
  const auto& gone = v["rows"][3];
  EXPECT_EQ(gone["state"], "expired");
  EXPECT_EQ(gone["zone"], "lan");
  EXPECT_EQ(gone["hostname"], "delta");
  in.state = "expired";
  EXPECT_EQ(Macs(LeasesPageView(in)), "03 09");
}

TEST(LeasesPage, ADeviceHasItsHistoryNewestFirst) {
  LeaseHistory h("");
  h.Append({{9000, "new", "52:54:00:00:00:01", "10.9.0.50", "alpha", ""},
            {9600, "renewed", "52:54:00:00:00:01", "10.9.0.50", "", ""},
            {9700, "new", "52:54:00:00:00:02", "10.9.0.51", "", ""}},
           10000);
  auto in = Input();
  in.history = &h;
  const auto d = LeaseDeviceView(in, "52:54:00:00:00:01");
  ASSERT_TRUE(d["found"].get<bool>());
  ASSERT_EQ(d["events"].size(), 2u);
  EXPECT_EQ(d["events"][0]["words"], "renewed 10.9.0.50");
  EXPECT_EQ(d["events"][1]["words"], "took 10.9.0.50");
  EXPECT_EQ(d["row"]["renewed"], 9600);
  EXPECT_EQ(d["row"]["first_seen"], 9000) << "the history knew it earlier";
  const auto box = LeaseEventsView(h, 10, 10000);
  EXPECT_EQ(box["events"].size(), 3u);
  EXPECT_EQ(box["kept"], 3);
  // The box's events read like a log: oldest first, the newest last.
  EXPECT_EQ(box["events"][0]["at"], 9000);
  EXPECT_EQ(box["events"][2]["at"], 9700);
  // The newest n of them, still oldest first.
  const auto two = LeaseEventsView(h, 2, 10000);
  ASSERT_EQ(two["events"].size(), 2u);
  EXPECT_EQ(two["events"][0]["at"], 9600);
  EXPECT_EQ(two["events"][1]["at"], 9700);
}

TEST(LeaseCountdown, SecondsMinutesHoursDays) {
  EXPECT_EQ(LeaseCountdown(45), "45s");
  EXPECT_EQ(LeaseCountdown(2000), "33m 20s");
  EXPECT_EQ(LeaseCountdown(5 * 3600 + 7 * 60 + 9), "5h 07m");
  EXPECT_EQ(LeaseCountdown(2 * 86400 + 3 * 3600), "2d 3h");
  EXPECT_EQ(LeaseCountdown(-5), "0s");
}

TEST(LeaseEventWords, EachKindReadsAsWhatHappened) {
  EXPECT_EQ(LeaseEventWords({1, "new", "m", "10.0.0.2", "", "10.0.0.1"}),
            "took 10.0.0.2 (had 10.0.0.1)");
  EXPECT_EQ(LeaseEventWords({1, "released", "m", "10.0.0.2", "", ""}),
            "let 10.0.0.2 go");
  EXPECT_EQ(LeaseEventWords({1, "expired", "m", "10.0.0.2", "", ""}),
            "10.0.0.2 ran out");
  EXPECT_EQ(LeaseEventWords({1, "conflict", "m", "10.0.0.2", "", "x"}),
            "10.0.0.2 was held by x");
}

}  // namespace
}  // namespace einheit::adapters::fw
