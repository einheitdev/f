/// @file test_confd_health_probes.cc
/// @brief f's four declarative health checks, decision table by
/// decision table.
///
/// Every case here asserts the VERDICT and its reason, not merely that
/// something came back. The distinction the whole feature rests on is
/// between "the box said no", "the box could not be asked" and "the box
/// has nothing to say yet" — three answers that a test checking only
/// `!= healthy` cannot tell apart, and that an operator watching a
/// rollback very much can.

#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "einheit/cli/confd/health.h"
#include "f/counters.h"
#include "f/health_probes.h"

namespace f {
namespace {

namespace confd = einheit::cli::confd;
using confd::HealthContext;
using confd::HealthResult;
using confd::HealthVerdict;
using namespace std::chrono_literals;

auto Ctx() -> HealthContext {
  HealthContext c;
  c.timeout = 2s;
  return c;
}

auto NoDeps() -> HealthProbeDeps {
  return HealthProbeDeps{};
}

// ---------------------------------------------------------------------
// service <unit> active
// ---------------------------------------------------------------------

auto ServiceDeps(UnitObservation obs) -> HealthProbeDeps {
  HealthProbeDeps d;
  d.unit = [obs](const std::string&) { return obs; };
  return d;
}

auto Unit(const std::string& active, int restarts = 0,
          const std::string& result = "success",
          const std::string& load = "loaded") -> UnitObservation {
  UnitObservation o;
  o.asked = true;
  o.active_state = active;
  o.restarts = restarts;
  o.result = result;
  o.load_state = load;
  return o;
}

TEST(ServiceProbe, ActiveIsHealthy) {
  auto p = MakeServiceProbe(ServiceDeps(Unit("active")), "dnsmasq");
  ASSERT_NE(p, nullptr);
  auto r = p->Evaluate(Ctx());
  EXPECT_EQ(r.verdict, HealthVerdict::kHealthy);
  EXPECT_NE(r.detail.find("dnsmasq"), std::string::npos) << r.detail;
}

TEST(ServiceProbe, AFirstStartIsNoEvidenceNotAFailure) {
  // `activating` with nothing having failed yet is a unit on its way
  // up. The window is still open and the probe is repeatable, so it
  // gets to arrive.
  auto p = MakeServiceProbe(ServiceDeps(Unit("activating", 0, "success")),
                            "dnsmasq");
  EXPECT_EQ(p->Evaluate(Ctx()).verdict, HealthVerdict::kNoEvidence);
}

TEST(ServiceProbe, AFlappingUnitIsUnhealthyEvenThoughSystemdSaysActivating) {
  // systemd reports `activating` for every gap in a restart burst, and
  // reading that as progress is how a unit that has never served a
  // packet passes for healthy. ClassifyState is what keeps them apart,
  // and this probe asks it rather than reading ActiveState itself.
  auto p = MakeServiceProbe(
      ServiceDeps(Unit("activating", 4, "exit-code")), "dnsmasq");
  auto r = p->Evaluate(Ctx());
  EXPECT_EQ(r.verdict, HealthVerdict::kUnhealthy);
  EXPECT_NE(r.detail.find("RESTARTING"), std::string::npos) << r.detail;
}

TEST(ServiceProbe, AMissingUnitIsUnhealthyAndSaysSoRatherThanFailed) {
  auto p = MakeServiceProbe(
      ServiceDeps(Unit("failed", 0, "exit-code", "not-found")),
      "nosuch.service");
  auto r = p->Evaluate(Ctx());
  EXPECT_EQ(r.verdict, HealthVerdict::kUnhealthy);
  EXPECT_NE(r.detail.find("NOT INSTALLED"), std::string::npos)
      << r.detail;
}

TEST(ServiceProbe, StoppedAndFailedAreBothUnhealthyAndReadDifferently) {
  auto stopped =
      MakeServiceProbe(ServiceDeps(Unit("inactive")), "dnsmasq")
          ->Evaluate(Ctx());
  auto failed =
      MakeServiceProbe(ServiceDeps(Unit("failed", 0, "exit-code")),
                       "dnsmasq")
          ->Evaluate(Ctx());
  EXPECT_EQ(stopped.verdict, HealthVerdict::kUnhealthy);
  EXPECT_EQ(failed.verdict, HealthVerdict::kUnhealthy);
  EXPECT_NE(stopped.detail, failed.detail);
}

TEST(ServiceProbe, ASystemdThatCannotBeAskedIsCouldNotRun) {
  UnitObservation silent;  // asked = false
  auto r = MakeServiceProbe(ServiceDeps(silent), "dnsmasq")
               ->Evaluate(Ctx());
  // Never kUnhealthy: "systemd did not answer" is a fact about this
  // box's init, not about the unit.
  EXPECT_EQ(r.verdict, HealthVerdict::kCouldNotRun);
}

TEST(ServiceProbe, AUnitNameThatIsNotAUnitNameIsRefusedAtBuildTime) {
  EXPECT_EQ(MakeServiceProbe(ServiceDeps(Unit("active")),
                             "dnsmasq; rm -rf /"),
            nullptr);
  EXPECT_EQ(MakeServiceProbe(ServiceDeps(Unit("active")), ""), nullptr);
}

// ---------------------------------------------------------------------
// link <interface> up
// ---------------------------------------------------------------------

auto LinkDeps(LinkObservation obs) -> HealthProbeDeps {
  HealthProbeDeps d;
  d.link = [obs](const std::string&) { return obs; };
  return d;
}

auto Link(const std::string& operstate,
          std::optional<bool> carrier = std::nullopt)
    -> LinkObservation {
  LinkObservation o;
  o.present = true;
  o.operstate = operstate;
  o.carrier = carrier;
  return o;
}

TEST(LinkProbe, UpIsHealthy) {
  EXPECT_EQ(MakeLinkProbe(LinkDeps(Link("up")), "wan0")
                ->Evaluate(Ctx())
                .verdict,
            HealthVerdict::kHealthy);
}

TEST(LinkProbe, DownIsUnhealthy) {
  auto r = MakeLinkProbe(LinkDeps(Link("down")), "wan0")->Evaluate(Ctx());
  EXPECT_EQ(r.verdict, HealthVerdict::kUnhealthy);
  EXPECT_NE(r.detail.find("down"), std::string::npos) << r.detail;
}

TEST(LinkProbe, AnInterfaceThatIsNotThereYetIsNoEvidence) {
  LinkObservation absent;  // present = false
  auto r = MakeLinkProbe(LinkDeps(absent), "wan0")->Evaluate(Ctx());
  // A pending `.link` rename looks exactly like this and resolves on
  // its own inside the window. Calling it a failure is right about the
  // instant and wrong about the box.
  EXPECT_EQ(r.verdict, HealthVerdict::kNoEvidence);
  EXPECT_NE(r.detail.find("rename"), std::string::npos) << r.detail;
}

TEST(LinkProbe, UnknownOperstateFallsBackToCarrierAndSaysWhichItUsed) {
  auto up = MakeLinkProbe(LinkDeps(Link("unknown", true)), "veth0")
                ->Evaluate(Ctx());
  auto down = MakeLinkProbe(LinkDeps(Link("unknown", false)), "veth0")
                  ->Evaluate(Ctx());
  EXPECT_EQ(up.verdict, HealthVerdict::kHealthy);
  EXPECT_NE(up.detail.find("carrier"), std::string::npos) << up.detail;
  EXPECT_EQ(down.verdict, HealthVerdict::kUnhealthy);
}

TEST(LinkProbe, NoOperstateAndNoCarrierIsCouldNotRunNotUnhealthy) {
  auto r = MakeLinkProbe(LinkDeps(Link("unknown")), "tun0")
               ->Evaluate(Ctx());
  // A device that implements neither signal cannot answer the
  // question. Answering it anyway — either way — would be a made-up
  // verdict on a whole class of interfaces.
  EXPECT_EQ(r.verdict, HealthVerdict::kCouldNotRun);
}

TEST(LinkProbe, DormantIsNoEvidence) {
  EXPECT_EQ(MakeLinkProbe(LinkDeps(Link("dormant")), "wan0")
                ->Evaluate(Ctx())
                .verdict,
            HealthVerdict::kNoEvidence);
}

TEST(LinkProbe, APathTraversalIsRefusedAtBuildTime) {
  EXPECT_EQ(MakeLinkProbe(LinkDeps(Link("up")), "../../etc"), nullptr);
}

// ---------------------------------------------------------------------
// ping <address> — the active probe, and the trap it is built around
// ---------------------------------------------------------------------

auto PingDeps(HealthVerdict what, std::string detail = "x",
              std::vector<std::string>* seen = nullptr)
    -> HealthProbeDeps {
  HealthProbeDeps d;
  d.run = [what, detail, seen](const std::vector<std::string>& argv,
                               const HealthContext&) {
    if (seen != nullptr) *seen = argv;
    HealthResult r;
    r.verdict = what;
    r.detail = detail;
    return r;
  };
  return d;
}

TEST(PingProbe, AnAnswerIsHealthy) {
  EXPECT_EQ(MakePingProbe(PingDeps(HealthVerdict::kHealthy), "10.0.0.1")
                ->Evaluate(Ctx())
                .verdict,
            HealthVerdict::kHealthy);
}

TEST(PingProbe, NoAnswerIsNoEvidenceAndNeverUnhealthy) {
  auto r =
      MakePingProbe(PingDeps(HealthVerdict::kUnhealthy, "ping exited 1"),
                    "10.0.0.1")
          ->Evaluate(Ctx());
  // THE trap, made a test. The commit under test is a firewall policy,
  // and a policy that has just started correctly dropping ICMP
  // produces exactly this. A probe that called it a failure would roll
  // back good configurations — worse than no health check, because it
  // teaches the operator to stop arming them.
  EXPECT_EQ(r.verdict, HealthVerdict::kNoEvidence);
  EXPECT_NE(r.detail.find("filtering ICMP"), std::string::npos)
      << r.detail;
}

TEST(PingProbe, ATimeoutIsAlsoNoEvidence) {
  EXPECT_EQ(
      MakePingProbe(PingDeps(HealthVerdict::kTimedOut), "10.0.0.1")
          ->Evaluate(Ctx())
          .verdict,
      HealthVerdict::kNoEvidence);
}

TEST(PingProbe, APingBinaryThatIsMissingIsCouldNotRun) {
  auto r =
      MakePingProbe(PingDeps(HealthVerdict::kCouldNotRun, "no such file"),
                    "10.0.0.1")
          ->Evaluate(Ctx());
  EXPECT_EQ(r.verdict, HealthVerdict::kCouldNotRun);
}

TEST(PingProbe, ItSendsExactlyOnePacketWithABoundedWait) {
  std::vector<std::string> argv;
  MakePingProbe(PingDeps(HealthVerdict::kHealthy, "x", &argv),
                "10.0.0.1")
      ->Evaluate(Ctx());
  ASSERT_FALSE(argv.empty());
  EXPECT_EQ(argv[0], "/bin/ping");
  ASSERT_NE(std::find(argv.begin(), argv.end(), "-c"), argv.end());
  EXPECT_EQ(argv.back(), "10.0.0.1");
}

TEST(PingProbe, AHostnameIsRefusedBecauseTheCommitMayHaveBrokenDns) {
  EXPECT_EQ(MakePingProbe(PingDeps(HealthVerdict::kHealthy),
                          "gateway.example.com"),
            nullptr);
  EXPECT_EQ(MakePingProbe(PingDeps(HealthVerdict::kHealthy), "10.0.0"),
            nullptr);
  // v6 literals are addresses too.
  EXPECT_NE(MakePingProbe(PingDeps(HealthVerdict::kHealthy), "2001:db8::1"),
            nullptr);
}

// ---------------------------------------------------------------------
// counter <name> increasing — the passive-evidence probe
// ---------------------------------------------------------------------

/// A counter reader that serves a scripted sequence of readings.
struct CounterScript {
  std::vector<std::optional<std::vector<ZoneCounters>>> readings;
  std::size_t at = 0;
};

auto CounterDeps(CounterScript* script) -> HealthProbeDeps {
  HealthProbeDeps d;
  d.counters =
      [script]() -> std::optional<std::vector<ZoneCounters>> {
    if (script->at >= script->readings.size()) {
      return script->readings.empty()
                 ? std::nullopt
                 : script->readings.back();
    }
    return script->readings[script->at++];
  };
  return d;
}

auto Zone(const std::string& name, CounterAvailability avail,
          std::vector<CounterReading> counters)
    -> std::vector<ZoneCounters> {
  ZoneCounters z;
  z.zone = name;
  z.availability = avail;
  z.counters = std::move(counters);
  return {z};
}

auto Reading(const std::string& name, std::uint64_t packets,
             bool read = true) -> CounterReading {
  CounterReading c;
  c.name = name;
  c.slot = 0;
  c.read = read;
  c.packets = packets;
  return c;
}

TEST(CounterProbe, TheFirstReadingIsABaselineAndNeverAVerdict) {
  CounterScript s{{Zone("wan", CounterAvailability::kRead,
                        {Reading("wan_total", 12)})}};
  auto p = MakeCounterProbe(CounterDeps(&s), "wan_total");
  auto r = p->Evaluate(Ctx());
  // A single reading cannot say anything about movement. Confirming
  // here would make the whole check vacuous.
  EXPECT_EQ(r.verdict, HealthVerdict::kNoEvidence);
  EXPECT_NE(r.detail.find("12"), std::string::npos) << r.detail;
}

TEST(CounterProbe, ACounterThatMovesIsHealthyAndNamesTheDelta) {
  CounterScript s{{
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 12)}),
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 19)}),
  }};
  auto p = MakeCounterProbe(CounterDeps(&s), "wan_total");
  EXPECT_EQ(p->Evaluate(Ctx()).verdict, HealthVerdict::kNoEvidence);
  auto r = p->Evaluate(Ctx());
  EXPECT_EQ(r.verdict, HealthVerdict::kHealthy);
  EXPECT_NE(r.detail.find("+7"), std::string::npos) << r.detail;
}

TEST(CounterProbe, AQuietLinkIsNoEvidenceAndSaysWhyInSoManyWords) {
  CounterScript s{{
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 12)}),
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 12)}),
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 12)}),
  }};
  auto p = MakeCounterProbe(CounterDeps(&s), "wan_total");
  p->Evaluate(Ctx());
  auto r = p->Evaluate(Ctx());
  // The whole design question, pinned. A link nobody happened to use
  // is not a broken link, so this is NOT unhealthy — and it is not
  // healthy either, because nothing was observed. The third state is
  // the answer, and the sentence has to say so or the operator reads a
  // rollback with no reason attached.
  EXPECT_EQ(r.verdict, HealthVerdict::kNoEvidence);
  EXPECT_NE(r.detail.find("quiet link"), std::string::npos) << r.detail;
  // And it keeps looking: a third identical reading is still no
  // evidence rather than a verdict that has hardened.
  EXPECT_EQ(p->Evaluate(Ctx()).verdict, HealthVerdict::kNoEvidence);
}

TEST(CounterProbe, ALinkThatWakesUpLateStillConfirms) {
  // Idle for three readings, then one packet. Anything that sampled
  // once at t=0 rolls this box back; the probe is repeatable and this
  // is what that buys.
  CounterScript s{{
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 5)}),
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 5)}),
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 5)}),
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 6)}),
  }};
  auto p = MakeCounterProbe(CounterDeps(&s), "wan_total");
  EXPECT_EQ(p->Evaluate(Ctx()).verdict, HealthVerdict::kNoEvidence);
  EXPECT_EQ(p->Evaluate(Ctx()).verdict, HealthVerdict::kNoEvidence);
  EXPECT_EQ(p->Evaluate(Ctx()).verdict, HealthVerdict::kNoEvidence);
  EXPECT_EQ(p->Evaluate(Ctx()).verdict, HealthVerdict::kHealthy);
}

TEST(CounterProbe, ACounterGoingBackwardsRebaselinesRatherThanFailing) {
  // The counter map is policy-lifetime: a `reload firewall` inside the
  // window restarts it at zero. Reading that as a fault would make
  // every reload during a confirm window look like a broken box.
  CounterScript s{{
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 90)}),
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 2)}),
      Zone("wan", CounterAvailability::kRead, {Reading("wan_total", 3)}),
  }};
  auto p = MakeCounterProbe(CounterDeps(&s), "wan_total");
  p->Evaluate(Ctx());
  auto back = p->Evaluate(Ctx());
  EXPECT_EQ(back.verdict, HealthVerdict::kNoEvidence);
  EXPECT_NE(back.detail.find("reloaded"), std::string::npos)
      << back.detail;
  EXPECT_EQ(p->Evaluate(Ctx()).verdict, HealthVerdict::kHealthy);
}

TEST(CounterProbe, ANameThePolicyDoesNotDeclareIsUnhealthy) {
  CounterScript s{{Zone("wan", CounterAvailability::kRead,
                        {Reading("wan_total", 1)})}};
  auto r = MakeCounterProbe(CounterDeps(&s), "typo_total")
               ->Evaluate(Ctx());
  // Every table was read and none names it: the check can never pass,
  // and a silent countdown would be the worst way to learn that.
  EXPECT_EQ(r.verdict, HealthVerdict::kUnhealthy);
  EXPECT_NE(r.detail.find("never pass"), std::string::npos) << r.detail;
}

TEST(CounterProbe, ANameMissingFromAnUnreadableTableIsCouldNotRun) {
  CounterScript s{{Zone("wan", CounterAvailability::kTableUnreadable,
                        {})}};
  auto r = MakeCounterProbe(CounterDeps(&s), "wan_total")
               ->Evaluate(Ctx());
  // "I did not find it" is not "it is not there". This is the same
  // three-valued lookup `show counters` makes, and collapsing it here
  // would turn an unreadable zone into a policy that declares nothing.
  EXPECT_EQ(r.verdict, HealthVerdict::kCouldNotRun);
  EXPECT_NE(r.detail.find("could not be read"), std::string::npos)
      << r.detail;

  // The verdict alone is not enough, and the sweep proved it: two
  // different findings — "the name was not found, and a table was
  // unreadable" and "the name was found, and its slot was
  // unreadable" — both land on kCouldNotRun. An operator has to be
  // able to tell them apart, so the sentences must differ.
  CounterScript slot{{Zone("wan", CounterAvailability::kRead,
                           {Reading("wan_total", 0, /*read=*/false)})}};
  auto other = MakeCounterProbe(CounterDeps(&slot), "wan_total")
                   ->Evaluate(Ctx());
  ASSERT_EQ(other.verdict, HealthVerdict::kCouldNotRun);
  EXPECT_NE(r.detail, other.detail);
}

TEST(CounterProbe, AnUnreadableSlotIsNeverCountedAsZero) {
  CounterScript s{{Zone("wan", CounterAvailability::kRead,
                        {Reading("wan_total", 0, /*read=*/false)})}};
  auto r = MakeCounterProbe(CounterDeps(&s), "wan_total")
               ->Evaluate(Ctx());
  // A slot that could not be read is not a counter sitting still. If
  // it were treated as zero, an unreadable map would present as a
  // counter that never moves — and roll the box back for it.
  EXPECT_EQ(r.verdict, HealthVerdict::kCouldNotRun);
}

TEST(CounterProbe, AnFdThatCannotBeAskedIsCouldNotRun) {
  CounterScript s{{std::nullopt}};
  EXPECT_EQ(MakeCounterProbe(CounterDeps(&s), "wan_total")
                ->Evaluate(Ctx())
                .verdict,
            HealthVerdict::kCouldNotRun);
}

TEST(CounterProbe, WithNoReaderAtAllItIsCouldNotRun) {
  EXPECT_EQ(MakeCounterProbe(NoDeps(), "wan_total")
                ->Evaluate(Ctx())
                .verdict,
            HealthVerdict::kCouldNotRun);
}

TEST(CounterProbe, TheSameNameInTwoZonesIsSummed) {
  ZoneCounters a;
  a.zone = "wan";
  a.availability = CounterAvailability::kRead;
  a.counters = {Reading("edge_total", 4)};
  ZoneCounters b;
  b.zone = "lan";
  b.availability = CounterAvailability::kRead;
  b.counters = {Reading("edge_total", 6)};
  CounterScript s{{
      std::vector<ZoneCounters>{a, b},
      std::vector<ZoneCounters>{a, b},
  }};
  auto p = MakeCounterProbe(CounterDeps(&s), "edge_total");
  auto first = p->Evaluate(Ctx());
  EXPECT_NE(first.detail.find("10"), std::string::npos) << first.detail;
  EXPECT_EQ(p->Evaluate(Ctx()).verdict, HealthVerdict::kNoEvidence);
}

// ---------------------------------------------------------------------
// The registry: the grammar an operator types against.
// ---------------------------------------------------------------------

auto Registry() -> std::shared_ptr<confd::HealthRegistry> {
  auto reg = std::make_shared<confd::HealthRegistry>();
  HealthProbeDeps deps;
  deps.unit = [](const std::string&) { return Unit("active"); };
  deps.link = [](const std::string&) { return Link("up"); };
  deps.counters = []() -> std::optional<std::vector<ZoneCounters>> {
    return Zone("wan", CounterAvailability::kRead,
                {Reading("wan_total", 1)});
  };
  deps.run = [](const std::vector<std::string>&,
                const HealthContext&) {
    HealthResult r;
    r.verdict = HealthVerdict::kHealthy;
    return r;
  };
  RegisterHealthProbes(reg.get(), deps);
  return reg;
}

TEST(HealthRegistry, AllFourGrammarsAreOffered) {
  auto reg = Registry();
  EXPECT_FALSE(reg->Empty());
  auto g = reg->Grammars();
  const std::vector<std::string> want = {
      "counter <name> increasing", "link <interface> up",
      "ping <address>", "service <unit> active",
      "script <path> [args...]"};
  for (const auto& w : want) {
    EXPECT_NE(std::find(g.begin(), g.end(), w), g.end())
        << "missing grammar: " << w;
  }
}

TEST(HealthRegistry, EachOfTheFourParses) {
  auto reg = Registry();
  EXPECT_TRUE(reg->Parse({"service", "dnsmasq", "active"}).has_value());
  EXPECT_TRUE(reg->Parse({"link", "wan0", "up"}).has_value());
  EXPECT_TRUE(reg->Parse({"ping", "10.0.0.1"}).has_value());
  EXPECT_TRUE(
      reg->Parse({"counter", "wan_total", "increasing"}).has_value());
}

TEST(HealthRegistry, TheTrailingLiteralIsPartOfTheGrammar) {
  auto reg = Registry();
  // `counter wan_total` alone is not a check; `increasing` is what says
  // which question is being asked, and there will be others.
  auto r = reg->Parse({"counter", "wan_total"});
  ASSERT_FALSE(r.has_value());
  EXPECT_NE(r.error().find("increasing"), std::string::npos)
      << r.error();
}

TEST(HealthRegistry, AnArgumentTheProbeRefusesIsRefusedAtParseTime) {
  auto reg = Registry();
  // Parse builds the probe, so the product's own refusal — a hostname
  // where an address literal is required — happens before anything is
  // applied rather than five minutes later as a rollback.
  auto r = reg->Parse({"ping", "gateway.example.com"});
  EXPECT_FALSE(r.has_value());
  EXPECT_FALSE(reg->Parse({"service", "bad;name", "active"}).has_value());
  EXPECT_FALSE(reg->Parse({"link", "../etc", "up"}).has_value());
}

TEST(HealthRegistry, TheFourProbesAreRepeatableAndAScriptIsNot) {
  auto reg = Registry();
  EXPECT_TRUE(reg->Parse({"counter", "wan_total", "increasing"})
                  ->repeatable);
  EXPECT_TRUE(reg->Parse({"service", "dnsmasq", "active"})->repeatable);
  EXPECT_TRUE(reg->Parse({"link", "wan0", "up"})->repeatable);
  EXPECT_TRUE(reg->Parse({"ping", "10.0.0.1"})->repeatable);
  EXPECT_FALSE(reg->Parse({"script", "/usr/local/bin/ok"})->repeatable);
}

TEST(HealthRegistry, TheCanonicalTextIsWhatTheOperatorTyped) {
  auto reg = Registry();
  EXPECT_EQ(reg->Parse({"counter", "wan_total", "increasing"})->text,
            "counter wan_total increasing");
}

}  // namespace
}  // namespace f
