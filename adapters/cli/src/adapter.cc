/// @file adapter.cc
/// @brief f firewall CLI adapter — commands and rendering.

#include "adapters/fw/feature_gate.h"
#include "adapters/fw/help_topics.h"
#include "adapters/fw/log_command.h"
#include "adapters/fw/log_view.h"
#include "adapters/fw/pipeline.h"
#include "adapters/fw/policy_verdict.h"
#include "adapters/fw/adapter.h"

#include "f/version.h"

#include <algorithm>
#include <array>
#include <ctime>
#include <cstddef>
#include <cstdint>
#include <format>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "einheit/cli/command_tree.h"
#include "einheit/cli/history_explorer.h"
#include "einheit/cli/protocol/envelope.h"
#include "einheit/cli/render/line_marks.h"
#include "einheit/cli/render/sparkline.h"
#include "einheit/cli/render/table.h"
#include "einheit/cli/schema.h"

#include "f/counters.h"
#include "f/rules.h"
#include "f/sysconfig/editors.h"

namespace einheit::adapters::fw {

namespace {

using json = nlohmann::json;
using cli::CommandSpec;
using cli::ProductMetadata;
using cli::RoleGate;
using cli::protocol::Event;
using cli::protocol::Response;
using cli::protocol::ResponseStatus;
using cli::render::Align;
using cli::render::Cell;
using cli::render::Priority;
using cli::render::Renderer;
using cli::render::RenderError;
using cli::render::RenderFormatted;
using cli::render::Semantic;
using cli::render::Table;
using cli::schema::Schema;

constexpr const char* kSchemaYaml = R"YAML(
version: 1
product: f
config:
  firewall:
    type: object
    fields:
      source:
        type: string
        help: "Path to the FWL source file"
        default: "/etc/f/rules.fw"
        example: "/etc/f/rules.fw"
      compiled_dir:
        type: string
        help: "Directory for compiled bundles"
        default: "/var/lib/f/compiled"
      default_action:
        type: enum
        values: [allow, drop]
        default: "allow"
        help: "Default action when no rule matches"
      conntrack:
        type: boolean
        default: "false"
        help: "Enable connection tracking"
  daemon:
    type: object
    fields:
      socket:
        type: string
        help: "ZMQ IPC control socket path"
        default: "ipc:///run/f/control.sock"
      pin_path:
        type: string
        help: "BPF map pin directory"
        default: "/sys/fs/bpf/f"
      log_level:
        type: enum
        values: [trace, debug, info, warn, error]
        default: "info"
  system:
    type: object
    fields:
      config:
        type: string
        help: "System configuration: interfaces, zones, services"
        default: "/etc/f/system.yaml"
        example: "/etc/f/system.yaml"
      generated_dir:
        type: string
        help: "Where derived daemon configs are installed"
        default: "/etc/f/generated"
      networkd_dir:
        type: string
        help: "Where derived systemd-networkd units are installed"
        default: "/etc/systemd/network"
  editor:
    type: string
    help: "Preferred editor for configure firewall"
    default: "vim"

types: {}
)YAML";

auto LoadBakedSchema() -> std::shared_ptr<Schema> {
  // Parsed from memory. It used to go through one fixed file in the
  // temporary directory, which two einheit-f starting at once wrote
  // and read at the same time: the loser got an empty schema.
  auto s = cli::schema::LoadSchemaFromString(kSchemaYaml);
  if (!s) return std::make_shared<Schema>();
  return *s;
}

auto Show(std::string path, std::string wire,
          std::string help,
          RoleGate role = RoleGate::AnyAuthenticated)
    -> CommandSpec {
  CommandSpec c;
  c.path = "show " + std::move(path);
  c.wire_command = std::move(wire);
  c.help = std::move(help);
  c.role = role;
  return c;
}

auto ParseData(const Response& resp) -> json {
  if (resp.data.empty()) return json();
  try {
    return json::parse(resp.data.begin(), resp.data.end());
  } catch (...) {
    return json();
  }
}

auto FormatBytes(uint64_t bytes) -> std::string {
  if (bytes >= 1'000'000'000) {
    return std::format("{:.1f}G",
        static_cast<double>(bytes) / 1'000'000'000.0);
  }
  if (bytes >= 1'000'000) {
    return std::format("{:.1f}M",
        static_cast<double>(bytes) / 1'000'000.0);
  }
  if (bytes >= 1'000) {
    return std::format("{:.1f}K",
        static_cast<double>(bytes) / 1'000.0);
  }
  return std::to_string(bytes);
}

auto SemanticForState(const std::string& state)
    -> Semantic {
  if (state == "up") return Semantic::Good;
  if (state == "down") return Semantic::Bad;
  return Semantic::Dim;
}

auto SemanticForAction(const std::string& action)
    -> Semantic {
  if (action == "allow") return Semantic::Good;
  if (action == "drop" || action == "reject") return Semantic::Bad;
  return Semantic::Warn;
}

// -- Renderers -------------------------------------------------------

/// Seconds in the largest unit that says them exactly. Defined beside
/// the conntrack renderers.
auto IdleSpan(std::int64_t seconds) -> std::string;

auto RenderShowStatus(const Response& resp,
                      Renderer& renderer) -> void {
  auto j = ParseData(resp);
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);

  auto row = [&](const std::string& field,
                 const std::string& val,
                 Semantic sem = Semantic::Default) {
    AddRow(t, {Cell{field, Semantic::Info},
               Cell{val, sem}});
  };

  auto jstr = [](const json& v) -> std::string {
    if (v.is_string()) return v.get<std::string>();
    if (v.is_number()) return std::to_string(v.get<int64_t>());
    if (v.is_boolean()) return v.get<bool>() ? "true" : "false";
    return v.dump();
  };

  if (j.contains("pid")) {
    row("pid", jstr(j["pid"]));
  }
  if (j.contains("uptime_s")) {
    auto s = j["uptime_s"].get<uint64_t>();
    auto h = s / 3600;
    auto m = (s % 3600) / 60;
    row("uptime", std::format("{}h {}m {}s",
                              h, m, s % 60));
  }
  if (j.contains("log_level")) {
    const auto lvl = j["log_level"].get<std::string>();
    // A level above the default is a box mid-investigation, and
    // leaving it there costs disk. Worth noticing, not worth
    // alarming about.
    const bool raised = lvl == "debug" || lvl == "trace";
    const auto where =
        j.value("log_level_persisted_to", std::string{});
    row("log level",
        where.empty()
            ? lvl + " (not persisted — no config file)"
            : lvl,
        raised ? Semantic::Warn : Semantic::Default);
  }
  // First, and loud: the only lines in `show status` with a clock on
  // them. The one pending change of the box, whoever applied it and
  // from which client, with what ends it.
  for (const auto& p : j.value("pending_changes", json::array())) {
    row("NOT CONFIRMED",
        std::format("{}. `confirm` keeps it, `rollback now` reverts it",
                    p.value("text", std::string("a change"))),
        Semantic::Warn);
  }
  // A service that is down, named as that service. The firewall is
  // not it: fd depends on none of them.
  for (const auto& line : j.value("service_faults", json::array())) {
    if (!line.is_string()) continue;
    row("SERVICE DOWN",
        line.get<std::string>() +
            " (the datapath does not depend on it; `show services`)",
        Semantic::Bad);
  }
  if (j.contains("session") && j["session"].is_object()) {
    const auto& sess = j["session"];
    const auto n = sess.value("system_edits", 0);
    row("this session",
        std::format("policy candidate {}, {} staged system edit(s)",
                    sess.value("policy_dirty", false) ? "changed"
                                                      : "unchanged",
                    n));
  }
  if (j.contains("autoreload")) {
    const bool on = j["autoreload"].get<bool>();
    const auto src = j.value("autoreload_source", std::string{});
    // On is the surprising state, not off: it means an edit to the
    // source file goes live without anyone running `commit`.
    row("autoreload",
        on ? std::format("on, every {}s — {} goes live on change",
                         j.value("autoreload_interval_s", 0),
                         src.empty() ? "the source file" : src)
           : "off — edits need `commit`",
        on ? Semantic::Warn : Semantic::Default);
  }
  if (j.contains("daemon")) {
    if (j["daemon"].is_string()) {
      auto v = j["daemon"].get<std::string>();
      auto sem = v == "not connected" ? Semantic::Bad
                 : v == "not responding" ? Semantic::Warn
                 : Semantic::Good;
      row("daemon", v, sem);
    } else {
      row("daemon", "connected", Semantic::Good);
    }
  }
  // Three rows are gone from here and all three said the same thing on
  // every box: `maps [FAIL] unavailable` (nothing ever set
  // `maps_available` in this transport, so it read the default `false`
  // and painted a permanent red), `active_table A` and `rule_count 0`
  // (from `rules`, which fd derived from the v0.1 rule maps a bundle
  // does not have). A red row that is always red teaches the operator
  // to skip the column that exists to catch his eye. `show zones` is
  // where the loaded policy is, and `show policy` is where its rules
  // are.
  if (j.contains("pin_path")) {
    row("pin_path", j["pin_path"].get<std::string>());
  }
  if (j.contains("interfaces")) {
    auto& ifaces = j["interfaces"];
    if (ifaces.contains("count")) {
      row("interfaces", jstr(ifaces["count"]));
    }
  }
  if (j.contains("conntrack")) {
    auto& ct = j["conntrack"];
    if (ct.value("enabled", false) && ct.contains("entries")) {
      // An fd that names its kinds says the open TCP session's
      // timeout; an older one has the one timeout there was.
      row("conntrack",
          ct.contains("timeouts")
              ? std::format("{} flows (an idle TCP session is kept {}; "
                            "`show conntrack settings`)",
                            jstr(ct["entries"]),
                            IdleSpan(ct.value("timeout_s", 0)))
              : std::format("{} flows (timeout {}s)", jstr(ct["entries"]),
                            jstr(ct["timeout_s"])));
    }
  }
  // Filtering by name, in a word and the heartbeat: a stale f-l7 is
  // why connections to a held port hang (`show l7` has the rest).
  if (j.contains("l7") && j["l7"].is_object() &&
      j["l7"].value("state", std::string()) != "off") {
    const auto& l7 = j["l7"];
    const auto state = l7.value("state", std::string());
    const auto age = l7.value("heartbeat_age_ms", json());
    row("filtering by name",
        state == "idle" ? std::string("on; the policy holds nothing")
        : state == "up"
            ? std::format("up, f-l7's heartbeat {} ms ago (`show l7`)",
                          age.is_number() ? age.get<int64_t>() : 0)
            : std::string("NOT DECIDING: f-l7 is not writing its "
                          "heartbeat, the fail mode decides (`show l7`)"));
  }
  // NAT was the one table with no collector behind it AND no line
  // here, which is why "new connections hang, old ones are fine" was
  // undiagnosable from the CLI. Occupancy is coloured, because the
  // number only means something against the cap, and any refusal is
  // Bad — a refusal is a dropped packet.
  if (j.contains("nat") && j["nat"].value("enabled", false)) {
    auto& n = j["nat"];
    auto pct = n.value("occupancy_pct", 0U);
    auto sem = pct >= 90   ? Semantic::Bad
               : pct >= 80 ? Semantic::Warn
                           : Semantic::Good;
    row("nat_mappings",
        std::format("{} / {} ({}%, peak {})", jstr(n["entries"]),
                    jstr(n["max_entries"]), pct,
                    jstr(n["high_water"])),
        sem);
    row("nat_reclaimed", jstr(n["total_reclaimed"]));
    auto refused = n.value("refused", uint64_t{0});
    if (refused > 0) {
      row("nat_refused",
          std::format("{} (packets DROPPED; {} were the table full)",
                      refused, jstr(n["table_full"])),
          Semantic::Bad);
    }
    auto realloc = n.value("port_reallocated", uint64_t{0});
    if (realloc > 0) {
      row("nat_port_moved", std::to_string(realloc), Semantic::Info);
    }
    // What each masquerading zone translates to, named by zone.
    //
    // One line per zone even when there is one zone, because the shape
    // is the point: two inside zones leaving through DIFFERENT uplinks
    // have two masquerade addresses, and until this map became per
    // zone they silently shared one — the last zone loaded decided for
    // all of them, and nothing on this screen could have said so.
    auto sources = n.value("masq_sources", json::array());
    for (const auto& s : sources) {
      row(std::format("nat_masquerade[{}]",
                      s.value("zone", std::string{})),
          s.value("address", std::string{}), Semantic::Info);
    }
    if (n.value("masq_source_is_bundle_wide", false)) {
      row("nat_masquerade",
          "ONE address for the whole bundle (compiled by an older "
          "fwl) — recompile if zones use different uplinks",
          Semantic::Warn);
    }
    // Shown whenever anything has been de-NAT'd at all, INCLUDING at
    // zero. Every other row here is hidden when idle because idle is
    // the good state; this one is the opposite. A masquerading box
    // carrying return traffic and translating no ICMP errors is the
    // path-MTU black hole, and its whole difficulty is that it looks
    // like nothing: large transfers hang, every counter climbs, and
    // no line anywhere says why.
    auto denat = n.value("denat", uint64_t{0});
    if (denat > 0) {
      auto icmp_err = n.value("icmp_error", uint64_t{0});
      row("nat_icmp_errors",
          std::format("{} of {} return translations", icmp_err, denat),
          icmp_err > 0 ? Semantic::Good : Semantic::Info);
    }
  }
  // A forward either went out addressed to a next hop this box
  // resolved, or it went out carrying the MAC it arrived with. Nothing
  // on the wire tells the two apart — a frame addressed to the wrong
  // MAC is on the cable, in the capture, and dropped by the far side's
  // NIC before any socket sees it — so this row is the operator's only
  // view of it. Shown from the first forward onward, including when
  // `routed` is zero, because zero-routed is the failure.
  // Forwarding, and it is rendered UNCONDITIONALLY — outside the
  // `enabled` gate below, before the counters, and whichever way it
  // reads.
  //
  // This box fails closed: it forwards only while a compiled bundle
  // is in the packet path. That means "not forwarding" is now a state
  // an operator will meet, and the entire operator decision behind it
  // was that such a box must be a VISIBLE fault rather than a silent
  // one. A row that appears only when a policy happens to redirect,
  // or only when something has already gone wrong, would put the
  // explanation exactly where it cannot be found: on the box that is
  // passing no traffic and saying nothing.
  if (j.contains("route")) {
    auto& rt = j["route"];
    bool live = rt.value("ip_forward", false);
    bool want = rt.value("forwarding_desired", false);
    auto why = rt.value("forwarding_reason", std::string{});
    if (live && want) {
      row("forwarding", std::format("on ({})", why), Semantic::Good);
    } else if (!live && !want) {
      // The fail-closed state working as designed. Bad, not Warn: no
      // traffic is crossing this box and the operator needs to know
      // that before they read anything else on this screen.
      row("forwarding",
          std::format("OFF — this box is not routing ({})", why),
          Semantic::Bad);
    } else if (!live && want) {
      row("forwarding",
          std::format("OFF, and fd did not do it — the datapath is "
                      "armed ({}) but net.ipv4.ip_forward is 0. "
                      "Something else set it; fd does not override "
                      "it. Restore with: sysctl -w "
                      "net.ipv4.ip_forward=1",
                      why),
          Semantic::Bad);
    } else {
      row("forwarding",
          std::format("ON WITHOUT A DATAPATH — this box is routing "
                      "and not filtering ({}). fd will close it "
                      "within {}s.",
                      why, 5),
          Semantic::Bad);
    }
    auto corrections = rt.value("forwarding_corrections", uint64_t{0});
    if (corrections > 0) {
      row("forwarding_corrections",
          std::format("{} (something else on this box writes "
                      "net.ipv4.ip_forward)",
                      corrections),
          Semantic::Warn);
    }
  }
  // A zone port running generic XDP, and why: either its driver has no
  // native XDP, or it redirects to a port that cannot take frames from
  // native XDP, where native mode would drop every forwarded frame
  // without a counter moving. Slower either way, which is why it is
  // said here; a port running native says nothing.
  if (j.contains("xdp") && j["xdp"].is_object()) {
    for (const auto& p : j["xdp"].value("ports", json::array())) {
      if (!p.is_object() || p.value("mode", std::string{}) != "generic") {
        continue;
      }
      const auto why = p.value("reason", std::string{});
      row(std::format("xdp[{}]", p.value("interface", std::string{})),
          why.empty() ? std::string("generic") : "generic: " + why,
          Semantic::Warn);
    }
  }
  if (j.contains("route") && j["route"].value("enabled", false)) {
    auto& rt = j["route"];
    auto routed = rt.value("routed", uint64_t{0});
    auto bridged = rt.value("bridged", uint64_t{0});
    if (routed > 0 || bridged > 0) {
      row("forwards",
          std::format("{} routed / {} L2-adjacent", routed, bridged),
          routed > 0 ? Semantic::Good : Semantic::Info);
    }
    auto no_route = rt.value("no_route", uint64_t{0});
    if (no_route > 0) {
      row("route_unreachable",
          std::format("{} (packets DROPPED)", no_route), Semantic::Bad);
    }
    auto no_neigh = rt.value("no_neigh", uint64_t{0});
    if (no_neigh > 0) {
      // A warning while traffic is crossing, and the DIAGNOSIS when
      // none is. A reboot empties the neighbour table, and a
      // masquerading box cannot refill it from forwarded traffic: the
      // frame it hands to the stack carries one of our own addresses
      // as its source, which is rejected as a martian before anything
      // would ask for a neighbour. So nothing crosses until this
      // box's own stack talks to the next hop — while `forwarding`
      // says on, both zones are attached, and the `forwards` row
      // above is hidden exactly BECAUSE routed and bridged are still
      // 0. Measured under qemu on 2026-08-15: no_neigh 0 -> 7,
      // routed 0, nothing on the far wire, and the same flow crossed
      // immediately after a ping from the box. If the cure is not on
      // this screen it is on no screen.
      //
      // The cure moved into the daemon: the datapath records the
      // address it could not resolve and fd asks the KERNEL to resolve
      // it, so on a current bundle the operator's next move is to read
      // the `next_hop` row rather than to ping anything. On a bundle
      // compiled before that map existed nothing is asking, and the
      // hand cure is still the only one — so the sentence is chosen
      // from a fact about this box rather than written for the case
      // that was true last week.
      bool resolving =
          j.contains("neigh") && j["neigh"].value("enabled", false);
      std::string cure =
          resolving ? "fd has asked the kernel to resolve it; see "
                      "next_hop."
                    : "Nothing here will: ping the next hop FROM this "
                      "box.";
      row("route_no_neighbour",
          routed == 0
              ? std::format("{} DROPPED — this box has not resolved "
                            "its next hop and nothing is crossing. {}",
                            no_neigh, cure)
              : std::format("{} lost (next hop not in the ARP table). "
                            "{}",
                            no_neigh, cure),
          routed == 0 ? Semantic::Bad : Semantic::Warn);
    }
    auto off_zone = rt.value("off_zone", uint64_t{0});
    if (off_zone > 0) {
      row("route_off_zone",
          std::format("{} (route leaves via another interface)",
                      off_zone),
          Semantic::Info);
    }
    auto ttl = rt.value("ttl_expired", uint64_t{0});
    if (ttl > 0) {
      row("route_ttl_expired", std::to_string(ttl), Semantic::Info);
    }
  }
  // Whether this box has resolved the next hops it forwards through.
  //
  // A masquerading box cannot resolve one from the traffic it forwards
  // — the frame XDP hands the stack carries one of this box's own
  // addresses as its source and is discarded as a martian before
  // anything ARPs — so `fd` takes the address the datapath recorded and
  // asks the kernel for it. That is a daemon putting frames on somebody
  // else's wire, and it is reported for that reason as much as for the
  // diagnosis: an operator is entitled to see which addresses their
  // firewall has been soliciting.
  //
  // Hidden when nothing has ever needed resolving, which is most boxes
  // most of the time. A row that is always on the screen is a row
  // nobody reads, and the state it would be reporting is the absence of
  // an event.
  if (j.contains("neigh")) {
    auto& ng = j["neigh"];
    auto unresolved = ng.value("unresolved", json::array());
    auto solicited = ng.value("solicited", uint64_t{0});
    auto resolved = ng.value("resolved", uint64_t{0});
    bool predates = !ng.value("enabled", false) && j.contains("route") &&
                    j["route"].value("enabled", false);
    if (!unresolved.empty()) {
      // The address, not the count. "1 unresolved" sends an operator
      // looking; "10.10.2.2 on ifindex 3" tells them which cable.
      std::string names;
      for (const auto& nh : unresolved) {
        if (!names.empty()) names += ", ";
        names += std::format("{} on ifindex {}",
                             nh.value("address", std::string{"?"}),
                             nh.value("ifindex", 0));
      }
      row("next_hop",
          std::format("NOT ANSWERING: {} — fd has asked the kernel to "
                      "resolve {} and it is still unresolved. Nothing "
                      "forwards through {} until it answers ARP: check "
                      "the cable, the VLAN, and that the address is "
                      "right.",
                      names, solicited == 1 ? "it once" : "it",
                      unresolved.size() == 1 ? "it" : "them"),
          Semantic::Bad);
    } else if (solicited > 0) {
      row("next_hop",
          std::format("{} resolved by fd ({} solicitation(s)) — this "
                      "box asked the kernel for the next hops its "
                      "datapath could not address and they answered",
                      resolved, solicited),
          Semantic::Good);
    } else if (predates) {
      // Third state, not a second: this bundle was compiled before the
      // queue existed, so nothing is asking and nothing will. Such a
      // box comes back from a reboot forwarding nothing until something
      // it originates happens to go the same way.
      row("next_hop",
          "this bundle predates next-hop resolution, so after a reboot "
          "a masquerading zone forwards nothing until something on "
          "this box talks upstream first. Recompile the policy.",
          Semantic::Warn);
    }
  }
  // Flows the BOX ITSELF starts. Rendered whenever the policy asks a
  // conntrack question at all — including when the answer is "no
  // tracker" — because that is the state in which the appliance's own
  // DNS, NTP and updates are dropped by its own policy, and every other
  // line on this box reads healthy while it is true.
  if (j.contains("egress") &&
      (j["egress"].value("tracker_declared", false) ||
       j["egress"].value("bundle_predates_tracker", false))) {
    auto& eg = j["egress"];
    if (eg.value("enabled", false)) {
      auto ifaces = eg.value("interfaces", json::array());
      std::string names;
      for (const auto& n : ifaces) {
        if (!names.empty()) names += ",";
        names += n.get<std::string>();
      }
      auto attached = eg.value("attached", uint32_t{0});
      if (attached < ifaces.size()) {
        // The daemon attached to more ports than the kernel now
        // carries: somebody removed a filter behind it. Reported as the
        // failure it is, because on those ports the box's own flows are
        // untracked again.
        row("own_flows_tracked",
            std::format("{} of {} ports lost the egress hook — the "
                        "box's own flows are untracked there",
                        ifaces.size() - attached, ifaces.size()),
            Semantic::Bad);
      } else {
        row("own_flows_tracked",
            std::format("{} flows on {}",
                        jstr(eg["tracked"]), names),
            Semantic::Good);
      }
      auto refused = eg.value("refused", uint64_t{0});
      if (refused > 0) {
        // The one way this can stop working, and it looks like nothing:
        // conntrack full, the query still goes out, the reply still
        // arrives, and `default drop` eats it.
        row("own_flows_untracked",
            std::format("{} (conntrack full; their replies WILL be "
                        "dropped)", refused),
            Semantic::Bad);
      }
    } else if (eg.value("bundle_predates_tracker", false)) {
      // The honest wording for the one thing an old manifest cannot
      // answer. It carries `conntrack` whether the policy reads the
      // state or merely masquerades, so claiming the box's DNS is
      // being dropped would be a false red on every healthy NAT gateway
      // — and a red row an operator learns to ignore is worse than no
      // row.
      row("own_flows_tracked",
          "unknown — this bundle predates egress tracking; if its "
          "policy reads conntrack(pkt).state its own DNS, NTP and "
          "update replies are being dropped (recompile to find out)",
          Semantic::Warn);
    } else {
      row("own_flows_tracked",
          "no — this bundle declares a tracker and none is attached",
          Semantic::Bad);
    }
  }
  // Only on a box that has a features document: an appliance with
  // none has nothing to say here, and a row on every box would be
  // read past on the one where it matters.
  if (const auto features = j.value("features", std::string());
      !features.empty()) {
    row("features", features + " (`show features`)",
        j.value("features_ok", true) ? Semantic::Info : Semantic::Bad);
  }
  // The uplink's lease landed in the LAN's own network.
  if (const auto clash = j.value("lan_clash", std::string());
      !clash.empty()) {
    row("network", "LAN AND UPLINK ARE ONE NETWORK: " + clash,
        Semantic::Bad);
  }
  // The logs near their limits, or the disk near full.
  if (const auto disk = j.value("log_disk", std::string()); !disk.empty()) {
    row("logs", "NEAR THEIR LIMIT: " + disk, Semantic::Warn);
  }
  RenderFormatted(t, renderer);
}

auto RenderShowInterfaces(const Response& resp,
                          Renderer& renderer) -> void {
  auto j = ParseData(resp);
  if (!j.is_array() || j.empty()) {
    Table t;
    AddColumn(t, "INTERFACES");
    AddRow(t, {Cell{"no interfaces found", Semantic::Dim}});
    RenderFormatted(t, renderer);
    return;
  }
  Table t;
  AddColumn(t, "NAME", Align::Left, Priority::High);
  AddColumn(t, "STATE", Align::Left, Priority::High);
  AddColumn(t, "MAC", Align::Left, Priority::Medium);
  AddColumn(t, "MTU", Align::Right, Priority::Low);
  AddColumn(t, "SPEED", Align::Right, Priority::Low);
  AddColumn(t, "ADDRESSES", Align::Left, Priority::High);
  AddColumn(t, "RX", Align::Right, Priority::Medium);
  AddColumn(t, "TX", Align::Right, Priority::Medium);

  for (const auto& iface : j) {
    auto name = iface.value("name", "");
    auto state = iface.value("state", "unknown");
    auto addrs = iface.value("addresses", json::array());
    std::string addr_str;
    for (const auto& a : addrs) {
      if (!addr_str.empty()) addr_str += ", ";
      addr_str += a.get<std::string>();
    }
    if (addr_str.empty()) addr_str = "-";
    auto rx = iface.value("rx_bytes", "0");
    auto tx = iface.value("tx_bytes", "0");
    AddRow(t, {
        Cell{name, Semantic::Emphasis},
        Cell{state, SemanticForState(state)},
        Cell{iface.value("mac", ""), Semantic::Dim},
        Cell{iface.value("mtu", ""), Semantic::Default},
        Cell{iface.value("speed", ""), Semantic::Default},
        Cell{addr_str, Semantic::Default},
        Cell{FormatBytes(std::stoull(
            rx.empty() ? "0" : rx))},
        Cell{FormatBytes(std::stoull(
            tx.empty() ? "0" : tx))},
    });
  }
  RenderFormatted(t, renderer);
}

auto JoinStrings(const json& arr) -> std::string {
  std::string out;
  if (!arr.is_array()) return out;
  for (const auto& s : arr) {
    if (!out.empty()) out += ", ";
    out += s.get<std::string>();
  }
  return out;
}

/// One verdict counter of a zone, `allowed` or `dropped`, as a cell:
/// its packets and, beside them, its bytes.
auto VerdictCell(const json& stats, const char* name) -> std::string {
  const auto row = stats.value(name, json::object());
  const auto packets = row.value("packets", std::uint64_t{0});
  const auto bytes = row.value("bytes", std::uint64_t{0});
  return std::format("{} ({}B)", packets, FormatBytes(bytes));
}

auto Prose(Renderer& renderer) -> std::ostream&;

auto RenderShowZones(const Response& resp,
                     Renderer& renderer) -> void {
  auto j = ParseData(resp);
  if (!j.is_array() || j.empty()) {
    Table t;
    AddColumn(t, "ZONES");
    AddRow(t, {Cell{"no zones (single-program mode "
                    "or fd not running)",
                    Semantic::Dim}});
    RenderFormatted(t, renderer);
    return;
  }
  // The verdict counters (`stats = on` on the zone) get their columns
  // only when some zone counts: a box whose policy asks for none sees
  // the table it always saw, and a zone that does not count beside one
  // that does reads `-`, never 0.
  bool counted = false;
  for (const auto& z : j) {
    counted |= z.is_object() && z.contains("stats") &&
               z["stats"].is_object() &&
               z["stats"].value("enabled", false);
  }
  Table t;
  AddColumn(t, "ZONE", Align::Left, Priority::High);
  AddColumn(t, "INTERFACES", Align::Left, Priority::High);
  AddColumn(t, "ATTACHED", Align::Left, Priority::Medium);
  AddColumn(t, "MODE", Align::Left, Priority::Medium);
  AddColumn(t, "REDIRECTS TO", Align::Left, Priority::Medium);
  AddColumn(t, "MASQ", Align::Left, Priority::Medium);
  // `show zones rate`: what the counters did between two readings.
  bool rated = false;
  double over = 0;
  for (const auto& z : j) {
    if (z.is_object() && z.contains("stats") && z["stats"].is_object() &&
        z["stats"].contains("rate")) {
      rated = true;
      over = z["stats"]["rate"].value("seconds", 0.0);
    }
  }
  if (counted) {
    AddColumn(t, "ALLOWED", Align::Right, Priority::High);
    AddColumn(t, "DROPPED", Align::Right, Priority::High);
  }
  if (rated) {
    AddColumn(t, "ALLOWED/S", Align::Right, Priority::High);
    AddColumn(t, "DROPPED/S", Align::Right, Priority::High);
  }
  for (const auto& z : j) {
    auto ifaces = JoinStrings(z.value("interfaces",
                                      json::array()));
    auto attached = JoinStrings(z.value("attached",
                                        json::array()));
    auto redir = JoinStrings(z.value("redirects_to",
                                     json::array()));
    bool masq = z.value("masquerades", false);
    // A declared interface with no attach is down / absent.
    auto att_count = z.value("attached_count", 0);
    auto sem = att_count > 0 ? Semantic::Good : Semantic::Warn;
    // Generic (SKB) XDP is the software slow path — flag it so the
    // operator knows they are not at line rate.
    auto mode = z.value("xdp_mode", "");
    auto mode_sem = mode == "native" ? Semantic::Good
                    : mode == "generic" ? Semantic::Warn
                    : Semantic::Dim;
    std::vector<Cell> row = {
        Cell{z.value("zone", ""), Semantic::Emphasis},
        Cell{ifaces.empty() ? "-" : ifaces},
        Cell{attached.empty() ? "(none)" : attached, sem},
        Cell{mode.empty() ? "-" : mode, mode_sem},
        Cell{redir.empty() ? "-" : redir, Semantic::Info},
        Cell{masq ? "yes" : "no",
             masq ? Semantic::Good : Semantic::Dim},
    };
    if (counted) {
      const json stats = z.value("stats", json::object());
      const bool on = stats.is_object() && stats.value("enabled", false);
      row.push_back(on ? Cell{VerdictCell(stats, "allowed")}
                       : Cell{"-", Semantic::Dim});
      row.push_back(on ? Cell{VerdictCell(stats, "dropped")}
                       : Cell{"-", Semantic::Dim});
    }
    if (rated) {
      const json stats = z.value("stats", json::object());
      const bool has = stats.is_object() && stats.contains("rate");
      auto cell = [&](const char* what) {
        if (!has) return Cell{"-", Semantic::Dim};
        const auto& r = stats["rate"];
        return Cell{std::format(
            "{:.0f} pkt/s ({}bit/s)",
            r.value(std::string(what) + "_pps", 0.0),
            FormatBytes(static_cast<std::uint64_t>(
                r.value(std::string(what) + "_bps", 0.0))))};
      };
      row.push_back(cell("allowed"));
      row.push_back(cell("dropped"));
    }
    AddRow(t, row);
  }
  RenderFormatted(t, renderer);
  // Why a port is on the slow path, one line each, below the table: a
  // MODE of `generic` alone does not say whether the NIC cannot do
  // better or fd chose it so that forwarded frames arrive.
  for (const auto& z : j) {
    if (!z.is_object()) continue;
    for (const auto& why : z.value("xdp_generic", json::array())) {
      if (why.is_string()) {
        Prose(renderer) << why.get<std::string>() << "\n";
      }
    }
  }
  if (rated) {
    Prose(renderer) << std::format(
        "rates are the difference between two readings {:.1f} s apart; "
        "`-` is a zone that does not count (`set zone <z> stats on`) "
        "or whose counters restarted in between\n",
        over);
  }
}

/// Where prose goes; defined below, beside the rule it follows.
auto Prose(Renderer& renderer) -> std::ostream&;

/// `HH:MM:SS` (UTC) of a wall clock in nanoseconds.
auto FormatClockTime(std::int64_t time_ns) -> std::string {
  std::time_t t = static_cast<std::time_t>(time_ns / 1'000'000'000);
  std::tm tm{};
  if (::gmtime_r(&t, &tm) == nullptr) return std::to_string(t);
  std::array<char, 16> buf{};
  std::strftime(buf.data(), buf.size(), "%H:%M:%S", &tm);
  return std::string(buf.data());
}

/// An address and port as one word; an IPv6 address in brackets, and
/// no port where the protocol has none.
auto DropAddress(const json& ev, const char* addr, const char* port)
    -> std::string {
  const auto a = ev.value(addr, std::string{});
  const auto p = ev.value(port, 0);
  if (a.empty()) return "-";
  const auto proto = ev.value("proto", std::string{});
  if (proto != "tcp" && proto != "udp") return a;
  return ev.value("family", 4) == 6 ? std::format("[{}]:{}", a, p)
                                    : std::format("{}:{}", a, p);
}

auto RenderDropsBody(const json& j, Renderer& renderer) -> void;

auto RenderShowDrops(const Response& resp, Renderer& renderer) -> void {
  RenderDropsBody(ParseData(resp), renderer);
}

/// The drops table and the tally under it: for `show drops`, and for
/// each batch `watch show drops` is sent.
auto RenderDropsBody(const json& j, Renderer& renderer) -> void {
  auto& out = Prose(renderer);
  if (!j.is_object()) {
    out << "fd answered with something that is not a drops report\n";
    return;
  }
  const bool enabled = j.value("enabled", false);
  const auto events = j.value("events", json::array());
  if (!enabled && events.empty()) {
    // Not "no drops": the policy records none, which is a different
    // fact and has a different remedy.
    Table t;
    AddColumn(t, "DROPS");
    AddRow(t, {Cell{"this policy records no drop events",
                    Semantic::Dim}});
    RenderFormatted(t, renderer);
    out << "Add `drop_events = on` to a zone to record what its rules "
           "drop:\n  zone wan = [wan0] { drop_events = on }\n";
    return;
  }
  // What was asked for, before what was found: an empty table under
  // a filter is not an empty box.
  if (j.contains("filter") && j["filter"].is_object()) {
    const auto& f = j["filter"];
    out << std::format("{} of the {} drops fd holds match {}\n",
                       f.value("matched", 0), f.value("held", 0),
                       f.value("text", std::string()));
  }
  if (events.empty()) {
    Table t;
    AddColumn(t, "DROPS");
    AddRow(t, {Cell{j.contains("filter") ? "no drop matches"
                                         : "no drops recorded",
                    Semantic::Dim}});
    RenderFormatted(t, renderer);
  } else {
    Table t;
    AddColumn(t, "TIME", Align::Left, Priority::Medium);
    AddColumn(t, "ZONE", Align::Left, Priority::High);
    AddColumn(t, "IF", Align::Left, Priority::Low);
    AddColumn(t, "PROTO", Align::Left, Priority::High);
    AddColumn(t, "SOURCE", Align::Left, Priority::High);
    AddColumn(t, "DESTINATION", Align::Left, Priority::High);
    AddColumn(t, "FLAGS", Align::Left, Priority::Low);
    AddColumn(t, "RULE", Align::Left, Priority::High);
    // The newest last, as a log reads, and no more than a screen's.
    constexpr std::size_t kShown = 50;
    const std::size_t first =
        events.size() > kShown ? events.size() - kShown : 0;
    for (std::size_t i = first; i < events.size(); ++i) {
      const auto& ev = events[i];
      // A record of another compilation names no rule: say which, so
      // an empty cell is not read as "the default".
      std::string rule = ev.value("rule", std::string{});
      const auto match = ev.value("policy_match", std::string{});
      if (match == "differs") {
        rule = std::format("rule {} of an earlier policy",
                           ev.value("rule_index", 0));
      } else if (rule.empty()) {
        rule = ev.value("rule_index", 0) < 0
                   ? std::string{"default drop"}
                   : std::format("rule {}", ev.value("rule_index", 0));
      } else if (ev.value("line", 0) > 0) {
        rule = std::format("{} (line {})", rule, ev.value("line", 0));
      }
      // f-l7's: the name it was refused by (decision 3).
      if (ev.value("hook", std::string()) == "l7" &&
          !ev.value("name", std::string()).empty()) {
        rule += ": " + ev.value("name", std::string());
      }
      // null: a bundle whose records carry no flags.
      const std::string flags =
          ev.contains("tcp_flags") && ev["tcp_flags"].is_string()
              ? ev["tcp_flags"].get<std::string>()
              : std::string{};
      const auto ifname = ev.value("interface", std::string{});
      AddRow(t, {
          Cell{FormatClockTime(ev.value("time_ns", std::int64_t{0}))},
          Cell{ev.value("zone", ""), Semantic::Emphasis},
          Cell{ifname.empty() ? "-" : ifname},
          Cell{ev.value("proto", ""), Semantic::Info},
          Cell{DropAddress(ev, "src", "src_port")},
          Cell{DropAddress(ev, "dst", "dst_port")},
          Cell{flags.empty() ? "-" : flags},
          Cell{rule},
      });
    }
    RenderFormatted(t, renderer);
    if (first > 0) {
      out << std::format("the last {} of {} held (times are UTC)\n",
                         kShown, events.size());
    }
  }
  // What the events are a sample of: every policy drop of a recording
  // zone is exactly one of these three.
  const auto stats = j.value("stats", json::object());
  const auto recorded = stats.value("recorded", std::uint64_t{0});
  const auto suppressed = stats.value("suppressed", std::uint64_t{0});
  const auto lost = stats.value("lost", std::uint64_t{0});
  out << std::format(
      "since the policy was loaded: {} recorded, {} past the rate "
      "(dropped, not recorded), {} lost to a full ring\n",
      recorded, suppressed, lost);
  if (!enabled) {
    out << "the running policy records no drop events; these are an "
           "earlier policy's\n";
  }
}

auto RenderShowNat(const Response& resp,
                   Renderer& renderer) -> void {
  auto j = ParseData(resp);
  auto translations = j.value("translations", json::array());
  // One line per masquerading zone. A box whose inside zones leave
  // through different uplinks has more than one masquerade source, and
  // a single line could only ever name one of them — which is the
  // failure this map was split to remove, so the report must not
  // reintroduce it. `masq_source` remains for the one-uplink case and
  // is what the older single line said.
  auto& out = renderer.Out();
  auto sources = j.value("masq_sources", json::array());
  if (sources.size() > 1) {
    for (const auto& s : sources) {
      out << "masquerade source: "
          << s.value("address", std::string{}) << " (zone "
          << s.value("zone", std::string{}) << ")\n";
    }
  } else if (j.contains("masq_source")) {
    out << "masquerade source: "
        << j["masq_source"].get<std::string>() << "\n";
  }
  if (j.value("masq_source_is_bundle_wide", false)) {
    out << "  note: this bundle predates the per-zone masquerade "
           "address and holds ONE for the whole bundle; recompile the "
           "policy if its zones leave through different uplinks\n";
  }
  if (translations.empty()) {
    Table t;
    AddColumn(t, "NAT");
    AddRow(t, {Cell{"no active translations",
                    Semantic::Dim}});
    RenderFormatted(t, renderer);
    return;
  }
  Table t;
  AddColumn(t, "PROTO", Align::Left, Priority::Medium);
  AddColumn(t, "TYPE", Align::Left, Priority::High);
  AddColumn(t, "ORIG SRC", Align::Left, Priority::High);
  AddColumn(t, "ORIG DST", Align::Left, Priority::High);
  AddColumn(t, "TRANSLATED", Align::Left, Priority::High);
  for (const auto& tr : translations) {
    auto sport = tr.value("orig_src_port", 0);
    auto dport = tr.value("orig_dst_port", 0);
    auto nport = tr.value("new_port", 0);
    auto osrc = std::format("{}:{}",
        tr.value("orig_src", "0.0.0.0"), sport);
    auto odst = std::format("{}:{}",
        tr.value("orig_dst", "0.0.0.0"), dport);
    auto trans = std::format("{}:{}",
        tr.value("new_addr", "0.0.0.0"), nport);
    AddRow(t, {
        Cell{tr.value("proto", "any"), Semantic::Info},
        Cell{tr.value("type", ""), Semantic::Warn},
        Cell{osrc},
        Cell{odst},
        Cell{trans, Semantic::Good},
    });
  }
  RenderFormatted(t, renderer);
}

/// Seconds as the largest unit that says them exactly: `86400s` is
/// `1d`, `90s` stays `90s`.
auto IdleSpan(std::int64_t seconds) -> std::string {
  if (seconds != 0 && seconds % 86400 == 0) {
    return std::format("{}d", seconds / 86400);
  }
  if (seconds != 0 && seconds % 3600 == 0) {
    return std::format("{}h", seconds / 3600);
  }
  if (seconds >= 120 && seconds % 60 == 0) {
    return std::format("{}m", seconds / 60);
  }
  return std::format("{}s", seconds);
}

/// `show conntrack settings`.
auto RenderConntrackSettings(const Response& resp, Renderer& renderer)
    -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  static const std::vector<std::pair<const char*, const char*>> kKinds = {
      {"tcp_established", "TCP past its handshake, neither end closed"},
      {"tcp_opening", "TCP, a SYN not yet followed up by its sender"},
      {"tcp_closing", "TCP, one end sent a FIN"},
      {"tcp_closed", "TCP, a FIN from each end or a RST"},
      {"udp", "UDP seen one way"},
      {"udp_stream", "UDP seen both ways, or translated"},
      {"icmp", "ICMP and ICMPv6"},
      {"other", "every other protocol"},
  };
  const auto timeouts = j.value("timeouts", json::object());
  const bool marks = j.value("marks", true);
  const auto scale = j.value("pressure_scale", 1000);
  Table t;
  AddColumn(t, "KIND", Align::Left, Priority::High);
  AddColumn(t, "IDLE TIMEOUT", Align::Right, Priority::High);
  AddColumn(t, "NOW", Align::Right, Priority::Medium);
  AddColumn(t, "A FLOW THAT IS", Align::Left, Priority::Medium);
  for (const auto& [kind, what] : kKinds) {
    std::string name = kind;
    std::replace(name.begin(), name.end(), '_', '-');
    std::int64_t set = timeouts.value(kind, 0);
    std::int64_t now = set;
    // What fd applies to a bundle whose datapath cannot tell an
    // established flow from a SYN: fd's own number, in `timeout_s`.
    if (!marks && std::string(kind) == "tcp_established") {
      now = std::min<std::int64_t>(now, j.value("timeout_s", now));
    }
    now = now * scale / 1000;
    AddRow(t, {Cell{name, Semantic::Emphasis}, Cell{IdleSpan(set)},
               Cell{IdleSpan(now), now == set ? Semantic::Dim
                                              : Semantic::Warn},
               Cell{what, Semantic::Dim}});
  }
  RenderFormatted(t, renderer);
  auto& out = Prose(renderer);
  const auto entries = j.value("entries", 0);
  const auto capacity = j.value("capacity", 0);
  out << std::format("swept every {}s; {} of {} IPv4 flows tracked",
                     j.value("gc_interval_s", 0), entries, capacity);
  if (j.value("capacity6", 0) != 0) {
    out << std::format(", {} of {} IPv6", j.value("entries6", 0),
                       j.value("capacity6", 0));
  }
  out << "\n";
  if (!j.value("enabled", false)) {
    out << "the loaded policy tracks no connections, so nothing uses "
           "these yet\n";
  }
  if (scale < 1000) {
    out << std::format(
        "the table is more than 60% full: the sweep applies {}% of "
        "every timeout (NOW) until it is not\n",
        scale / 10);
  }
  if (!marks) {
    out << "the loaded policy was compiled before 0.17 and does not "
           "tell an established TCP flow from a SYN nobody answered, "
           "so tcp-established is held to the old timeout: `reload "
           "firewall` recompiles it\n";
  }
}

/// `clear conntrack`.
auto RenderConntrackClear(const Response& resp, Renderer& renderer)
    -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  auto& out = renderer.Out();
  const auto n = j.value("deleted", 0);
  if (j.value("all", false)) {
    out << std::format(
        "{} tracked flow(s) forgotten. Every open connection is now "
        "one nobody tracked\n",
        n);
    return;
  }
  const auto asked = j.value("asked", json::object());
  out << std::format("forgot {} {}:{} {}:{}\n",
                     asked.value("proto", std::string{}),
                     asked.value("src", std::string{}),
                     asked.value("src_port", 0),
                     asked.value("dst", std::string{}),
                     asked.value("dst_port", 0));
}

auto RenderShowConntrack(const Response& resp,
                         Renderer& renderer) -> void {
  auto j = ParseData(resp);
  if (!j.is_array() || j.empty()) {
    Table t;
    AddColumn(t, "CONNTRACK");
    AddRow(t, {Cell{"no tracked connections",
                    Semantic::Dim}});
    RenderFormatted(t, renderer);
    return;
  }
  Table t;
  AddColumn(t, "PROTO", Align::Left, Priority::Medium);
  AddColumn(t, "SOURCE", Align::Left, Priority::High);
  AddColumn(t, "DESTINATION", Align::Left, Priority::High);
  AddColumn(t, "STATE", Align::Left, Priority::High);
  AddColumn(t, "KIND", Align::Left, Priority::Medium);
  AddColumn(t, "IDLE", Align::Right, Priority::Medium);
  AddColumn(t, "TIMEOUT", Align::Right, Priority::Medium);
  AddColumn(t, "PACKETS", Align::Right, Priority::Low);
  for (const auto& c : j) {
    // fd's ConnStateLabel: a connection still carrying traffic one way
    // or both, or one that has ended (`closed`, `reset`).
    auto state = c.value("state", "");
    auto sem = state == "established" || state == "half-closed"
                   ? Semantic::Good
                   : Semantic::Warn;
    auto src = std::format("{}:{}",
        c.value("src", "0.0.0.0"), c.value("src_port", 0));
    auto dst = std::format("{}:{}",
        c.value("dst", "0.0.0.0"), c.value("dst_port", 0));
    auto kind = c.value("kind", std::string{});
    std::replace(kind.begin(), kind.end(), '_', '-');
    AddRow(t, {
        Cell{c.value("proto", "any"), Semantic::Info},
        Cell{src},
        Cell{dst},
        Cell{state, sem},
        // From an fd older than the kinds: no such fields.
        Cell{kind.empty() ? "-" : kind, Semantic::Dim},
        Cell{c.contains("idle_s") ? IdleSpan(c.value("idle_s", 0))
                                  : std::string("-")},
        Cell{c.contains("timeout_s")
                 ? IdleSpan(c.value("timeout_s", 0))
                 : std::string("-")},
        Cell{std::to_string(c.value("packets", 0))},
    });
  }
  RenderFormatted(t, renderer);
}

/// Where prose goes: the terminal in table mode, stderr otherwise, so
/// a pipe stays parseable and the operator is still told. Defined
/// below, beside the renderers that established the rule.
auto Prose(Renderer& renderer) -> std::ostream&;

/// One word for a zone whose counters are not simply readable.
///
/// The vocabulary is fd's, mapped rather than passed through, so a
/// token this build has no word for reads as an unknown state instead
/// of being printed raw at the operator. The mapping itself lives in
/// `f/counters.h` because the web UI renders the same states and the
/// two surfaces must not drift into two vocabularies for one fact.
auto CounterStateWord(const std::string& availability) -> std::string {
  return std::string(::f::CounterStateWord(
      ::f::CounterAvailabilityFromName(availability)));
}

/// `show counters` — the loaded policy's named `count` statements.
///
/// The rule this renderer exists to keep is the one the removed v0.1
/// counter page broke: every empty answer says WHICH kind of empty it
/// is. A counter that read zero and a counter whose map could not be
/// read look nothing alike here, and a zone that could not be read at
/// all still occupies a row — vanishing from the table is how a
/// firewall with unreadable counters comes to look like a firewall
/// with none.
auto RenderShowCounters(const Response& resp,
                        Renderer& renderer) -> void {
  auto j = ParseData(resp);
  auto zones = j.value("zones", json::array());
  auto query = j.value("query", std::string{});

  if (!query.empty()) {
    auto verdict = j.value("verdict", std::string{});
    // The two negative verdicts still render a table, so `--format
    // json` carries the answer rather than an empty stream — and the
    // two answers are different rows, not one blank.
    if (verdict == "no_such_name" || verdict == "cannot_tell") {
      auto blind = JoinStrings(
          j.value("unsearchable_zones", json::array()));
      Table t;
      AddColumn(t, "COUNTER", Align::Left, Priority::High);
      AddColumn(t, "RESULT", Align::Left, Priority::High);
      AddRow(t, {
          Cell{query, Semantic::Emphasis},
          Cell{verdict == "no_such_name" ? "no such counter"
                                         : "cannot tell",
               Semantic::Bad},
      });
      RenderFormatted(t, renderer);
      auto& out = Prose(renderer);
      if (verdict == "no_such_name") {
        out << "no counter named '" << query
            << "' — the loaded policy declares none by that name\n"
            << "hint: `show counters` lists every counter it "
               "declares\n";
      } else {
        out << "cannot say whether a counter named '" << query
            << "' exists\n";
        out << "  '" << query << "' was not found in what could be "
            << "read, and the counter names of "
            << (blind.empty() ? std::string("some zones") : blind)
            << " could not be read at all — so this is not the same "
               "as 'there is no such counter'\n";
      }
      return;
    }
  }

  if (!zones.is_array() || zones.empty()) {
    Table t;
    AddColumn(t, "COUNTERS");
    AddRow(t, {Cell{"fd reports no zone programs loaded",
                    Semantic::Warn}});
    RenderFormatted(t, renderer);
    return;
  }

  Table t;
  AddColumn(t, "ZONE", Align::Left, Priority::High);
  AddColumn(t, "COUNTER", Align::Left, Priority::High);
  AddColumn(t, "PACKETS", Align::Right, Priority::High);
  std::vector<std::string> notes;
  for (const auto& z : zones) {
    auto zone = z.value("zone", "");
    auto availability = z.value("availability", "");
    auto detail = z.value("detail", "");
    auto rows = z.value("counters", json::array());
    if (availability != "read") {
      AddRow(t, {
          Cell{zone, Semantic::Emphasis},
          Cell{"(" + CounterStateWord(availability) + ")",
               availability == "none_declared" ? Semantic::Dim
                                               : Semantic::Bad},
          Cell{"-", Semantic::Dim},
      });
      if (!detail.empty()) {
        notes.push_back(std::format("{}: {}", zone, detail));
      }
      continue;
    }
    if (rows.empty()) {
      // kRead with nothing in it should not happen — a zone with no
      // counters is `none_declared` — so say that rather than draw a
      // blank.
      AddRow(t, {
          Cell{zone, Semantic::Emphasis},
          Cell{"(read, but no counters returned)", Semantic::Bad},
          Cell{"-", Semantic::Dim},
      });
      continue;
    }
    for (const auto& c : rows) {
      bool read = c.value("read", false);
      auto packets = c.value("packets", std::uint64_t{0});
      AddRow(t, {
          Cell{zone, Semantic::Emphasis},
          Cell{c.value("name", ""), Semantic::Info},
          // A slot that could not be read renders as a word, never as
          // a zero. "Nothing hit this rule" and "nobody could ask" are
          // the two answers an operator must never see spelled the
          // same way.
          read ? Cell{std::to_string(packets),
                      packets > 0 ? Semantic::Good : Semantic::Dim}
               : Cell{"unreadable", Semantic::Bad},
      });
    }
    if (!detail.empty()) {
      notes.push_back(std::format("{}: {}", zone, detail));
    }
  }
  RenderFormatted(t, renderer);
  for (const auto& n : notes) {
    Prose(renderer) << n << "\n";
  }
}

/// Render a `diagnostics` array if the reply carries one, and say
/// whether it did. Defined below; used by the device renderers here.
auto RenderDiagnostics(const json& j, Renderer& renderer) -> bool;

// -- device visibility -----------------------------------------------
//
// The rule these renderers exist to keep: an empty table always says
// which kind of empty it is. "Nothing is leased", "nothing serves
// DHCP" and "I was not allowed to read the lease file" are three
// different things to do next, and the daemon sends the reason
// alongside the (possibly empty) list precisely so this code cannot
// collapse them into one blank frame.

/// Compact age, matching `f::lease::FormatAge` on the daemon side.
auto Age(std::int64_t seconds) -> std::string {
  if (seconds < 0) return "-";
  if (seconds < 60) return std::format("{}s", seconds);
  if (seconds < 3600) return std::format("{}m", seconds / 60);
  if (seconds < 86400) return std::format("{}h", seconds / 3600);
  return std::format("{}d", seconds / 86400);
}

/// A wall clock, rendered so that a wrong one is obvious.
///
/// The epoch is spelled out rather than shown as a date, because
/// "1970-01-01 00:00:12" reads as a date and this is not one — it is
/// a board that has never been told what year it is.
auto FormatWallClock(std::int64_t seconds) -> std::string {
  if (seconds < 1577836800) {
    return std::format("{} — THE EPOCH, not a real time", seconds);
  }
  std::time_t t = static_cast<std::time_t>(seconds);
  std::tm tm{};
  if (::gmtime_r(&t, &tm) == nullptr) return std::to_string(seconds);
  std::array<char, 32> buf{};
  std::strftime(buf.data(), buf.size(), "%Y-%m-%d %H:%M:%S UTC",
                &tm);
  return std::string(buf.data());
}

/// A duration in the same compact spelling as an age.
auto FormatDuration(std::int64_t seconds) -> std::string {
  return Age(seconds);
}

/// Where prose goes.
///
/// Under `--format json` the output stream belongs to whatever is
/// parsing it, and a helpful English sentence in the middle of it is
/// not helpful — it is a syntax error. But dropping the sentence
/// would put back exactly the ambiguity these renderers exist to
/// remove, so it goes to stderr instead: the pipe stays clean and the
/// operator watching the terminal still gets told.
auto Prose(Renderer& renderer) -> std::ostream& {
  return renderer.Format() == cli::render::OutputFormat::Table
             ? renderer.Out()
             : std::cerr;
}

/// Break `text` into lines no wider than the terminal. A reason the
/// operator cannot read because a table cell clipped it is the same
/// as no reason at all, so explanations are printed as prose and
/// wrapped rather than squeezed into a column.
auto Wrap(const std::string& text, std::size_t width)
    -> std::vector<std::string> {
  if (width < 20) width = 20;
  std::vector<std::string> lines;
  std::string line;
  std::size_t i = 0;
  while (i <= text.size()) {
    auto space = text.find(' ', i);
    auto word = text.substr(i, space == std::string::npos
                                   ? std::string::npos
                                   : space - i);
    if (!line.empty() && line.size() + 1 + word.size() > width) {
      lines.push_back(line);
      line.clear();
    }
    if (!line.empty()) line += ' ';
    line += word;
    if (space == std::string::npos) break;
    i = space + 1;
  }
  if (!line.empty()) lines.push_back(line);
  return lines;
}

/// Why there is no device table: a headline short enough for a cell,
/// and the sentence that goes under it.
struct NoDevices {
  std::string headline;
  std::string detail;
  Semantic semantic = Semantic::Dim;
};

auto WhyNoDevices(const json& j) -> NoDevices {
  const auto avail = j.value("leases", "ok");
  const auto path = j.value("lease_path", "");
  if (avail == "no-dhcp-configured") {
    return {"no DHCP server is configured",
            "Nothing on this box hands out addresses, so there are "
            "no leases to show. Bind a DHCP server to a zone under "
            "services.dhcp in the system configuration.",
            Semantic::Warn};
  }
  if (avail == "no-lease-file-yet") {
    return {"no lease file yet",
            std::format(
                "DHCP is configured and {} does not exist. Either "
                "dnsmasq is not running (`show services`) or no "
                "client has asked it for an address yet.",
                path),
            Semantic::Warn};
  }
  if (avail == "unreadable") {
    return {"lease file unreadable",
            std::format("{}. This is not the same as having no "
                        "devices — the lease database is there and "
                        "could not be read.",
                        j.value("detail", "unknown reason")),
            Semantic::Bad};
  }
  const auto filter = j.value("filter", "all");
  const auto hidden = j.value("hidden", 0);
  if (filter == "new") {
    return {"no new arrivals",
            std::format("Nothing has appeared in the last 15 "
                        "minutes. {} device(s) are known; "
                        "`show leases` lists them.",
                        j.value("active", 0) + hidden),
            Semantic::Dim};
  }
  if (filter == "active" && hidden > 0) {
    return {"nothing holds a lease",
            std::format("{} device(s) have been seen before and "
                        "have no current lease; `show leases all` "
                        "includes them.",
                        hidden),
            Semantic::Dim};
  }
  return {"no device holds a lease",
          std::format("{} was read and is empty: dnsmasq is running "
                      "and no client has taken an address.",
                      path),
          Semantic::Dim};
}

/// A one-line table saying what is missing, with the sentence that
/// explains it wrapped underneath instead of clipped inside a cell.
auto RenderNote(const std::string& header,
                const std::string& headline,
                const std::string& detail, Semantic semantic,
                Renderer& renderer) -> void {
  Table t;
  AddColumn(t, header);
  AddRow(t, {Cell{headline, semantic}});
  RenderFormatted(t, renderer);
  if (detail.empty()) return;
  for (const auto& l : Wrap(detail, renderer.Caps().width)) {
    Prose(renderer) << l << "\n";
  }
}

auto RenderNoDevices(const json& j, Renderer& renderer) -> void {
  auto why = WhyNoDevices(j);
  RenderNote("LEASES", why.headline, why.detail, why.semantic,
             renderer);
}

/// Anything the operator should know about the view itself: history
/// that is not being kept, lines that did not parse. Printed above the
/// table so it is read before the data.
/// @param j The reply body.
/// @param renderer Destination.
/// @param has_rows Whether a device table follows; the
///   first-observation note is about the rows, so it is pointless
///   without any.
auto RenderLeaseCaveats(const json& j, Renderer& renderer,
                        bool has_rows) -> void {
  auto& out = Prose(renderer);
  const auto journal = j.value("journal", "ok");
  if (journal == "first-observation") {
    if (has_rows) {
      out << "first look at this box: arrival times below are upper "
             "bounds (>=), and nothing is marked new yet\n";
    }
  } else if (journal == "unwritable") {
    out << std::format(
        "device history is NOT being recorded ({}) — arrivals will "
        "not be detected\n",
        j.value("detail", ""));
  } else if (journal == "unreadable") {
    out << std::format(
        "{} could not be read ({}) — it has been left alone; move it "
        "aside to start a fresh history\n",
        j.value("journal_path", ""), j.value("detail", ""));
  }
  const auto bad = j.value("unparsable", json::array());
  if (bad.is_array() && !bad.empty()) {
    out << std::format("{} line(s) in {} did not parse, first: {}\n",
                       bad.size(), j.value("lease_path", ""),
                       bad[0].get<std::string>());
  }
  auto v6 = j.value("ipv6_skipped", 0);
  if (v6 > 0) {
    out << std::format("{} DHCPv6 lease(s) ignored — this appliance "
                       "serves IPv4 DHCP only\n",
                       v6);
  }
}

auto RenderLeaseTable(const json& j, Renderer& renderer) -> void {
  auto devices = j.value("devices", json::array());
  const auto now_new = [](const json& d) {
    return d.value("new", false);
  };

  Table t;
  // Header and cell carry the same word: a blank header would become
  // an empty key under --format json, and "NEW" is what the eye is
  // scanning for anyway.
  AddColumn(t, "NEW", Align::Left, Priority::High);
  // MAC and ADDRESS are the identity: on a narrow terminal everything
  // else goes before they do, because half a MAC still looks like a
  // MAC.
  AddColumn(t, "MAC", Align::Left, Priority::High);
  AddColumn(t, "ADDRESS", Align::Left, Priority::High);
  AddColumn(t, "HOSTNAME", Align::Left, Priority::Medium);
  AddColumn(t, "ZONE", Align::Left, Priority::Medium);
  AddColumn(t, "FIRST SEEN", Align::Right, Priority::High);
  AddColumn(t, "LAST SEEN", Align::Right, Priority::Medium);
  AddColumn(t, "EXPIRES", Align::Right, Priority::Low);
  for (const auto& d : devices) {
    const bool is_new = now_new(d);
    const bool active = d.value("active", false);
    // An inferred first sighting is rendered with a `>=` so it can
    // never be read as a measurement of when the device turned up.
    auto first = d.value("first_seen_exact", false)
                     ? Age(d.value("first_seen_age", 0))
                     : ">=" + Age(d.value("first_seen_age", 0));
    std::string expires = "-";
    if (active) {
      auto secs = d.value("expires_in", 0);
      expires = secs > 0 ? Age(secs) : "expired";
    }
    std::string host = d.value("hostname", "");
    if (host.empty()) host = "(none)";
    std::string zone = d.value("zone", "");
    auto zone_sem = Semantic::Default;
    if (zone.empty()) {
      // A leased address that falls in no declared subnet means the
      // model and the running dnsmasq disagree. Worth a colour.
      zone = "(no zone)";
      zone_sem = Semantic::Warn;
    }
    std::string mac = d.value("mac", "");
    if (d.value("reserved", false)) mac += " *";
    AddRow(t, {
        Cell{is_new ? "NEW" : "",
             is_new ? Semantic::Good : Semantic::Default},
        Cell{mac, active ? Semantic::Emphasis : Semantic::Dim},
        Cell{d.value("address", ""),
             active ? Semantic::Default : Semantic::Dim},
        Cell{host},
        Cell{zone, zone_sem},
        Cell{first, is_new ? Semantic::Good : Semantic::Default},
        Cell{Age(d.value("last_seen_age", 0)),
             active ? Semantic::Default : Semantic::Dim},
        Cell{expires},
    });
  }
  RenderFormatted(t, renderer);
  bool any_reserved = false;
  for (const auto& d : devices) {
    if (d.value("reserved", false)) any_reserved = true;
  }
  if (any_reserved) {
    Prose(renderer) << "* has a static reservation\n";
  }
  auto hidden = j.value("hidden", 0);
  if (hidden > 0) {
    // Which rows were left out depends on which filter did the
    // leaving. "not shown" without saying why is the ambiguity this
    // whole view exists to remove.
    Prose(renderer)
        << (j.value("filter", "all") == "new"
                ? std::format(
                      "{} other device(s) known — `show leases`\n",
                      hidden)
                : std::format(
                      "{} device(s) with no current lease not shown "
                      "— `show leases all`\n",
                      hidden));
  }
}

auto RenderShowLeases(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  if (RenderDiagnostics(j, renderer)) return;
  auto devices = j.value("devices", json::array());
  RenderLeaseCaveats(j, renderer, !devices.empty());
  if (devices.empty()) {
    RenderNoDevices(j, renderer);
    return;
  }
  RenderLeaseTable(j, renderer);
}

auto RenderShowDevice(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  auto& out = renderer.Out();

  Table id;
  AddColumn(id, "FIELD", Align::Left, Priority::High);
  AddColumn(id, "VALUE", Align::Left, Priority::High);
  auto row = [&](const std::string& k, const std::string& v,
                 Semantic s = Semantic::Default) {
    AddRow(id, {Cell{k, Semantic::Info}, Cell{v, s}});
  };
  const bool active = j.value("active", false);
  row("mac", j.value("mac", ""), Semantic::Emphasis);
  row("address", j.value("address", ""),
      active ? Semantic::Good : Semantic::Dim);
  auto host = j.value("hostname", "");
  row("hostname", host.empty() ? "(none)" : host);
  auto zone = j.value("zone", "");
  row("zone", zone.empty() ? "(no declared subnet covers it)" : zone,
      zone.empty() ? Semantic::Warn : Semantic::Default);
  row("lease", active ? std::format("holds a lease, {} left",
                                    Age(j.value("expires_in", 0)))
                      : "no current lease",
      active ? Semantic::Good : Semantic::Warn);
  row("first seen",
      (j.value("first_seen_exact", false) ? "" : ">=") +
          Age(j.value("first_seen_age", 0)) + " ago",
      j.value("new", false) ? Semantic::Good : Semantic::Default);
  row("last seen", Age(j.value("last_seen_age", 0)) + " ago");
  if (j.value("reserved", false)) {
    auto reserved = j.value("reserved_address", "");
    bool matches = reserved == j.value("address", "");
    row("reservation",
        matches ? reserved
                : std::format("{} (not in effect yet — the client "
                              "keeps {} until it renews)",
                              reserved, j.value("address", "")),
        matches ? Semantic::Good : Semantic::Warn);
  } else {
    row("reservation", "none — the address may change",
        Semantic::Dim);
  }
  auto moves = j.value("address_changes", 0);
  if (moves > 0) {
    row("address changes", std::to_string(moves),
        moves > 2 ? Semantic::Warn : Semantic::Default);
  }
  RenderFormatted(id, renderer);

  // -- what it is talking to
  out << "\n";
  const bool flows_ok = j.value("flows_available", false);
  if (!flows_ok) {
    RenderNote(
        "FLOWS", "unknown — fd could not be asked",
        std::format("{}. This is not the same as a device that is "
                    "talking to nobody: with fd down there is no "
                    "connection table to read.",
                    j.value("flows_detail", "fd is not running")),
        Semantic::Bad, renderer);
  }
  auto flows = j.value("flows", json::array());
  if (!flows_ok) flows = json::array();
  if (flows_ok && flows.empty()) {
    RenderNote("FLOWS",
               "fd is tracking no connections for this device",
               j.value("translated", false)
                   ? "fd answered. Its conntrack table has no entry "
                     "for this device's address, nor for any of the "
                     "translated endpoints NAT says belong to it."
                   : "fd answered; its conntrack table has no entry "
                     "whose source or destination is this address.",
               Semantic::Dim, renderer);
  } else if (flows_ok) {
    Table t;
    AddColumn(t, "DIR", Align::Left, Priority::Medium);
    AddColumn(t, "PROTO", Align::Left, Priority::Medium);
    AddColumn(t, "PEER", Align::Left, Priority::High);
    AddColumn(t, "LOCAL PORT", Align::Right, Priority::Low);
    AddColumn(t, "VIA", Align::Left, Priority::Medium);
    AddColumn(t, "STATE", Align::Left, Priority::High);
    AddColumn(t, "PACKETS", Align::Right, Priority::Medium);
    AddColumn(t, "IDLE", Align::Right, Priority::High);
    for (const auto& f : flows) {
      auto state = f.value("state", "");
      auto sem = state == "established" || state == "half-closed"
                     ? Semantic::Good
                     : Semantic::Warn;
      auto idle = f.value("idle", -1);
      AddRow(t, {
          Cell{f.value("direction", ""), Semantic::Info},
          Cell{f.value("proto", "")},
          Cell{std::format("{}:{}", f.value("peer", ""),
                           f.value("peer_port", 0))},
          Cell{std::to_string(f.value("local_port", 0))},
          // Behind a masquerade the addresses conntrack carries are
          // the gateway's; this row was matched through the NAT
          // table, and saying so is the difference between a number
          // the operator trusts and one he has to work out.
          Cell{f.value("translated", false) ? "nat" : "direct",
               f.value("translated", false) ? Semantic::Warn
                                            : Semantic::Default},
          Cell{state, sem},
          Cell{std::to_string(f.value("packets", 0))},
          Cell{idle < 0 ? "-" : Age(idle),
               idle > 60 ? Semantic::Dim : Semantic::Default},
      });
    }
    RenderFormatted(t, renderer);

    auto peers = j.value("top_peers", json::array());
    if (!peers.empty()) {
      out << "\n";
      Table p;
      AddColumn(p, "TALKING TO", Align::Left, Priority::High);
      AddColumn(p, "PACKETS", Align::Right, Priority::High);
      AddColumn(p, "SHARE", Align::Left, Priority::Medium);
      auto total = j.value("packets", 0ULL);
      for (const auto& e : peers) {
        auto n = e.value("packets", 0ULL);
        double share = total > 0 ? static_cast<double>(n) /
                                       static_cast<double>(total)
                                 : 0.0;
        // A bar, not a sparkline: this is a share of one snapshot,
        // and a sparkline would imply a series over time that we do
        // not have.
        auto width = static_cast<int>(share * 20.0 + 0.5);
        AddRow(p, {
            Cell{e.value("peer", ""), Semantic::Emphasis},
            Cell{std::to_string(n)},
            Cell{std::string(static_cast<std::size_t>(width), '#') +
                     std::format(" {:.0f}%", share * 100.0),
                 Semantic::Info},
        });
      }
      RenderFormatted(p, renderer);
    }
  }

  if (!j.value("nat_available", true)) {
    out << "\n";
    RenderNote("NAT", "unknown — fd could not be asked",
               j.value("nat_detail", ""), Semantic::Bad, renderer);
    return;
  }
  auto nat = j.value("nat", json::array());
  if (!nat.empty()) {
    out << "\n";
    Table t;
    AddColumn(t, "NAT", Align::Left, Priority::High);
    AddColumn(t, "ORIGINAL", Align::Left, Priority::High);
    AddColumn(t, "TRANSLATED", Align::Left, Priority::High);
    for (const auto& n : nat) {
      AddRow(t, {
          Cell{n.value("type", ""), Semantic::Warn},
          Cell{std::format("{}:{} -> {}:{}",
                           n.value("orig_src", ""),
                           n.value("orig_src_port", 0),
                           n.value("orig_dst", ""),
                           n.value("orig_dst_port", 0))},
          Cell{std::format("{}:{}", n.value("new_addr", ""),
                           n.value("new_port", 0)),
               Semantic::Good},
      });
    }
    RenderFormatted(t, renderer);
  }
}

auto RenderReservation(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  if (RenderDiagnostics(j, renderer)) return;
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  AddRow(t, {Cell{"action", Semantic::Info},
             Cell{j.value("action", "")}});
  AddRow(t, {Cell{"mac", Semantic::Info}, Cell{j.value("mac", "")}});
  if (j.contains("address")) {
    AddRow(t, {Cell{"address", Semantic::Info},
               Cell{j.value("address", ""), Semantic::Good}});
  }
  if (!j.value("zone", "").empty()) {
    AddRow(t, {Cell{"zone", Semantic::Info},
               Cell{j.value("zone", "")}});
  }
  AddRow(t, {Cell{"written to", Semantic::Info},
             Cell{j.value("config", "")}});
  // Writing the system configuration and making dnsmasq answer to it
  // are two different events. Through f-confd both happened; without
  // it only the first did, and calling that "applied" would be the
  // same class of overclaim as reporting a reload that never ran.
  const bool applied = j.value("applied", false);
  const bool live = j.value("via", "") == "f-confd";
  AddRow(t, {Cell{"state", Semantic::Info},
             Cell{!applied         ? "not written"
                  : live           ? "written and live (f-confd)"
                                   : "written, not yet live",
                  !applied ? Semantic::Bad
                  : live   ? Semantic::Good
                           : Semantic::Warn}});
  RenderFormatted(t, renderer);
  if (applied && !live) {
    // The generated config now *is* rewritten on this path — that
    // was the half `set reservation` used to leave out entirely. What
    // is still missing without f-confd is the restart that makes
    // dnsmasq read it, and that is what the sentence has to say.
    for (const auto& l : Wrap(
             "f-confd is not running: the reservation is in the "
             "model and in dnsmasq's generated config, but nothing "
             "restarted dnsmasq, so the running server has not read "
             "it. `systemctl restart f-dnsmasq`, or start f-confd "
             "and run `apply system`.",
             renderer.Caps().width)) {
      Prose(renderer) << l << "\n";
    }
  }
  if (!j.value("note", "").empty()) {
    for (const auto& l :
         Wrap(j.value("note", ""), renderer.Caps().width)) {
      Prose(renderer) << l << "\n";
    }
  }
}

/// `show dhcp`: per zone what the server hands out, defaults applied
/// and said to be defaults, then its reservations.
auto RenderShowDhcp(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (RenderDiagnostics(j, renderer)) return;
  const auto servers = j.value("servers", json::array());
  if (servers.empty()) {
    RenderNote("DHCP", "no DHCP server is configured",
               "`set dhcp <zone> <first>-<last>` or `set dhcp <zone> "
               "<prefix>` serves a zone. The "
               "zone needs a port with a static address first.",
               Semantic::Dim, renderer);
    return;
  }
  auto list = [](const json& arr, const char* none) {
    auto text = JoinStrings(arr);
    return text.empty() ? std::string(none) : text;
  };
  bool first = true;
  for (const auto& s : servers) {
    if (!first) renderer.Out() << "\n";
    first = false;
    Table t;
    AddColumn(t, "DHCP", Align::Left, Priority::High);
    AddColumn(t, s.value("zone", ""), Align::Left, Priority::High);
    auto row = [&](const std::string& f, const std::string& v,
                   Semantic sem = Semantic::Default) {
      AddRow(t, {Cell{f, Semantic::Info}, Cell{v, sem}});
    };
    if (!s.value("served", false)) {
      row("state",
          "NOT SERVED: no port in the zone has a static address",
          Semantic::Bad);
      RenderFormatted(t, renderer);
      continue;
    }
    row("answers on", list(s.value("interfaces", json::array()),
                           "no port"));
    row("subnet", s.value("subnet", ""));
    row("ranges", list(s.value("ranges", json::array()), "none"));
    // A pool written as a network: the addresses it stands for.
    const auto pools = s.value("pools", json::array());
    if (pools != s.value("ranges", json::array())) {
      row("hands out", list(pools, "nothing"));
    }
    row("lease", s.value("lease", ""));
    row("clients", s.value("static_only", false)
                       ? "reserved devices only"
                       : "any device",
        s.value("static_only", false) ? Semantic::Warn
                                      : Semantic::Default);
    row("gateway", s.value("gateway", "") +
                       (s.value("gateway_is_box", false)
                            ? " (this box)" : ""));
    const auto dns = s.value("dns", json::array());
    row("dns", dns.empty()
                   ? "none handed out"
                   : JoinStrings(dns) + (s.value("dns_is_box", false)
                                             ? " (this box)" : ""),
        dns.empty() ? Semantic::Warn : Semantic::Default);
    const auto ntp = s.value("ntp", json::array());
    row("ntp", ntp.empty()
                   ? "none handed out"
                   : JoinStrings(ntp) + (s.value("ntp_is_box", false)
                                             ? " (this box)" : ""),
        ntp.empty() ? Semantic::Dim : Semantic::Default);
    if (!s.value("domain", "").empty()) {
      row("domain", s.value("domain", ""));
    }
    if (!s.value("search", json::array()).empty()) {
      row("search", JoinStrings(s["search"]));
    }
    for (const auto& o : s.value("options", json::array())) {
      const auto name = o.value("name", "");
      row(std::format("option {}", o.value("code", 0)),
          name.empty() ? o.value("value", "")
                       : std::format("{} ({})", o.value("value", ""),
                                     name));
    }
    row("reservations",
        std::to_string(s.value("reservations", json::array()).size()));
    if (j.value("leases", "") == "ok") {
      row("leases held", std::to_string(s.value("leases_held", 0)));
    }
    RenderFormatted(t, renderer);
    const auto res = s.value("reservations", json::array());
    if (res.empty()) continue;
    Table r;
    AddColumn(r, "RESERVED FOR", Align::Left, Priority::High);
    AddColumn(r, "ADDRESS", Align::Left, Priority::High);
    AddColumn(r, "HOSTNAME", Align::Left, Priority::Medium);
    for (const auto& e : res) {
      AddRow(r, {Cell{e.value("mac", "")}, Cell{e.value("address", "")},
                 Cell{e.value("hostname", "").empty()
                          ? "-" : e.value("hostname", ""),
                      Semantic::Dim}});
    }
    RenderFormatted(r, renderer);
  }
}

auto RenderConsoleSetup(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  const auto fingerprint = j.value("fingerprint", std::string());
  if (j.value("action", std::string()) == "installed") {
    RenderNote("CONSOLE CERTIFICATE",
               "installed, SHA-256 " + fingerprint,
               j.value("restarted", false)
                   ? "the console was started again with it"
                   : "the console uses it from its next start",
               Semantic::Good, renderer);
    return;
  }
  // Every row fits an 80 column screen: this is printed on the box's
  // own console, where a table that has to drop a column drops the
  // code. The fingerprint is 95 characters, so it is two rows.
  Table t;
  AddColumn(t, "CONSOLE");
  AddColumn(t, "SETUP");
  AddRow(t, {Cell{"browse to"}, Cell{j.value("url", std::string("-"))}});
  if (j.value("pending", false)) {
    AddRow(t, {Cell{"setup code"},
               Cell{j.value("code", std::string()), Semantic::Warn}});
    AddRow(t, {Cell{"use it"},
               Cell{"once, on the console's setup page"}});
  } else {
    AddRow(t, {Cell{"setup code"},
               Cell{j.value("accounts", 0) > 0
                        ? "none: the box has an account (`show ui users`)"
                        : "none yet: f-confd makes one as it starts"}});
  }
  AddRow(t, {Cell{"certificate"},
             Cell{j.value("certificate", std::string()).empty()
                      ? std::string("none yet")
                      : j.value("certificate", std::string())}});
  // 16 bytes are 47 characters, and one more for the colon between.
  if (fingerprint.size() == 95) {
    AddRow(t, {Cell{"SHA-256"}, Cell{fingerprint.substr(0, 47)}});
    AddRow(t, {Cell{""}, Cell{fingerprint.substr(48)}});
  } else {
    AddRow(t, {Cell{"SHA-256"},
               Cell{fingerprint.empty() ? std::string("-") : fingerprint}});
  }
  // The box's SSH host keys, for whoever's first `ssh` asks whether
  // the fingerprint is right: SHA256:... fits the 80 columns.
  for (const auto& h : j.value("ssh_host_keys", json::array())) {
    AddRow(t, {Cell{"SSH " + h.value("family", std::string())},
               Cell{h.value("fingerprint", std::string())}});
  }
  RenderFormatted(t, renderer);
  if (const auto clash = j.value("lan_clash", std::string());
      !clash.empty()) {
    RenderNote("NETWORK", "the LAN and the uplink are one network", clash,
               Semantic::Bad, renderer);
  }
}

/// A time in seconds since the epoch as `2026-12-08 14:05 UTC`.
auto UtcMinute(std::int64_t s) -> std::string {
  if (s <= 0) return "-";
  const auto t = static_cast<std::time_t>(s);
  std::tm tm{};
  ::gmtime_r(&t, &tm);
  return std::format("{:04}-{:02}-{:02} {:02}:{:02} UTC", tm.tm_year + 1900,
                     tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min);
}

/// `show update` and what the `update` verbs answer: the box's own
/// update, as f-update reports it.
auto RenderUpdate(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  if (!j.contains("installed")) {
    // A request's answer: what was started.
    RenderNote("UPDATE", j.value("message", std::string("started")),
               "`show update` follows it; the journal has every step "
               "(journalctl -u f-update)",
               Semantic::Good, renderer);
    return;
  }
  auto str = [&j](const char* k) {
    return j.contains(k) && j[k].is_string() ? j[k].get<std::string>()
                                             : std::string();
  };
  Table t;
  AddColumn(t, "UPDATE");
  AddColumn(t, "");
  AddRow(t, {Cell{"installed"},
             Cell{str("installed").empty() ? std::string("not a package")
                                           : str("installed")}});
  AddRow(t, {Cell{"channel"}, Cell{str("channel")}});
  AddRow(t, {Cell{"repository"}, Cell{str("repository")}});
  AddRow(t, {Cell{"key"},
             j.value("key_present", false)
                 ? Cell{str("key")}
                 : Cell{"none: this build carries no repository key",
                        Semantic::Bad}});
  const auto& check = j["last_check"];
  if (check.is_object()) {
    const bool ok = check.value("ok", false);
    AddRow(t, {Cell{"last check"},
               Cell{UtcMinute(check.value("at_s", std::int64_t{0})) +
                        (ok ? std::string()
                            : " FAILED: " + check.value("error",
                                                        std::string())),
                    ok ? Semantic::Default : Semantic::Bad}});
  } else {
    AddRow(t, {Cell{"last check"}, Cell{"never: `update check`"}});
  }
  const auto& avail = j["available"];
  AddRow(t, {Cell{"available"},
             avail.is_object()
                 ? Cell{avail.value("version", std::string()),
                        Semantic::Warn}
                 : Cell{"nothing newer"}});
  const auto phase = str("phase");
  const auto& pending = j["pending"];
  if (pending.is_object() && phase == "confirming") {
    const auto left = pending.value("left_s", std::int64_t{0});
    AddRow(t, {Cell{"WAITING"},
               Cell{std::format("{} from {}: goes back in {}:{:02} unless "
                                "confirmed",
                                pending.value("to", std::string()),
                                pending.value("from", std::string()),
                                left / 60, left % 60),
                    Semantic::Warn}});
  } else if (phase != "idle" && !phase.empty()) {
    AddRow(t, {Cell{"now"}, Cell{phase + ": " + str("step"),
                                 Semantic::Warn}});
  }
  if (j["last"].is_object()) {
    const auto& last = j["last"];
    const auto outcome = last.value("outcome", std::string());
    const bool bad = outcome == "failed" || outcome == "refused" ||
                     outcome == "rolled-back" ||
                     outcome == "rollback-failed";
    AddRow(t, {Cell{"last"},
               Cell{std::format("{} {}: {}", last.value("verb", std::string()),
                                outcome,
                                last.value("message", std::string())),
                    bad ? Semantic::Bad : Semantic::Default}});
  }
  const auto& sec = j["security"];
  if (sec.is_object()) {
    std::string words =
        sec.value("automatic", false)
            ? std::string("unattended-upgrades installs them")
            : std::string("NOT automatic: nothing installs them");
    if (sec["pending"].is_number()) {
      words += std::format(", {} waiting", sec["pending"].get<int>());
    }
    AddRow(t, {Cell{"Debian security"},
               Cell{words, sec.value("automatic", false)
                               ? Semantic::Default
                               : Semantic::Warn}});
  }
  RenderFormatted(t, renderer);
  if (!str("feature_off").empty()) {
    RenderNote("UPDATES", "turned off on this box", str("feature_off"),
               Semantic::Dim, renderer);
  }
  if (avail.is_object() &&
      !avail.value("changes", std::string()).empty()) {
    Prose(renderer) << "\nWhat " << avail.value("version", std::string())
                    << " changes:\n";
    std::istringstream lines(avail.value("changes", std::string()));
    for (std::string line; std::getline(lines, line);) {
      for (const auto& l : Wrap(line, renderer.Caps().width)) {
        Prose(renderer) << l << "\n";
      }
    }
  }
}

/// `show backups` and what the `backup` verbs answer: the backups the
/// box keeps by itself (deploy/f_backup.py), as f-confd reports them.
auto RenderBackups(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  auto str = [](const json& o, const char* k) {
    return o.contains(k) && o[k].is_string() ? o[k].get<std::string>()
                                             : std::string();
  };
  if (!j.contains("backups")) {
    // A verb's answer: what was done.
    std::string words = str(j, "message");
    if (words.empty() && !str(j, "id").empty()) {
      words = str(j, "skipped").empty()
                  ? "backup " + str(j, "id") + " taken"
                  : str(j, "skipped");
    }
    // A warning is said by the shell itself, under the note.
    RenderNote("BACKUP", words.empty() ? std::string("done") : words,
               str(j, "warning").empty() ? "`show backups` lists them" : "",
               str(j, "warning").empty() ? Semantic::Good : Semantic::Warn,
               renderer);
    return;
  }
  const auto& cfg = j.contains("config") ? j["config"] : json::object();
  const auto mode = str(cfg, "schedule");
  std::string when = "off";
  if (mode == "daily") when = "daily at " + str(cfg, "at");
  if (mode == "weekly") {
    when = "weekly on " + str(cfg, "day") + " at " + str(cfg, "at");
  }
  if (mode == "change") when = "after every applied change";
  const auto keep_last = cfg.value("keep_last", 0);
  const auto keep_days = cfg.value("keep_days", 0);
  std::string keep;
  if (keep_last > 0) keep = std::format("the last {}", keep_last);
  if (keep_days > 0) {
    keep += std::format("{}{} days", keep.empty() ? "" : ", and ",
                        keep_days);
  }
  Table head;
  AddColumn(head, "BACKUPS");
  AddColumn(head, "");
  AddRow(head, {Cell{"schedule"}, Cell{when}});
  if (j.value("next_s", std::int64_t{0}) > 0) {
    AddRow(head, {Cell{"next"},
                  Cell{UtcMinute(j.value("next_s", std::int64_t{0}))}});
  }
  AddRow(head, {Cell{"keep"}, Cell{keep.empty() ? "-" : keep}});
  AddRow(head, {Cell{"stored in"}, Cell{str(j, "store")}});
  if (!str(j, "feature_off").empty()) {
    AddRow(head, {Cell{"off"}, Cell{str(j, "feature_off"), Semantic::Dim}});
  }
  if (!str(j, "config_error").empty()) {
    AddRow(head, {Cell{"error"}, Cell{str(j, "config_error"), Semantic::Bad}});
  }
  RenderFormatted(head, renderer);
  if (j["backups"].empty()) {
    Prose(renderer) << "\nNo backup on this box yet: `backup now`.\n";
    return;
  }
  Prose(renderer) << "\n";
  Table t;
  AddColumn(t, "ID");
  AddColumn(t, "WHEN");
  AddColumn(t, "TRIGGER");
  AddColumn(t, "SIZE");
  AddColumn(t, "VERSION");
  AddColumn(t, "DIGEST");
  for (const auto& b : j["backups"]) {
    auto trigger = str(b, "trigger");
    if (trigger == "manual" && !str(b, "by").empty()) {
      trigger += " (" + str(b, "by") + ")";
    }
    AddRow(t, {Cell{str(b, "id")},
               Cell{UtcMinute(b.value("at_s", std::int64_t{0}))},
               Cell{trigger},
               Cell{std::format("{} B", b.value("size", std::int64_t{0}))},
               Cell{str(b, "version")},
               Cell{str(b, "digest").substr(0, 12)}});
  }
  RenderFormatted(t, renderer);
}

/// `show history` and what the `history` verbs answer.
auto RenderHistory(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  auto str = [](const json& o, const char* k) {
    return o.is_object() && o.contains(k) && o[k].is_string()
               ? o[k].get<std::string>()
               : std::string();
  };
  if (j.contains("diff")) {
    // One commit.
    Table t;
    AddColumn(t, "COMMIT");
    AddColumn(t, "");
    AddRow(t, {Cell{"commit"}, Cell{str(j, "sha")}});
    AddRow(t, {Cell{"author"},
               Cell{str(j, "author") + " <" + str(j, "email") + ">"}});
    AddRow(t, {Cell{"when"},
               Cell{UtcMinute(j.value("at_s", std::int64_t{0}))}});
    RenderFormatted(t, renderer);
    Prose(renderer) << "\n" << str(j, "body") << "\n" << str(j, "diff");
    return;
  }
  if (!j.contains("commits")) {
    std::string words = str(j, "message");
    RenderNote("HISTORY", words.empty() ? std::string("done") : words,
               str(j, "public_key").empty()
                   ? std::string("`show history` says how the push went")
                   : "Add this deploy key to the remote, with write "
                     "access:\n" + str(j, "public_key"),
               Semantic::Good, renderer);
    return;
  }
  const auto& st = j.contains("status") ? j["status"] : json::object();
  if (st.is_object() && !st.empty()) {
    Table head;
    AddColumn(head, "HISTORY");
    AddColumn(head, "");
    AddRow(head, {Cell{"repository"}, Cell{str(st, "repository")}});
    AddRow(head, {Cell{"commits"},
                  Cell{std::to_string(st.value("commits", 0))}});
    if (str(st, "remote").empty()) {
      AddRow(head, {Cell{"remote"}, Cell{"none: `set history remote`"}});
    } else {
      AddRow(head, {Cell{"remote"}, Cell{str(st, "remote")}});
      AddRow(head, {Cell{"branch"}, Cell{str(st, "branch")}});
      const auto& push = st.contains("push") ? st["push"] : json::object();
      const auto err = str(push, "error");
      AddRow(head, {Cell{"push"},
                    !err.empty()
                        ? Cell{"FAILED: " + err, Semantic::Bad}
                    : st.value("behind", false)
                        ? Cell{"behind", Semantic::Warn}
                        : Cell{"up to date, " +
                                   UtcMinute(push.value(
                                       "pushed_s", std::int64_t{0})),
                               Semantic::Good}});
      for (const auto& k : st.value("host_keys", json::array())) {
        AddRow(head, {Cell{"host key"}, Cell{k.get<std::string>()}});
      }
      AddRow(head, {Cell{"deploy key"}, Cell{str(st, "public_key")}});
    }
    RenderFormatted(head, renderer);
    Prose(renderer) << "\n";
  }
  Table t;
  AddColumn(t, "COMMIT");
  AddColumn(t, "WHEN");
  AddColumn(t, "WHO");
  AddColumn(t, "CHANGE");
  for (const auto& c : j["commits"]) {
    AddRow(t, {Cell{str(c, "short")},
               Cell{UtcMinute(c.value("at_s", std::int64_t{0}))},
               Cell{str(c, "author")}, Cell{str(c, "subject")}});
  }
  RenderFormatted(t, renderer);
}

/// One key as `show ssh keys` lists it.
auto SshKeyRow(const json& k) -> std::vector<Cell> {
  const auto added = k.value("added", std::string());
  return {Cell{k.value("fingerprint", std::string())},
          Cell{std::format("{} {}", k.value("bits", 0),
                           k.value("type", std::string()))},
          Cell{k.value("comment", std::string())},
          Cell{added.substr(0, 10) + " " +
               k.value("added_by", std::string())}};
}

/// `show ssh`: f's sshd settings, where the policy admits them, the
/// box's host keys and who has SSH.
auto RenderSsh(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  Table t;
  AddColumn(t, "SSH");
  AddColumn(t, "");
  const bool managed = j.value("managed", false);
  AddRow(t, {Cell{"managed by"},
             managed ? Cell{"f (system.yaml, ssh:)"}
                     : Cell{"the system: f writes nothing for sshd "
                            "(`set ssh enabled on` hands it to f)",
                            Semantic::Warn}});
  AddRow(t, {Cell{"sshd"},
             Cell{j.value("service", std::string("-")),
                  j.value("service", std::string()) == "active"
                      ? Semantic::Good
                      : Semantic::Warn}});
  if (managed) {
    AddRow(t, {Cell{"enabled"},
               Cell{j.value("enabled", true) ? "on" : "off"}});
    AddRow(t, {Cell{"port"}, Cell{std::to_string(j.value("port", 22))}});
    AddRow(t, {Cell{"passwords"}, Cell{j.value("password", std::string())}});
    AddRow(t, {Cell{"root login"},
               Cell{j.value("root_login", std::string())}});
  }
  for (const auto& z : j.value("zones", json::array())) {
    const bool admits = z.value("admits", false);
    const bool uplink = z.value("uplink", false);
    AddRow(t, {Cell{"zone " + z.value("zone", std::string())},
               Cell{!admits  ? std::string("not admitted by the policy")
                    : uplink ? std::string("ADMITTED from the uplink")
                             : std::string("admitted by the policy"),
                    !admits  ? Semantic::Dim
                    : uplink ? Semantic::Bad
                             : Semantic::Good}});
  }
  for (const auto& h : j.value("host_keys", json::array())) {
    AddRow(t, {Cell{"host key " + h.value("family", std::string())},
               Cell{h.value("fingerprint", std::string())}});
  }
  for (const auto& a : j.value("accounts", json::array())) {
    const auto state = a.value("state", std::string());
    AddRow(t, {Cell{"account " + a.value("name", std::string())},
               Cell{std::format("{}, {} key{}: {}",
                                a.value("role", std::string()),
                                a.value("keys", 0),
                                a.value("keys", 0) == 1 ? "" : "s",
                                state == "active"
                                    ? std::string("signs in with a key")
                                    : a.value("detail", state)),
                    state == "active"  ? Semantic::Default
                    : state == "error" ? Semantic::Bad
                                       : Semantic::Dim}});
  }
  if (j.contains("root_keys")) {
    AddRow(t, {Cell{"root (break-glass)"},
               Cell{std::format("{} key{} on f's list, {} in {}",
                                j.value("root_keys", 0),
                                j.value("root_keys", 0) == 1 ? "" : "s",
                                j.value("root_file_keys", 0),
                                j.value("root_file", std::string()))}});
  }
  RenderFormatted(t, renderer);
  if (const auto n = j.value("note", std::string()); !n.empty()) {
    RenderNote("SSH", n, "", Semantic::Dim, renderer);
  }
}

/// `show ssh keys`, and what adding or removing one answers.
auto RenderSshKeys(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  if (j.contains("added")) {
    const auto n = j["added"].size();
    std::string said = std::format("{} key{} added to {}", n,
                                   n == 1 ? "" : "s",
                                   j.value("who", std::string()));
    for (const auto& fp : j.value("already", json::array())) {
      said += "; already there: " + fp.get<std::string>();
    }
    RenderNote("SSH KEY", said,
               j.value("sync_error", std::string()).empty()
                   ? std::string("the account is up to date")
                   : "the account sync failed: " +
                         j.value("sync_error", std::string()),
               j.value("sync_error", std::string()).empty() ? Semantic::Good
                                                            : Semantic::Bad,
               renderer);
    return;
  }
  if (j.contains("removed")) {
    RenderNote("SSH KEY",
               std::format("{} removed from {}",
                           j["removed"].value("fingerprint", std::string()),
                           j.value("who", std::string())),
               j.value("sync_error", std::string()), Semantic::Good,
               renderer);
    return;
  }
  Table t;
  AddColumn(t, "WHO");
  AddColumn(t, "FINGERPRINT");
  AddColumn(t, "KEY");
  AddColumn(t, "COMMENT");
  AddColumn(t, "ADDED");
  std::size_t rows = 0;
  for (const auto& [name, u] : j.value("users", json::object()).items()) {
    for (const auto& k : u.value("keys", json::array())) {
      auto row = SshKeyRow(k);
      row.insert(row.begin(),
                 Cell{name + " (" + u.value("role", std::string()) + ")"});
      AddRow(t, row);
      ++rows;
    }
  }
  for (const auto& k : j.value("root", json::array())) {
    auto row = SshKeyRow(k);
    row.insert(row.begin(), Cell{"root (break-glass)", Semantic::Warn});
    AddRow(t, row);
    ++rows;
  }
  if (rows == 0) {
    RenderNote("SSH KEYS", "none",
               "`add ssh key <user> <key>` adds one: the line of a .pub "
               "file",
               Semantic::Dim, renderer);
    return;
  }
  RenderFormatted(t, renderer);
}

auto RenderUiUsers(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  if (j.contains("users")) {
    if (j["users"].empty()) {
      RenderNote("UI ACCOUNTS",
                 "none: the web UI serves nothing until `set ui user "
                 "<name> role admin` creates one",
                 "", Semantic::Warn, renderer);
      return;
    }
    Table t;
    AddColumn(t, "USER");
    AddColumn(t, "ROLE");
    for (const auto& u : j["users"]) {
      AddRow(t, {Cell{u.value("user", "")}, Cell{u.value("role", "")}});
    }
    RenderFormatted(t, renderer);
    return;
  }
  const auto action = j.value("action", std::string("done"));
  auto headline = std::format("{} {}", j.value("user", ""), action);
  if (j.contains("role")) {
    headline += std::format(" ({})", j["role"].get<std::string>());
  }
  std::string detail = j.value("note", std::string());
  if (j.contains("warning")) {
    detail += (detail.empty() ? "" : "\n") +
              std::string("warning: ") + j["warning"].get<std::string>();
  }
  RenderNote("UI ACCOUNT", headline, detail,
             j.contains("warning") ? Semantic::Warn : Semantic::Good,
             renderer);
}

auto RenderSimpleOk(const Response& resp,
                    Renderer& renderer) -> void {
  auto j = ParseData(resp);
  // show_config renders file contents directly.
  if (j.contains("files")) {
    auto& out = renderer.Out();
    for (const auto& f : j["files"]) {
      out << "## " << f.value("path", "") << "\n";
      out << f.value("content", "") << "\n";
    }
    return;
  }
  // show_diff renders the diff directly.
  if (j.contains("diff")) {
    renderer.Out() << j["diff"].get<std::string>()
                   << "\n";
    return;
  }
  // show_commits renders the commit list.
  if (j.contains("commits")) {
    auto& commits = j["commits"];
    if (commits.empty()) {
      renderer.Out() << "no commits yet\n";
    }
    return;
  }
  Table t;
  AddColumn(t, "RESULT");
  std::string msg = "ok";
  if (j.contains("status")) {
    msg = j["status"].get<std::string>();
  }
  if (j.contains("reload")) {
    msg += " (" + j["reload"].get<std::string>() + ")";
  }
  if (j.contains("files_restored")) {
    msg += std::format(" ({} files restored)",
                       j["files_restored"].get<int>());
  }
  AddRow(t, {Cell{msg, Semantic::Good}});
  RenderFormatted(t, renderer);
}

auto RenderShowFiles(const Response& resp,
                     Renderer& renderer) -> void {
  auto j = ParseData(resp);
  auto files = j.value("files", json::array());
  if (files.empty()) {
    Table t;
    AddColumn(t, "FILES");
    AddRow(t, {Cell{"no .fw files found", Semantic::Dim}});
    RenderFormatted(t, renderer);
    return;
  }
  Table t;
  AddColumn(t, "FILE", Align::Left, Priority::High);
  AddColumn(t, "SIZE", Align::Right, Priority::Medium);
  AddColumn(t, "LINES", Align::Right, Priority::Medium);
  for (const auto& f : files) {
    AddRow(t, {
        Cell{f.value("name", ""), Semantic::Emphasis},
        Cell{f.value("size", "")},
        Cell{std::to_string(f.value("lines", 0))},
    });
  }
  RenderFormatted(t, renderer);
}

auto RenderEdit(const Response& resp,
                Renderer& renderer) -> void {
  auto j = ParseData(resp);
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);

  if (j.contains("file")) {
    AddRow(t, {Cell{"file", Semantic::Info},
               Cell{j["file"].get<std::string>()}});
  }
  bool changed = j.value("changed", false);
  AddRow(t, {Cell{"changed", Semantic::Info},
             Cell{changed ? "yes" : "no",
                  changed ? Semantic::Good
                          : Semantic::Dim}});
  if (j.contains("editor") && j["editor"].is_string()) {
    AddRow(t, {Cell{"editor", Semantic::Info},
               Cell{j["editor"].get<std::string>(), Semantic::Dim}});
  }
  if (j.value("sandboxed", false)) {
    AddRow(t, {Cell{"ran as", Semantic::Info},
               Cell{"an unprivileged user in a sandbox", Semantic::Dim}});
  }
  RenderFormatted(t, renderer);
  // What this edit changed, against the file as it was before it: the
  // operator reads it before the change goes anywhere near `commit`.
  const auto diff = j.value("diff", std::string());
  auto& out = Prose(renderer);
  if (!diff.empty()) out << "\n" << diff;
  if (j.value("validated", false) && j.value("edited", false)) {
    out << "\nfwl check passed and the change is in the candidate: "
           "`show diff` shows all of it, `commit confirmed` installs "
           "it with a confirm window, `rollback candidate` takes it "
           "back.\n";
  }
  if (j.contains("note") && j["note"].is_string()) {
    out << j["note"].get<std::string>() << "\n";
  }
}

/// The units the model implies, as systemd reported them AFTER the
/// apply.
///
/// This is a different claim from the `applied` row above it, and the
/// difference is the point: `applied` says the document was installed,
/// this says whether the service it binds is running. Before the apply
/// path owned unit lifecycle, `applied: yes` was the only thing an
/// operator saw and it was true of a box serving nothing.
///
/// Every value here comes from `systemctl show` after the action, so a
/// row cannot agree with the model by construction.
auto AddServiceRows(Table* t, const json& j) -> void {
  if (!j.contains("services") || !j["services"].is_array()) return;
  for (const auto& s : j["services"]) {
    const bool ok = s.value("ok", false);
    // Whether a row has anything to say is `UnitOutcome::Silent()`'s
    // judgement, carried here rather than re-derived: two renderers
    // with their own copy of "when to stay quiet" is two ways to lose
    // a finding.
    if (s.value("quiet", false)) continue;
    auto sem = Semantic::Bad;
    if (ok) {
      sem = s.value("action", "") == "nothing to do" ? Semantic::Dim
                                                     : Semantic::Good;
    }
    AddRow(*t, {Cell{"service", Semantic::Info},
                Cell{s.value("summary", ""), sem}});
  }
}

auto RenderIfaceConfig(const Response& resp,
                       Renderer& renderer) -> void {
  auto j = ParseData(resp);
  // A refused edit comes back Ok with `applied: false` and the
  // validation findings beside it. Rendering only the table turned a
  // named diagnostic — `SC031: zone 'dmz' asks for `ra` and no
  // interface in it carries a v6 prefix` — into a row reading
  // `applied: no`, which is the outcome without the reason.
  if (!j.value("applied", true) &&
      RenderDiagnostics(j, renderer)) {
    renderer.Out() << "nothing was changed\n";
    return;
  }
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  auto row = [&](const std::string& f, const std::string& v,
                 Semantic sem = Semantic::Default) {
    AddRow(t, {Cell{f, Semantic::Info}, Cell{v, sem}});
  };
  if (j.contains("interface")) {
    row("interface", j["interface"].get<std::string>(),
        Semantic::Emphasis);
  }
  if (j.contains("host") && j["host"].is_string()) {
    row("host", j["host"].get<std::string>(), Semantic::Emphasis);
  }
  if (j.contains("zone")) {
    row("zone", j["zone"].get<std::string>(), Semantic::Emphasis);
  }
  if (j.contains("action")) {
    row("action", j["action"].get<std::string>());
  }
  if (j.contains("value")) {
    row("value", j["value"].get<std::string>());
  }
  bool applied = j.value("applied", false);
  row("applied", applied ? "yes" : "no",
      applied ? Semantic::Good : Semantic::Warn);
  bool persisted = j.value("persisted", false);
  row("persisted", persisted ? j.value("config", "yes")
                             : "no",
      persisted ? Semantic::Good : Semantic::Dim);
  // "in the configuration" and "on the wire" are different claims, so
  // they get different rows.
  if (j.contains("activated")) {
    bool live = j["activated"].get<bool>();
    row("reloaded", live ? "yes" : "no",
        live ? Semantic::Good : Semantic::Warn);
  }
  if (j.contains("via")) {
    row("applied via", j["via"].get<std::string>(),
        j["via"] == "f-confd" ? Semantic::Good : Semantic::Warn);
  }
  if (j.contains("commit_id") &&
      !j["commit_id"].get<std::string>().empty()) {
    row("revision", j["commit_id"].get<std::string>());
  }
  if (j.contains("warning")) {
    row("warning", j["warning"].get<std::string>(),
        Semantic::Warn);
  }
  AddServiceRows(&t, j);
  if (j.contains("activation_note")) {
    row("note", j["activation_note"].get<std::string>(),
        Semantic::Warn);
  }
  if (j.contains("note")) {
    row("note", j["note"].get<std::string>(), Semantic::Info);
  }
  RenderFormatted(t, renderer);
}

/// `show editor`: what `set editor` chose, and every editor it may
/// choose with whether this box has it and the package that does.
auto RenderShowEditor(const Response& resp, Renderer& renderer) -> void {
  auto j = ParseData(resp);
  const auto chosen = j.value("editor", std::string());
  Table t;
  AddColumn(t, "EDITOR", Align::Left, Priority::High);
  AddColumn(t, "INSTALLED", Align::Left, Priority::High);
  AddColumn(t, "PROGRAM", Align::Left, Priority::Medium);
  AddColumn(t, "PACKAGE", Align::Left, Priority::Medium);
  for (const auto& e : j.value("editors", json::array())) {
    const auto name = e.value("name", std::string());
    const bool here = e.value("installed", false);
    AddRow(t, {Cell{name == chosen ? name + " (configured)" : name,
                    name == chosen ? Semantic::Good : Semantic::Default},
               Cell{here ? "yes" : "no",
                    here ? Semantic::Good : Semantic::Dim},
               Cell{e.value("path", std::string()), Semantic::Dim},
               Cell{e.value("package", std::string()), Semantic::Dim}});
  }
  RenderFormatted(t, renderer);
  auto& out = Prose(renderer);
  if (chosen.empty()) {
    out << "No editor is configured, so `edit` has none to run: "
           "`set editor <name>` chooses one for everybody on this box.\n";
  } else if (!j.value("installed", false)) {
    out << std::format(
        "The configured editor, {}, is not installed: `apt install {}`, "
        "or `set editor` another.\n",
        chosen, j.value("package", std::string()));
  }
}

/// `configure` / `configure force`.
///
/// The body is the session id on the first line and, when this
/// `configure` displaced somebody, three `!key=value` lines after it.
/// Those lines are the operator-facing half of "a takeover never
/// silently discards anybody's edits" — printing only "ok" here would
/// leave the box having quietly ended another operator's session.
auto RenderConfigure(const Response& resp,
                     Renderer& renderer) -> void {
  std::string body(resp.data.begin(), resp.data.end());
  std::string displaced;
  std::string session;
  std::string state;
  std::string stash;
  std::istringstream ss(body);
  std::string line;
  bool first = true;
  while (std::getline(ss, line)) {
    if (first) {
      first = false;
      continue;
    }
    if (line.starts_with("!displaced_session=")) {
      session = line.substr(std::strlen("!displaced_session="));
    } else if (line.starts_with("!displaced_state=")) {
      state = line.substr(std::strlen("!displaced_state="));
    } else if (line.starts_with("!displaced=")) {
      displaced = line.substr(std::strlen("!displaced="));
    } else if (line.starts_with("!stashed=")) {
      stash = line.substr(std::strlen("!stashed="));
    }
  }
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  AddRow(t, {Cell{"configure", Semantic::Info},
             Cell{"candidate open", Semantic::Good}});
  if (!displaced.empty()) {
    // A takeover and a reclaim are not the same event and must not
    // read as one: the first ends a colleague's live session, the
    // second cleans up after a connection that dropped.
    AddRow(t, {Cell{state.empty() ? "displaced" : state.c_str(),
                    Semantic::Warn},
               Cell{std::format("{} (session {})", displaced, session),
                    Semantic::Warn}});
    AddRow(t, {Cell{"their starting state", Semantic::Info},
               Cell{stash.empty() ? "not recorded" : stash,
                    Semantic::Dim}});
    AddRow(t, {Cell{"note", Semantic::Info},
               Cell{"their uncommitted edits are in the .fw files — "
                    "`show diff` is against the state they started "
                    "from",
                    Semantic::Dim}});
  }
  RenderFormatted(t, renderer);
}

auto RenderConfigureLock(const Response& resp,
                         Renderer& renderer) -> void {
  auto j = ParseData(resp);
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  if (j.value("held", false) == false && !j.contains("cleared")) {
    AddRow(t, {Cell{"configure mode", Semantic::Info},
               Cell{"free", Semantic::Good}});
  }
  for (const auto& [key, label] :
       {std::pair<const char*, const char*>{"holder", "held by"},
        {"previous_holder", "was held by"},
        {"session", "session"},
        {"previous_session", "session"},
        {"since", "since"},
        {"client_pid", "their process"},
        {"client_host", "on host"},
        {"editor", "editor open"},
        {"stash", "starting state stashed"}}) {
    if (!j.contains(key)) continue;
    const auto& v = j[key];
    std::string text = v.is_string() ? v.get<std::string>() : v.dump();
    if (text.empty()) continue;
    AddRow(t, {Cell{label, Semantic::Info}, Cell{text, Semantic::Dim}});
  }
  // Three-valued, and rendered as three different words: a screen that
  // cannot tell "typing" from "unreachable" is the defect.
  if (j.contains("holder_state")) {
    const auto state = j["holder_state"].get<std::string>();
    AddRow(t, {Cell{"their session", Semantic::Info},
               Cell{state == "alive" ? "still running"
                    : state == "gone"
                        ? "gone — the lock is stale"
                        : "cannot tell from here",
                    state == "alive"  ? Semantic::Good
                    : state == "gone" ? Semantic::Warn
                                      : Semantic::Warn}});
  }
  if (j.value("cleared", false)) {
    AddRow(t, {Cell{"released", Semantic::Info},
               Cell{"yes", Semantic::Good}});
  }
  if (j.contains("stashes") && !j["stashes"].empty()) {
    for (const auto& s : j["stashes"]) {
      AddRow(t, {Cell{"stash", Semantic::Info},
                 Cell{s.get<std::string>(), Semantic::Dim}});
    }
  }
  RenderFormatted(t, renderer);
}

/// `show log`: the lines as the shell prints them itself
/// (log_command.h), one JSON line an entry under `--format json`.
///
/// At a terminal with no pipe after it they are written to the
/// terminal at once rather than handed to the shell to show: the
/// shell would page an answer longer than the screen from its top, and
/// a log is read from its bottom, the newest line just above the
/// prompt. Through a pipe (`| grep`, `| tail`, `| less`) they go where
/// the pipe takes them: one line an entry, so a filter keeps or drops
/// an entry whole, and the caption and the header marked as structure
/// (render/line_marks.h), so `| grep` keeps them.
auto RenderShowLog(const Response& resp,
                   Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  const auto entries = LogEntries(j);
  const bool piped = cli::render::LineMarksOn();
  auto& out = !piped && renderer.Caps().is_tty ? std::cout : renderer.Out();
  if (renderer.Format() == cli::render::OutputFormat::Json ||
      renderer.Format() == cli::render::OutputFormat::Yaml) {
    for (const auto& e : entries) out << LogJsonLine(e) << "\n";
    return;
  }
  auto style = LogStyleFor(renderer.Caps(), renderer.GetTheme());
  style.zone = j.value("zone", std::string());
  if (piped) style.width = 0;
  const auto dim = style.theme ? cli::render::FgAnsi(style.theme->dim)
                               : std::string();
  auto said = [&](const std::string& line, char mark) {
    return cli::render::MarkLines(
        std::format("{}{}{}\n", dim, line, dim.empty() ? "" : "\x1b[0m"),
        1, mark);
  };
  if (const auto note = j.value("note", std::string()); !note.empty()) {
    out << said("  " + note, cli::render::kNoticeMark);
  }
  if (entries.empty()) {
    LogRequest r;
    if (j.contains("request") && j["request"].is_object()) {
      const auto& q = j["request"];
      r.units = q.value("units", std::vector<std::string>{});
      r.priority = q.value("priority", 6);
      r.grep = q.value("grep", std::string());
      r.since = q.value("since", std::string());
      r.until = q.value("until", std::string());
    }
    const auto caption = j.value("caption", std::string());
    out << said(caption.empty()
                    ? "  " + LogNothingMatched(r)
                    : std::format("  no log lines match ({})", caption),
                cli::render::kNoticeMark);
    return;
  }
  std::string head;
  if (const auto caption = j.value("caption", std::string());
      !caption.empty()) {
    head += std::format(" {}{}{}\n", dim, caption,
                        dim.empty() ? "" : "\x1b[0m");
  }
  head += FormatLogHeader(style);
  out << cli::render::MarkLines(
      head, static_cast<std::size_t>(std::count(head.begin(), head.end(),
                                                '\n')));
  for (const auto& e : entries) out << FormatLogEntry(e, style);
  out << std::flush;
}

/// Diagnostics render the way FWL renders a bad policy: named,
/// located, refused — and never collapsed into "invalid config".
/// A daemon setting that was changed and (usually) written down.
///
/// These verbs used to print nothing at all on success. Silence is
/// the wrong answer twice over: it does not confirm the new value,
/// and it hides the case that matters most -- applied to the running
/// process but NOT written to the config file, which looks identical
/// to success until the box reboots back to the old setting.
auto RenderDaemonSetting(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  auto& out = renderer.Out();
  if (!j.is_object()) return;
  if (RenderDiagnostics(j, renderer)) return;

  if (j.contains("timeouts") && j.contains("gc_interval_s")) {
    const auto set = j.value("set", std::string{});
    const auto& by_kind = j["timeouts"];
    if (set == "gc_interval") {
      out << std::format("conntrack: idle flows are swept every {}s\n",
                         j["gc_interval_s"].get<int64_t>());
    } else if (set == "timeout") {
      out << std::format(
          "conntrack: every kind of flow but a closed TCP one now "
          "expires after {}s idle\n",
          by_kind.value("tcp_established", 0));
    } else {
      std::string kind = set;
      std::replace(kind.begin(), kind.end(), '_', '-');
      out << std::format("conntrack: an idle {} flow expires after "
                         "{}s\n",
                         kind, by_kind.value(set, 0));
    }
    if (!j.value("persisted", true)) {
      out << "  " << j.value("note", std::string{}) << "\n";
    }
    out << "  `show conntrack settings` lists every timeout\n";
    // Saying so matters: on a policy that never reads
    // conntrack(pkt).state there is no table, and a timeout set on
    // one that does not exist looks exactly like one that works.
    if (j.contains("enabled") && !j["enabled"].get<bool>()) {
      out << "  the loaded policy tracks no connections, so nothing "
             "uses this yet\n";
    }
  } else if (j.contains("level")) {
    out << std::format("log level is now {}\n",
                       j["level"].get<std::string>());
  } else if (j.contains("enabled")) {
    const bool on = j["enabled"].get<bool>();
    const auto secs = j.value("interval_s", 0);
    if (on) {
      const auto src = j.value("source", std::string{});
      out << std::format(
          "autoreload is on — {} is checked every {}s and goes live "
          "without `commit`\n",
          src.empty() ? "the source file" : src, secs);
    } else {
      out << "autoreload is off — `reload firewall` is the only way "
             "in\n";
    }
    if (j.contains("changed") && !j["changed"].get<bool>()) {
      out << "  (it was already)\n";
    }
  }

  if (j.value("persisted", true)) {
    out << "  written to the config file; it survives a restart\n";
  } else {
    out << std::format("  NOT persisted: {}\n",
                       j.value("note", "reason unknown"));
  }
}

/// Where traffic goes.
/// Milliseconds, to one decimal, from fd's microseconds.
auto Millis(int64_t us) -> std::string {
  return std::format("{:.1f} ms", static_cast<double>(us) / 1000.0);
}

/// `table add|del|replace|reload` -- what fd changed, and where it is
/// written down.
///
/// A refusal never reaches here: fd answers it with `error`, the
/// transport turns that into an error envelope, and the shell prints it
/// and exits non-zero. So everything below is a write that happened,
/// or one that had nothing to do -- and that second case is said, not
/// left to look like the first.
auto RenderTableWrite(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  const auto added = j.value("added", 0);
  const auto removed = j.value("removed", 0);
  // A value table's present key given a new identity: changed in place,
  // which is neither an add nor a remove.
  const auto updated = j.value("updated", 0);
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  auto row = [&](const std::string& f, const std::string& v,
                 Semantic sem = Semantic::Default) {
    AddRow(t, {Cell{f, Semantic::Info}, Cell{v, sem}});
  };
  row("table", j.value("table", ""), Semantic::Emphasis);
  row("op", j.value("op", ""));
  row("added", std::to_string(added),
      added > 0 ? Semantic::Good : Semantic::Default);
  if (updated > 0) {
    row("updated", std::to_string(updated), Semantic::Warn);
  }
  row("removed", std::to_string(removed),
      removed > 0 ? Semantic::Warn : Semantic::Default);
  row("unchanged", std::to_string(j.value("unchanged", 0)));
  if (j.contains("not_present")) {
    row("not present", std::to_string(j.value("not_present", 0)),
        Semantic::Dim);
  }
  row("entries", std::format("{} of {}", j.value("count", 0),
                             j.value("max", 0)));
  if (added + updated + removed > 0 && j.contains("source")) {
    row("written to", j.value("source", ""));
  }
  if (j.contains("elapsed_us")) {
    std::string took = Millis(j.value("elapsed_us", int64_t{0}));
    if (j.contains("persist_us")) {
      took += std::format(" ({} of it the file)",
                          Millis(j.value("persist_us", int64_t{0})));
    }
    row("took", took);
  }
  RenderFormatted(t, renderer);
  auto& out = Prose(renderer);
  for (const auto& e : j.value("added_entries", json::array())) {
    out << "  + " << e.get<std::string>() << "\n";
  }
  for (const auto& e : j.value("updated_entries", json::array())) {
    out << "  ~ " << e.get<std::string>() << "\n";
  }
  for (const auto& e : j.value("removed_entries", json::array())) {
    out << "  - " << e.get<std::string>() << "\n";
  }
  if (j.value("entries_truncated", false)) {
    out << "  (only the first entries are listed; the counts are "
           "complete)\n";
  }
  if (added + updated + removed == 0) {
    out << "nothing to change: the table already held exactly that\n";
  }
}

/// An endpoint's addresses, comma-separated, or `-`.
auto JoinAddrs(const json& addrs) -> std::string {
  std::string out;
  for (const auto& a : addrs) {
    if (!a.is_string()) continue;
    out += (out.empty() ? "" : ", ") + a.get<std::string>();
  }
  return out.empty() ? "-" : out;
}

/// `endpoint attach|detach` -- what fd did to the interface.
auto RenderEndpointWrite(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  auto& out = Prose(renderer);
  const std::string name = j.value("endpoint", "");
  if (j.contains("detached")) {
    out << (j.value("detached", false)
                ? std::format("detached {} (ifindex {}, identity {})\n",
                              name, j.value("ifindex", 0),
                              j.value("ident", 0u))
                : std::format("{} was not attached; nothing to do\n",
                              name));
  } else if (j.value("relabelled", false)) {
    out << std::format("relabelled {}: identity {} -> {}\n", name,
                       j.value("previous_ident", 0u),
                       j.value("ident", 0u));
  } else if (j.value("readdressed", false)) {
    out << std::format("readdressed {}: {}\n", name,
                       JoinAddrs(j.value("addrs", json::array())));
  } else if (j.value("attached", false)) {
    out << std::format("attached {} (ifindex {}) to zone {} as identity "
                       "{}, via {}\n",
                       name, j.value("ifindex", 0), j.value("zone", ""),
                       j.value("ident", 0u), j.value("mode", ""));
  } else {
    out << std::format("{} already has identity {}; nothing to do\n",
                       name, j.value("ident", 0u));
  }
  const auto addrs = j.value("addrs", json::array());
  if (!addrs.empty() && !j.contains("detached")) {
    out << std::format("delivered to at {} ({}){}\n", JoinAddrs(addrs),
                       j.value("mac", std::string{"?"}),
                       j.value("deliverable", true)
                           ? ""
                           : "; the running policy delivers to no "
                             "endpoint, so the addresses are recorded "
                             "for the next one that does");
  }
  if (j.value("source_check", false) && !addrs.empty()) {
    out << std::format("sends only from {}: anything else is dropped\n",
                       JoinAddrs(addrs));
  }
  if (j.contains("warning") && j["warning"].is_string()) {
    out << "warning: " << j["warning"].get<std::string>() << "\n";
  }
  if (j.contains("elapsed_us")) {
    out << std::format("took {}\n", Millis(j.value("elapsed_us",
                                                     int64_t{0})));
  }
}

/// `show endpoints` -- every endpoint attached at runtime.
auto RenderShowEndpoints(const Response& resp, Renderer& renderer)
    -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  Table t;
  AddColumn(t, "ENDPOINT", Align::Left, Priority::High);
  AddColumn(t, "IDENTITY", Align::Right, Priority::High);
  AddColumn(t, "ZONE", Align::Left, Priority::Medium);
  AddColumn(t, "ADDRESSES", Align::Left, Priority::Medium);
  AddColumn(t, "MODE", Align::Left, Priority::Low);
  AddColumn(t, "INGRESS", Align::Left, Priority::High);
  AddColumn(t, "EGRESS", Align::Left, Priority::High);
  auto hook = [](const json& hooks, const char* name) {
    if (!hooks.contains(name)) return Cell{"-", Semantic::Dim};
    const bool on = hooks[name].value("attached", false);
    return Cell{on ? "attached" : "NOT attached",
                on ? Semantic::Good : Semantic::Bad};
  };
  const auto rows = j.value("endpoints", json::array());
  for (const auto& r : rows) {
    const auto hooks = r.value("hooks", json::object());
    AddRow(t, {
        Cell{r.value("endpoint", ""), Semantic::Emphasis},
        Cell{std::to_string(r.value("ident", 0u))},
        Cell{r.value("zone", "")},
        Cell{JoinAddrs(r.value("addrs", json::array()))},
        Cell{r.value("mode", "")},
        r.value("present", true) ? hook(hooks, "tc_ingress")
                                 : Cell{"interface gone", Semantic::Bad},
        r.value("present", true) ? hook(hooks, "tc_egress")
                                 : Cell{"interface gone", Semantic::Bad},
    });
  }
  RenderFormatted(t, renderer);
  if (j.contains("delivery") && j["delivery"].is_object()) {
    // IV-A3: fwl_ep_stats, as fd read it.
    const auto& d = j["delivery"];
    Prose(renderer) << std::format(
        "delivered to endpoints: {}; to the stack: {} no endpoint, {} "
        "TTL, {} not IP\n",
        d.value("delivered", uint64_t{0}), d.value("miss", uint64_t{0}),
        d.value("ttl", uint64_t{0}), d.value("not_ip", uint64_t{0}));
  }
  if (j.contains("spoofed") && j["spoofed"].is_object()) {
    // fwl_ep_guard: what the zones' source checks dropped.
    const auto& g = j["spoofed"];
    Prose(renderer) << std::format(
        "dropped as forged: {} IPv4, {} IPv6, {} ARP, {} not IP or "
        "tagged\n",
        g.value("src4", uint64_t{0}), g.value("src6", uint64_t{0}),
        g.value("arp", uint64_t{0}), g.value("l2", uint64_t{0}));
  }
  if (j.contains("verdicts") && j["verdicts"].is_object()) {
    // Verdict counters (`stats = on`): what each of a zone's two
    // programs let through and dropped. Present only where a zone
    // counts.
    for (const auto& [zone, hooks] : j["verdicts"].items()) {
      if (!hooks.is_object()) continue;
      for (const auto& [hook, stats] : hooks.items()) {
        if (!stats.is_object() || !stats.value("enabled", false)) continue;
        Prose(renderer) << std::format(
            "zone {} {}: allowed {}, dropped {}\n", zone, hook,
            VerdictCell(stats, "allowed"), VerdictCell(stats, "dropped"));
      }
    }
  }
  if (j.contains("zone_addresses") && j["zone_addresses"].is_object()) {
    // Masquerade: the address each translating zone gives a source.
    for (const auto& [zone, addr] : j["zone_addresses"].items()) {
      const std::string a = addr.is_string() ? addr.get<std::string>() : "";
      Prose(renderer) << (a.empty()
          ? std::format("zone {} translates sources and has no address: "
                        "nothing is masqueraded until its endpoint is "
                        "attached with one\n", zone)
          : std::format("zone {} masquerades as {}\n", zone, a));
    }
  }
  if (j.contains("sockets") && j["sockets"].is_object() &&
      j["sockets"].value("declared", false)) {
    // Socket-level Services: the cgroup programs for the node's own
    // sockets, as fd asked the kernel.
    const auto& so = j["sockets"];
    std::string off;
    for (const auto& [hook, on] : so.value("hooks", json::object()).items()) {
      if (!on.is_boolean() || !on.get<bool>()) {
        off += (off.empty() ? "" : ", ") + hook;
      }
    }
    Prose(renderer) << (so.value("attached", false)
        ? std::format("the node's own sockets: the Services of zone {} "
                      "are translated as they connect (cgroup {})\n",
                      so.value("zone", ""), so.value("cgroup", ""))
        : std::format("the node's own sockets are NOT translated: {} not "
                      "on cgroup {}\n", off.empty() ? "the programs" : off,
                      so.value("cgroup", "")));
  }
  if (rows.empty()) {
    Prose(renderer) << (j.value("zones", json::array()).empty()
                            ? "the running policy declares no endpoints "
                              "zone\n"
                            : "no endpoint is attached\n");
  }
}

/// `show tables` -- every table the running policy declares -- and
/// `show table <name>`, one table and its entries.
auto RenderShowTables(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  auto count_of = [](const json& r) {
    if (!r.value("loaded", false)) return std::string("-");
    return std::format("{}/{}", r.value("count", 0), r.value("max", 0));
  };
  auto source_of = [](const json& r) {
    if (r.value("lifetime", "") == "learned") {
      return std::format("written by rules, ttl {}s",
                         r.value("ttl_s", 0));
    }
    return r.value("source", std::string{});
  };
  if (j.contains("tables")) {
    const auto rows = j.value("tables", json::array());
    Table t;
    AddColumn(t, "TABLE", Align::Left, Priority::High);
    AddColumn(t, "KIND", Align::Left, Priority::Medium);
    AddColumn(t, "ENTRIES", Align::Right, Priority::High);
    AddColumn(t, "WRITABLE", Align::Left, Priority::High);
    AddColumn(t, "CHANGED", Align::Left, Priority::High);
    AddColumn(t, "SOURCE", Align::Left, Priority::Medium);
    AddColumn(t, "MAP", Align::Left, Priority::Low);
    for (const auto& r : rows) {
      std::string name = r.value("name", "");
      const auto aliases = r.value("aliases", json::array());
      if (!aliases.empty()) {
        name += " (= " + JoinStrings(aliases) + ")";
      }
      const auto writes = r.value("writes_since_load", 0);
      AddRow(t, {
          Cell{name, Semantic::Emphasis},
          Cell{r.value("kind", "")},
          Cell{count_of(r)},
          Cell{r.value("writable", false) ? "yes" : "no",
               r.value("writable", false) ? Semantic::Good
                                          : Semantic::Dim},
          Cell{writes > 0 ? std::format("{} write(s) since load", writes)
                          : std::string("-"),
               writes > 0 ? Semantic::Warn : Semantic::Dim},
          Cell{source_of(r)},
          Cell{r.value("map", "")},
      });
    }
    RenderFormatted(t, renderer);
    if (rows.empty()) {
      Prose(renderer) << "the running policy declares no tables\n";
    }
    return;
  }
  // One table: its entries are the table; the rest is said around it.
  // A learned table's carry their age and what is left of the ttl.
  const bool learned = j.contains("remembered");
  // A DNS-observed table's entries are answers, which have no age, only
  // the time their TTL has left.
  const bool dns = j.value("kind", "") == "dns";
  Table t;
  AddColumn(t, "ENTRY", Align::Left, Priority::High);
  if (learned && dns) {
    AddColumn(t, "EXPIRES IN", Align::Right, Priority::High);
    for (const auto& e : j.value("remembered", json::array())) {
      AddRow(t, {Cell{e.value("entry", "")},
                 Cell{std::format("{}s", e.value("expires_in_s", 0))}});
    }
  } else if (learned) {
    AddColumn(t, "REMEMBERED", Align::Right, Priority::High);
    AddColumn(t, "EXPIRES IN", Align::Right, Priority::High);
    for (const auto& e : j.value("remembered", json::array())) {
      AddRow(t, {Cell{e.value("entry", "")},
                 Cell{std::format("{}s ago", e.value("age_s", 0))},
                 Cell{std::format("{}s", e.value("expires_in_s", 0))}});
    }
  } else {
    for (const auto& e : j.value("entries", json::array())) {
      AddRow(t, {Cell{e.get<std::string>()}});
    }
  }
  auto& out = Prose(renderer);
  out << std::format("table {} ({}, {}): {}\n", j.value("name", ""),
                     j.value("kind", ""),
                     j.value("writable", false) ? "writable"
                                                : "not writable",
                     source_of(j));
  if (!j.value("loaded", false)) {
    out << "  no rule in the running policy matches against it, so it "
           "has no map\n";
  } else {
    if (learned && dns) {
      // `<key>=<class>`: by client (`<client> <address>`) or by
      // endpoint (`<ifindex>/<address>`).
      out << std::format("  {} live, {} expired (read as absent, the "
                         "first the map reclaims) of {} answers, keyed "
                         "by {}",
                         j.value("live", 0), j.value("expired", 0),
                         j.value("max", 0), j.value("key", "endpoint"));
    } else if (learned) {
      out << std::format("  {} live, {} expired (read as absent) of {}; "
                         "`table forget {} <address>` lifts one now",
                         j.value("live", 0), j.value("expired", 0),
                         j.value("max", 0), j.value("name", ""));
    } else {
      out << std::format("  {} of {} entries", j.value("count", 0),
                         j.value("max", 0));
    }
    const auto writes = j.value("writes_since_load", 0);
    if (writes > 0) {
      out << std::format(", changed by {} runtime write(s) since the "
                         "policy was loaded (last: {})",
                         writes, j.value("last_op", ""));
    }
    out << "\n";
  }
  RenderFormatted(t, renderer);
  if (j.value("truncated", false)) {
    out << "  (list truncated; the count above is complete)\n";
  }
}

auto RenderShowRoutes(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  auto& out = renderer.Out();
  if (!j.is_object()) return;
  const auto routes = j.value("routes", json::array());
  const auto gws = j.value("gateways", json::array());

  if (routes.empty() && gws.empty()) {
    // Which kind of empty, as everywhere else on this box: a box
    // with no routes forwards nothing off its own subnets, and that
    // is a finding rather than a blank table.
    out << "no routes and no default gateway — this box can only "
           "reach its own subnets\n";
    return;
  }

  Table t;
  AddColumn(t, "DESTINATION", Align::Left, Priority::High);
  AddColumn(t, "VIA", Align::Left, Priority::High);
  AddColumn(t, "INTERFACE", Align::Left, Priority::Medium);
  AddColumn(t, "METRIC", Align::Right, Priority::Low);

  for (const auto& g : gws) {
    // Shown as what it is: a default route that happens to be
    // spelled as an interface key rather than a routes: entry.
    AddRow(t, {Cell{"0.0.0.0/0"},
               Cell{g.value("via", "")},
               Cell{g.value("interface", "")},
               Cell{"-", Semantic::Dim}});
  }
  for (const auto& r : routes) {
    const auto m = r.value("metric", 0);
    const auto iface = r.value("interface", std::string{});
    AddRow(t, {Cell{r.value("to", "")},
               Cell{r.value("via", "")},
               iface.empty()
                   ? Cell{"unresolved", Semantic::Warn}
                   : (r.value("derived", false)
                          ? Cell{iface, Semantic::Dim}
                          : Cell{iface}),
               m == 0 ? Cell{"-", Semantic::Dim}
                      : Cell{std::to_string(m)}});
  }
  RenderFormatted(t, renderer);
}

/// The result of `set route` / `no route`.
///
/// Its own renderer rather than the interface one, which printed an
/// empty `interface` row for every route that derives its port --
/// a blank field reads as "none", and the answer is "worked out from
/// the next hop".
auto RenderRouteEdit(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  auto& out = renderer.Out();
  if (!j.is_object()) return;
  if (RenderDiagnostics(j, renderer)) {
    out << "nothing was changed\n";
    return;
  }
  const auto dest = j.value("destination", "");
  if (j.value("removed", false)) {
    out << std::format("route to {} removed\n", dest);
  } else {
    const auto iface = j.value("interface", std::string{});
    out << std::format(
        "route to {} via {}{}\n", dest, j.value("next_hop", ""),
        iface.empty() ? std::string(" (interface worked out from "
                                    "the next hop)")
                      : std::format(" on {}", iface));
    if (const auto m = j.value("metric", 0); m != 0) {
      out << std::format("  metric {}\n", m);
    }
  }
  if (j.value("applied", false)) {
    out << std::format("  written to {}\n", j.value("config", ""));
  }
}

/// The result of `reload firewall` and `confirm firewall`.
auto RenderPolicyReload(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  auto& out = renderer.Out();
  if (!j.is_object()) return;

  if (j.contains("confirmed")) {
    out << std::format("policy {} confirmed; the revert timer is "
                       "disarmed\n",
                       j["confirmed"].get<std::string>());
    return;
  }
  const auto version = j.value("version", "");
  if (!j.value("confirm_required", false)) {
    out << std::format("policy {} is live\n", version);
    return;
  }
  const auto window = j.value("window_s", 0) / 60;
  // The window is the point, so it leads. An operator who reads only
  // the first line still knows there is a clock running.
  out << std::format(
      "policy {} is live but NOT CONFIRMED — in {} minute(s) this "
      "box goes back to {}\n",
      version, window, j.value("revert_to", "the previous policy"));
  out << "  run `confirm firewall` to keep it\n";
  out << "  if you have just cut your own access, do nothing and "
         "wait\n";
}

/// The result of `set log remote` / `no log remote`.
auto RenderLogRemote(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  auto& out = renderer.Out();
  if (!j.is_object()) return;
  if (RenderDiagnostics(j, renderer)) {
    out << "nothing was changed\n";
    return;
  }
  const auto host = j.value("host", "");
  if (j.value("removed", false)) {
    out << std::format("no longer forwarding the log to {}\n", host);
  } else {
    std::string streams;
    if (j.contains("streams") && j["streams"].is_array()) {
      for (const auto& st : j["streams"]) {
        streams += (streams.empty() ? "" : ", ") + st.get<std::string>();
      }
    }
    out << std::format("forwarding {} to {}:{} over {}, {}\n",
                       streams.empty() ? "this box's log" : streams, host,
                       j.value("port", 514), j.value("protocol", "udp"),
                       j.value("format", "legacy"));
  }
  if (j.value("applied", false)) {
    out << std::format("  written to {}\n", j.value("config", ""));
  }
}

/// The metrics endpoint: `show metrics`, `set metrics`, its password.
auto RenderMetrics(const Response& response, Renderer& renderer)
    -> void {
  auto j = ParseData(response);
  auto& out = renderer.Out();
  if (!j.is_object()) return;
  if (RenderDiagnostics(j, renderer)) {
    out << "nothing was changed\n";
    return;
  }
  if (j.contains("cleared")) {
    if (j.value("cleared", false)) {
      out << "the metrics endpoint has no account now";
      out << (j.value("auth", false) ? ": every scrape is refused\n"
                                     : "\n");
    } else {
      out << std::format("metrics account {} set\n",
                         j.value("user", ""));
    }
    return;
  }
  if (j.contains("metrics")) j = j["metrics"];
  const bool on = j.value("enabled", false);
  out << std::format("metrics   {}\n", on ? "on" : "off");
  if (!j.value("feature", true)) {
    out << "          the metrics feature is off on this box\n";
  }
  out << std::format("url       {}\n", j.value("url", ""));
  out << std::format("tls       {}\n", j.value("tls", false) ? "on" : "off");
  out << std::format("auth      {}\n",
                     j.value("auth", false) ? "on" : "off");
  out << std::format("where     {}\n", j.value("why", ""));
  if (!j.value("admitted", false)) {
    out << std::format(
        "          loopback only: allow TCP {} in the management zone's "
        "block to reach it from the network\n",
        j.value("port", 9890));
  }
  if (on) {
    out << "\n# Prometheus\n" << j.value("scrape_config", "");
  }
}

/// What this box is running.
auto RenderShowVersion(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  if (!j.is_object()) return;
  Table t;
  AddColumn(t, "COMPONENT", Align::Left, Priority::High);
  AddColumn(t, "VERSION", Align::Left, Priority::High);
  AddColumn(t, "BUILD", Align::Left, Priority::High);

  const auto cli_sha = j.value("cli_git_sha", "");
  AddRow(t, {Cell{"cli"}, Cell{j.value("cli_version", "")},
             Cell{cli_sha}});
  if (!j.value("fd_running", false)) {
    AddRow(t, {Cell{"fd"}, Cell{"-", Semantic::Dim},
               Cell{"not running", Semantic::Warn}});
  } else {
    const auto fd_sha = j.value("fd_git_sha", "");
    // Highlighted when they disagree, because that is the whole
    // reason both are shown.
    AddRow(t, {Cell{"fd"}, Cell{j.value("fd_version", "")},
               fd_sha == cli_sha ? Cell{fd_sha}
                                 : Cell{fd_sha, Semantic::Warn}});
  }
  // The frameworks the CLI was built from. Absent from an older
  // daemon-side answer, so only drawn when present. The VERSION column
  // says where each came from: a release is built from the "pin", and
  // anything else is a development build against a local checkout.
  for (const auto& [label, key] :
       {std::pair{"einheit-cli", "cli_framework"},
        std::pair{"einheit-ui", "ui_framework"}}) {
    const auto sha = j.value(std::string(key) + "_git_sha", "");
    if (sha.empty()) continue;
    AddRow(t, {Cell{label},
               Cell{std::format(
                   "from {}",
                   j.value(std::string(key) + "_origin", "?"))},
               Cell{sha}});
  }
  RenderFormatted(t, renderer);

  // Prose, not Out(): in --format json these sentences go to stderr,
  // so the mismatch warning cannot trail the JSON and break `jq`.
  auto& out = Prose(renderer);
  if (j.value("fd_running", false) &&
      j.value("fd_git_sha", "") != cli_sha) {
    out << "the CLI and the daemon are different builds — an "
           "install stopped part-way\n";
  }
  if (cli_sha.find("-dirty") != std::string::npos) {
    // Not a warning about hygiene. A dirty build is not the commit
    // it names, so the sha cannot be used to look up what is in it.
    out << "built from an uncommitted tree: this is not exactly any "
           "commit\n";
  }
}

/// What the last boot-restore did.
auto RenderShowBoot(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  auto& out = renderer.Out();
  if (!j.is_object()) return;

  auto flag = [&](const char* k) {
    return j.value(k, std::string{}) == "true";
  };
  if (!flag("have_report")) {
    // Not the same as a healthy boot. It means the boot apply has
    // never run on this box.
    out << "no boot report — the boot-restore has never run here\n";
    return;
  }

  if (flag("stale")) {
    // The load-bearing case. A boot where the unit never ran leaves
    // the previous boot's report in place, and it would otherwise
    // read as a clean boot.
    out << "this report is from an EARLIER boot — the boot-restore "
           "did not run on this one\n";
  }

  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  const bool ok = flag("ok");
  AddRow(t, {Cell{"outcome"},
             ok ? Cell{"every step succeeded", Semantic::Good}
                : Cell{"a step FAILED", Semantic::Warn}});
  AddRow(t, {Cell{"at"}, Cell{j.value("at", "")}});
  AddRow(t, {Cell{"revision applied"}, Cell{j.value("revision", "")}});
  AddRow(t, {Cell{"paths"}, Cell{j.value("paths", "")}});
  AddRow(t, {Cell{"took"},
             Cell{j.value("duration_ms", "") + " ms"}});
  if (flag("seeded_factory")) {
    AddRow(t, {Cell{"first boot"},
               Cell{"seeded the factory configuration"}});
  }
  if (flag("reverted_pending")) {
    AddRow(t, {Cell{"confirm window"},
               Cell{"an unconfirmed commit was reverted",
                    Semantic::Warn}});
  }
  const auto conflicts = j.value("reconcile_conflicts", "0");
  AddRow(t, {Cell{"box disagreed on"},
             conflicts == "0"
                 ? Cell{"nothing"}
                 : Cell{conflicts + " path(s)", Semantic::Warn}});
  RenderFormatted(t, renderer);

  if (conflicts != "0") {
    // The out-of-band-change signal, and the one line here worth
    // acting on: reality did not accept, or has already drifted
    // from, what was committed.
    out << "a nonzero disagreement means the box did not accept, or "
           "has already drifted from, the committed configuration\n";
  }
}

/// The backup document itself, on stdout and nothing else.
auto RenderSaveConfig(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  if (!j.is_object()) return;
  auto& out = renderer.Out();
  // No banner, no table, no summary line. This output is redirected
  // into a file, and anything decorative here ends up inside the
  // backup.
  out << j.value("document", "");
}

/// What restoring this backup would mean on this box.
auto RenderLoadConfig(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  auto& out = renderer.Out();
  if (!j.is_object()) return;

  out << std::format(
      "backup of '{}' taken {} (f {})\n",
      j.value("from_hostname", "an unnamed box"),
      j.value("taken_at", "at an unknown time"),
      j.value("from_version", "unknown"));

  if (!j.value("hardware_checked", true)) {
    out << "\nthe ports on this box could not be read, so the "
           "interface pins in this backup have NOT been checked "
           "against it\n";
  }
  const auto missing = j.value("missing_pins", json::array());
  if (!missing.empty()) {
    out << "\nthis configuration was taken from other hardware:\n";
    for (const auto& p : j.value("interfaces", json::array())) {
      const auto presence = p.value("presence", "");
      if (presence == "present") continue;
      out << std::format("  {:<12} {:<20} {}\n",
                         p.value("interface", ""),
                         p.value("identity", ""),
                         p.value("detail", presence));
    }
  }

  RenderDiagnostics(j, renderer);

  if (j.contains("staged")) {
    // `restore backup`: into the candidate, never onto the box.
    if (j.value("staged", false)) {
      out << "\nstaged in this session's candidate"
          << (j.value("forced", false) ? " (forced: fix the interface pins "
                                         "before `apply system`)"
                                       : "")
          << ". Nothing is applied:\n  `show diff` and `show diff "
             "system`, then `commit` and `apply system`, each with its "
             "window\n";
    } else {
      out << "\nnothing was staged. Re-pin the interfaces to this box's "
             "hardware, or `restore backup <id> force`\n";
    }
    for (const auto& n : j.value("notes", json::array())) {
      out << "  note: " << n.get<std::string>() << "\n";
    }
    return;
  }
  if (j.value("written", false)) {
    if (j.value("forced", false)) {
      out << "\nwritten anyway (forced). Fix the interface pins "
             "before `apply system`, or the box comes up with no "
             "interfaces\n";
    } else {
      out << "\nwritten\n";
    }
    out << "  `apply system` and `reload firewall` make it live\n";
  } else {
    out << "\nnothing was written. Re-pin the interfaces to this "
           "box's hardware, or `load config <file> force` to write "
           "it as-is and fix the pins afterwards\n";
  }
}

auto RenderDiagnostics(const json& j, Renderer& renderer) -> bool {
  auto diags = j.value("diagnostics", json::array());
  if (diags.empty()) return false;
  auto& out = renderer.Out();
  for (const auto& d : diags) {
    out << d.value("text", "") << "\n";
  }
  return true;
}

/// Who owns the box's addressing, in two sentences: what the host
/// owns and what f owns. Printed by both `show system` and `apply
/// system`, because the operator who most needs it is the one who
/// installed a package on a server that already had a network and is
/// now reading what f did to it.
auto RenderAddressing(const json& j, Renderer& renderer) -> void {
  auto a = j.value("addressing", json::object());
  if (a.empty()) return;
  auto& out = renderer.Out();
  auto mode = a.value("mode", "f");
  out << "addressing: " << mode;
  if (!a.value("stated", false)) {
    out << " (not stated in system.yaml, so f owns it by default)";
  }
  out << "\n";
  auto host = a.value("host_owns", "");
  if (!host.empty()) out << "  " << host << ".\n";
  out << "  " << a.value("f_owns", "") << ".\n";
  // The gate above addressing, when this box has one.
  if (const auto features = j.value("features", std::string());
      !features.empty()) {
    out << "features: " << features << " (`show features`)\n";
  }
}

auto RenderShowSystem(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  auto& out = renderer.Out();

  // First, because somebody reconnecting after a confirmed apply has a
  // deadline running whether or not they came here to look for one.
  auto confirm = j.value("confirm", json::object());
  if (confirm.value("pending", false)) {
    out << "CONFIRM PENDING — "
        << confirm.value("seconds_remaining", "?")
        << "s left on revision "
        << confirm.value("commit", "?")
        << ". Run `confirm system` to keep this configuration, or "
           "wait and the previous one is restored.\n";
    // What is watching it, and what it last saw. The countdown alone
    // does not tell an operator whether to intervene: "the counter has
    // not moved" and "the unit failed" call for opposite actions with
    // the same number of seconds left.
    auto check = confirm.value("check", "");
    if (!check.empty()) {
      out << "  check: " << check << " — last verdict "
          << confirm.value("check_state", "not_run") << " after "
          << confirm.value("check_runs", "0") << " run(s)\n";
      auto detail = confirm.value("check_detail", "");
      if (!detail.empty()) out << "  " << detail << "\n";
      if (confirm.value("check_state", "") == "abandoned") {
        out << "  NOTHING IS CHECKING THIS WINDOW — confirm it "
               "yourself or let it roll back.\n";
      }
    }
    out << "\n";
  }

  Table zt;
  AddColumn(zt, "ZONE", Align::Left, Priority::High);
  AddColumn(zt, "INTERFACES", Align::Left, Priority::High);
  AddColumn(zt, "SERVICES", Align::Left, Priority::Medium);
  AddColumn(zt, "IPV6", Align::Left, Priority::Low);
  for (const auto& z : j.value("zones", json::array())) {
    auto ifaces = JoinStrings(z.value("interfaces", json::array()));
    bool has = z.value("services", false);
    AddRow(zt, {
        Cell{z.value("zone", ""), Semantic::Emphasis},
        Cell{ifaces.empty() ? "(none)" : ifaces,
             ifaces.empty() ? Semantic::Warn : Semantic::Default},
        Cell{z.value("dhcp", false) ? "dhcp+dns"
             : has                  ? "dns"
                                    : "-",
             has ? Semantic::Good : Semantic::Dim},
        Cell{z.value("ipv6", "off"), Semantic::Dim},
    });
  }
  RenderFormatted(zt, renderer);
  out << "\n";
  RenderAddressing(j, renderer);
  out << "\n";

  Table it;
  AddColumn(it, "INTERFACE", Align::Left, Priority::High);
  AddColumn(it, "PINNED TO", Align::Left, Priority::High);
  AddColumn(it, "ADDRESS", Align::Left, Priority::High);
  AddColumn(it, "GATEWAY", Align::Left, Priority::Medium);
  AddColumn(it, "ZONE", Align::Left, Priority::High);
  AddColumn(it, "PRESENT", Align::Left, Priority::Medium);
  for (const auto& i : j.value("interfaces", json::array())) {
    auto match = i.value("match", "");
    auto mode = i.value("mode", "none");
    auto addr = mode == "static" ? i.value("address", "") : mode;
    const bool external = i.value("addressing", "f") == "external";
    // Not "none": an external port almost always HAS an address, it
    // is just not ours, and "none" would read as a port f stripped.
    if (external) addr = "(external)";
    // A dual-stack port is the normal case, and `set address` writes
    // either family, so a column that shows only the v4 one lets an
    // operator set a v6 address and never see it again.
    const auto v6 = i.value("address6", std::string{});
    if (!v6.empty()) {
      addr = addr.empty() || addr == "none" ? v6 : addr + " " + v6;
    }
    // PRESENT answers "is the port in the PINNED TO column here",
    // which is the only question the column can honestly ask. It used
    // to compare names, and so read `no` for a port that was present,
    // powered and correctly identified one column to the left — wrong
    // at exactly the moment it matters, before the rename.
    const auto gateway = i.value("gateway", std::string{});
    auto presence = i.value("presence", "?");
    auto current = i.value("current_name", "");
    auto shown = presence == "pending rename" && !current.empty()
                     ? std::format("pending rename (now {})", current)
                     : presence;
    auto sem = presence == "yes"          ? Semantic::Good
               : presence == "?"          ? Semantic::Dim
               : presence == "WRONG PORT" ? Semantic::Bad
                                          : Semantic::Warn;
    AddRow(it, {
        Cell{i.value("name", ""), Semantic::Emphasis},
        Cell{match.empty() ? (external ? "(host's name)"
                                       : "(unpinned)")
                           : match,
             match.empty() && !external ? Semantic::Bad
                                        : Semantic::Dim},
        Cell{addr, mode == "dhcp" ? Semantic::Warn
                                  : Semantic::Default},
        // A DHCP port's router is the lease's and is not in the
        // document, so the column says where it comes from.
        gateway.empty()
            ? Cell{mode == "dhcp" ? "(lease)" : "-", Semantic::Dim}
            : Cell{gateway},
        Cell{i.value("zone", "").empty() ? "(none)"
                                         : i.value("zone", "")},
        Cell{shown, sem},
    });
  }
  RenderFormatted(it, renderer);
  if (!j.value("ports_read", true)) {
    out << "the port table could not be read ("
        << j.value("ports_detail", "no reason given")
        << "), so PRESENT is unknown rather than no\n";
  }
  for (const auto& p : j.value("pending", json::array())) {
    out << "\n" << p.value("detail", "") << "\n";
  }
  out << "\n";

  // The derived placement is the answer to "where will a service
  // actually answer" — shown because it is computed, not configured.
  Table pt;
  AddColumn(pt, "DERIVED", Align::Left, Priority::High);
  AddColumn(pt, "INTERFACES", Align::Left, Priority::High);
  auto row = [&](const char* label, const char* key, Semantic sem) {
    auto v = JoinStrings(j.value(key, json::array()));
    AddRow(pt, {Cell{label, Semantic::Info},
                Cell{v.empty() ? "(none)" : v, sem}});
  };
  row("services listen on", "listen", Semantic::Good);
  row("dhcp answers on", "dhcp_on", Semantic::Good);
  row("excluded", "excluded", Semantic::Dim);
  RenderFormatted(pt, renderer);

  if (RenderDiagnostics(j, renderer)) {
    if (!j.value("ok", true)) {
      out << "\nrefused: fix the errors above, then "
             "`apply system`\n";
    }
  }
}

/// What a service is doing, as distinct from what it was told to do.
///
/// `BOUND TO` is intent, re-derived from the model. `ANSWERS ON` is
/// read out of the kernel's socket table. They are separate columns
/// because the whole failure this view exists to catch is the case
/// where they disagree — and while both were computed from the same
/// model, this table printed byte-identical output whether dnsmasq was
/// bound to lan0 or to nothing at all. A column that cannot disagree
/// with the config it reports on is not evidence.
/// `show dns`: forwarders, then host records.
auto RenderShowDns(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  const auto forwarders = j.value("forwarders", json::array());
  const auto hosts = j.value("hosts", json::array());
  Table t;
  AddColumn(t, "ZONE", Align::Left, Priority::High);
  AddColumn(t, "ANSWERS ON", Align::Left, Priority::High);
  AddColumn(t, "ASKS", Align::Left, Priority::High);
  for (const auto& f : forwarders) {
    const auto on = JoinStrings(f.value("answers_on", json::array()));
    const auto ups = JoinStrings(f.value("upstreams", json::array()));
    AddRow(t, {Cell{f.value("zone", ""), Semantic::Emphasis},
               Cell{on.empty() ? "nowhere" : on,
                    on.empty() ? Semantic::Warn : Semantic::Default},
               Cell{ups.empty() ? "the system resolver" : ups,
                    ups.empty() ? Semantic::Dim : Semantic::Default}});
  }
  if (forwarders.empty()) {
    AddRow(t, {Cell{"no zone forwards DNS", Semantic::Dim}, Cell{""},
               Cell{""}});
  }
  RenderFormatted(t, renderer);
  Table h;
  AddColumn(h, "HOST", Align::Left, Priority::High);
  AddColumn(h, "ADDRESS", Align::Left, Priority::High);
  for (const auto& r : hosts) {
    AddRow(h, {Cell{r.value("name", ""), Semantic::Emphasis},
               Cell{r.value("address", "")}});
  }
  if (hosts.empty()) {
    AddRow(h, {Cell{"no host record", Semantic::Dim}, Cell{""}});
  }
  RenderFormatted(h, renderer);
  if (!hosts.empty() && forwarders.empty()) {
    Prose(renderer) << "no zone forwards DNS, so nothing answers with "
                       "these names: `set dns <zone>` does\n";
  }
}

auto RenderShowServices(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  Table t;
  AddColumn(t, "SERVICE", Align::Left, Priority::High);
  AddColumn(t, "STATE", Align::Left, Priority::High);
  AddColumn(t, "ZONES", Align::Left, Priority::High);
  AddColumn(t, "BOUND TO", Align::Left, Priority::Medium);
  AddColumn(t, "ANSWERS ON", Align::Left, Priority::High);
  AddColumn(t, "UNIT", Align::Left, Priority::Low);
  for (const auto& s : j.value("services", json::array())) {
    auto state = s.value("state", "unknown");
    bool mismatch = s.value("mismatch", false);
    auto sem = s.value("healthy", false) ? Semantic::Good
               : state == "not configured" ? Semantic::Dim
                                           : Semantic::Bad;
    auto zones = JoinStrings(s.value("zones", json::array()));
    auto want = JoinStrings(s.value("bound_to", json::array()));
    auto have = JoinStrings(s.value("answers_on", json::array()));
    std::string answers;
    Semantic answers_sem = Semantic::Default;
    if (!s.value("serves_clients", true)) {
      // It answers nobody on the box's ports (rsyslog forwards), so
      // there is no binding to be right or wrong about.
      answers = "-";
      answers_sem = Semantic::Dim;
    } else if (!s.value("answers_known", false)) {
      // Never a blank and never a zero: an unanswerable question is
      // not the same answer as "nowhere".
      answers = "? (" + s.value("observed", "not observed") + ")";
      answers_sem = Semantic::Dim;
    } else if (!have.empty()) {
      answers = have;
      answers_sem = mismatch ? Semantic::Warn : Semantic::Good;
    } else if (s.value("loopback_only", false)) {
      answers = "LOOPBACK ONLY";
      answers_sem = Semantic::Bad;
    } else if (s.value("wildcard", false)) {
      answers = "every port (wildcard socket)";
      answers_sem = Semantic::Warn;
    } else {
      answers = "nothing";
      answers_sem = s.value("expected", false) ? Semantic::Bad
                                               : Semantic::Dim;
    }
    AddRow(t, {
        Cell{s.value("name", ""), Semantic::Emphasis},
        Cell{state, sem},
        Cell{zones.empty() ? "-" : zones},
        Cell{want.empty() ? "-" : want, Semantic::Dim},
        Cell{answers, answers_sem},
        Cell{s.value("unit", ""), Semantic::Dim},
    });
  }
  RenderFormatted(t, renderer);
  // f's own units, apart from the services: what the datapath and the
  // configuration daemon are doing while a service is up or down.
  if (const auto appliance = j.value("appliance", json::array());
      !appliance.empty()) {
    Table a;
    AddColumn(a, "F UNIT", Align::Left, Priority::High);
    AddColumn(a, "STATE", Align::Left, Priority::High);
    AddColumn(a, "UNIT", Align::Left, Priority::Low);
    for (const auto& u : appliance) {
      AddRow(a, {
          Cell{u.value("name", ""), Semantic::Emphasis},
          Cell{u.value("state", "unknown"),
               u.value("healthy", false) ? Semantic::Good : Semantic::Bad},
          Cell{u.value("unit", ""), Semantic::Dim},
      });
    }
    renderer.Out() << "\n";
    RenderFormatted(a, renderer);
  }
  // Zones whose DHCP advertises something other than this box. Shown
  // only when set: a line on every zone saying "this box" would bury
  // the one that differs, and that one is the whole point.
  for (const auto& d : j.value("dhcp_dns", json::array())) {
    std::string list;
    for (const auto& srv : d.value("servers", json::array())) {
      if (!list.empty()) list += ", ";
      list += srv.get<std::string>();
    }
    Prose(renderer) << "  dhcp on " << d.value("zone", "")
                    << " advertises " << list
                    << " as the resolver(s)\n";
  }
  // The names the box answers itself: how many, and whether anything
  // answers with them. `show dns` has the list.
  if (const auto n = j.value("dns_hosts", 0); n > 0) {
    Prose(renderer) << std::format(
        "  {} dns host record{}{} (`show dns` lists them)\n", n,
        n == 1 ? "" : "s",
        j.value("dns_forwarders", 0) == 0
            ? ", and no zone forwards DNS: nothing answers with them"
            : "");
  }


  auto& out = renderer.Out();
  for (const auto& s : j.value("services", json::array())) {
    auto mismatch = s.value("mismatch_detail", "");
    if (!mismatch.empty()) {
      out << "\n" << s.value("name", "") << ": " << mismatch << "\n";
    }
    auto detail = s.value("detail", "");
    if (!detail.empty()) {
      out << "\n" << s.value("name", "") << ": " << detail << "\n";
    }
    auto listening = JoinStrings(s.value("listening", json::array()));
    if (!listening.empty() && s.value("wildcard", false)) {
      out << "\n" << s.value("name", "") << " sockets: " << listening
          << "\n  a wildcard socket (0.0.0.0/::) is on every port, so "
             "it is not evidence about any one of them. dnsmasq's "
             "DHCP socket is always one: DHCP containment is enforced "
             "per received packet, not by binding.\n";
    }
  }
  // The DNS setting whose failure mode is an internal name that
  // silently does not exist. It is stated here whichever way it is
  // set, because the symptom points nowhere near it.
  if (j.contains("rebind_protection")) {
    auto exempt = JoinStrings(j.value("rebind_exempt", json::array()));
    if (j.value("rebind_protection", false)) {
      out << "\nDNS rebind protection is ON"
          << (exempt.empty() ? ", exempting no domain"
                             : ", exempting " + exempt)
          << ". An upstream answer pointing into private address "
             "space is discarded and the client sees an empty answer "
             "with no error"
          << (exempt.empty()
                  ? " — every internal name in the building resolves "
                    "to nothing. List the internal domains under "
                    "`rebind_ok:`."
                  : ".")
          << "\n";
    } else {
      out << "\nDNS rebind protection is off: private-addressed "
             "answers are passed through, which is what an office's "
             "own names need.\n";
    }
  }
  auto drift = j.value("drift", "none");
  if (drift == "hand-edited") {
    out << "\n" << j.value("artifact", "")
        << " was edited by hand. It is generated from the system "
           "config; fold the change back in, or `apply system "
           "force` to discard it.\n";
  } else if (drift == "stale") {
    out << "\n" << j.value("artifact", "")
        << " is older than the system config — run `apply "
           "system`.\n";
  }
}

/// The v6 stance as it stands on the box.
///
/// Two numbers per port, deliberately side by side: advertisements
/// that arrived, and addresses that were formed. Either alone is
/// ambiguous in exactly the direction that gets someone hurt — a
/// silent port is a gate holding *or* a network that never spoke, and
/// an address without a count is a bypass whose origin is unknown.
auto RenderShowIpv6(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  auto& out = renderer.Out();

  if (!j.value("observed", false)) {
    out << "no IPv6 observation: "
        << j.value("availability", "unknown") << "\n";
    return;
  }

  Table t;
  AddColumn(t, "INTERFACE", Align::Left, Priority::High);
  AddColumn(t, "ZONE", Align::Left, Priority::High);
  AddColumn(t, "STANCE", Align::Left, Priority::High);
  AddColumn(t, "RAS SEEN", Align::Right, Priority::High);
  AddColumn(t, "V6 FRAMES", Align::Right, Priority::Low);
  AddColumn(t, "ADDRESSES", Align::Left, Priority::High);
  for (const auto& i : j.value("interfaces", json::array())) {
    auto stance = i.value("stance", "off");
    auto addrs = JoinStrings(i.value("addresses", json::array()));
    bool bad = stance == "off" && !addrs.empty();
    if (!i.value("counters_read", false)) {
      // An unread counter is never rendered as a zero: the office
      // may be shouting advertisements at that port right now.
      AddRow(t, {
          Cell{i.value("interface", ""), Semantic::Emphasis},
          Cell{i.value("zone", "-")},
          Cell{stance, Semantic::Dim},
          Cell{"?", Semantic::Dim},
          Cell{"?", Semantic::Dim},
          Cell{"(device not present)", Semantic::Dim},
      });
      continue;
    }
    AddRow(t, {
        Cell{i.value("interface", ""), Semantic::Emphasis},
        Cell{i.value("zone", "-")},
        Cell{stance, stance == "off" ? Semantic::Default
                                     : Semantic::Warn},
        Cell{std::to_string(i.value("ras_received", 0ULL))},
        Cell{std::to_string(i.value("v6_received", 0ULL)),
             Semantic::Dim},
        Cell{addrs.empty() ? "(none)" : addrs,
             bad ? Semantic::Bad
                 : addrs.empty() ? Semantic::Dim
                                 : Semantic::Default},
    });
  }
  RenderFormatted(t, renderer);

  auto violations = j.value("violations", json::array());
  if (!violations.empty()) {
    out << "\n";
    for (const auto& v : violations) {
      out << "IPv6 STANCE VIOLATED: " << v.get<std::string>()
          << "\n";
    }
    out << "That port is carrying v6 the policy does not see. "
           "Re-run `apply system`, then find out what put it "
           "back.\n";
    return;
  }

  auto refused = j.value("refused_ras", 0ULL);
  out << "\n";
  if (refused > 0) {
    out << refused
        << " router advertisement(s) arrived on a zone whose "
           "stance is off, and were refused. Nothing "
           "autoconfigured.\n";
  } else {
    out << "no router advertisement has arrived on an off zone. "
           "That is a quiet network, not proof the gate works.\n";
  }
  out << "forwarding: " << (j.value("forwarding", false) ? "on"
                                                         : "off")
      << "\n";
}

/// The clock, and how much of it to believe.
auto RenderShowTime(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  auto& out = renderer.Out();

  auto banner = j.value("banner", "");
  if (!banner.empty()) out << banner << "\n";

  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  auto trust = j.value("trust", "unknown");
  bool ok = j.value("trustworthy", false);
  AddRow(t, {Cell{"trust", Semantic::Emphasis},
             Cell{trust, ok ? Semantic::Good : Semantic::Bad}});
  auto rtc = j.value("rtc", "unknown");
  auto rtc_name = j.value("rtc_name", "");
  AddRow(t, {Cell{"rtc"},
             Cell{rtc_name.empty() ? rtc : rtc + " — " + rtc_name,
                  rtc == "present" ? Semantic::Default
                                   : Semantic::Warn}});
  AddRow(t, {Cell{"wall clock"},
             Cell{FormatWallClock(j.value("wall_seconds", 0LL)),
                  j.value("implausible", false) ? Semantic::Bad
                                                : Semantic::Default}});
  // Always shown, and shown next to the wall clock on purpose:
  // uptime owes nothing to NTP, so it is the one ordering that still
  // works for anything stamped before the clock was set.
  AddRow(t, {Cell{"uptime"},
             Cell{FormatDuration(j.value("uptime_seconds", 0LL))}});
  auto ref = j.value("reference", "");
  if (!ref.empty()) AddRow(t, {Cell{"reference"}, Cell{ref}});
  // Configured, not achieved. `reference` above is who the clock is
  // actually following; this is who it was told to follow, and when
  // the two disagree that gap is the whole answer.
  std::string sources;
  for (const auto& u : j.value("upstreams", json::array())) {
    if (!sources.empty()) sources += ", ";
    sources += u.get<std::string>();
  }
  AddRow(t, {Cell{"configured source"},
             sources.empty()
                 ? Cell{"none — this box learns the time from nowhere",
                        Semantic::Warn}
                 : Cell{sources}});
  const auto tz = j.value("timezone", std::string{});
  AddRow(t, {Cell{"timezone"},
             tz.empty() ? Cell{"(the image's own)", Semantic::Dim}
                        : Cell{tz}});
  RenderFormatted(t, renderer);

  auto detail = j.value("detail", "");
  if (!detail.empty()) out << "\n" << detail << "\n";
}

/// Disk, bundles, and what logging has already thrown away.
auto RenderShowStorage(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  auto& out = renderer.Out();

  auto banner = j.value("banner", "");
  if (!banner.empty()) out << banner << "\n";

  if (!j.value("observed", false)) {
    out << "no storage observation: "
        << j.value("availability", "unknown") << "\n";
    auto detail = j.value("detail", "");
    if (!detail.empty()) out << detail << "\n";
    return;
  }

  auto mib = [](std::uint64_t bytes) {
    return std::format("{} MiB", bytes / (1024 * 1024));
  };

  Table t;
  AddColumn(t, "WHAT", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  auto free_bytes = j.value("fs_free_bytes", 0ULL);
  auto total_bytes = j.value("fs_total_bytes", 0ULL);
  AddRow(t, {Cell{"free space", Semantic::Emphasis},
             Cell{std::format("{} of {}", mib(free_bytes),
                              mib(total_bytes)),
                  j.value("tight", false) ? Semantic::Bad
                                          : Semantic::Good}});
  auto over = j.value("bundles_over_policy", 0ULL);
  AddRow(t, {Cell{"compiled bundles"},
             Cell{std::format("{} using {} KiB",
                              j.value("bundle_count", 0ULL),
                              j.value("bundle_bytes", 0ULL) / 1024)}});
  AddRow(t, {Cell{"beyond the limit"},
             Cell{std::format("{} (keeping {})", over,
                              j.value("keep", 0ULL)),
                  over > 0 ? Semantic::Warn : Semantic::Dim}});
  // Never a bare zero: "no journal found" and "the journal is empty"
  // are different, and only one of them is reassuring.
  AddRow(t, {Cell{"journal"},
             j.value("journal_read", false)
                 ? Cell{mib(j.value("journal_bytes", 0ULL))}
                 : Cell{"(could not be read)", Semantic::Warn}});
  auto dropped = j.value("suppressed_messages", 0ULL);
  AddRow(t, {Cell{"dropped logs"},
             j.value("suppression_read", false)
                 ? Cell{std::format("{} suppression burst(s) in 24h",
                                    dropped),
                        dropped > 0 ? Semantic::Bad : Semantic::Good}
                 : Cell{"(could not be determined)",
                        Semantic::Warn}});
  RenderFormatted(t, renderer);

  if (over > 0) {
    out << "\n" << over
        << " bundle(s) are beyond the retention limit. fd prunes "
           "after each reload; `f-sysconf prune` does it now.\n";
  }
}

/// What this box has of the deployable set.
///
/// Rows for the items that are not fine, and nothing for the ones
/// that are — an operator running this wants the gap, not an
/// inventory. The verdict is printed as a word rather than inferred
/// from an empty table, because "everything is present" and "the
/// verifier could not look" produce the same empty table and mean
/// opposite things.
auto RenderShowInstall(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  auto& out = renderer.Out();
  auto verdict = j.value("verdict", "");
  auto items = j.value("items", json::array());

  Table t;
  AddColumn(t, "STATE", Align::Left, Priority::High);
  AddColumn(t, "ITEM", Align::Left, Priority::High);
  AddColumn(t, "WHERE", Align::Left, Priority::Medium);
  AddColumn(t, "NEEDED BY", Align::Left, Priority::Medium);
  int listed = 0;
  for (const auto& item : items) {
    auto state = item.value("state", "");
    // "switched-off": its feature is off on this box
    // (`show features`), so its absence is not a finding.
    if (state == "present" || state == "switched-off") continue;
    ++listed;
    Semantic sem = Semantic::Warn;
    if (state == "missing" || state == "wrong-kind" ||
        state == "empty" || state == "conflict" ||
        state == "unusable") {
      sem = item.value("requirement", "") == "required"
                ? Semantic::Bad
                : Semantic::Warn;
    } else if (state == "not-checked") {
      sem = Semantic::Dim;
    }
    auto needed = item.value("needed_by", "");
    AddRow(t, {Cell{state, sem},
               Cell{item.value("id", ""), Semantic::Emphasis},
               Cell{item.value("dest", "")},
               Cell{needed.empty() ? "-" : needed, Semantic::Dim}});
  }
  if (listed > 0) RenderFormatted(t, renderer);

  // The sentence from the manifest, for the ones that actually stop
  // something working. An id and a path do not tell an operator what
  // it costs, and looking it up is a step nobody takes at 2 a.m.
  for (const auto& item : items) {
    auto state = item.value("state", "");
    if (state != "missing" && state != "wrong-kind" &&
        state != "empty" && state != "conflict" &&
        state != "unusable") {
      continue;
    }
    // Wrapped to the width that was asked for, like the table above
    // it: `--width 40` used to narrow the table and leave these
    // sentences at whatever length the manifest wrote them.
    const auto width = renderer.Caps().width;
    auto say = [&](const std::string& indent, const std::string& text) {
      const auto room =
          width > indent.size() + 20 ? width - indent.size() : width;
      for (const auto& l : Wrap(text, room)) out << indent << l << "\n";
    };
    out << "\n";
    say("", item.value("id", "") + ": " + item.value("why", ""));
    auto detail = item.value("detail", "");
    if (!detail.empty()) say("  ", detail);
    auto provided = item.value("provided_by", "");
    if (!provided.empty()) say("  ", "install: " + provided);
    auto when = item.value("required_when", "");
    if (!when.empty()) say("  ", "required when: " + when);
  }

  const auto width = renderer.Caps().width;
  if (listed == 0) {
    for (const auto& l :
         Wrap("every item in the deployable set is present.", width)) {
      out << l << "\n";
    }
  }
  out << "\n";
  for (const auto& l :
       Wrap(std::format("verdict: {} (checked {}, scope {})", verdict,
                        j.value("root", "/"), j.value("scope", "")),
            width)) {
    out << l << "\n";
  }
}

auto RenderCheckSystem(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  auto& out = renderer.Out();
  bool any = RenderDiagnostics(j, renderer);
  if (j.value("ok", false)) {
    if (any) out << "\n";
    out << "ok — " << j.value("config", "") << "\n";
  } else {
    out << "\nrefused — " << j.value("config", "") << "\n";
  }
}

auto RenderApplySystem(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  auto& out = renderer.Out();
  RenderDiagnostics(j, renderer);
  if (!j.value("applied", false)) {
    out << "\nrefused — nothing was changed\n";
    return;
  }
  auto via = j.value("via", "direct");
  if (via == "f-confd") {
    out << "applied via f-confd, revision "
        << j.value("commit_id", "?") << "\n";
  }
  RenderAddressing(j, renderer);
  for (const auto& p : j.value("written", json::array())) {
    out << "wrote " << p.get<std::string>() << "\n";
  }
  // A removal is as load-bearing as a write here: two `.link` units
  // pinning one MAC to two names are decided by filename order, and
  // the leftover usually wins.
  for (const auto& p : j.value("removed", json::array())) {
    out << "removed " << p.get<std::string>()
        << " (its interface is no longer in the configuration)\n";
  }
  for (const auto& p : j.value("leftover", json::array())) {
    out << "LEFT IN PLACE " << p.get<std::string>()
        << " — we did not write it, so it is not ours to delete. "
           "It may still decide a port's name.\n";
  }
  if (via == "direct" && j.value("written", json::array()).empty() &&
      j.value("removed", json::array()).empty()) {
    out << "already up to date\n";
  }
  // The countdown is the only thing standing between the operator and
  // a box they cannot reach, so it goes first and it is loud.
  if (j.value("confirm_required", false)) {
    auto check = j.value("check", "");
    if (check.empty()) {
      out << "\nCONFIRM WITHIN "
          << j.value("confirm_within_s", "?")
          << "s — run `confirm system`, or the previous "
             "configuration is restored automatically.\n";
    } else {
      // The check does not replace the operator, it joins them. Both
      // ways out of the window are named here, because an operator who
      // can see the check is asking the wrong question needs to know
      // they can still answer it themselves.
      out << "\nWATCHING `" << check << "` FOR "
          << j.value("confirm_within_s", "?")
          << "s — only a healthy verdict keeps this configuration. "
             "Anything else, including a check that cannot run, "
             "restores the previous one.\n"
          << "`show system` reports what the check last saw; "
             "`confirm system` keeps this configuration now, "
             "`rollback system` abandons it now.\n";
      auto per_run = j.value("check_timeout_s", "");
      if (!per_run.empty()) {
        out << "each run of the check is killed after " << per_run
            << "s"
            << (j.value("check_repeats", "") == "yes"
                    ? ", and it is re-read until the window closes"
                    : ", and it is run once")
            << "\n";
      }
    }
  }
  auto note = j.value("note", "");
  if (!note.empty()) out << note << "\n";
  auto dhcp_on = JoinStrings(j.value("dhcp_on", json::array()));
  if (!dhcp_on.empty()) {
    // NOTE: this list is derived from the model that generated the
    // config, so it agrees with the config by construction and is
    // evidence about nothing — it shares a form of words with
    // `show services`' ANSWERS ON, which is read from the kernel and
    // is the column entitled to it. Left as it is here because the
    // same string is pinned in `f-sysconf apply` and in
    // `tests/system/test_dhcp_zone_containment.py`; renaming it is
    // its own change, not a side effect of this one.
    out << "dhcp answers on: " << dhcp_on << "\n";
  }
  // What the units the model implies are doing NOW, read back out of
  // systemd after the apply acted on them. `applied` above is a claim
  // about files; this is the one about service.
  for (const auto& s : j.value("services", json::array())) {
    if (s.value("quiet", false)) continue;
    out << s.value("summary", "") << "\n";
  }
  // Last, and loudest: "applied" is a claim about files. If the ports
  // this configuration names do not exist yet, the box is not running
  // it, and saying so is the difference between an outage and a
  // firewall aimed at the wrong socket.
  auto pending_note = j.value("pending_note", "");
  if (!pending_note.empty()) {
    out << "\n" << pending_note << "\n";
  }
}

auto RenderConfirmSystem(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  renderer.Out() << "confirmed — the change stays ("
                 << j.value("detail", "") << ")\n";
}

/// The system-configuration revisions f-confd has recorded.
auto RenderShowCommits(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  auto commits = j.value("commits", json::array());
  if (commits.empty()) {
    renderer.Out() << "f-confd has recorded no revisions — nothing "
                      "has been applied through it on this box\n";
    return;
  }
  Table t;
  AddColumn(t, "ID", Align::Right, Priority::High);
  AddColumn(t, "BY", Align::Left, Priority::High);
  AddColumn(t, "AT", Align::Left, Priority::Medium);
  for (const auto& c : commits) {
    AddRow(t, {
        Cell{c.value("id", "")},
        Cell{c.value("by", "")},
        Cell{c.value("at", ""), Semantic::Dim},
    });
  }
  RenderFormatted(t, renderer);
  renderer.Out() << "these are " << j.value("scope", "revisions")
                 << " revisions; the policy has no revision history "
                    "— `configure` snapshots it and `rollback` puts "
                    "it back\n";
}

/// The policy source, block by block, numbered as `no rule` names it.
///
/// A table per zone for a person, because the numbering restarts per
/// block and one running sequence of row numbers beside restarting
/// indices is how `no rule lan 4` deletes the wrong statement.
///
/// One table with a ZONE column for a machine, because two JSON
/// arrays printed one after another are not a document, and the
/// position a row carries means nothing without the zone it counts
/// within.
/// What fd has LOADED, zone by zone, in policy order.
///
/// This table is the answer to "what is this box enforcing right now",
/// and every row in it came off the box: the compiler wrote each rule
/// into the bundle manifest, and the load that put the programs in the
/// packet path captured them beside the objects. Nothing here reads a
/// bundle directory.
///
/// There is no position column, deliberately. `no rule` numbers the
/// SOURCE statements, which include the `count` and `log` lines the
/// compiler folds away, so the two numberings are not the same — and a
/// second column of positions beside the first is how somebody deletes
/// a rule they were not looking at. Order is the meaning here; the
/// numbers live in the source table below.
auto RenderLoadedPolicy(const json& loaded, Renderer& renderer)
    -> void {
  auto& out = Prose(renderer);
  out << "LOADED — what fd has in the packet path\n";
  if (!loaded.value("answered", false)) {
    out << std::format(
        "  cannot read the loaded policy from fd: {}\n",
        loaded.value("error", "?"));
    return;
  }
  auto zones = loaded.value("zones", json::array());
  if (zones.empty()) {
    out << "  fd has no zone programs loaded — nothing of the policy "
           "is in the packet path\n";
    return;
  }
  for (const auto& z : zones) {
    const auto avail = ::f::RuleAvailabilityFromName(
        z.value("availability", std::string{}));
    out << std::format("zone {}\n", z.value("zone", "?"));
    auto rules = z.value("rules", json::array());
    if (avail != ::f::RuleAvailability::kListed || rules.empty()) {
      // A zone whose rules cannot be given still occupies its place,
      // with its own word for why. A zone that vanished here would be
      // how a box that cannot describe its policy comes to look like
      // a box with no policy.
      out << std::format("  ({})\n",
                         ::f::RuleStateWord(avail));
      auto detail = z.value("detail", std::string{});
      if (!detail.empty()) out << std::format("  {}\n", detail);
    } else {
      Table t;
      AddColumn(t, "ACTION", Align::Left, Priority::High);
      AddColumn(t, "MATCH", Align::Left, Priority::High);
      AddColumn(t, "LIMIT", Align::Left, Priority::Low);
      for (const auto& r : rules) {
        const bool terminal = r.value("terminal", false);
        const bool guarded = r.value("guarded", false);
        std::string match;
        if (!guarded) {
          match = ::f::UnguardedMatchWord(terminal);
        } else if (!r.value("renderable", true)) {
          // Never a blank, and never the empty string an unguarded
          // rule shows: "this rule matches everything" and "this
          // build cannot write down what this rule matches" are
          // opposite claims about a firewall.
          match = "(a guard this build cannot render)";
        } else {
          match = r.value("match", "");
        }
        AddRow(t, {
            Cell{r.value("action", ""),
                 terminal && !guarded ? Semantic::Warn
                                      : Semantic::Default},
            Cell{match, (!guarded && terminal) ? Semantic::Warn
                        : guarded              ? Semantic::Default
                                               : Semantic::Dim},
            Cell{r.value("rate_limit", ""), Semantic::Dim},
        });
      }
      RenderFormatted(t, renderer);
    }
    if (z.contains("default") && z["default"].is_object()) {
      const auto& d = z["default"];
      out << std::format(
          "  default {}{}\n", d.value("action", "?"),
          d.value("stated", false)
              ? ""
              : "  (no `default` line — the block falls through to "
                "ALLOW)");
    }
    out << "\n";
  }
}

auto RenderShowPolicy(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  auto blocks = j.value("blocks", json::array());
  // Machine-readable output owns stdout: under a machine format the
  // headings and the caveat go to stderr, so `| jq` gets a document
  // and the operator still gets told.
  auto& out = Prose(renderer);
  const bool machine_fmt =
      renderer.Format() != cli::render::OutputFormat::Table;
  if (!machine_fmt && j.contains("loaded")) {
    RenderLoadedPolicy(j["loaded"], renderer);
  }
  // No source on disk is not no policy: the machine document still
  // carries the loaded rows, and the reader still gets told the file
  // is missing. Only the human view can stop here.
  if (blocks.empty() && !machine_fmt) {
    if (j.contains("caveat")) {
      for (const auto& l :
           Wrap(j["caveat"].get<std::string>(),
                renderer.Caps().width)) {
        out << l << "\n";
      }
    } else {
      out << std::format(
          "no @xdp block in the policy at {}\n",
          j.value("source", "?"));
    }
    return;
  }
  if (!machine_fmt) {
    out << "SOURCE — the `.fw` files on disk; these are the positions "
           "`no rule` takes\n";
  }
  const bool machine = machine_fmt;

  /// An unguarded `allow` / `drop` / `masquerade` / `redirect` acts
  /// on everything that reaches it, so nothing below it can match.
  /// That is the single most expensive thing to misread in a policy,
  /// and it is what the MATCHES column is for.
  auto matches_of = [](const json& s) -> const char* {
    const bool guarded = s.value("guarded", false);
    const auto verb = s.value("verb", "other");
    const bool terminal =
        !guarded && (verb == "filter" || verb == "translate" ||
                     verb == "redirect" || verb == "default");
    // Three states, not two. A `count` with no guard also runs on
    // every packet, but it falls through — calling that the same
    // thing as an unguarded `drop` would put a warning beside the one
    // statement in the block that is harmless.
    if (terminal) return "every packet — stops here";
    return guarded ? "when it matches" : "every packet, falls through";
  };
  auto is_terminal = [](const json& s) {
    const auto verb = s.value("verb", "other");
    return !s.value("guarded", false) &&
           (verb == "filter" || verb == "translate" ||
            verb == "redirect" || verb == "default");
  };

  if (machine) {
    // ONE document, not two arrays printed one after another. Every
    // row says which of the two claims it belongs to: `loaded` is the
    // packet path as fd reports it, `source` is a statement in a file.
    //
    // A loaded row carries no POSITION, and that is the point. `no
    // rule` numbers the SOURCE statements — the compiler folds some of
    // them away and the default is not among them at all — so a
    // position taken from a loaded row would delete a statement
    // nobody was looking at. A blank cell is the only honest value.
    Table t;
    AddColumn(t, "KIND", Align::Left, Priority::High);
    AddColumn(t, "ZONE", Align::Left, Priority::High);
    AddColumn(t, "#", Align::Right, Priority::High);
    AddColumn(t, "STATEMENT", Align::Left, Priority::High);
    AddColumn(t, "MATCHES", Align::Left, Priority::High);
    AddColumn(t, "FILE", Align::Left, Priority::Low);
    auto row = [&](const std::string& kind, const std::string& zone,
                   const std::string& pos, const std::string& stmt,
                   const std::string& matches,
                   const std::string& file) {
      AddRow(t, {Cell{kind}, Cell{zone}, Cell{pos}, Cell{stmt},
                 Cell{matches}, Cell{file}});
    };
    if (j.contains("loaded")) {
      const auto& l = j["loaded"];
      if (!l.value("answered", false)) {
        row("loaded", "", "", "",
            "cannot read the loaded policy from fd: " +
                l.value("error", std::string("?")),
            "");
      }
      for (const auto& z : l.value("zones", json::array())) {
        const auto zone = z.value("zone", std::string{});
        const auto avail = ::f::RuleAvailabilityFromName(
            z.value("availability", std::string{}));
        auto rules = z.value("rules", json::array());
        if (avail != ::f::RuleAvailability::kListed || rules.empty()) {
          row("loaded", zone, "",
              std::format("({})", ::f::RuleStateWord(avail)),
              z.value("detail", std::string{}), "");
        }
        for (const auto& r : rules) {
          const bool guarded = r.value("guarded", false);
          row("loaded", zone, "", r.value("text", ""),
              guarded ? std::string("when it matches")
                      : std::string(::f::UnguardedMatchWord(
                            r.value("terminal", false))),
              "");
        }
        if (z.contains("default") && z["default"].is_object()) {
          const auto& d = z["default"];
          row("loaded", zone, "",
              std::format("default {}", d.value("action", "?")),
              d.value("stated", false)
                  ? "everything that reaches the end"
                  : "everything that reaches the end (no `default` "
                    "line — the block falls through)",
              "");
        }
      }
      // The verdict as a row, so a fleet check can read it without
      // parsing prose. A drift nobody can grep for is a drift nobody
      // finds.
      row("drift", "", "", l.value("drift", "cannot_tell"),
          l.value("drift_text", ""), l.value("compared_file", ""));
    }
    for (const auto& b : blocks) {
      for (const auto& s : b.value("statements", json::array())) {
        row("source", b.value("zone", ""),
            std::to_string(s.value("index", 0)), s.value("text", ""),
            matches_of(s), b.value("file", ""));
      }
    }
    RenderFormatted(t, renderer);
  } else {
    for (const auto& b : blocks) {
      out << std::format("zone {}  ({})\n",
                         b.value("zone", "?"), b.value("file", "?"));
      Table t;
      AddColumn(t, "#", Align::Right, Priority::High);
      AddColumn(t, "STATEMENT", Align::Left, Priority::High);
      // Medium: on a console too narrow for both, the statement text
      // wins. The warning this column carries is not lost with it —
      // an unconditional statement is rendered `Warn`, which the
      // plain-text renderer marks inline — and a rule the operator
      // cannot read is worse than one they cannot see annotated.
      AddColumn(t, "MATCHES", Align::Left, Priority::Medium);
      for (const auto& s : b.value("statements", json::array())) {
        const bool terminal = is_terminal(s);
        AddRow(t, {
            Cell{std::to_string(s.value("index", 0))},
            Cell{s.value("text", ""),
                 terminal ? Semantic::Warn : Semantic::Default},
            Cell{matches_of(s),
                 terminal ? Semantic::Warn : Semantic::Dim},
        });
      }
      RenderFormatted(t, renderer);
      out << "\n";
    }
  }
  if (j.contains("caveat")) {
    for (const auto& l :
         Wrap(j["caveat"].get<std::string>(),
              renderer.Caps().width)) {
      out << l << "\n";
    }
  }
  // The verdict that joins the two tables. A box whose source and
  // loaded policy have parted company is a box someone edited and
  // never applied, and until this line existed nothing anywhere said
  // so — the operator was told to compare two screens by eye.
  if (j.contains("loaded")) {
    const auto text = j["loaded"].value("drift_text", "");
    if (!text.empty()) {
      out << "\n";
      for (const auto& l : Wrap(text, renderer.Caps().width)) {
        out << l << "\n";
      }
    }
  }
}

/// The result of a policy edit: what was written, where, and whether
/// the running policy carries it.
auto RenderPolicyEdit(const Response& resp, Renderer& renderer)
    -> void {
  auto j = ParseData(resp);
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  auto row = [&](const std::string& f, const std::string& v,
                 Semantic sem = Semantic::Default) {
    AddRow(t, {Cell{f, Semantic::Info}, Cell{v, sem}});
  };
  if (j.contains("zone")) {
    row("zone", j["zone"].get<std::string>(), Semantic::Emphasis);
  }
  if (j.contains("action")) row("action", j["action"]);
  if (j.contains("statement") &&
      !j["statement"].get<std::string>().empty()) {
    row("statement", j["statement"].get<std::string>(),
        Semantic::Emphasis);
  }
  for (const auto& r : j.value("removed", json::array())) {
    row("removed", r.get<std::string>(), Semantic::Warn);
  }
  if (j.value("position", 0) != 0) {
    row("position", std::format("{} in the block, line {}",
                                j.value("position", 0),
                                j.value("line", 0)));
  }
  // Order is the policy, so where it went is not a detail.
  if (j.contains("before")) {
    row("before", j["before"].get<std::string>(),
        j.value("before_is_unconditional", false) ? Semantic::Warn
                                                  : Semantic::Dim);
    if (j.value("before_is_unconditional", false)) {
      row("why there",
          "that statement is unconditional — anything after it can "
          "never match",
          Semantic::Dim);
    }
  }
  const bool saved = j.value("saved", false);
  row("saved to", saved ? j.value("file", "?") : "no",
      saved ? Semantic::Good : Semantic::Bad);
  const bool live = j.value("activated", false);
  row("running", live ? "yes — fd reloaded" : "no",
      live ? Semantic::Good : Semantic::Warn);
  if (j.contains("version") && !j["version"].is_null()) {
    // fd has answered with this field as both a number and a string
    // over the years, and a renderer that assumes one of them throws
    // where it should be printing. It is the bundle's directory now
    // (it was the FWL format version, "0.4", on every reload), so it
    // is labelled as what it names.
    row("bundle", j["version"].is_string()
                       ? j["version"].get<std::string>()
                       : j["version"].dump());
  }
  for (const auto& w : j.value("warnings", json::array())) {
    row("warning", w.get<std::string>(), Semantic::Warn);
  }
  if (j.contains("note")) {
    row("note", j["note"].get<std::string>(), Semantic::Info);
  }
  RenderFormatted(t, renderer);
}

// -- the change pipeline ----------------------------------------------

/// What a reply says about the window it opened, or the edits it
/// staged: one line that leads, and the commands that come next. Every
/// verb that changes something ends with this, so the operator is
/// never left to remember which command confirms.
auto RenderPipelineTrailer(const json& j, Renderer& renderer) -> void {
  if (!j.is_object()) return;
  auto& out = Prose(renderer);
  if (j.contains("headline") && j["headline"].is_string()) {
    out << j["headline"].get<std::string>() << "\n";
  }
  for (const char* key : {"tests_ignored", "warning"}) {
    if (!j.contains(key) || !j[key].is_string()) continue;
    for (const auto& l : Wrap("warning: " + j[key].get<std::string>(),
                              renderer.Caps().width)) {
      out << l << "\n";
    }
  }
  if (j.contains("next") && j["next"].is_array()) {
    for (const auto& n : j["next"]) {
      if (!n.is_string()) continue;
      for (const auto& l : Wrap("  " + n.get<std::string>(),
                                renderer.Caps().width)) {
        out << l << "\n";
      }
    }
  }
}

/// `check` and `test`: the compiler's verdict file by file, the tests
/// case by case.
auto RenderPolicyCheck(const json& j, Renderer& renderer) -> void {
  auto& out = Prose(renderer);
  const bool cand = j.value("candidate", false);
  const char* subject = cand ? "the candidate" : "the policy on disk";
  if (j.contains("files")) {
    Table t;
    AddColumn(t, "FILE", Align::Left, Priority::High);
    AddColumn(t, "LINE", Align::Right, Priority::High);
    AddColumn(t, "RESULT", Align::Left, Priority::High);
    for (const auto& f : j["files"]) {
      const auto file = f.value("file", std::string("?"));
      if (f.value("ok", false)) {
        AddRow(t, {Cell{file}, Cell{""},
                   Cell{"compiles", Semantic::Good}});
      }
      // A file that compiles can still carry warnings: each is said on
      // its line, below the file's own row.
      for (const auto& d : f.value("diagnostics", json::array())) {
        const int line = d.value("line", 0);
        const bool warning = d.value("severity", "") == "warning";
        AddRow(t, {Cell{file},
                   Cell{line > 0 ? std::format("{}:{}", line,
                                               d.value("col", 0))
                                 : std::string()},
                   Cell{(warning ? "warning: " : "") +
                            d.value("message", std::string()),
                        warning ? Semantic::Warn : Semantic::Bad}});
      }
    }
    RenderFormatted(t, renderer);
    // What runs, when it is not what the installed compiler would make
    // of it (fd's `recompile`): said whatever the files' verdict.
    if (j.contains("recompile") && j["recompile"].is_object()) {
      const auto& rc = j["recompile"];
      const auto state = rc.value("state", std::string());
      out << std::format(
          "The policy in force {}: {}\n",
          state == "deferred"
              ? "waits to be compiled again by the installed fwl"
              : state == "source_changed"
                    ? "was not compiled again by the installed fwl"
                    : "could NOT be compiled again by the installed fwl",
          rc.value("message", std::string()));
    }
    if (!j.value("ok", false)) {
      out << std::format("{} does not compile. Nothing can be applied "
                         "until it does.\n",
                         subject);
      if (j.contains("note")) {
        out << j["note"].get<std::string>() << "\n";
      }
    } else {
      out << std::format("{} compiles. `test` runs its tests.\n",
                         subject);
    }
    return;
  }
  const auto state = j.value("state", std::string());
  if (state == "none") {
    out << std::format(
        "{} compiles, and this box has no tests ({} holds no .pkt "
        "file), so nothing was run.\n",
        subject, j.value("tests_dir", std::string("tests/")));
    return;
  }
  if (state == "error" && j.value("total", 0) == 0) {
    // Not a failing test: a test run that did not happen. The
    // compiler's own words are the whole answer.
    out << std::format(
        "the tests could not be run against {} (`fwl test` failed "
        "before it reported a case). A commit is refused until they "
        "run; `commit confirmed {}` applies regardless. What it "
        "said:\n",
        subject, kIgnoreTestsFlag);
    out << j.value("raw", std::string()) << "\n";
    return;
  }
  Table t;
  AddColumn(t, "TEST", Align::Left, Priority::High);
  AddColumn(t, "RESULT", Align::Left, Priority::High);
  AddColumn(t, "DETAIL", Align::Left, Priority::Medium);
  for (const auto& c : j.value("cases", json::array())) {
    const bool pass = c.value("pass", false);
    AddRow(t, {Cell{c.value("file", std::string("?"))},
               Cell{pass ? "pass" : "FAIL",
                    pass ? Semantic::Good : Semantic::Bad},
               Cell{c.value("detail", std::string())}});
  }
  RenderFormatted(t, renderer);
  out << std::format("{} of {} pass against {}.", j.value("passed", 0),
                     j.value("total", 0), subject);
  if (state == "pass") {
    out << (cand ? " `commit confirmed` applies it.\n" : "\n");
  } else {
    out << std::format(
        " A commit is refused while a test fails; `commit confirmed "
        "{}` applies regardless.\n",
        kIgnoreTestsFlag);
    if (state == "error") {
      out << j.value("raw", std::string()) << "\n";
    }
  }
}

/// `commit confirmed`, `confirm`, `rollback now`, `extend` and
/// `discard system`: what happened to which change.
auto RenderPipeline(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  const auto what = j.value("what", std::string());
  if (what == "check" || what == "test") {
    RenderPolicyCheck(j, renderer);
    return;
  }
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  auto row = [&](const std::string& f, const std::string& v,
                 Semantic sem = Semantic::Default) {
    AddRow(t, {Cell{f, Semantic::Info}, Cell{v, sem}});
  };
  const auto status = j.value("status", std::string("ok"));
  const bool open = j.value("confirm_required", false);
  row("status", status,
      open || status == "reverted" ? Semantic::Warn : Semantic::Good);
  if (j.contains("summary") && j["summary"].is_string()) {
    row("change", j["summary"].get<std::string>());
  }
  if (j.contains("version") && j["version"].is_string()) {
    row("bundle", j["version"].get<std::string>());
  }
  if (j.contains("revert_to") && j["revert_to"].is_string()) {
    row("goes back to", j["revert_to"].get<std::string>());
  }
  if (j.contains("commit_id")) {
    row("revision", j["commit_id"].is_string()
                        ? j["commit_id"].get<std::string>()
                        : j["commit_id"].dump());
  }
  if (j.contains("window_s")) {
    row("window", FormatLeft(j.value("window_s", std::int64_t{0})),
        Semantic::Warn);
  }
  if (j.contains("test") && j["test"].is_object()) {
    const auto& tj = j["test"];
    const auto state = tj.value("state", std::string());
    row("tests",
        state == "none"
            ? std::string("none on this box")
            : std::format("{} of {} pass", tj.value("passed", 0),
                          tj.value("total", 0)),
        state == "pass" || state == "none" ? Semantic::Good
                                           : Semantic::Bad);
  }
  for (const auto& e : j.value("staged_edits", json::array())) {
    if (e.is_string()) row("edit", e.get<std::string>());
  }
  for (const auto& c : j.value("changes", json::array())) {
    const bool policy = c.value("kind", "") == "policy";
    std::string who = c.value("by", std::string());
    if (who.empty()) who = "an unnamed client";
    std::string line = std::format(
        "{} change by {}", policy ? "policy" : "system", who);
    const auto summary = c.value("summary", std::string());
    if (!summary.empty()) line += ": " + summary;
    row(status, line, Semantic::Emphasis);
    if (what == "extend") {
      row("window", FormatLeft(c.value("left_s", std::int64_t{0})) +
                        " from now",
          Semantic::Warn);
    }
    if (c.contains("reverted_to") &&
        !c.value("reverted_to", std::string()).empty()) {
      row("back to", c.value("reverted_to", std::string()));
    }
    for (const auto& f : c.value("source_restored", json::array())) {
      if (f.is_string()) row("file put back", f.get<std::string>());
    }
    for (const auto& f : c.value("source_errors", json::array())) {
      if (f.is_string()) {
        row("NOT put back", f.get<std::string>(), Semantic::Bad);
      }
    }
  }
  if (j.contains("system_edits_dropped")) {
    row("system edits dropped",
        std::to_string(j.value("system_edits_dropped", 0)));
  }
  RenderFormatted(t, renderer);
  RenderPipelineTrailer(j, renderer);
  if (what == "confirm") {
    Prose(renderer) << "kept: the revert timer is disarmed\n";
  } else if (what == "rollback now") {
    Prose(renderer) << "the previous configuration is back\n";
  }
}

/// A count of a status group, or `-` when f-l7 has not reported.
auto L7Num(const json& j, const char* group, const char* key = nullptr)
    -> std::string {
  if (!j.contains(group) || j[group].is_null()) return "-";
  const auto& v = key == nullptr ? j[group] : j[group].value(key, json());
  if (!v.is_number()) return "-";
  return std::to_string(v.get<int64_t>());
}

/// The non-zero entries of a group, `fragment 3, orphan 1`, or `none`.
auto L7Reasons(const json& group,
               const std::vector<std::pair<const char*, const char*>>&
                   words) -> std::string {
  if (!group.is_object()) return "-";
  std::string out;
  for (const auto& [key, word] : words) {
    const auto v = group.value(key, int64_t{0});
    if (v == 0) continue;
    out += std::format("{}{} {}", out.empty() ? "" : ", ", word, v);
  }
  return out.empty() ? std::string("none") : out;
}

/// What f-l7 is doing, in a line: the state word and why.
auto L7StateLine(const json& j) -> std::pair<std::string, Semantic> {
  const auto state = j.value("state", std::string("off"));
  const auto age = j.value("heartbeat_age_ms", json());
  const auto pid =
      j.contains("f_l7") && j["f_l7"].is_object()
          ? std::format(" (pid {}, {} workers)", j["f_l7"].value("pid", 0),
                        j["f_l7"].value("workers", 0))
          : std::string();
  if (state == "off") return {"off", Semantic::Dim};
  if (state == "idle") {
    return {std::string(j.value("connected", false)
                            ? "on, connected; the policy holds nothing"
                            : "on; the policy holds nothing, and f-l7 "
                              "is not connected") +
                pid,
            Semantic::Info};
  }
  if (state == "up") {
    return {std::format("up, heartbeat {} ms ago{}",
                        age.is_number() ? age.get<int64_t>() : 0, pid),
            Semantic::Good};
  }
  if (state == "waiting") {
    return {"not deciding: f-l7 has never written its heartbeat. Is "
            "f-l7.service running?",
            Semantic::Bad};
  }
  return {std::format("not deciding: its heartbeat is {:.1f} s old, so "
                      "the fail mode decides",
                      age.is_number()
                          ? static_cast<double>(age.get<int64_t>()) / 1000
                          : 0.0),
          Semantic::Bad};
}

/// `show l7`: f-l7 up or not, what each zone holds, and its counters.
auto RenderShowL7(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  auto row = [&](const std::string& f, const std::string& v,
                 Semantic sem = Semantic::Default) {
    AddRow(t, {Cell{f, Semantic::Info}, Cell{v, sem}});
  };
  const bool on = j.value("enabled", false);
  row("filtering by name", on ? "on" : "off",
      on ? Semantic::Good : Semantic::Dim);
  if (on) {
    const auto [state, sem] = L7StateLine(j);
    row("f-l7", state, sem);
  }
  for (const auto& z : j.value("zones", json::array())) {
    std::string held;
    for (const auto& h : z.value("held", json::array())) {
      held += (held.empty() ? "" : ", ") + h.get<std::string>();
    }
    row("zone " + z.value("zone", std::string()),
        std::format("holds {} for f-l7; fail {}; names of {}", held,
                    z.value("fail", std::string("closed")),
                    z.value("names", std::string("drops")) == "all"
                        ? "every connection"
                        : "drops only"));
  }
  if (on && j.contains("decided") && !j["decided"].is_null()) {
    const auto rate = j.value("decisions_per_s", json());
    row("decisions",
        std::format("{} a second; {} allowed, {} denied, {} at the "
                    "deadline, {} without a name",
                    rate.is_number() ? std::format("{:.1f}",
                                                   rate.get<double>())
                                     : std::string("-"),
                    L7Num(j, "decided", "allowed"),
                    L7Num(j, "decided", "denied"),
                    L7Num(j, "decided", "at_deadline"),
                    L7Num(j, "decided", "no_name")));
    const auto& p = j["pending"];
    row("pending",
        std::format("{} now; at most {} a client, {} in all; {} ms to "
                    "send a name",
                    L7Num(j, "pending", "now"),
                    p.value("per_source_cap", json()).dump(),
                    p.value("global_cap", json()).dump(),
                    p.value("hello_timeout_ms", json()).dump()));
    row("guarded", L7Num(j, "guarded"));
    row("stall releases", L7Num(j, "releases"));
    row("late re-injections", L7Num(j, "late_reinjections"));
    row("resends", std::format("{} guarded, {} released",
                               L7Num(j, "resends", "guard"),
                               L7Num(j, "resends", "released")));
    row("resets",
        L7Reasons(j["resets"], {{"rule", "by a rule"},
                                {"per_source_cap", "per-client cap"},
                                {"global_cap", "global cap"},
                                {"no_rules", "no rules"}}));
    const bool records = std::ranges::any_of(
        j.value("zones", json::array()), [](const json& z) {
          return z.value("names", std::string()) == "all";
        });
    if (records && j.contains("allowed_names") &&
        j["allowed_names"].is_object()) {
      row("allowed names",
          std::format("{} kept as flow records, {} left out by the rate "
                      "({} a second a zone)",
                      L7Num(j, "allowed_names", "recorded"),
                      L7Num(j, "allowed_names", "suppressed"),
                      L7Num(j, "allowed_names", "per_s")));
    }
    // `proxy to`: where some connection was terminated.
    if (j.contains("terminated") && j["terminated"].is_object() &&
        j["terminated"].value("accepted", int64_t{0}) > 0) {
      row("terminated (proxy to)",
          std::format("{} accepted, {} open; {} to a proxy, {} onward, {} "
                      "reset by a rule, {} far legs failed",
                      L7Num(j, "terminated", "accepted"),
                      L7Num(j, "terminated", "open"),
                      L7Num(j, "terminated", "proxied"),
                      L7Num(j, "terminated", "onward"),
                      L7Num(j, "terminated", "denied"),
                      L7Num(j, "terminated", "connect_failed")));
    }
    if (j.contains("table_updates") && j["table_updates"].is_object() &&
        j["table_updates"].value("taken", int64_t{0}) +
                j["table_updates"].value("refused", int64_t{0}) >
            0) {
      row("tables written at runtime",
          std::format("{} updates taken, {} refused",
                      L7Num(j, "table_updates", "taken"),
                      L7Num(j, "table_updates", "refused")));
    }
  } else if (on && j.value("holds", false)) {
    row("decisions", "f-l7 has not reported yet", Semantic::Dim);
  }
  if (j.contains("drops") && j["drops"].is_object()) {
    row("held by the datapath",
        std::format("{} connections",
                    j["held"].is_object() ? L7Num(j, "held", "flows")
                                          : std::string("-")));
    row("dropped",
        L7Reasons(j["drops"], {{"fragment", "fragment"},
                               {"orphan", "orphan"},
                               {"copy_cap", "copy cap"},
                               {"guard_cap", "guard cap"},
                               {"ring_full", "ring full"},
                               {"denied_flow", "of denied connections"},
                               {"fail_closed", "fail closed"},
                               {"fast_open", "Fast Open"},
                               {"conntrack_full", "conntrack full"},
                               {"malformed", "malformed"},
                               {"companion_failed", "tc companion failed"}}));
    if (j.contains("fail_mode_resets") && j["fail_mode_resets"].is_object()) {
      row("reset while f-l7 was gone",
          L7Reasons(j["fail_mode_resets"],
                    {{"both_ends", "both ends"},
                     {"client_only", "the client alone"}}));
    }
    if (j.value("fast_open_stripped", int64_t{0}) > 0) {
      row("Fast Open data stripped",
          std::to_string(j.value("fast_open_stripped", int64_t{0})));
    }
    if (j.value("bypassed", int64_t{0}) > 0) {
      row("bypassed", std::format("{} connections let through uninspected",
                                  j.value("bypassed", int64_t{0})),
          Semantic::Warn);
    }
  }
  RenderFormatted(t, renderer);
  auto& out = Prose(renderer);
  auto say = [&](const std::string& text) {
    for (const auto& l : Wrap(text, renderer.Caps().width)) out << l << "\n";
  };
  if (!on) {
    say("Filtering by name is off: a policy with tls.sni or http.host "
        "rules is refused until it is on. `set l7 on` turns it on.");
  } else if (!j.value("holds", false)) {
    say("No zone of the running policy decides connections by name. "
        "`set rule lan drop tls.sni ends_with .example.com` adds a rule "
        "that does.");
  }
  say("`show l7 flows` lists the connections held and decided by name.");
}

/// `show l7 flows`: each connection with an L7 state, and its name
/// where it is kept.
auto RenderShowL7Flows(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  auto& out = Prose(renderer);
  const auto flows = j.value("flows", json::array());
  const auto pattern = j.value("pattern", std::string());
  if (flows.empty()) {
    Table t;
    AddColumn(t, "FLOWS");
    AddRow(t, {Cell{!pattern.empty()
                        ? std::format("no connection named like {}",
                                      pattern)
                    : j.value("enabled", false)
                        ? std::string("no connection is held or decided "
                                      "by name now")
                        : std::string("filtering by name is off"),
                    Semantic::Dim}});
    RenderFormatted(t, renderer);
  } else {
    Table t;
    AddColumn(t, "STATE", Align::Left, Priority::High);
    AddColumn(t, "SOURCE", Align::Left, Priority::High);
    AddColumn(t, "DESTINATION", Align::Left, Priority::High);
    AddColumn(t, "NAME", Align::Left, Priority::High);
    AddColumn(t, "RULE", Align::Left, Priority::Medium);
    AddColumn(t, "IDLE", Align::Right, Priority::Low);
    AddColumn(t, "CLIENT", Align::Left, Priority::Low);
    for (const auto& f : flows) {
      const auto state = f.value("state", std::string());
      const auto sem = state == "denied"    ? Semantic::Bad
                       : state == "allowed" ? Semantic::Good
                       : state == "pending" ? Semantic::Info
                                            : Semantic::Warn;
      auto end = [&f](const char* a, const char* p) {
        const auto addr = f.value(a, std::string());
        return addr.find(':') != std::string::npos
                   ? std::format("[{}]:{}", addr, f.value(p, 0))
                   : std::format("{}:{}", addr, f.value(p, 0));
      };
      std::string client = "-";
      if (f.contains("client") && f["client"].is_object()) {
        const auto& c = f["client"];
        client = std::format("{}:{}", c.value("src", std::string()),
                             c.value("sport", 0));
      }
      AddRow(t, {
          Cell{state, sem},
          Cell{end("src", "sport")},
          Cell{end("dst", "dport")},
          Cell{f["name"].is_string() ? f["name"].get<std::string>()
                                     : std::string("-")},
          // Where the deciding rule is in the policy, as `show drops`
          // names it: `rules.fw:56`.
          Cell{f.value("rule_at", std::string("-"))},
          Cell{std::format("{}s", f.value("idle_s", 0))},
          Cell{client},
      });
    }
    RenderFormatted(t, renderer);
  }
  std::string states;
  for (const auto& [k, v] : j.value("by_state", json::object()).items()) {
    states += std::format("{}{} {}", states.empty() ? "" : ", ", v.dump(), k);
  }
  out << std::format("{} held or decided now{}{}\n", j.value("total", 0),
                     states.empty() ? "" : ": ", states);
  if (j.value("shown", 0) < j.value("matched", 0)) {
    out << std::format("the first {} of {} shown\n", j.value("shown", 0),
                       j.value("matched", 0));
  }
  for (const auto& l :
       Wrap("A name is kept for every denied connection, and for an "
            "allowed one only in a zone with `l7_names = all`. RULE "
            "counts from the zone's first rule on a name; SOURCE is the "
            "connection after the zone's rewrites, CLIENT as its client "
            "sent it.",
            renderer.Caps().width)) {
    out << l << "\n";
  }
}

/// `set l7 on|off`: what is now in force, and whether it was written.
auto RenderSetL7(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  auto& out = renderer.Out();
  const bool on = j.value("enabled", false);
  out << std::format("filtering by name is {}{}\n", on ? "on" : "off",
                     j.value("changed", true) ? "" : " (it already was)");
  if (!j.value("persisted", true)) {
    out << "  " << j.value("note", std::string()) << "\n";
  } else {
    out << "  written to fd.yaml (`l7: enabled: " << (on ? "true" : "false")
        << "`): it stays " << (on ? "on" : "off") << " after a restart\n";
  }
  if (on) {
    const auto& st = j.value("status", json::object());
    if (!st.value("holds", false)) {
      out << "  a policy with tls.sni or http.host rules can be applied "
             "now; `show l7` says what f-l7 is doing\n";
    }
  }
}

/// What `show verdict` adds for a connection held for f-l7, in the
/// words the console uses too (`VerdictL7Lines`).
auto RenderVerdictL7(const json& l7, Renderer& renderer) -> void {
  const auto lines = VerdictL7Lines(l7);
  if (lines.empty()) return;
  auto& out = Prose(renderer);
  for (const auto& l : lines) {
    const auto text = l.value("text", std::string());
    if (l.value("item", false)) {
      out << "  " << text << "\n";
      continue;
    }
    for (const auto& w : Wrap(text, renderer.Caps().width)) out << w << "\n";
  }
}

/// `show verdict`: the verdict, the statement that decided, and what
/// the answer does and does not cover.
auto RenderShowVerdict(const Response& resp, Renderer& renderer) -> void {
  const auto j = ParseData(resp);
  if (!j.is_object()) return;
  const auto action = j.value("action", std::string("?"));
  Table t;
  AddColumn(t, "FIELD", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  auto row = [&](const std::string& f, const std::string& v,
                 Semantic sem = Semantic::Default) {
    AddRow(t, {Cell{f, Semantic::Info}, Cell{v, sem}});
  };
  row("packet", std::format("{}, arriving in zone {}{}",
                            j.value("packet", std::string()),
                            j.value("zone", std::string()),
                            j.contains("zone_found_by")
                                ? std::format(" ({})",
                                              j.value("zone_found_by",
                                                      std::string()))
                                : std::string()));
  if (j.contains("sni")) row("server name", j.value("sni", std::string()));
  if (j.contains("host")) row("host", j.value("host", std::string()));
  row("verdict",
      std::format("{} ({})", action, j.value("datapath", action)),
      action == "allow" ? Semantic::Good
      : action == "drop" || action == "reject" ? Semantic::Bad
                                               : Semantic::Info);
  const auto by = j.value("decided_by", std::string());
  const int line = j.value("line", 0);
  if (by == "rule" || by == "default") {
    row("decided by",
        std::format("{} (line {} of {})",
                    j.value("statement", std::string()), line,
                    j.value("file", std::string())),
        Semantic::Emphasis);
  } else if (by == "fallthrough") {
    row("decided by",
        "no rule matched and the block has no `default`: it falls "
        "through",
        Semantic::Warn);
  } else {
    row("decided by", j.value("why", std::string()));
  }
  RenderFormatted(t, renderer);
  RenderVerdictL7(j.value("l7", json()), renderer);
  auto& out = Prose(renderer);
  auto say = [&](const std::string& text) {
    for (const auto& l : Wrap(text, renderer.Caps().width)) out << l << "\n";
  };
  if (action == "reject") {
    say("reject drops the packet and answers it out of the port it came "
        "in by: a TCP reset to a TCP segment, an ICMP unreachable to "
        "anything else, and nothing once the second's budget of answers "
        "is spent. `show drops` and the counters list it as a drop.");
  }
  // What the answer is an answer about, said every time: an
  // explanation trusted further than it reaches is worse than none.
  say("This is the first packet of a new connection. A packet of an "
      "established one is decided by the policy's `conntrack` rule, "
      "which this does not model.");
  if (j.value("tables", std::string()) == "live") {
    const auto missed = j.value("tables_missed", json::array());
    say(missed.empty()
            ? std::string("Tables were read from fd as they are now.")
            : std::format("Tables were read from fd as they are now, "
                          "except {} which fd would not list: a rule "
                          "that reads one of those was judged as if it "
                          "were empty.",
                          JoinStrings(missed)));
    if (j.contains("dns_answers")) {
      say(std::format(
          "What clients resolved is in the answer too: the {} DNS "
          "answer{} the box holds now, each for the client it was given "
          "to.",
          j.value("dns_answers", 0),
          j.value("dns_answers", 0) == 1 ? "" : "s"));
    }
  } else {
    say("fd did not answer, so every table was taken as empty and the "
        "policy is the file, not what is loaded.");
  }
  if (j.value("candidate", false)) {
    say("A configure session is open: this is the candidate on disk, "
        "which is not running until it is committed.");
  } else if (!j.value("drift", std::string()).empty() &&
             j.value("drift", std::string()) != "match") {
    say("The policy file is not what is loaded: " +
        j.value("drift_text", std::string()));
  }
}

// -- Adapter class ---------------------------------------------------

/// The switches as a table, then what to do about them.
// `show change-rules`, and what `set change-rule` leaves.
auto RenderChangeRules(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  if (!j.is_object()) return;
  auto& out = Prose(renderer);
  auto say = [&](const std::string& text) {
    for (const auto& l : Wrap(text, 78)) out << l << "\n";
  };
  if (j.contains("changed")) {
    const auto& c = j["changed"];
    say(std::format("change rule {} is now {} (was {}). It is in force "
                    "for the next apply, here and in the web console.",
                    c.value("key", ""), c.value("to", ""),
                    c.value("from", "")));
  }
  Table t;
  AddColumn(t, "RULE", Align::Left, Priority::High);
  AddColumn(t, "VALUE", Align::Left, Priority::High);
  AddColumn(t, "DEFAULT", Align::Left, Priority::Medium);
  AddColumn(t, "WHAT IT DOES", Align::Left, Priority::Low);
  for (const auto& row : j.value("rows", json::array())) {
    const auto value = row.value("value", "");
    AddRow(t, {Cell{row.value("rule", "")},
               value == row.value("default", "")
                   ? Cell{value}
                   : Cell{value, Semantic::Warn},
               Cell{row.value("default", "")},
               Cell{row.value("what", "")}});
  }
  RenderFormatted(t, renderer);
  for (const auto& e : j.value("errors", json::array())) {
    say(e.get<std::string>());
  }
  if (!j.value("ok", true)) {
    say("The change rules are in error, so no change is applied until "
        "the file is fixed or removed: a rule that exists to hold "
        "changes back does not stop holding because of a typing "
        "mistake. `confirm` and `rollback now` still work.");
  }
  if (j.contains("changed")) return;
  const auto source = j.value("source", std::string());
  say(source.empty()
          ? "No rules file: every rule has its default, which is what "
            "this box did before the rules existed. " +
                j.value("file", std::string()) + " would change that."
          : "Read from " + source + ", again for every apply.");
  say("An admin changes one with `set change-rule <rule> <value>`, or "
      "in the web console under Settings. `tests` is about the policy "
      "only; the others bind the system configuration too.");
}

auto RenderShowFeatures(const Response& response, Renderer& renderer)
    -> void {
  const auto j = ParseData(response);
  if (!j.is_object()) return;
  Table t;
  AddColumn(t, "FEATURE", Align::Left, Priority::High);
  AddColumn(t, "STATE", Align::Left, Priority::High);
  AddColumn(t, "FROM", Align::Left, Priority::High);
  AddColumn(t, "GATES", Align::Left, Priority::Low);
  for (const auto& row : j.value("features", json::array())) {
    const auto state = row.value("state", "");
    AddRow(t, {Cell{row.value("feature", "")},
               state == "on" ? Cell{state, Semantic::Good}
                             : Cell{state, Semantic::Warn},
               Cell{row.value("origin", "")},
               Cell{row.value("gates", "")}});
  }
  RenderFormatted(t, renderer);

  auto& out = Prose(renderer);
  auto say = [&](const std::string& text) {
    for (const auto& l : Wrap(text, 78)) out << l << "\n";
  };
  for (const auto& e : j.value("errors", json::array())) {
    say(e.get<std::string>());
  }
  if (!j.value("ok", true)) {
    say("The features document is in error, so every feature is off "
        "until it is fixed: a switch that exists to keep something "
        "off does not turn it on because of a typing mistake.");
  }
  const auto source = j.value("source", std::string());
  say(source.empty()
          ? "No features document: this box is an appliance and "
            "every feature is on. " + j.value("etc", std::string()) +
                " would change that."
          : "Read from " + source + " (profile " +
                j.value("profile", std::string()) + ").");
  say("These are not settings of this shell. They are written by "
      "whoever builds or installs the box, as root, in " +
      j.value("etc", std::string()) +
      "; a feature that is off has no commands here, and f-confd "
      "refuses a system.yaml that configures it.");
  const auto addressing = j.value("addressing", std::string());
  if (!addressing.empty()) say(addressing);
  for (const auto& c : j.value("conflicts", json::array())) {
    say(c.get<std::string>());
  }
  if (!j.value("conflicts", json::array()).empty()) {
    say("system.yaml configures what is turned off. `apply system` "
        "is refused until the two agree, and a service among them "
        "has been stopped.");
  }
}

class FwAdapter final : public cli::ProductAdapter {
 public:
  FwAdapter() : schema_(LoadBakedSchema()) {}

  explicit FwAdapter(const ::f::sysconfig::FeatureSet& features)
      : schema_(LoadBakedSchema()), features_(features) {}

  auto Metadata() const -> ProductMetadata override {
    return {
        .id = "f",
        .display_name = "f firewall",
        // The build stamp, not a literal: this read "0.1.0" for ever.
        .version = ::f::kVersion,
        .banner = "f firewall appliance",
        .prompt = "f",
    };
  }

  auto GetSchema() const -> const Schema& override {
    return *schema_;
  }

  auto ControlSocketPath() const -> std::string override {
    return "ipc:///run/f/control.sock";
  }

  auto EventSocketPath() const -> std::string override {
    return "ipc:///tmp/fd-events.sock";
  }

  auto HelpGroups() const
      -> std::vector<cli::help::Group> override {
    return FwHelpGroups();
  }

  /// The commands this box has: every command whose features are on.
  /// Not registering a command is what hides it everywhere at once.
  auto Commands() const
      -> std::vector<CommandSpec> override {
    auto all = AllCommands();
    std::erase_if(all, [this](const CommandSpec& c) {
      return !Met(NeedOfWire(c.wire_command), features_);
    });
    return all;
  }

  /// Every command f has, whatever this box has turned off.
  static auto AllCommands() -> std::vector<CommandSpec> {
    // Each command's place in `help` is said in one table
    // (help_topics.cc), not in a hundred Make functions.
    return AnnotateHelp({
        Show("features", "show_features",
             "What this box does at all: each feature, on or off, "
             "and where that was decided. Features are turned off "
             "in /etc/f/features.yaml by whoever builds or installs "
             "the box; nothing in this shell changes them."),
        Show("change-rules", "show_change_rules",
             "What a change must have gone through before this box "
             "applies it: whether the diff must have been looked at, "
             "what failing tests mean, the confirm window anybody may "
             "ask for, whether an apply may go without one, and "
             "whether it must say what it is for. An admin sets them "
             "with `set change-rule`; they bind this shell and the web "
             "console alike."),
        Show("status", "show_status",
             "Daemon status, uptime, attach state"),
        Show("interfaces", "show_interfaces",
             "Network interfaces, addresses, counters"),
        MakeShowZones(),
        MakeShowDrops(),
        MakeShowVerdict(),
        Show("nat", "show_nat",
             "Active NAT translations and masquerade source"),
        Show("conntrack", "show_conntrack",
             "The tracked flows: each one's state, the kind its idle "
             "timeout is chosen by, how long it has been idle and the "
             "timeout that applies to it now. `show conntrack "
             "settings` lists the timeouts"),
        MakeShowConntrackSettings(),
        MakeClearConntrack(),
        MakeShowL7(),
        MakeShowL7Flows(),
        MakeSetL7(),
        MakeShowCounters(),
        MakeShowLeases(),
        MakeShowDevice(),
        MakeSetReservation(),
        MakeNoReservation(),
        MakeSetUiUser(),
        MakeNoUiUser(),
        MakeShowUiUsers(),
        MakeShowSsh(),
        MakeShowSshKeys(),
        MakeSetSsh(),
        MakeNoSsh(),
        MakeAddSshKey(),
        MakeNoSshKey(),
        MakeShowSetupCode(),
        MakeSetUiCertificate(),
        MakeShowUpdate(),
        MakeUpdate("check", "update_check",
                   "Ask f's APT repository what is newer than what is "
                   "installed: an `apt update` of f's own source alone, "
                   "and the newest version in the channel with what it "
                   "changes. Nothing is downloaded or installed."),
        MakeUpdate("download", "update_download",
                   "Fetch a version into apt's cache and hold it to the "
                   "SHA-256 the signed index names. Nothing is "
                   "installed.",
                   true),
        MakeUpdateApply(),
        MakeUpdate("confirm", "update_confirm",
                   "Keep an update that is waiting to be confirmed. Its "
                   "package becomes the way back for the next one."),
        MakeUpdate("rollback", "update_rollback",
                   "Put back the version the box had before an update "
                   "that is waiting to be confirmed, and /etc/f as it "
                   "was, now."),
        MakeUpdateChannel(),
        MakeShowBackups(),
        MakeBackupNow(),
        MakeSetBackupSchedule(),
        MakeSetBackupKeep(),
        MakeRestoreBackup(),
        MakeNoBackup(),
        MakeShowHistory(),
        MakeSetHistoryRemote(),
        MakeNoHistoryRemote(),
        MakeHistoryPush(),
        MakeRestoreHistory(),
        Show("system", "show_system",
             "Interfaces, zones and where services will answer"),
        Show("services", "show_services",
             "DHCP/DNS health, and what they are bound to"),
        MakeRestartService(),
        Show("dns", "show_dns",
             "The DNS forwarder of each zone, where it answers and whom "
             "it asks, and the names this box answers itself (`set dns "
             "host`)"),
        Show("storage", "show_storage",
             "Disk, compiled bundles, and whether log events are "
             "being dropped"),
        Show("install", "show_install",
             "What this box has of the deployable set, and what it "
             "is missing"),
        Show("time", "show_time",
             "The clock, whether it is synchronised, and whether "
             "this board can keep time across a power cut"),
        Show("ipv6", "show_ipv6",
             "Per-zone IPv6 stance: advertisements refused, and "
             "whether anything autoconfigured anyway"),
        MakeCheckSystem(),
        MakeApplySystem(),
        MakeApplySystemConfirmed(),
        MakeApplySystemAuto(),
        MakeConfirmSystem(),
        MakeRollbackSystem(),
        MakeShowLog(),
        MakeLogs(),
        MakeLogExplore(),
        MakeConfigure(),
        MakeConfigureForce(),
        MakeShowConfigureLock(),
        MakeClearConfigureLock(),
        MakeCommit(),
        MakeCommitConfirmed(),
        MakeCheck(),
        MakeTest(),
        MakeConfirm(),
        MakeRollbackNow(),
        MakeExtend(),
        MakeRollbackCandidate(),
        MakeShowDiff(),
        MakeShowDiffSystem(),
        MakeDiscardSystem(),
        MakeShowPolicySource(),
        MakeShowCommits(),
        MakeShowFiles(),
        MakeShowPolicy(),
        MakeSetRule(),
        MakeInsertRule(),
        MakePolicyForm(true),
        MakePolicyForm(false),
        MakePolicyFile("add"),
        MakePolicyFile("rename"),
        MakePolicyFile("remove"),
        MakeMoveRule(),
        MakeNoRule(),
        MakeSetTable(),
        MakeNoTable(),
        MakeSetUpstream(),
        MakeNoUpstream(),
        MakeBan(false),
        MakeBan(true),
        MakeSetForward(),
        MakeNoForward(),
        MakeEdit(),
        MakeNewFile(),
        MakeRenameFile(),
        MakeDeleteFile(),
        MakeSetEditor(),
        MakeNoEditor(),
        Show("editor", "show_editor",
             "The editor `edit` runs, and which of the ones it may run "
             "are installed"),
        MakeSetAddress(),
        MakeSetZone(),
        MakeNoZone(),
        MakeSetInterfaceZone(),
        MakeNoInterfaceZone(),
        MakeSetDhcp(),
        MakeNoDhcp(),
        MakeSetDns(),
        MakeNoDns(),
        MakeSetDnsHost(),
        MakeNoDnsHost(),
        MakeSetDhcpDns(),
        MakeSetDhcpKey("ntp", "dhcp_ntp_set",
            "Time servers the DHCP server advertises to clients "
            "(option 42). With none named, clients are pointed at "
            "this box when it serves NTP on the zone, and get no "
            "time server when it does not.",
            "server", "Time servers to advertise, e.g. 10.9.0.1",
            true),
        MakeSetDhcpKey("gateway", "dhcp_gateway_set",
            "The router the DHCP server advertises to clients. With "
            "none named it is this box's own address on the zone.",
            "address", "The router's address on the zone's subnet",
            false),
        MakeSetDhcpKey("domain", "dhcp_domain_set",
            "The domain DHCP clients are given, and the one their "
            "hostnames are known under in this box's DNS forwarder. "
            "With none named, clients get no domain.",
            "domain", "e.g. lan.example.com", false),
        MakeSetDhcpKey("search", "dhcp_search_set",
            "The DNS search list DHCP clients are given (option "
            "119). With none named, clients get none.",
            "domain", "Domains to search, e.g. lan.example.com "
            "example.com", true),
        MakeSetDhcpKey("lease", "dhcp_lease_set",
            "How long the DHCP server lends an address. With none "
            "named it is 12h.",
            "time", "e.g. 30m, 12h, 2d; a client gets two minutes at least",
            false),
        MakeSetDhcpStaticOnly(),
        MakeSetDhcpOption(),
        MakeNoDhcpOption(),
        MakeShowDhcp(),
        MakeSetLogLevel(),
        MakeSetAutoreload(),
        MakeSetChangeRule(),
        MakeSetConntrack(),
        MakeShowTables(),
        MakeShowTable(),
        MakeTableList(),
        MakeTableAdd(),
        MakeTableDel(),
        MakeTableForget(),
        MakeTableReplace(),
        MakeTableReload(),
        MakeEndpointAttach(),
        MakeEndpointDetach(),
        MakeShowEndpoints(),
        MakeNoAutoreload(),
        MakeSetHostname(),
        MakeSetTimezone(),
        MakeNoHostname(),
        MakeNoTimezone(),
        MakeSetNtp(),
        MakeSetRoute(),
        MakeSetVlan(),
        MakeNoVlan(),
        MakeSetLogRemote(),
        MakeNoLogRemote(),
        MakeSetMetrics(),
        MakeSetLogRetention(),
        MakeShowMetrics(),
        MakeSetMetricsPassword(),
        MakeNoMetricsPassword(),
        MakeNoRoute(),
        MakeShowRoutes(),
        MakeShowVersion(),
        MakeShowBoot(),
        MakeSaveConfig(),
        MakeLoadConfig(),
        MakeNoNtp(),
        MakeSetMtu(),
        MakeSetLink(),
        MakeNoAddress(),
        MakeSetGateway(),
        MakeNoGateway(),
        MakeReload(),
        MakeConfirmFirewall(),
    });
  }

  auto RenderResponse(const CommandSpec& cmd,
                      const Response& response,
                      Renderer& renderer) const
      -> void override {
    if (response.error) {
      auto& e = *response.error;
      RenderError(e.code, e.message, e.hint, renderer);
      return;
    }
    const auto body = ParseData(response);
    // A `set` inside `configure` applied nothing: it says what it
    // staged and what applies it, whichever verb it was.
    if (body.is_object() && body.value("staged", false)) {
      Table t;
      AddColumn(t, "FIELD", Align::Left, Priority::High);
      AddColumn(t, "VALUE", Align::Left, Priority::High);
      for (const char* key : {"action", "interface", "zone", "value"}) {
        if (body.contains(key) && body[key].is_string()) {
          AddRow(t, {Cell{key, Semantic::Info},
                     Cell{body[key].get<std::string>()}});
        }
      }
      AddRow(t, {Cell{"applied", Semantic::Info},
                 Cell{"no, staged in this session", Semantic::Warn}});
      RenderFormatted(t, renderer);
      RenderPipelineTrailer(body, renderer);
      return;
    }
    RenderBody(cmd, response, renderer);
    // The window a change opened, and the commands that end it. The
    // pipeline's own verbs print it themselves.
    const auto& w = cmd.wire_command;
    const bool own = w == "commit_confirmed" || w == "confirm" ||
                     w == "rollback_now" || w == "extend_confirm" ||
                     w == "check_policy" || w == "test_policy" ||
                     w == "discard_system";
    if (!own) RenderPipelineTrailer(body, renderer);
  }

  /// The command's own table or prose.
  auto RenderBody(const CommandSpec& cmd, const Response& response,
                  Renderer& renderer) const -> void {
    auto& wc = cmd.wire_command;
    if (wc == "show_status") {
      RenderShowStatus(response, renderer);
    } else if (wc == "show_features") {
      RenderShowFeatures(response, renderer);
    } else if (wc == "show_change_rules" || wc == "change_rule_set") {
      RenderChangeRules(response, renderer);
    } else if (wc == "show_interfaces") {
      RenderShowInterfaces(response, renderer);
    } else if (wc == "show_zones") {
      RenderShowZones(response, renderer);
    } else if (wc == "show_drops") {
      RenderShowDrops(response, renderer);
    } else if (wc == "show_verdict") {
      RenderShowVerdict(response, renderer);
    } else if (wc == "show_l7") {
      RenderShowL7(response, renderer);
    } else if (wc == "show_l7_flows") {
      RenderShowL7Flows(response, renderer);
    } else if (wc == "l7_set") {
      RenderSetL7(response, renderer);
    } else if (wc == "show_nat") {
      RenderShowNat(response, renderer);
    } else if (wc == "show_conntrack_settings") {
      RenderConntrackSettings(response, renderer);
    } else if (wc == "conntrack_clear") {
      RenderConntrackClear(response, renderer);
    } else if (wc == "show_conntrack") {
      RenderShowConntrack(response, renderer);
    } else if (wc == "show_counters") {
      RenderShowCounters(response, renderer);
    } else if (wc == "show_leases") {
      RenderShowLeases(response, renderer);
    } else if (wc == "show_device") {
      RenderShowDevice(response, renderer);
    } else if (wc == "show_dhcp") {
      RenderShowDhcp(response, renderer);
    } else if (wc == "set_reservation" ||
               wc == "no_reservation") {
      RenderReservation(response, renderer);
    } else if (wc == "ui_user_set" || wc == "ui_user_delete" ||
               wc == "show_ui_users") {
      RenderUiUsers(response, renderer);
    } else if (wc == "show_ssh" || wc == "ssh_set" || wc == "ssh_delete") {
      RenderSsh(response, renderer);
    } else if (wc == "show_ssh_keys" || wc == "ssh_key_add" ||
               wc == "ssh_key_delete") {
      RenderSshKeys(response, renderer);
    } else if (wc == "show_update" || wc.starts_with("update_")) {
      RenderUpdate(response, renderer);
    } else if (wc == "show_backups" || wc == "backup_now" ||
               wc == "backup_schedule_set" || wc == "backup_keep_set" ||
               wc == "backup_delete") {
      RenderBackups(response, renderer);
    } else if (wc == "backup_restore" || wc == "history_restore") {
      RenderLoadConfig(response, renderer);
    } else if (wc == "show_history" || wc == "history_remote_set" ||
               wc == "history_remote_delete" || wc == "history_push") {
      RenderHistory(response, renderer);
    } else if (wc == "show_setup_code" || wc == "ui_certificate_set") {
      RenderConsoleSetup(response, renderer);
    } else if (wc == "show_log") {
      RenderShowLog(response, renderer);
    } else if (wc == "show_system") {
      RenderShowSystem(response, renderer);
    } else if (wc == "show_dns") {
      RenderShowDns(response, renderer);
    } else if (wc == "show_services") {
      RenderShowServices(response, renderer);
    } else if (wc == "show_ipv6") {
      RenderShowIpv6(response, renderer);
    } else if (wc == "show_time") {
      RenderShowTime(response, renderer);
    } else if (wc == "show_storage") {
      RenderShowStorage(response, renderer);
    } else if (wc == "show_install") {
      RenderShowInstall(response, renderer);
    } else if (wc == "check_system") {
      RenderCheckSystem(response, renderer);
    } else if (wc == "apply_system" ||
               wc == "apply_system_confirmed" ||
               wc == "apply_system_auto") {
      RenderApplySystem(response, renderer);
    } else if (wc == "confirm_system") {
      RenderConfirmSystem(response, renderer);
    } else if (wc == "show_files") {
      RenderShowFiles(response, renderer);
    } else if (wc == "show_policy") {
      RenderShowPolicy(response, renderer);
    } else if (wc == "set_rule" || wc == "no_rule" ||
               wc == "insert_rule" || wc == "policy_split" ||
               wc == "policy_join" || wc == "policy_file_add" ||
               wc == "policy_file_rename" || wc == "policy_file_remove" ||
               wc == "move_rule" || wc == "set_table" ||
               wc == "no_table" ||
               wc == "set_forward" || wc == "no_forward") {
      RenderPolicyEdit(response, renderer);
    } else if (wc == "edit" || wc == "new_file" ||
               wc == "rename_file" || wc == "delete_file") {
      RenderEdit(response, renderer);
    } else if (wc == "show_editor") {
      RenderShowEditor(response, renderer);
    } else if ((wc == "zone_set" || wc == "zone_delete") &&
               ParseData(response).contains("statement")) {
      // The policy's side of a zone is a policy edit.
      RenderPolicyEdit(response, renderer);
    } else if (wc == "iface_set_address" ||
               wc == "iface_set_mtu" ||
               wc == "iface_set_state" ||
               wc == "iface_del_address" ||
               wc == "iface_set_gateway" ||
               wc == "iface_del_gateway" ||
               wc == "zone_set" || wc == "zone_delete" ||
               wc == "iface_set_zone" ||
               wc == "iface_del_zone" ||
               wc == "dhcp_set" || wc == "dhcp_delete" ||
               wc == "dhcp_dns_set" || wc == "dhcp_ntp_set" ||
               wc == "dhcp_gateway_set" || wc == "dhcp_domain_set" ||
               wc == "dhcp_search_set" || wc == "dhcp_lease_set" ||
               wc == "dhcp_static_set" || wc == "dhcp_option_set" ||
               wc == "dhcp_option_delete" ||
               wc == "dns_set" || wc == "dns_delete" ||
               wc == "dns_host_set" || wc == "dns_host_delete" ||
               wc == "set_editor" || wc == "editor_clear" ||
               wc == "rollback_system") {
      RenderIfaceConfig(response, renderer);
    } else if (wc == "autoreload_set" || wc == "autoreload_off" ||
               wc == "log_level_set" || wc == "conntrack_set") {
      RenderDaemonSetting(response, renderer);
    } else if (wc == "save_config") {
      RenderSaveConfig(response, renderer);
    } else if (wc == "load_config") {
      RenderLoadConfig(response, renderer);
    } else if (wc == "show_boot") {
      RenderShowBoot(response, renderer);
    } else if (wc == "show_version") {
      RenderShowVersion(response, renderer);
    } else if (wc == "show_routes") {
      RenderShowRoutes(response, renderer);
    } else if (wc == "ban" || wc == "unban") {
      const auto b = ParseData(response);
      RenderTableWrite(response, renderer);
      Prose(renderer) << std::format(
          "{} {} table {}, from the next packet. Not a policy change: "
          "no window, nothing to confirm. `show table {}` lists what "
          "it holds\n",
          b.value("address", std::string()),
          b.value("ban", std::string()) == "ban" ? "is in" : "is out of",
          b.value("table", std::string()),
          b.value("table", std::string()));
    } else if (wc == "table_add" || wc == "table_del" ||
               wc == "table_replace" || wc == "table_reload" ||
               wc == "table_forget") {
      RenderTableWrite(response, renderer);
    } else if (wc == "show_tables") {
      RenderShowTables(response, renderer);
    } else if (wc == "endpoint_attach" || wc == "endpoint_detach") {
      RenderEndpointWrite(response, renderer);
    } else if (wc == "show_endpoints") {
      RenderShowEndpoints(response, renderer);
    } else if (wc == "reload_firewall" ||
               wc == "confirm_firewall") {
      RenderPolicyReload(response, renderer);
    } else if (wc == "log_remote_set" ||
               wc == "log_remote_delete") {
      RenderLogRemote(response, renderer);
    } else if (wc == "log_retention_set") {
      const auto j = ParseData(response);
      if (j.is_object() && j.contains("retention")) {
        const auto& r = j["retention"];
        renderer.Out() << std::format(
            "journal {} MiB for {} days; change log {} MiB, {} kept; "
            "history {} MiB; {} snapshots\n",
            r.value("journal_mb", 0), r.value("journal_days", 0),
            r.value("file_mb", 0), r.value("keep", 0),
            r.value("history_mb", 0), r.value("snapshots", 0));
      }
    } else if (wc == "show_metrics" || wc == "metrics_set" ||
               wc == "metrics_password_set" ||
               wc == "metrics_password_delete") {
      RenderMetrics(response, renderer);
    } else if (wc == "vlan_set" || wc == "vlan_delete") {
      RenderIfaceConfig(response, renderer);
    } else if (wc == "route_set" || wc == "route_delete") {
      RenderRouteEdit(response, renderer);
    } else if (wc == "show_commits") {
      RenderShowCommits(response, renderer);
    } else if (wc == "configure" || wc == "configure_force") {
      RenderConfigure(response, renderer);
    } else if (wc == "show_configure_lock" ||
               wc == "clear_configure_lock") {
      RenderConfigureLock(response, renderer);
    } else if (wc == "commit_confirmed" || wc == "confirm" ||
               wc == "rollback_now" || wc == "extend_confirm" ||
               wc == "check_policy" || wc == "test_policy" ||
               wc == "discard_system") {
      RenderPipeline(response, renderer);
    } else if (wc == "commit" ||
               wc == "rollback" || wc == "show_config" ||
               wc == "show_diff" || wc == "show_diff_system" ||
               wc == "reload_firewall") {
      RenderSimpleOk(response, renderer);
      const auto body = ParseData(response);
      if (body.is_object() && body.contains("note") &&
          body["note"].is_string()) {
        for (const auto& l : Wrap(body["note"].get<std::string>(),
                                  renderer.Caps().width)) {
          Prose(renderer) << l << "\n";
        }
      }
    } else {
      // No renderer claimed this verb. A system-config edit refused
      // by validation comes back as an OK response carrying
      // `ok: false` and the diagnostics -- so `set hostname
      // not.a.label` printed NOTHING, counted as a success, and left
      // an unchanged file with no reason given.
      //
      // A fallback and not a pre-empt: verbs that DO have a renderer
      // show the diagnostics themselves and then add what only they
      // know, and `apply system` losing its "refused — nothing was
      // changed" line to a well-meaning early return is the shape of
      // mistake this whole audit keeps finding.
      const auto body = ParseData(response);
      if (body.is_object()) RenderDiagnostics(body, renderer);
    }
  }

  /// Which verbs the history explorer may use to reach this box's
  /// revision records.
  ///
  /// All three differ from the framework's, and one of them does not
  /// exist. `einheit-f` registers the config globals with
  /// `config_verbs = false` — its `configure`/`commit`/`rollback` are
  /// the POLICY candidate, and the system configuration is
  /// `apply system` — so `show commit <id>` and `rollback to <id>`
  /// are verbs this daemon has never heard of. Declaring that here is
  /// what makes the browser say "this product exposes no per-commit
  /// diff verb" instead of rendering an `unknown command` where a
  /// diff belongs.
  ///
  /// The listing is f-confd's, relayed through this adapter's own
  /// JSON, so the reader for that document is supplied here beside
  /// the shape it reads. The ORDER is left exactly as f-confd sent
  /// it: it is the answer to "which revision came before this one",
  /// and re-sorting it would substitute our ordering for the one
  /// process that owns it.
  auto GetCommitSurface() const
      -> cli::explorer::CommitSurface override {
    cli::explorer::CommitSurface s;
    s.list_path = "show commits";
    s.list_wire = "show_commits";
    s.diff_path.clear();
    s.diff_wire.clear();
    s.rollback_path = "rollback system";
    s.rollback_wire = "rollback_system";
    s.parse_list =
        [](std::string_view body)
        -> std::vector<cli::explorer::CommitSummary> {
      std::vector<cli::explorer::CommitSummary> out;
      json doc;
      try {
        doc = json::parse(body);
      } catch (const std::exception&) {
        return out;
      }
      if (!doc.is_object() || !doc.contains("commits")) return out;
      const auto& list = doc["commits"];
      if (!list.is_array()) return out;
      for (const auto& c : list) {
        cli::explorer::CommitSummary summary;
        try {
          summary.id = static_cast<std::uint64_t>(
              std::stoull(c.value("id", std::string())));
        } catch (const std::exception&) {
          // A revision whose id will not parse is one the browser
          // must not offer to roll back past. Skipped, not guessed.
          continue;
        }
        summary.author = c.value("by", std::string());
        summary.timestamp = c.value("at", std::string());
        out.push_back(std::move(summary));
      }
      return out;
    };
    return s;
  }

  /// What Tab offers for an argument: `show log`'s and `log explore`'s
  /// units, keywords, priorities and times (LogCompletions). The
  /// fixed lists only; nothing is asked of the box on a key press.
  auto CompleteArg(const CommandSpec& spec,
                   const std::vector<std::string>& args,
                   std::string_view /*partial*/) const
      -> std::vector<std::string> override {
    if (spec.wire_command == "show_log") return LogCompletions(args, true);
    if (spec.wire_command == kLogExploreWire) {
      return LogCompletions(args, false);
    }
    return {};
  }

  /// Which topics `watch <cmd>` should subscribe to.
  ///
  /// Only `show leases` has a live source behind it, and saying so
  /// here is what makes `watch show nat` fail with "adapter declared
  /// no topics" instead of sitting on a blank screen.
  auto EventTopicsFor(const CommandSpec& cmd) const
      -> std::vector<std::string> override {
    if (cmd.wire_command == "show_leases") return {"leases"};
    if (cmd.wire_command == "show_drops") return {"drops"};
    return {};
  }

  auto RenderEvent(const std::string& topic, const Event& event,
                   Renderer& renderer) const -> void override {
    if (topic != "leases" && topic != "drops") return;
    json j;
    try {
      j = json::parse(event.data.begin(), event.data.end());
    } catch (...) {
      return;
    }
    if (topic == "drops") {
      if (j.contains("error")) {
        Prose(renderer) << std::format(
            "fd did not answer ({}), so there is nothing to follow "
            "yet; this keeps asking once a second\n",
            j.value("error", std::string("?")));
        return;
      }
      if (j.value("first", false) &&
          j.value("events", json::array()).empty() &&
          j.value("enabled", false)) {
        Prose(renderer) << "no drops recorded yet; new ones appear "
                           "here as they happen (Ctrl-C ends)\n";
        return;
      }
      RenderDropsBody(j, renderer);
      return;
    }
    auto& out = renderer.Out();
    // What changed since the last frame, named. The table below is the
    // state; this line is the event, and it is the reason the operator
    // is watching at all.
    auto named = [&](const char* verb, const json& macs,
                     Semantic sem) {
      if (!macs.is_array() || macs.empty()) return;
      std::string list;
      for (const auto& m : macs) {
        if (!list.empty()) list += ", ";
        list += m.get<std::string>();
      }
      Table t;
      AddColumn(t, verb);
      AddRow(t, {Cell{list, sem}});
      RenderFormatted(t, renderer);
    };
    named("ARRIVED", j.value("arrived", json::array()),
          Semantic::Good);
    named("DEPARTED", j.value("departed", json::array()),
          Semantic::Warn);
    named("CHANGED ADDRESS", j.value("readdressed", json::array()),
          Semantic::Warn);

    // A genuine time series: one sample per poll, so the shape means
    // something. Kept short so it stays a hint rather than a chart.
    active_series_.push_back(
        static_cast<double>(j.value("active", 0)));
    if (active_series_.size() > 32) {
      active_series_.erase(active_series_.begin());
    }
    if (active_series_.size() > 1) {
      out << std::format(
          "{} device(s) leased  {}\n", j.value("active", 0),
          cli::render::Sparkline(active_series_, renderer.Caps()));
    }

    auto devices = j.value("devices", json::array());
    RenderLeaseCaveats(j, renderer, !devices.empty());
    if (devices.empty()) {
      RenderNoDevices(j, renderer);
      return;
    }
    RenderLeaseTable(j, renderer);
  }

 private:
  std::shared_ptr<Schema> schema_;
  /// What this box does. Default: the appliance, everything on.
  ::f::sysconfig::FeatureSet features_;
  /// Active-device count, one sample per watch event.
  mutable std::vector<double> active_series_;

  static auto MakeShowCounters() -> CommandSpec {
    CommandSpec c;
    c.path = "show counters";
    c.wire_command = "show_counters";
    c.help = "What the policy's own `count <name>` statements have "
             "counted, per zone — the map the datapath writes, read "
             "back under the names the policy gave the counters";
    c.args = {{
        .name = "counter",
        .help = "One counter's name; omit to list every counter the "
                "loaded policy declares",
        .required = false,
    }};
    return c;
  }

  static auto MakeShowLeases() -> CommandSpec {
    CommandSpec c;
    c.path = "show leases";
    c.wire_command = "show_leases";
    c.help = "Devices that have taken a DHCP address: what they "
             "are, when they appeared, when they were last seen. "
             "`watch show leases` follows arrivals live.";
    c.args = {{
        .name = "filter",
        .help = "`new` for arrivals in the last 15 minutes, `all` "
                "to include devices with no current lease",
        .required = false,
    }};
    return c;
  }

  static auto MakeShowDevice() -> CommandSpec {
    CommandSpec c;
    c.path = "show device";
    c.wire_command = "show_device";
    c.help = "Everything known about one device: its lease, its "
             "zone, and the connections it currently has open";
    c.args = {{
        .name = "device",
        .help = "MAC address, IP address or hostname",
        .required = true,
    }};
    return c;
  }

  // The web UI's accounts. Admin only: an account is a way into the
  // box, and the file is root's to write anyway.
  static auto MakeSetUiUser() -> CommandSpec {
    CommandSpec c;
    c.path = "set ui user";
    c.wire_command = "ui_user_set";
    c.help = "Create a web UI account, or reset its password and role. "
             "The password is asked for (twice, unechoed), or read from "
             "stdin when that is not a terminal. The UI has no default "
             "account and serves nothing until one exists.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "name", .help = "Login name, e.g. alice",
         .required = true},
        {.name = "role",
         .help = "role admin|operator|viewer: the CLI's roles. viewer "
                 "sees the read-only pages",
         .required = true},
    };
    // `role` may be written before the role, so a third word is fine.
    c.variadic = true;
    return c;
  }

  static auto MakeNoUiUser() -> CommandSpec {
    CommandSpec c;
    c.path = "no ui user";
    c.wire_command = "ui_user_delete";
    c.help = "Remove a web UI account. Its open sessions end at their "
             "next request.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "name", .help = "Login name", .required = true}};
    return c;
  }

  static auto MakeShowSetupCode() -> CommandSpec {
    CommandSpec c;
    c.path = "show setup-code";
    c.wire_command = "show_setup_code";
    c.help = "The one-time code that creates the web console's first "
             "account from its setup page, and the SHA-256 fingerprint "
             "of the certificate the console serves, to compare with "
             "what the browser shows. Root reads the code; it works "
             "once, and there is none once an account exists.";
    c.role = RoleGate::AdminOnly;
    return c;
  }

  static auto MakeSetUiCertificate() -> CommandSpec {
    CommandSpec c;
    c.path = "set ui certificate";
    c.wire_command = "ui_certificate_set";
    c.help = "Replace the web console's self-signed certificate with "
             "your own: a PEM certificate (with its chain) and its PEM "
             "key, without a passphrase. f-confd checks that they belong "
             "together before anything is replaced, and the console "
             "starts again with them.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "certificate", .help = "PEM file: the certificate, "
                                        "then its chain",
         .required = true},
        {.name = "key", .help = "PEM file: its private key",
         .required = true},
    };
    return c;
  }

  // The box's own update (f/confd/update_verb.h, deploy/f_update.py).
  // Admin only: it installs software as root and restarts the
  // firewall. `show update` is everybody's.
  static auto MakeRestartService() -> CommandSpec {
    CommandSpec c;
    c.path = "restart service";
    c.wire_command = "service_restart";
    c.help = "Start one of f's services again when its configuration is "
             "fine and it has stopped, or systemd has given up on it (a "
             "port another program held, memory): clears the failure, "
             "restarts it and says what systemd reports afterwards. A "
             "change to a service restarts it by itself; this is for "
             "the rest. Never fd, f-confd or another unit.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "name",
               .help = "dnsmasq, chrony, rsyslog or ssh",
               .required = true}};
    return c;
  }

  static auto MakeShowUpdate() -> CommandSpec {
    return Show("update", "show_update",
                "The box's own update: the version installed, the "
                "channel, the last check and what it found, an update "
                "waiting to be confirmed with its countdown, the last "
                "outcome, and whether Debian's security updates are "
                "installed by themselves.");
  }

  static auto MakeUpdate(std::string verb, std::string wire,
                         std::string help, bool version = false)
      -> CommandSpec {
    CommandSpec c;
    c.path = "update " + std::move(verb);
    c.wire_command = std::move(wire);
    c.help = std::move(help);
    c.role = RoleGate::AdminOnly;
    if (version) {
      c.args = {{.name = "version",
                 .help = "A version the repository has, e.g. 0.17.1-1; "
                         "the newest from `update check` without one",
                 .required = false}};
    }
    return c;
  }

  static auto MakeUpdateApply() -> CommandSpec {
    CommandSpec c;
    c.path = "update apply";
    c.wire_command = "update_apply";
    c.help = "Install a newer version of f with a confirm window. Refused "
             "while a policy or network change waits to be confirmed. "
             "/etc/f is backed up, the version is installed, what runs "
             "the old one is restarted (fd too: the policy is off the "
             "ports for a few seconds and the box does not forward), and "
             "the box is checked: units, the policy fd runs, f-confd, "
             "the console. A failed check, or no `update confirm` within "
             "the window (10 minutes, or `window <minutes>`), puts the "
             "old version and /etc/f back by themselves.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "version",
         .help = "e.g. 0.17.1-1; the newest from `update check` "
                 "without one",
         .required = false},
        {.name = "window <minutes>",
         .help = "window <minutes>: how long to wait for `update "
                 "confirm`, 2 to 60",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeUpdateChannel() -> CommandSpec {
    CommandSpec c;
    c.path = "update channel";
    c.wire_command = "update_channel";
    c.help = "Which of the repository's suites the box follows: stable "
             "(releases) or testing (releases and their candidates). "
             "Then checks it.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "channel", .help = "stable or testing",
               .required = true}};
    return c;
  }

  // SSH (f/sysconfig/ssh.h, f/confd/ssh_verbs.h). sshd's settings are
  // an admin's, like the accounts; a key is its owner's, and an
  // admin's for anybody.
  static auto MakeShowSsh() -> CommandSpec {
    return Show("ssh", "show_ssh",
                "SSH on this box: whether f runs sshd, its port, "
                "passwords and root's login, which zones the policy "
                "admits it on, the host keys' fingerprints to compare "
                "on a first connection, and who has SSH.");
  }

  static auto MakeShowSshKeys() -> CommandSpec {
    CommandSpec c;
    c.path = "show ssh keys";
    c.wire_command = "show_ssh_keys";
    c.help = "The SSH keys this box admits: yours, or (an admin) "
             "everybody's and root's break-glass list, each with its "
             "fingerprint, comment, and when and by whom it was added.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "user",
               .help = "One console account's keys",
               .required = false}};
    return c;
  }

  static auto MakeSetSsh() -> CommandSpec {
    CommandSpec c;
    c.path = "set ssh";
    c.wire_command = "ssh_set";
    c.help = "One of sshd's settings, applied with a confirm window: "
             "`enabled on|off`, `port <n>` (the policy must admit it), "
             "`password on|off`, `root-login keys|off`. The first one "
             "hands sshd to f.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "setting",
               .help = "enabled, port, password or root-login",
               .required = true},
              {.name = "value", .help = "Its value", .required = true}};
    return c;
  }

  static auto MakeNoSsh() -> CommandSpec {
    CommandSpec c;
    c.path = "no ssh";
    c.wire_command = "ssh_delete";
    c.help = "`no ssh password` puts passwords back to their default "
             "(off once anybody has a key); `no ssh` alone gives sshd "
             "back to the system: f's drop-in and accounts go.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "setting",
               .help = "password, or nothing",
               .required = false}};
    return c;
  }

  static auto MakeAddSshKey() -> CommandSpec {
    CommandSpec c;
    c.path = "add ssh key";
    c.wire_command = "ssh_key_add";
    c.help = "Let a console account in over SSH with a public key: the "
             "line of its .pub file, or `-` to read lines from stdin. "
             "`root` is the break-glass list. Yours as an operator, "
             "anybody's as an admin.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "user",
               .help = "A console account, or root",
               .required = true},
              {.name = "key",
               .help = "ssh-ed25519 AAAA... comment, or -",
               .required = true}};
    c.variadic = true;
    return c;
  }

  static auto MakeNoSshKey() -> CommandSpec {
    CommandSpec c;
    c.path = "no ssh key";
    c.wire_command = "ssh_key_delete";
    c.help = "Take a key away, by its fingerprint (`show ssh keys`).";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "user",
               .help = "A console account, or root",
               .required = true},
              {.name = "fingerprint",
               .help = "SHA256:...",
               .required = true}};
    return c;
  }

  // The backups the box keeps by itself (f/confd/backup_verb.h,
  // deploy/f_backup.py). Reading the list is everybody's; taking one is
  // an operator's, like `save config`; the schedule, a restore and a
  // delete are an admin's, like `load config`.
  static auto MakeShowBackups() -> CommandSpec {
    return Show("backups", "show_backups",
                "The backups this box keeps in /var/lib/f/backups: the "
                "schedule, how many are kept, and each with when it was "
                "taken, what took it, its size, the version that took "
                "it and its digest.");
  }

  static auto MakeBackupNow() -> CommandSpec {
    CommandSpec c;
    c.path = "backup now";
    c.wire_command = "backup_now";
    c.help = "Take a backup now and keep it on this box: the document "
             "`save config` writes (system, policy, daemon settings; no "
             "accounts, no keys), root's alone. The retention applies.";
    c.role = RoleGate::OperatorOrAdmin;
    return c;
  }

  static auto MakeSetBackupSchedule() -> CommandSpec {
    CommandSpec c;
    c.path = "set backup schedule";
    c.wire_command = "backup_schedule_set";
    c.help = "When the box backs itself up: `off`, `daily at 03:00`, "
             "`weekly on sun at 03:00`, or `change` (after every applied "
             "change, once its confirm window is closed, when the "
             "configuration differs from the newest backup). The time is "
             "the box's.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "mode", .help = "off, daily, weekly or change",
         .required = true},
        {.name = "at <HH:MM>", .help = "at <HH:MM>: the time of day",
         .required = false},
        {.name = "on <day>", .help = "on <day>: mon to sun, for weekly",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeSetBackupKeep() -> CommandSpec {
    CommandSpec c;
    c.path = "set backup keep";
    c.wire_command = "backup_keep_set";
    c.help = "How many backups the box keeps: `last <n>` backups, "
             "`days <n>` days, or both (a backup goes when either says "
             "so; the newest stays). 0 is no limit; never both 0.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "last <n>", .help = "last <n>: the newest n, 0 to 1000",
         .required = false},
        {.name = "days <n>", .help = "days <n>: n days, 0 to 3650",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeRestoreBackup() -> CommandSpec {
    CommandSpec c;
    c.path = "restore backup";
    c.wire_command = "backup_restore";
    c.help = "Stage a backup this box keeps into the candidate, in "
             "`configure`: its system configuration as the staged "
             "system edit, its policy as the candidate policy. It is "
             "checked against this box's ports first, as `load config` "
             "does. Nothing is applied: `show diff`, then `commit` and "
             "`apply system`, each with its window.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "id", .help = "a backup's id, from `show backups`",
         .required = true},
        {.name = "force",
         .help = "stage it even though the hardware does not match",
         .required = false},
    };
    return c;
  }

  static auto MakeNoBackup() -> CommandSpec {
    CommandSpec c;
    c.path = "no backup";
    c.wire_command = "backup_delete";
    c.help = "Remove a backup this box keeps.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "id", .help = "a backup's id, from `show backups`",
               .required = true}};
    return c;
  }

  // The configuration's history in git (f/confd/history_verb.h,
  // deploy/f_history.py). Reading it is everybody's; the remote, a push
  // and a restore are an admin's.
  static auto MakeShowHistory() -> CommandSpec {
    CommandSpec c;
    c.path = "show history";
    c.wire_command = "show_history";
    c.help = "The configuration's history: one commit for every change "
             "that was applied and confirmed, with who made it, and where "
             "it is pushed. With a commit, that commit and its diff.";
    c.role = RoleGate::AnyAuthenticated;
    c.args = {{.name = "commit", .help = "a commit, from `show history`",
               .required = false}};
    return c;
  }

  static auto MakeSetHistoryRemote() -> CommandSpec {
    CommandSpec c;
    c.path = "set history remote";
    c.wire_command = "history_remote_set";
    c.help = "Push the history to a git server over SSH after every "
             "commit: git@host:path.git or ssh://git@host:port/path.git, "
             "to the branch named after the box unless `branch <name>`. "
             "Prints the box's deploy key to add with write access; the "
             "server's host key is pinned on the first push.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "url", .help = "an SSH git address",
               .required = true},
              {.name = "branch <name>", .help = "branch <name>: the branch",
               .required = false}};
    c.variadic = true;
    return c;
  }

  static auto MakeNoHistoryRemote() -> CommandSpec {
    CommandSpec c;
    c.path = "no history remote";
    c.wire_command = "history_remote_delete";
    c.help = "Stop pushing the history, and forget the remote's pinned "
             "host key. The history on the box stays.";
    c.role = RoleGate::AdminOnly;
    return c;
  }

  static auto MakeHistoryPush() -> CommandSpec {
    CommandSpec c;
    c.path = "history push";
    c.wire_command = "history_push";
    c.help = "Push the history to its remote now, without waiting for "
             "the next try. `show history` says how it went.";
    c.role = RoleGate::AdminOnly;
    return c;
  }

  static auto MakeRestoreHistory() -> CommandSpec {
    CommandSpec c;
    c.path = "restore history";
    c.wire_command = "history_restore";
    c.help = "Stage a version of the configuration from the history into "
             "the candidate, in `configure`: its system configuration and "
             "its policy, checked against this box's ports first. Nothing "
             "is applied: `show diff`, then `commit` and `apply system`.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "commit", .help = "a commit, from `show history`",
               .required = true},
              {.name = "force",
               .help = "stage it even though the hardware does not match",
               .required = false}};
    return c;
  }

  static auto MakeShowUiUsers() -> CommandSpec {
    CommandSpec c;
    c.path = "show ui users";
    c.wire_command = "show_ui_users";
    c.help = "The web UI's accounts and their roles";
    c.role = RoleGate::AdminOnly;
    return c;
  }

  static auto MakeSetReservation() -> CommandSpec {
    CommandSpec c;
    c.path = "set reservation";
    c.wire_command = "set_reservation";
    c.help = "Pin a MAC to an address in the system configuration, "
             "so the board keeps it across reboots";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "mac",
         .help = "Client hardware address",
         .required = true},
        {.name = "address",
         .help = "The address to reserve (must be in a DHCP zone's "
                 "subnet)",
         .required = true},
        {.name = "hostname",
         .help = "Optional name for the device",
         .required = false},
    };
    return c;
  }

  static auto MakeNoReservation() -> CommandSpec {
    CommandSpec c;
    c.path = "no reservation";
    c.wire_command = "no_reservation";
    c.help = "Remove a static reservation";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{
        .name = "mac",
        .help = "Client hardware address",
        .required = true,
    }};
    return c;
  }

  /// The filter `show log`, `logs` and `log explore` share.
  static auto LogFilterArg() -> cli::ArgSpec {
    return {.name = "filter",
            .help = "unit words (fd, f-confd, dnsmasq, ...), priority "
                    "<p>, grep <text>, since <t>, until <t>, lines <n>",
            .required = false};
  }

  static auto MakeShowLog() -> CommandSpec {
    CommandSpec c;
    c.path = "show log";
    c.wire_command = "show_log";
    c.help =
        "The journal of f's units, the lines the console's Settings, "
        "Logs shows for the same filter: oldest first, so the newest is "
        "just above the prompt; times in the box's time zone. With no "
        "filter, the newest 50 lines of every unit of f, info and more "
        "urgent.\n\n"
        "Units are named by word, any number of them (fd, f-confd, "
        "f-update, dnsmasq, chrony, console, f-metrics, firstboot, "
        "f-backup, f-history, f-ssh-sync, f-terminal, sshd, rsyslog). "
        "`priority <p>` is the least urgent shown (emerg, alert, crit, "
        "err, warning, notice, info, debug). `grep <text>` keeps the "
        "lines that contain the text, in any case; the text runs to the "
        "next keyword. `since <t>` and `until <t>` take 15m, 3h, 2d, "
        "now-1h, today, yesterday or an ISO time. `lines <n>` is how "
        "many of the newest (to 5000); a bare number is the same. "
        "`follow` prints the lines and then new ones as they come, "
        "until Ctrl-C. `--format json` writes one JSON object a line, "
        "the console's export. `log explore` is the same, full-screen.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {LogFilterArg()};
    c.variadic = true;
    c.usage = LogUsage();
    c.examples = {"show log", "show log fd f-confd priority warning",
                  "show log grep dhcp since 1h", "show log dnsmasq follow",
                  "show log since today lines 200"};
    return c;
  }

  /// The framework's `logs` printed nothing on this product: it has no
  /// daemon log of its own to print. Here it is `show log`, for the
  /// hands that type it first.
  static auto MakeLogs() -> CommandSpec {
    CommandSpec c = MakeShowLog();
    c.path = "logs";
    c.help = "The same as `show log`: the journal of f's units, with "
             "the same filter and `follow`.";
    c.usage = "logs [<unit>...] [priority <p>] [grep <text>] [since <t>] "
              "[until <t>] [lines <n>] [follow]";
    c.examples = {"logs", "logs fd follow"};
    return c;
  }

  static auto MakeLogExplore() -> CommandSpec {
    CommandSpec c;
    c.path = "log explore";
    c.wire_command = kLogExploreWire;
    c.help =
        "The journal of f's units full-screen. It opens on the newest "
        "line and follows new ones while it is there; moving up pauses "
        "it and counts what arrives, End goes back. / searches and "
        "marks the matches, n and N go to the next older and newer; u "
        "chooses units, p the least urgent priority, t a time range; "
        "Enter shows a line whole with its journal fields; q quits. "
        "Takes the filter of `show log`.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {LogFilterArg()};
    c.variadic = true;
    c.usage = "log explore [<unit>...] [priority <p>] [grep <text>] "
              "[since <t>] [until <t>] [lines <n>]";
    // It takes the terminal: there is no output for a pipe to filter.
    c.interactive = true;
    c.examples = {"log explore", "log explore fd priority warning"};
    return c;
  }

  static auto MakeCheckSystem() -> CommandSpec {
    CommandSpec c;
    c.path = "check system";
    c.wire_command = "check_system";
    c.help = "Validate the system configuration without "
             "applying it";
    c.role = RoleGate::AnyAuthenticated;
    return c;
  }

  static auto MakeApplySystem() -> CommandSpec {
    CommandSpec c;
    c.path = "apply system";
    c.wire_command = "apply_system";
    c.help = "Generate, validate and install the daemon configs "
             "from the system configuration";
    c.role = RoleGate::OperatorOrAdmin;
    // f-confd records the revision and this reply relays its id.
    // Saying so here is what puts the revision beside the command in
    // `history` — the CLI reads the id out of THIS reply rather than
    // counting revisions and pairing them with commands by order.
    c.produces_commit = true;
    // Deliberately NOT requires_session. The candidate this command
    // needs is f-confd's, which it opens itself; the CLI-side gate
    // added nothing but a `configure` to type first — and one-shot
    // invocations refuse session commands outright, which made
    // `einheit-f apply system confirmed 5` over SSH impossible. That
    // is the one context the command exists for.
    // `comment` takes the rest of the line.
    c.variadic = true;
    c.args = {{
                  .name = "force",
                  .help = "Pass 'force' to overwrite artifacts that "
                          "were edited by hand",
                  .required = false,
              },
              {
                  .name = "comment <text>",
                  .help = "What the change is for; the change rule "
                          "`comment` can require it",
                  .required = false,
              }};
    return c;
  }

  static auto MakeApplySystemConfirmed() -> CommandSpec {
    CommandSpec c;
    c.path = "apply system confirmed";
    c.wire_command = "apply_system_confirmed";
    c.produces_commit = true;
    c.help = "Apply the system configuration and roll it back "
             "automatically unless `confirm` is run within the "
             "window (5 minutes unless you name one). Inside "
             "`configure` it applies the system edits the session "
             "staged, all of them with this one window; outside, the "
             "file. Use this for any change that could cut your own "
             "access to the box.";
    c.role = RoleGate::OperatorOrAdmin;
    // See MakeApplySystem: no CLI-side session gate, so this works
    // from a single SSH command line.
    c.args = {
        {
            .name = "minutes",
            .help = "How long you have to confirm; 5 when left out",
            .required = false,
        },
        {
            .name = "force",
            .help = "Pass 'force' to overwrite artifacts that "
                    "were edited by hand",
            .required = false,
        },
        {
            .name = "comment <text>",
            .help = "What the change is for; the change rule "
                    "`comment` can require it",
            .required = false,
        },
    };
    // `comment` takes the rest of the line.
    c.variadic = true;
    return c;
  }

  /// The same window as `apply system confirmed`, with a second source
  /// of confirmation: the box.
  ///
  /// The operator's confirm is a message from a management path the
  /// very change under test may have just broken. `apply system auto`
  /// adds a check that runs on the box, sees what the box sees, and
  /// closes the window when — and only when — it says the box is
  /// healthy. Everything else leaves the deadline exactly where
  /// `apply system confirmed` would have left it.
  static auto MakeApplySystemAuto() -> CommandSpec {
    CommandSpec c;
    c.path = "apply system auto";
    c.wire_command = "apply_system_auto";
    c.produces_commit = true;
    c.help = "Apply the system configuration and let a health check "
             "on this box confirm it. Only a healthy verdict keeps "
             "the change; a check that fails, hangs, crashes or "
             "cannot be run leaves the automatic rollback to happen, "
             "which is the safe direction when a change may have cut "
             "your own access. `confirm system` still confirms early "
             "and `rollback system` still aborts now.";
    c.role = RoleGate::OperatorOrAdmin;
    // The check is a phrase of its own, and its length belongs to the
    // check grammar rather than to this tree.
    c.variadic = true;
    // See MakeApplySystem: no CLI-side session gate, so this works
    // from a single SSH command line — the context it exists for.
    c.args = {
        {
            .name = "minutes",
            .help = "How long the check has to say the box is healthy",
            .required = true,
        },
        {
            .name = "check",
            .help = "service <unit> active | link <interface> up | "
                    "ping <address> | counter <name> increasing | "
                    "script <path>",
            .required = true,
        },
    };
    return c;
  }

  static auto MakeRollbackSystem() -> CommandSpec {
    CommandSpec c;
    c.path = "rollback system";
    c.wire_command = "rollback_system";
    // A rollback re-applies as a NEW revision, so the entry carries
    // the id of the revision it created, not the one it restored.
    c.produces_commit = true;
    c.help = "Restore a system-configuration revision f-confd "
             "recorded — the previous one, or the id from `show "
             "commits`. For a change that was already confirmed; "
             "one still waiting is `rollback now`. It does not touch "
             "the policy.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{
        .name = "revision",
        .help = "Revision id from `show commits`; omit for the "
                "previous one",
        .required = false,
    }};
    return c;
  }

  static auto MakeConfirmSystem() -> CommandSpec {
    CommandSpec c;
    c.path = "confirm system";
    c.wire_command = "confirm_system";
    c.help = "Keep the configuration applied by `apply system "
             "confirmed` — cancels the automatic rollback";
    c.role = RoleGate::OperatorOrAdmin;
    return c;
  }

  static auto MakeShowFiles() -> CommandSpec {
    CommandSpec c;
    c.path = "show files";
    c.wire_command = "show_files";
    c.help = "List firewall rule files";
    return c;
  }

  // -- the policy candidate ------------------------------------------
  //
  // There are two lifecycles on this box because there are two
  // documents, and the names now say which is which. These five verbs
  // govern `/etc/f/*.fw` — the firewall policy. The **system**
  // configuration (`/etc/f/system.yaml`: ports, zones, addresses,
  // DHCP, DNS) is `apply system` / `apply system confirmed` /
  // `confirm system`, and nothing here touches it.
  //
  // The framework registers sixteen more candidate verbs by default
  // (`set`, `delete`, `save`, `load …`, `rollback previous|rescue|to`,
  // `commit confirmed`, `confirm`, `show configs`, `show commit`).
  // This product implements none of them, so it no longer advertises
  // them — see `BuildTree` in cmd/einheit_f.cc.

  // WHO MAY CHANGE THE BOX. One rule for both clients: an operator or
  // an admin changes the policy and the system configuration, and a
  // viewer looks (`MayChange`, adapters/fw/policy_check.h, which the
  // console's pipeline asks). The CLI used to want an admin for
  // `configure`, `commit`, `set rule` and `apply system` while the
  // console let an operator apply the same change, so which role was
  // enough depended on which client was open.
  //
  // What stays admin-only is what the console does not offer an
  // operator either: accounts (`set ui user`), taking another
  // session's lock (`configure force`, `clear configure lock`), and
  // the daemon's own settings (`set log level`, `set autoreload`,
  // `set conntrack`, `set hostname`, `set timezone`).
  //
  // The role is this process's judgement of its caller (root, or the
  // f-admin / f-operator groups). fd checks none: whoever may open the
  // control socket (group f-control) can load a policy.
  static auto MakeConfigure() -> CommandSpec {
    CommandSpec c;
    c.path = "configure";
    c.wire_command = "configure";
    c.help = "Open a policy candidate: snapshot the .fw files so "
             "`rollback` can put them back, and hold the edits until "
             "`commit`. This is the firewall policy — the system "
             "configuration is `apply system`.";
    c.role = RoleGate::OperatorOrAdmin;
    return c;
  }

  static auto MakeConfigureForce() -> CommandSpec {
    CommandSpec c;
    c.path = "configure force";
    c.wire_command = "configure_force";
    c.help = "Take configure mode from whoever holds it. Their "
             "session can no longer commit or roll back, and the "
             "policy as their `configure` found it is stashed — a "
             "takeover never silently discards the way back.";
    c.role = RoleGate::AdminOnly;
    return c;
  }

  static auto MakeShowConfigureLock() -> CommandSpec {
    CommandSpec c;
    c.path = "show configure lock";
    c.wire_command = "show_configure_lock";
    c.help = "Who holds configure mode, since when, whether their "
             "session is still running, and whether an editor is "
             "open in it";
    return c;
  }

  static auto MakeClearConfigureLock() -> CommandSpec {
    CommandSpec c;
    c.path = "clear configure lock";
    c.wire_command = "clear_configure_lock";
    c.help = "Free configure mode without taking it — the verb for a "
             "session whose SSH connection dropped. A holder that is "
             "demonstrably still running needs the word `force`.";
    c.role = RoleGate::AdminOnly;
    c.args = {{
        .name = "force",
        .help = "Release even a holder that is still running",
        .required = false,
    }};
    return c;
  }

  static auto MakeCommit() -> CommandSpec {
    CommandSpec c;
    c.path = "commit";
    c.wire_command = "commit";
    c.help = "Compile and test the candidate and make it the policy, "
             "with NO confirm window. For a change made at the box "
             "itself; over the network use `commit confirmed`, which "
             "reverts by itself if the change cut you off.\n\n"
             "A policy that does not compile is never loaded. One "
             "that fails its tests is refused unless the word "
             "`ignore-failing-tests` is given.";
    c.role = RoleGate::OperatorOrAdmin;
    c.requires_session = true;
    // `comment` and `reason` take the rest of the line.
    c.variadic = true;
    c.args = {{.name = "ignore-failing-tests",
               .help = "The literal word, to apply a candidate whose "
                       "tests fail",
               .required = false},
              {.name = "comment <text>",
               .help = "What the change is for; the change rule "
                       "`comment` can require it",
               .required = false},
              {.name = "reason <text>",
               .help = "Why failing tests are overridden; the change "
                       "rule `tests: override-reason` requires it",
               .required = false}};
    return c;
  }

  static auto MakeCommitConfirmed() -> CommandSpec {
    CommandSpec c;
    c.path = "commit confirmed";
    c.wire_command = "commit_confirmed";
    c.help = "Compile, test and apply the candidate, and open a "
             "confirm window (5 minutes unless you name one, 1 to "
             "1440). Unless `confirm` arrives inside it the box puts "
             "the previous policy back: the bundle in the packet path "
             "and the text in the files.\n\n"
             "`rollback now` reverts at once, `extend [minutes]` "
             "starts the window again, and `show status` names the "
             "pending change from any session, or the web console. A "
             "session that staged only system edits has them applied "
             "the same way.";
    c.role = RoleGate::OperatorOrAdmin;
    c.requires_session = true;
    // `comment` and `reason` take the rest of the line.
    c.variadic = true;
    c.args = {
        {.name = "minutes",
         .help = "How long you have to confirm; the change rule "
                 "`confirm-default` when left out (5 unless an admin "
                 "set another)",
         .required = false},
        {.name = "ignore-failing-tests",
         .help = "The literal word, to apply a candidate whose tests "
                 "fail",
         .required = false},
        {.name = "comment <text>",
         .help = "What the change is for; the change rule `comment` "
                 "can require it",
         .required = false},
        {.name = "reason <text>",
         .help = "Why failing tests are overridden; the change rule "
                 "`tests: override-reason` requires it",
         .required = false},
    };
    return c;
  }

  static auto MakeCheck() -> CommandSpec {
    CommandSpec c;
    c.path = "check";
    c.wire_command = "check_policy";
    c.help = "Compile-check the policy files as they are on disk: "
             "inside `configure`, the candidate. The compiler's own "
             "message, with its line and column.";
    return c;
  }

  static auto MakeTest() -> CommandSpec {
    CommandSpec c;
    c.path = "test";
    c.wire_command = "test_policy";
    c.help = "Run the box's tests (`tests/*.pkt` beside the policy) "
             "against the policy files as they are on disk: inside "
             "`configure`, the candidate. What the console's Test "
             "runs, and what a commit runs before it applies.";
    return c;
  }

  static auto MakeShowZones() -> CommandSpec {
    CommandSpec c;
    c.path = "show zones";
    c.wire_command = "show_zones";
    c.help = "Zones, interfaces, redirect topology, and what each "
             "zone allowed and dropped. `show zones rate [seconds]` "
             "reads the counters twice, that many seconds apart (2 "
             "when left out), and adds what each zone allowed and "
             "dropped per second; a zone counts when its declaration "
             "says `stats = on` (`set zone <z> stats on`).";
    c.args = {
        {.name = "rate",
         .help = "The word rate, to measure per-second rates",
         .required = false},
        {.name = "seconds",
         .help = "How long to measure, 1 to 60; 2 when left out",
         .required = false},
    };
    return c;
  }

  static auto MakeShowDrops() -> CommandSpec {
    CommandSpec c;
    c.path = "show drops";
    c.wire_command = "show_drops";
    c.help = "Packets the policy dropped, and the rule that dropped "
             "each, for zones that record them (`set zone <z> "
             "drop-events on`). Filters: `zone <name>`, `source "
             "<address or prefix>`, `since <n>s|m|h`, in any "
             "combination, over the 2048 events fd holds. `watch show "
             "drops` follows new drops as they happen.";
    c.args = {{.name = "filter",
               .help = "zone <name>, source <address|prefix>, since "
                       "<n>s|m|h",
               .required = false}};
    c.variadic = true;
    return c;
  }

  static auto MakeShowL7() -> CommandSpec {
    CommandSpec c;
    c.path = "show l7";
    c.wire_command = "show_l7";
    c.help = "Filtering by name: whether it is on, whether f-l7 (the "
             "small daemon that reads a connection's name) is up and "
             "how old its heartbeat is, what each zone holds for it and "
             "what happens while it is gone, decisions a second, "
             "connections waiting for a name against their caps, "
             "guarded connections, releases, re-injections, resends, "
             "and resets and drops by reason. `show l7 flows` lists the "
             "connections.";
    c.role = RoleGate::AnyAuthenticated;
    return c;
  }

  static auto MakeShowL7Flows() -> CommandSpec {
    CommandSpec c;
    c.path = "show l7 flows";
    c.wire_command = "show_l7_flows";
    c.help = "The connections held for f-l7 or decided by it: pending "
             "(waiting for their name), allowed, denied or bypassed "
             "(let through while f-l7 was gone), each with the rule "
             "that decided, by its file and line as `show drops` names "
             "it (`rules.fw:56`), and its name where it is kept: every "
             "denied "
             "connection's, and an allowed one's in a zone that says "
             "`l7_names = all`. `--name <pattern>` shows those whose "
             "name matches: part of a name, or a pattern with `*` "
             "(`*.example.com`).";
    c.role = RoleGate::AnyAuthenticated;
    c.args = {{.name = "filter",
               .help = "--name <pattern>",
               .required = false}};
    c.variadic = true;
    return c;
  }

  static auto MakeSetL7() -> CommandSpec {
    CommandSpec c;
    c.path = "set l7";
    c.wire_command = "l7_set";
    c.help = "Turn filtering by name on or off: whether fd hands the "
             "connections a policy holds for a name to f-l7. At once, "
             "and written to fd.yaml (`l7: enabled:`). A policy with "
             "tls.sni or http.host rules is refused while it is off, "
             "and it cannot be turned off while the running policy has "
             "such rules.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "state", .help = "on or off", .required = true}};
    return c;
  }

  static auto MakeShowVerdict() -> CommandSpec {
    CommandSpec c;
    c.path = "show verdict";
    c.wire_command = "show_verdict";
    c.help = "What the policy does to a packet, and which statement "
             "decides: `show verdict wan tcp from 203.0.113.7 to "
             "10.0.0.1:22`. The policy's own interpreter is run on the "
             "policy file, with the tables as fd holds them now, so a "
             "ban that is in a table at this moment is in the "
             "answer.\n\n"
             "The packet is the first of a new connection; an "
             "established one is not modelled. Inside `configure` the "
             "answer is about the candidate. (The shell's own `explain "
             "<command>` is a different thing: it explains a command.)"
             "\n\n"
             "A connection its zone holds for a name is decided by f-l7 "
             "on its first bytes: `sni <name>` (TLS) or `host <name>` "
             "(HTTP) says which rule decides it; without one, the rules "
             "its name decides between.\n\n"
             "As `explain` asks it, the zone may be left out and the "
             "protocol given with the port: `show verdict --from "
             "192.168.1.20 --to 203.0.113.9:443/tcp --sni www.example.org` "
             "finds the zone the box reaches the source by. What its "
             "clients resolved (a `kind = dns` table) is read with the "
             "other tables.";
    c.args = {
        {.name = "zone",
         .help = "The zone the packet arrives in; left out, the one this "
                 "box reaches the source by",
         .required = false},
        {.name = "protocol",
         .help = "tcp, udp or icmp; or with the port, `to <address>:"
                 "<port>/tcp`",
         .required = false},
        {.name = "ends",
         .help = "from <address>[:<port>] to <address>[:<port>]; an "
                 "IPv6 address with a port is [2001:db8::1]:443",
         .required = true},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeConfirm() -> CommandSpec {
    CommandSpec c;
    c.path = "confirm";
    c.wire_command = "confirm";
    c.help = "Keep the change that is waiting to be confirmed, "
             "policy or system, whoever applied it and whether it was "
             "applied here or in the web console. `show status` names "
             "it.";
    c.role = RoleGate::OperatorOrAdmin;
    return c;
  }

  static auto MakeRollbackNow() -> CommandSpec {
    CommandSpec c;
    c.path = "rollback now";
    c.wire_command = "rollback_now";
    c.help = "Put the previous configuration back at once, for the "
             "change that is waiting to be confirmed: what its window "
             "would do when it ran out, without the wait. Not for a "
             "change that was already confirmed: that is `rollback "
             "system [revision]`.";
    c.role = RoleGate::OperatorOrAdmin;
    return c;
  }

  static auto MakeExtend() -> CommandSpec {
    CommandSpec c;
    c.path = "extend";
    c.wire_command = "extend_confirm";
    c.help = "Start the confirm window of the pending policy change "
             "again: that many minutes from now (5 when left out). "
             "Nothing is compiled or loaded. A system change's window "
             "cannot be extended.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "minutes",
               .help = "The new window, 1 to 1440; 5 when left out",
               .required = false}};
    return c;
  }

  static auto MakeShowDiffSystem() -> CommandSpec {
    CommandSpec c;
    c.path = "show diff system";
    c.wire_command = "show_diff_system";
    c.help = "The system edits this session has staged, against the "
             "system configuration on the box";
    return c;
  }

  static auto MakeDiscardSystem() -> CommandSpec {
    CommandSpec c;
    c.path = "discard system";
    c.wire_command = "discard_system";
    c.help = "Drop the system edits this session has staged, leaving "
             "the policy candidate as it is";
    c.role = RoleGate::OperatorOrAdmin;
    c.requires_session = true;
    return c;
  }

  static auto MakeRollbackCandidate() -> CommandSpec {
    CommandSpec c;
    c.path = "rollback candidate";
    c.wire_command = "rollback";
    c.help = "Restore the .fw files to what they were when "
             "`configure` opened, and discard the session";
    c.role = RoleGate::OperatorOrAdmin;
    c.requires_session = true;
    return c;
  }

  static auto MakeShowDiff() -> CommandSpec {
    CommandSpec c;
    c.path = "show diff";
    c.wire_command = "show_diff";
    c.help = "What the open candidate changed in the policy files, "
             "against the snapshot `configure` took";
    return c;
  }

  static auto MakeShowPolicySource() -> CommandSpec {
    CommandSpec c;
    c.path = "show config";
    c.wire_command = "show_config";
    c.help = "The policy files as text. `show policy` is the same "
             "content numbered by statement, which is what `no rule` "
             "takes.";
    return c;
  }

  static auto MakeShowCommits() -> CommandSpec {
    CommandSpec c;
    c.path = "show commits";
    c.wire_command = "show_commits";
    c.help = "System-configuration revisions f-confd has recorded — "
             "who applied what, and when. Says so when f-confd is "
             "not running, rather than printing an empty history.";
    return c;
  }

  static auto MakeShowPolicy() -> CommandSpec {
    CommandSpec c;
    c.path = "show policy";
    c.wire_command = "show_policy";
    c.help = "What fd has LOADED, zone by zone in policy order, and "
             "the source on disk beside it — with a verdict on "
             "whether the file is still the policy in the packet "
             "path. The source positions are the numbers `no rule` "
             "takes.";
    c.args = {{
        .name = "zone",
        .help = "Show one zone's block only",
        .required = false,
    }};
    return c;
  }

  static auto MakeSetRule() -> CommandSpec {
    CommandSpec c;
    c.path = "set rule";
    c.wire_command = "set_rule";
    c.help = "Add a rule to a zone's block, or replace one. What the "
             "console's rule form can say, this can: `allow`, `drop` "
             "or `count <name>`; and `reject`, a drop that answers the "
             "sender (a TCP reset, or an ICMP unreachable), which the "
             "form does not offer yet; a protocol; one port or several "
             "(`80 443` or `80,443`); a source and a destination, each "
             "an address, a CIDR or `table <name>`; `limit <n>` "
             "(packets a second for each source address).\n\n"
             "By name: `tls.sni` (the server name of a TLS connection) "
             "or `http.host` (the Host of an HTTP request), then `is "
             "<name>`, `ends_with .<suffix>` (whole labels: "
             "`.tiktok.com` matches www.tiktok.com, never "
             "nottiktok.com) or `in <table>` (an fqdn table): `set rule "
             "lan drop tls.sni ends_with .tiktok.com`. Decided once per "
             "connection by f-l7, on tcp 443 for TLS and 80 for HTTP "
             "unless ports are named. Filtering by name must be on "
             "(`set l7 on`).\n\n"
             "`proxy to <upstream>` hands the connections to a proxy "
             "the policy declares (`upstream <name> { address = ... "
             "port = ... }`, written in the editor): TCP to the ports "
             "named, by name or whole, each with a PROXY v2 header "
             "first (the client's address, its destination, the name): "
             "`set rule lan proxy to squid 80`.\n\n"
             "Placed at the end of the guarded rules, never after an "
             "unconditional statement where it could not match, unless "
             "`at <position>` says where; `replace <position>` rewrites "
             "the statement at that position. Positions are the "
             "numbers `show policy <zone>` gives. `move rule` reorders, "
             "`no rule` deletes.\n\n"
             "The policy is compiled and tested before it is written. "
             "What this cannot say (a port range, `log`, an `or`, a "
             "helper) is written in the editor: `configure`, `edit`.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone whose block to edit",
         .required = true},
        {.name = "action",
         .help = "allow, drop, reject, count <name>, or proxy to "
                 "<upstream>",
         .required = true},
        {.name = "match",
         .help = "tcp|udp|icmp, ports, `from <cidr>|table <t>`, `to "
                 "<cidr>|table <t>`, `tls.sni|http.host is|ends_with|in "
                 "<value>`, `limit <n>`, `at <position>` or `replace "
                 "<position>`; a port needs a protocol",
         .required = false},
    };
    // Match terms are variadic; the framework refuses surplus tokens
    // for a wire command that declares its arity, and this one does
    // not have a fixed one.
    c.variadic = true;
    return c;
  }

  static auto MakeInsertRule() -> CommandSpec {
    CommandSpec c;
    c.path = "insert rule";
    c.wire_command = "insert_rule";
    c.help = "Put FWL as it is written into a zone's block: one or more "
             "statements, whatever FWL takes there (a conntrack match, "
             "`remember`, `redirect`, `or`, `log`, a port range), "
             "comments and continuation lines included. Where `set "
             "rule` would put a rule, or `at <position>` above that "
             "statement; `replace <position>` puts it in place of that "
             "statement and the comment above it.\n\n"
             "The words after the place are the FWL. With none, or "
             "`-`, it is read from stdin, so a statement over several "
             "lines is piped in: `einheit-f insert rule wan at 3 < "
             "ssh.fw`. The policy is compiled with it first, and a "
             "problem is said on the line and column of the FWL given; "
             "then it is tested and applied as `set rule` is.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone whose block to edit",
         .required = true},
        {.name = "fwl",
         .help = "`at <position>` or `replace <position>`, then the "
                 "FWL; none or `-` reads it from stdin",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakePolicyForm(bool split) -> CommandSpec {
    CommandSpec c;
    c.path = split ? "policy split" : "policy join";
    c.wire_command = split ? "policy_split" : "policy_join";
    c.help = split
                 ? "Write the policy as a policy directory beside it: "
                   "main.fw with the zone declarations, the tables and "
                   "the helpers and an `import \"zones/<zone>.fw\"` line "
                   "for each zone, and zones/<zone>.fw with that zone's "
                   "blocks. The text, its comments and its order stay "
                   "exactly as they are (`fwl split`), so the policy "
                   "compiles to the same program. Applied as one change "
                   "with a confirm window: fd writes the files, takes "
                   "the one file away and makes the directory its "
                   "policy source; a revert or the deadline puts all of "
                   "it back. Then `edit <zone>` opens a zone's file, and "
                   "`policy file` names and orders the files."
                 : "Write a policy directory as one file beside it, "
                   "rules.fw: main.fw with each import line replaced by "
                   "the file it names, the same text. Applied as one "
                   "change with a confirm window, which switches fd's "
                   "policy source back to the file.";
    c.role = RoleGate::OperatorOrAdmin;
    return c;
  }

  static auto MakePolicyFile(const std::string& op) -> CommandSpec {
    CommandSpec c;
    c.path = "policy file " + op;
    c.wire_command = "policy_file_" + op;
    if (op == "add") {
      c.help = "Make a file of the policy directory, empty, and an "
               "`import \"<file>\"` line for it at the end of main.fw. "
               "Name it as you like: a path in the directory ending in "
               ".fw, such as office.fw or servers/web.fw. Then `edit "
               "<file>` fills it; what is in a file is compiled where "
               "its import line is, so move the line in main.fw to "
               "order it. A directory whose main.fw imports nothing is "
               "given the import lines of its zone files first. Applied "
               "as one change with a confirm window.";
      c.args = {{.name = "file",
                 .help = "Path in the policy directory, ending in .fw",
                 .required = true}};
    } else if (op == "rename") {
      c.help = "Give a file of the policy directory another name, and "
               "change the line of main.fw that imports it in the same "
               "change, so the policy compiles to the same program. "
               "main.fw keeps its name. Applied as one change with a "
               "confirm window.";
      c.args = {{.name = "from", .help = "The file's path now",
                 .required = true},
                {.name = "to", .help = "Its new path, ending in .fw",
                 .required = true}};
    } else {
      c.help = "Take a file of the policy directory away, and the line "
               "of main.fw that imports it. The policy is compiled "
               "without it first: a file whose zones or tables the rest "
               "still names is refused. main.fw is not removed. Applied "
               "as one change with a confirm window.";
      c.args = {{.name = "file", .help = "The file's path",
                 .required = true}};
    }
    c.role = RoleGate::OperatorOrAdmin;
    return c;
  }

  static auto MakeMoveRule() -> CommandSpec {
    CommandSpec c;
    c.path = "move rule";
    c.wire_command = "move_rule";
    c.help = "Move a statement of a zone's block to another position, "
             "with the comment above it. Order is the policy: the "
             "first statement that matches decides. The block's "
             "`default` stays last.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone whose block to edit",
         .required = true},
        {.name = "from", .help = "Position from `show policy <zone>`",
         .required = true},
        {.name = "to", .help = "The position it should have afterwards",
         .required = true},
    };
    return c;
  }

  static auto MakeSetTable() -> CommandSpec {
    CommandSpec c;
    c.path = "set table";
    c.wire_command = "set_table";
    c.help = "Declare a table in the policy, or change the one that is "
             "declared: `kind` (cidr4, ipv4, ...), `max` entries, and "
             "either `ttl <seconds>` (rules write it with `remember`) "
             "or `source <path>` (it is read from a file; `writable "
             "on` lets `table add`, `ban` and the console change it). "
             "What is not named stays as it was; `ttl none` and "
             "`source none` take one away.\n\n"
             "A policy change: it joins the candidate in `configure`, "
             "and outside it is applied with a confirm window. A table "
             "nothing reads does nothing: give it a rule, `set rule "
             "<zone> drop from table <name>`.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "name", .help = "Table name", .required = true},
        {.name = "attributes",
         .help = "kind <k>, max <n>, ttl <seconds>, source <path>, "
                 "writable on|off",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeNoTable() -> CommandSpec {
    CommandSpec c;
    c.path = "no table";
    c.wire_command = "no_table";
    c.help = "Delete a table's declaration from the policy. Refused "
             "while a rule still names the table, with the rules that "
             "do. A policy change, through the candidate.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "name", .help = "Table name", .required = true}};
    return c;
  }

  static auto MakeSetUpstream() -> CommandSpec {
    CommandSpec c;
    c.path = "set upstream";
    c.wire_command = "set_upstream";
    c.help = "Declare a proxy that `proxy to` hands connections to, or "
             "change the one declared: `set upstream squid address "
             "10.0.2.5 port 3128`. f-l7 connects to it from the box's "
             "own address and sends a PROXY v2 header first (the "
             "client's address, the destination it asked for, the "
             "name): HAProxy, Envoy and Squid read it. Then `set rule "
             "<zone> proxy to squid 80` hands it connections.\n\n"
             "`mode transparent` is for a proxy that reads no PROXY "
             "header: the connection to it comes from the client's own "
             "address and port. The proxy's route to your clients must "
             "go through this box: it runs on the box itself, or on a "
             "segment of its own whose default route is the box, never "
             "on the clients' segment. A rule handing it connections "
             "selects the proxy's address family (`... and pkt.src_ip "
             "in [192.168.1.0/24]`). A change that names no mode keeps "
             "the one declared.\n\n"
             "A policy change: it joins the candidate in `configure`, "
             "and outside it is applied with a confirm window.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "name", .help = "Upstream name", .required = true},
        {.name = "where",
         .help = "address <ip> port <port> [mode proxy_v2|transparent]",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeNoUpstream() -> CommandSpec {
    CommandSpec c;
    c.path = "no upstream";
    c.wire_command = "no_upstream";
    c.help = "Delete a proxy's declaration from the policy. Refused "
             "while a `proxy to` rule still hands it connections, with "
             "the rules that do. A policy change, through the "
             "candidate.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "name", .help = "Upstream name", .required = true}};
    return c;
  }

  static auto MakeBan(bool unban) -> CommandSpec {
    CommandSpec c;
    c.path = unban ? "unban" : "ban";
    c.wire_command = unban ? "unban" : "ban";
    c.help = unban
                 ? "Take an address out of a table of the running "
                   "policy, now: a ban made with `ban`, or one a rule "
                   "made (`remember ... in <table>`), before its time "
                   "is up. Name the table when more than one could "
                   "hold it."
                 : "Put an address or a prefix into a writable table "
                   "of the running policy, now, with no reload: the "
                   "rule that reads the table drops it from the next "
                   "packet. Name the table when the policy has more "
                   "than one. On a box whose policy has no such table "
                   "the refusal is the commands that declare one and "
                   "the rule that reads it.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "address", .help = "Address or prefix",
         .required = true},
        {.name = "table",
         .help = "The table, when the policy has several",
         .required = false},
    };
    return c;
  }

  static auto MakeNoRule() -> CommandSpec {
    CommandSpec c;
    c.path = "no rule";
    c.wire_command = "no_rule";
    c.help = "Remove a statement from a zone's block by the position "
             "`show policy` gives it";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone whose block to edit",
         .required = true},
        {.name = "position", .help = "Position from `show policy`",
         .required = true},
    };
    return c;
  }

  static auto MakeSetForward() -> CommandSpec {
    CommandSpec c;
    c.path = "set forward";
    c.wire_command = "set_forward";
    c.help = "Forward a port to a machine inside. Writes the `dnat` "
             "and the `redirect` as one pair with one guard — a "
             "redirect wider than its dnat sends untranslated frames "
             "into the inside zone. The inside zone is derived from "
             "the system configuration, not asked for.\n\n"
             "`hairpin` makes it reachable from the target's own segment "
             "by the public address too (the box's address on the zone, "
             "unless one is named): the inside zone's block gets the "
             "forward's dnat on that address with an snat to the same "
             "address, so the server answers through the box, and the "
             "redirects back into the segment. The box's own address "
             "there is not named, so its own connections to the server "
             "are untouched. `no forward` takes the hairpin with it.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone the traffic arrives on",
         .required = true},
        {.name = "proto", .help = "tcp or udp", .required = true},
        {.name = "port", .help = "Port as it arrives",
         .required = true},
        {.name = "target", .help = "<ip>:<port> inside",
         .required = true},
        {.name = "from",
         .help = "`from <cidr>` to restrict the source; `hairpin "
                 "[<public address>]` to reach it from the target's own "
                 "segment by the public address too",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeNoForward() -> CommandSpec {
    CommandSpec c;
    c.path = "no forward";
    c.wire_command = "no_forward";
    c.help = "Remove both halves of a port forward";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone the traffic arrives on",
         .required = true},
        {.name = "proto", .help = "tcp or udp", .required = true},
        {.name = "port", .help = "Port as it arrives",
         .required = true},
    };
    return c;
  }

  static auto MakeNewFile() -> CommandSpec {
    CommandSpec c;
    c.path = "new file";
    c.wire_command = "new_file";
    c.help = "Create a new .fw rules file. In a policy directory, a "
             "file by its path in it, imported by main.fw in the same "
             "session";
    c.role = RoleGate::OperatorOrAdmin;
    c.requires_session = true;
    c.args = {{
        .name = "name",
        .help = "Filename (e.g. dmz.fw)",
        .required = true,
    }};
    return c;
  }

  static auto MakeRenameFile() -> CommandSpec {
    CommandSpec c;
    c.path = "rename file";
    c.wire_command = "rename_file";
    c.help = "Rename a .fw rules file. In a policy directory, main.fw's "
             "import line is renamed with it";
    c.role = RoleGate::OperatorOrAdmin;
    c.requires_session = true;
    c.args = {
        {.name = "from",
         .help = "Current filename",
         .required = true},
        {.name = "to",
         .help = "New filename",
         .required = true},
    };
    return c;
  }

  static auto MakeDeleteFile() -> CommandSpec {
    CommandSpec c;
    c.path = "delete file";
    c.wire_command = "delete_file";
    c.help = "Delete a .fw rules file. In a policy directory, main.fw's "
             "import line goes with it";
    c.role = RoleGate::OperatorOrAdmin;
    c.requires_session = true;
    c.args = {{
        .name = "name",
        .help = "Filename to delete",
        .required = true,
    }};
    return c;
  }

  static auto MakeEdit() -> CommandSpec {
    CommandSpec c;
    c.path = "edit";
    c.wire_command = "edit";
    c.help = "Open a firewall rules file in the configured editor "
             "(`set editor`), on a copy: when the editor closes the copy "
             "is checked with fwl, the change is shown, and only a copy "
             "that compiles joins the candidate for `commit`. In the "
             "console's terminal the editor runs in a sandbox as an "
             "unprivileged user (default: main source file). A policy in "
             "several "
             "files (`policy split`): `edit` or `edit main` opens "
             "main.fw, `edit <zone>` the file that holds that zone's "
             "blocks (a new zone's file is made with its block), and "
             "`edit <file>.fw` any file by its path, a new one made and "
             "imported by main.fw in the same session; a save is "
             "checked with the other files, as fd compiles them";
    c.role = RoleGate::OperatorOrAdmin;
    c.requires_session = true;
    // The editor takes the terminal: there is no output to pipe.
    c.interactive = true;
    c.args = {{
        .name = "file",
        .help = "Filename to edit (relative to /etc/f/ or absolute "
                "path); in a policy directory `main`, a zone's name or "
                "a file's path in it",
        .required = false,
    }};
    return c;
  }

  static auto MakeSetEditor() -> CommandSpec {
    CommandSpec c;
    c.path = "set editor";
    c.wire_command = "set_editor";
    c.help = "The editor `edit` runs, for everybody on this box: one of "
             + ::f::sysconfig::EditorNames() +
             ". Part of the system configuration (`editor:` in "
             "system.yaml), applied and confirmed like the rest of it, "
             "and never taken from $EDITOR or $VISUAL. `show editor` "
             "says which are installed.";
    c.role = RoleGate::OperatorOrAdmin;
    ::einheit::cli::ArgSpec a{
        .name = "name",
        .help = "One of " + ::f::sysconfig::EditorNames(),
        .required = true,
    };
    for (const auto& e : ::f::sysconfig::Editors()) {
      a.choices.emplace_back(e.name);
    }
    c.args = {a};
    return c;
  }

  static auto MakeNoEditor() -> CommandSpec {
    CommandSpec c;
    c.path = "no editor";
    c.wire_command = "editor_clear";
    c.help = "Take the editor out of the system configuration: `edit` "
             "then says none is configured.";
    c.role = RoleGate::OperatorOrAdmin;
    return c;
  }

  static auto MakeSetAddress() -> CommandSpec {
    CommandSpec c;
    c.path = "set address";
    c.wire_command = "iface_set_address";
    c.help = "Set an interface's address in the system "
             "configuration (accepts a CIDR or 'dhcp') and apply it";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "interface",
         .help = "Interface name (e.g. eth0)",
         .required = true},
        {.name = "address",
         .help = "Address with prefix (e.g. 10.0.0.1/24)",
         .required = true},
    };
    return c;
  }

  static auto MakeSetZone() -> CommandSpec {
    CommandSpec c;
    c.path = "set zone";
    c.wire_command = "zone_set";
    c.help = "Declare a zone, or change one. A zone is in two "
             "documents, and the second word says which.\n\n"
             "`set zone <name>` and `set zone <name> off|ra` are the "
             "system configuration: the name services bind to, and its "
             "IPv6 stance.\n\n"
             "`set zone <name> interfaces <port>...` is the policy: "
             "the ports the zone filters, each taken out of the zone "
             "that lists it now. A range is `eth1-eth24`. A zone the "
             "policy does not declare yet is declared, with a block "
             "that drops everything until it has rules.\n\n"
             "`set zone <name> drop-events on|off` and `set zone "
             "<name> stats on|off` are the policy too: whether the "
             "zone records what it dropped (`show drops`) and counts "
             "what it allowed and dropped (`show zones`).";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "name",
         .help = "Zone name (e.g. dmz)",
         .required = true},
        {.name = "what",
         .help = "off or ra (the IPv6 stance), or interfaces "
                 "<port>..., drop-events on|off, stats on|off",
         .required = false},
    };
    c.variadic = true;
    return c;
  }
  static auto MakeNoZone() -> CommandSpec {
    CommandSpec c;
    c.path = "no zone";
    c.wire_command = "zone_delete";
    c.help = "Remove a zone from the system configuration. Refused "
             "while an interface is still in it or a service is still "
             "bound to it.\n\n"
             "`no zone <name> interfaces <port>...` takes ports out of "
             "the policy's zone instead (the policy then filters "
             "nothing on them), and `no zone <name> policy` deletes "
             "the policy's zone with its block of rules; both are "
             "policy changes and go through the candidate.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "name", .help = "Zone name", .required = true},
        {.name = "what",
         .help = "interfaces <port>..., or the word policy",
         .required = false},
    };
    c.variadic = true;
    return c;
  }
  static auto MakeSetInterfaceZone() -> CommandSpec {
    CommandSpec c;
    c.path = "set interface zone";
    c.wire_command = "iface_set_zone";
    c.help = "Put an interface in a zone, declaring the interface "
             "(pinned to its MAC) if the configuration does not "
             "mention it yet. An interface is in exactly one zone.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "interface",
         .help = "Interface name (e.g. lan0)",
         .required = true},
        {.name = "zone",
         .help = "Zone name — must already be declared",
         .required = true},
    };
    return c;
  }

  static auto MakeNoInterfaceZone() -> CommandSpec {
    CommandSpec c;
    c.path = "no interface zone";
    c.wire_command = "iface_del_zone";
    c.help = "Take an interface out of its zone, leaving it declared "
             "and in no zone";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{
        .name = "interface",
        .help = "Interface name",
        .required = true,
    }};
    return c;
  }

  static auto MakeSetDhcp() -> CommandSpec {
    CommandSpec c;
    c.path = "set dhcp";
    c.wire_command = "dhcp_set";
    c.help = "Serve DHCP on a zone. There is no interface argument "
             "and there cannot be one: the ports the server answers "
             "on are derived from zone membership every time the "
             "config is generated. Several pools are separated by "
             "commas.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone to serve", .required = true},
        {.name = "range",
         .help = "<first>-<last>, e.g. 10.10.0.100-10.10.0.200, or a "
                 "prefix, 192.168.0.0/23 (every address of it but the "
                 "network, the broadcast and this box's own), or "
                 "several: 10.10.0.50-10.10.0.99,10.10.0.150-10.10.0.199",
         .required = true},
        {.name = "lease", .help = "Lease duration, e.g. 12h",
         .required = false},
    };
    return c;
  }

  static auto MakeNoDhcp() -> CommandSpec {
    CommandSpec c;
    c.path = "no dhcp";
    c.wire_command = "dhcp_delete";
    c.help = "Stop serving DHCP on a zone. Reservations on that zone "
             "go with it.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "zone", .help = "Zone", .required = true}};
    return c;
  }

  static auto MakeSetDns() -> CommandSpec {
    CommandSpec c;
    c.path = "set dns";
    c.wire_command = "dns_set";
    c.help = "Forward DNS for a zone. With no upstream named it "
             "inherits the system resolver, which on a DHCP uplink "
             "is whatever the upstream handed us.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone to serve", .required = true},
        {.name = "upstream",
         .help = "Resolvers to forward to, e.g. 9.9.9.9 1.1.1.1",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeSetDnsHost() -> CommandSpec {
    CommandSpec c;
    c.path = "set dns host";
    c.wire_command = "dns_host_set";
    c.help = "A name this box answers itself, wherever it forwards "
             "DNS: `set dns host nas.lab.example 10.9.0.7`. The name "
             "is answered exactly (not its subdomains), never asked "
             "upstream, and the address resolves back to it.\n\n"
             "A name has at most one IPv4 and one IPv6 address: "
             "naming it again with another address of the same family "
             "replaces that one. Nothing answers until a zone forwards "
             "DNS (`set dns <zone>`).";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "name",
         .help = "The name: nas.lab.example, or a bare nas",
         .required = true},
        {.name = "address",
         .help = "The IPv4 or IPv6 address it resolves to",
         .required = true},
    };
    return c;
  }

  static auto MakeNoDnsHost() -> CommandSpec {
    CommandSpec c;
    c.path = "no dns host";
    c.wire_command = "dns_host_delete";
    c.help = "Stop answering a name here: every record of it goes, "
             "and the name is asked upstream like any other.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "name", .help = "The name", .required = true}};
    return c;
  }

  static auto MakeSetLogLevel() -> CommandSpec {
    CommandSpec c;
    c.path = "set log level";
    c.wire_command = "log_level_set";
    c.help = "How much the daemon logs. Takes effect at once and "
             "survives a restart — the reason to raise it is usually "
             "that something killed the box, and a level that "
             "reverted on reboot would be off again when it "
             "happened next.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "level",
               .help = "trace, debug, info, warn or error",
               .required = true}};
    return c;
  }

  static auto MakeSetChangeRule() -> CommandSpec {
    CommandSpec c;
    c.path = "set change-rule";
    c.wire_command = "change_rule_set";
    c.help = "Set one of the box's change rules: `review` on|off, "
             "`tests` must-pass|override-reason|override|off, "
             "`comment` on|off, `confirm-default`, `confirm-min` and "
             "`confirm-max` in minutes, `confirm-required` on|off. In "
             "force at once, for this shell and the web console, and "
             "not itself a change that waits for a confirmation. "
             "`show change-rules` says what each is and does.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "rule",
         .help = "review, tests, comment, confirm-default, "
                 "confirm-min, confirm-max or confirm-required",
         .required = true},
        {.name = "value",
         .help = "on or off, a number of minutes, or for `tests` "
                 "must-pass, override-reason, override or off",
         .required = true},
    };
    return c;
  }

  static auto MakeSetAutoreload() -> CommandSpec {
    CommandSpec c;
    c.path = "set autoreload";
    c.wire_command = "autoreload_set";
    c.help = "Whether the box recompiles and hot-swaps the policy "
             "when its source file changes on disk. With it on, an "
             "edit is live within the poll interval and nobody runs "
             "`commit`; with it off, `reload firewall` is the only "
             "way in. Named autoreload, not watch, because `watch` "
             "is already the command that repeats a show.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "state",
         .help = "on, off, or interval",
         .required = true},
        {.name = "seconds",
         .help = "poll interval, 1-3600, only with `interval`",
         .required = false},
    };
    return c;
  }

  static auto MakeNoAutoreload() -> CommandSpec {
    CommandSpec c;
    c.path = "no autoreload";
    c.wire_command = "autoreload_off";
    c.help = "Turn off source-file autoreload. Same as "
             "`set autoreload off`, and here because every `set` on "
             "this box has a `no`.";
    c.role = RoleGate::AdminOnly;
    return c;
  }

  static auto MakeSetLogRemote() -> CommandSpec {
    CommandSpec c;
    c.path = "set log remote";
    c.wire_command = "log_remote_set";
    c.help = "Copy this box's log to a collector. Everything the "
             "box logs is forwarded unless `streams` says less (system, "
             "drops, flows, leases, changes, updates, audit): the kernel "
             "oops and the disk error that explain an outage are exactly "
             "what would otherwise stay on the box that had it.\n\n"
             "UDP by default because every collector accepts it; `tcp` "
             "where losing lines silently is not acceptable; `tls` with "
             "`ca <pem file>`, the only CA the collector's certificate "
             "may chain to, and `name` when the certificate's name is "
             "not the host. `format rfc5424` or `json` for collectors "
             "that read those; `rate` caps the lines a second (500).";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "host",
         .help = "address of the collector",
         .required = true},
        {.name = "spec",
         .help = "[port <n>] [protocol udp|tcp|tls] [format "
                 "legacy|rfc5424|json] [streams <a,b>] [ca <pem file>] "
                 "[name <server name>] [rate <n>]",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeSetMetrics() -> CommandSpec {
    CommandSpec c;
    c.path = "set metrics";
    c.wire_command = "metrics_set";
    c.help = "The box's Prometheus endpoint (f-metrics): `enabled on`, "
             "`port <n>` (9890), `tls on|off` (the console's "
             "certificate), `auth on|off` (the account `set metrics "
             "password` makes), `bind <address>|management`. It listens "
             "where the policy admits its port, as the console does, and "
             "never on the uplink: allow TCP to the port in the "
             "management zone's block, or it stays on loopback. "
             "`show metrics` says where and why.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "setting",
               .help = "enabled|port|bind|tls|auth <value>, repeated",
               .required = true}};
    c.variadic = true;
    return c;
  }

  static auto MakeSetLogRetention() -> CommandSpec {
    CommandSpec c;
    c.path = "set log retention";
    c.wire_command = "log_retention_set";
    c.help = "How much disk the logs and records may take: the journal "
             "(`journal` MiB, 200; `days`, 90), the console's change log "
             "(`files` MiB before it is rotated, 4, and `keep` gzip "
             "generations, 5), the console's history (`history` MiB, "
             "64) and the configuration snapshots kept beyond what the "
             "history names (`snapshots`, 100). `default` puts one "
             "back. `show status` warns when the logs pass nine tenths "
             "of a limit.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "limit",
               .help = "journal|days|files|keep|history|snapshots <n>, "
                       "repeated",
               .required = true}};
    c.variadic = true;
    return c;
  }

  static auto MakeShowMetrics() -> CommandSpec {
    CommandSpec c;
    c.path = "show metrics";
    c.wire_command = "show_metrics";
    c.help = "The metrics endpoint: on or off, where it listens and why, "
             "its URL, and a scrape configuration for Prometheus.";
    c.role = RoleGate::AnyAuthenticated;
    return c;
  }

  static auto MakeSetMetricsPassword() -> CommandSpec {
    CommandSpec c;
    c.path = "set metrics password";
    c.wire_command = "metrics_password_set";
    c.help = "The metrics endpoint's one account, for `auth on`. The "
             "password is asked for (twice, unechoed), or read from "
             "stdin; it is hashed here and only the hash reaches the "
             "box's files.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "user", .help = "e.g. prometheus", .required = true}};
    return c;
  }

  static auto MakeNoMetricsPassword() -> CommandSpec {
    CommandSpec c;
    c.path = "no metrics password";
    c.wire_command = "metrics_password_delete";
    c.help = "Remove the metrics endpoint's account: with `auth on`, "
             "every scrape is refused until one is set again.";
    c.role = RoleGate::AdminOnly;
    return c;
  }

  static auto MakeNoLogRemote() -> CommandSpec {
    CommandSpec c;
    c.path = "no log remote";
    c.wire_command = "log_remote_delete";
    c.help = "Stop copying the log to a collector.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "host",
               .help = "the collector to stop sending to",
               .required = true}};
    return c;
  }

  static auto MakeNoVlan() -> CommandSpec {
    CommandSpec c;
    c.path = "no vlan";
    c.wire_command = "vlan_delete";
    c.help = "Remove an 802.1Q subinterface from the system "
             "configuration: its entry, its address and its place in a "
             "zone. Refused for a port that is not a VLAN. A service "
             "bound to a zone the VLAN was the only member of is named "
             "by the validator, and nothing is applied until it is "
             "dealt with.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "name",
               .help = "The subinterface, e.g. lan0.30",
               .required = true}};
    return c;
  }

  static auto MakeSetVlan() -> CommandSpec {
    CommandSpec c;
    c.path = "set vlan";
    c.wire_command = "vlan_set";
    c.help = "Declare an 802.1Q subinterface on a trunk port, so the "
             "box can address a VLAN and bind DHCP or DNS to it. "
             "Address it afterwards with `set address` as normal.\n\n"
             "It is NOT where the firewall filters: native XDP runs "
             "on the physical port before the kernel strips the tag, "
             "so a policy attached to a subinterface sees nothing. "
             "Put the parent in the policy's zone and match "
             "`pkt.vlan_id`.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "name",
         .help = "name for the subinterface, e.g. plant100",
         .required = true},
        {.name = "spec",
         .help = "parent <interface> id <1-4094>",
         .required = true},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeSetRoute() -> CommandSpec {
    CommandSpec c;
    c.path = "set route";
    c.wire_command = "route_set";
    c.help = "A static route: which next hop reaches a prefix. The "
             "box had only a per-interface default gateway before, "
             "so any site with a second network behind a router "
             "could not be described at all. The interface is "
             "derived from whichever port's own subnet holds the "
             "next hop; name it when that cannot work, which is any "
             "DHCP port and every IPv6 route.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "prefix",
         .help = "destination in CIDR form, e.g. 10.8.0.0/16",
         .required = true},
        {.name = "spec",
         .help = "via <address> [interface <name>] [metric <n>]",
         .required = true},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeNoRoute() -> CommandSpec {
    CommandSpec c;
    c.path = "no route";
    c.wire_command = "route_delete";
    c.help = "Remove a static route by its destination prefix.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "prefix",
               .help = "destination of the route to remove",
               .required = true}};
    return c;
  }

  static auto MakeSaveConfig() -> CommandSpec {
    CommandSpec c;
    c.path = "save config";
    c.wire_command = "save_config";
    c.help = "Write this box's whole configuration — system, policy "
             "and daemon settings — as one document on stdout.\n\n"
             "stdout on purpose: a backup that has not left the box "
             "is not a backup. The ordinary use is\n"
             "  ssh <box> f save config > box.backup\n"
             "Restore it on another box with `load config`.";
    c.role = RoleGate::OperatorOrAdmin;
    return c;
  }

  static auto MakeLoadConfig() -> CommandSpec {
    CommandSpec c;
    c.path = "load config";
    c.wire_command = "load_config";
    c.help = "Restore a configuration saved with `save config`.\n\n"
             "Checks it against the hardware in front of it before "
             "writing anything. Interfaces are pinned to MAC "
             "addresses, so a configuration from a box that died "
             "names ports the replacement does not have — and that "
             "would come up with no interfaces and a policy attached "
             "to nothing. Add `force` to write it anyway, which is "
             "what you want when you intend to fix the pins after.\n\n"
             "Writes the files and stops. `apply system` and "
             "`reload firewall` make them live, and those are where "
             "the confirm timers are.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "file",
         .help = "the backup to restore",
         .required = true},
        {.name = "force",
         .help = "write it even though the hardware does not match",
         .required = false},
    };
    return c;
  }

  static auto MakeShowBoot() -> CommandSpec {
    CommandSpec c;
    c.path = "show boot";
    c.wire_command = "show_boot";
    c.help = "What the last boot did: which revision was applied, "
             "whether every step worked, and whether the box "
             "disagreed with the configuration once it was on.\n\n"
             "Also says when the report belongs to an EARLIER boot, "
             "which is how a boot-restore that never ran shows up — "
             "otherwise it reads as a healthy boot, because the "
             "previous one's report is still sitting there.";
    c.role = RoleGate::AnyAuthenticated;
    return c;
  }

  static auto MakeShowVersion() -> CommandSpec {
    CommandSpec c;
    c.path = "show version";
    c.wire_command = "show_version";
    c.help = "What software this box is running — both this CLI and "
             "the daemon it is talking to. They can differ: an "
             "interrupted install leaves some components replaced "
             "and some not, and a CLI talking to a daemon from "
             "another build is the state that produces symptoms "
             "nobody can reproduce.";
    c.role = RoleGate::AnyAuthenticated;
    return c;
  }

  static auto MakeShowRoutes() -> CommandSpec {
    CommandSpec c;
    c.path = "show routes";
    c.wire_command = "show_routes";
    c.help = "Where traffic goes: the static routes and the "
             "per-interface default gateways, which are routes too.";
    c.role = RoleGate::AnyAuthenticated;
    return c;
  }

  static auto MakeShowTables() -> CommandSpec {
    CommandSpec c;
    c.path = "show tables";
    c.wire_command = "show_tables";
    c.help = "Every table the running policy declares: how full it "
             "is, whether it can be changed at runtime, and whether it "
             "has been since the policy was loaded -- once it has, the "
             "policy text alone no longer says what this box enforces.";
    c.role = RoleGate::AnyAuthenticated;
    return c;
  }

  static auto MakeShowTable() -> CommandSpec {
    CommandSpec c;
    c.path = "show table";
    c.wire_command = "show_tables";
    c.help = "One table's entries, as the kernel holds them.";
    c.role = RoleGate::AnyAuthenticated;
    c.args = {{.name = "table",
               .help = "The table's name (or an alias of it)",
               .required = true}};
    return c;
  }

  static auto MakeTableList() -> CommandSpec {
    CommandSpec c = MakeShowTables();
    c.path = "table list";
    c.args = {{.name = "table",
               .help = "One table's name, to list its entries",
               .required = false}};
    return c;
  }

  static auto MakeTableAdd() -> CommandSpec {
    CommandSpec c;
    c.path = "table add";
    c.wire_command = "table_add";
    c.help = "Add entries to a writable table, now, without a "
             "recompile or a reload: the next packet sees them. Each "
             "entry is what the table is keyed by -- a prefix or a "
             "bare address (one host), an identity, a port -- and in a "
             "table declared `value = ident`, <key>=<identity>; adding "
             "a present key with a new identity changes it in place. "
             "@<file> reads a file of them. All or nothing: one bad "
             "entry, or more than the table has room for, refuses the "
             "whole command and changes nothing -- a full table never "
             "makes room by dropping entries. The change is written to "
             "the table's file first, so it survives a reload, a "
             "restart and a reboot.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "table", .help = "A table declared `writable = true`",
         .required = true},
        {.name = "entry",
         .help = "e.g. 203.0.113.7 198.51.100.0/24 10.0.1.5=1234 "
                 "@/tmp/list.txt",
         .required = true},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeTableDel() -> CommandSpec {
    CommandSpec c = MakeTableAdd();
    c.path = "table del";
    c.wire_command = "table_del";
    c.help = "Remove entries from a writable table, now, named by "
             "key (no identity). All or nothing; an entry that is not "
             "there is reported, not refused.";
    return c;
  }

  static auto MakeTableForget() -> CommandSpec {
    CommandSpec c = MakeTableAdd();
    c.path = "table forget";
    c.wire_command = "table_forget";
    c.help = "Delete addresses a table's own rules remembered "
             "(`remember ... in <table>`): lift a ban before its ttl "
             "runs out. The map only -- the table has no file -- and "
             "the next `remember` writes the address again. `show "
             "table <name>` lists what it holds, with each entry's age.";
    c.args[0].help = "A table the policy's rules write (it has a ttl)";
    c.args[1].help = "The addresses to forget, e.g. 203.0.113.7";
    return c;
  }

  static auto MakeTableReplace() -> CommandSpec {
    CommandSpec c = MakeTableAdd();
    c.path = "table replace";
    c.wire_command = "table_replace";
    c.help = "Make a writable table hold exactly these entries -- the "
             "bulk refresh a feeder does. Applied as a diff, new "
             "entries before old ones leave, so the table is never "
             "briefly empty. Refused if it would empty the table or "
             "remove more than half of it, which is what a feeder "
             "whose query failed sends; add --force when that is what "
             "you mean.";
    c.args[1].required = false;
    c.args[1].help = "The whole new list: prefixes, addresses, "
                     "@<file>, and --force";
    return c;
  }

  static auto MakeTableReload() -> CommandSpec {
    CommandSpec c;
    c.path = "table reload";
    c.wire_command = "table_reload";
    c.help = "Re-read a table's source file now and bring the kernel "
             "to match it, without reloading the policy. Any table "
             "with a `source`, writable or not. The same refusals as "
             "`table replace`, and the same --force.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "table", .help = "A table with a source file",
               .required = true}};
    c.variadic = true;
    return c;
  }

  static auto MakeEndpointAttach() -> CommandSpec {
    CommandSpec c;
    c.path = "endpoint attach";
    c.wire_command = "endpoint_attach";
    c.help = "Put the running policy's tc programs on a pod's host-side "
             "interface, now, with no compile and no reload: one shared "
             "program per hook, the same for every endpoint. The "
             "identity is what `pkt.endpoint` reads for packets on it, "
             "and is written before the programs go on. Attaching an "
             "endpoint already attached changes its identity in place. "
             "With `ip <addr>` (one per family) and `mac <mac>`, the "
             "pod's own, other pods' packets for that address are "
             "delivered straight to this veth by a policy that says "
             "`redirect to <zone>`. Refused, changing nothing, when "
             "another program fd did not attach is on the interface.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "ifname", .help = "The pod's host-side veth",
         .required = true},
        {.name = "identity", .help = "1..4294967295", .required = true},
        {.name = "zone",
         .help = "The endpoints zone, when the policy declares several",
         .required = false},
    };
    // `ip <addr>` and `mac <mac>` follow the zone.
    c.variadic = true;
    return c;
  }

  static auto MakeEndpointDetach() -> CommandSpec {
    CommandSpec c;
    c.path = "endpoint detach";
    c.wire_command = "endpoint_detach";
    c.help = "Take the tc programs off an endpoint, then delete its "
             "identity. Not an error when it is not attached.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "ifname", .help = "The pod's host-side veth",
               .required = true}};
    return c;
  }

  static auto MakeShowEndpoints() -> CommandSpec {
    CommandSpec c;
    c.path = "show endpoints";
    c.wire_command = "show_endpoints";
    c.help = "Every endpoint attached at runtime: its identity, zone and "
             "attach mode, and whether the running policy's program is "
             "on each hook right now -- asked of the kernel.";
    c.role = RoleGate::AnyAuthenticated;
    return c;
  }

  static auto MakeSetConntrack() -> CommandSpec {
    CommandSpec c;
    c.path = "set conntrack";
    c.wire_command = "conntrack_set";
    c.help = "How long an idle flow of one kind stays tracked, or how "
             "often the daemon sweeps expired ones (`gc-interval`). "
             "At once, and written to fd.yaml.\n\n"
             "The kinds: `tcp-established` (past its handshake, a day "
             "by default, so a quiet SSH or database session stays "
             "open), `tcp-opening` (a SYN nobody answered yet), "
             "`tcp-closing` (one end sent a FIN), `tcp-closed` (both "
             "did, or a RST), `udp` (seen one way), `udp-stream` "
             "(seen both ways), `icmp`, `other`. `timeout` sets all "
             "of them but `tcp-closed`, as the one timeout there was "
             "before 0.17 did.\n\n"
             "`show conntrack settings` lists them and how full the "
             "table is. Above 60% full the sweep shortens every "
             "timeout until it is not.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "field",
         .help = "tcp-established, tcp-opening, tcp-closing, "
                 "tcp-closed, udp, udp-stream, icmp, other, timeout "
                 "or gc-interval",
         .required = true},
        {.name = "seconds",
         .help = "1 to 2592000 (thirty days); 1 to 86400 for "
                 "gc-interval",
         .required = true},
    };
    return c;
  }

  static auto MakeShowConntrackSettings() -> CommandSpec {
    CommandSpec c;
    c.path = "show conntrack settings";
    c.wire_command = "show_conntrack_settings";
    c.help = "The idle timeout of each kind of flow as the daemon "
             "applies it now, how often it sweeps, and how full the "
             "table is. `set conntrack <kind> <seconds>` changes one.";
    c.role = RoleGate::AnyAuthenticated;
    return c;
  }

  static auto MakeClearConntrack() -> CommandSpec {
    CommandSpec c;
    c.path = "clear conntrack";
    c.wire_command = "conntrack_clear";
    c.help = "Forget tracked flows now, without waiting for them to "
             "go idle.\n\n"
             "`clear conntrack flow tcp 10.9.0.2:40000 "
             "203.0.113.10:22` forgets one, named as `show conntrack` "
             "lists it, in either direction. Its next packet is "
             "judged as one of a flow nobody tracked: a TCP segment "
             "without SYN reads `invalid`, which a stateful policy "
             "drops, so the connection is cut.\n\n"
             "`clear conntrack all` forgets every flow, yours to this "
             "box included: every open connection through a stateful "
             "policy stalls until its ends give up or start again. A "
             "translated flow's NAT mapping goes with it within a "
             "sweep or two.";
    c.role = RoleGate::AdminOnly;
    c.args = {
        {.name = "what",
         .help = "`all`, or `flow <proto> <address[:port]> "
                 "<address[:port]>`",
         .required = true},
    };
    c.variadic = true;
    return c;
  }

  /// `set dhcp <what> <zone> [value ...]`: one key of a zone's
  /// DHCP server, whose default comes back when no value is named.
  static auto MakeSetDhcpKey(const std::string& what,
                             const std::string& wire,
                             const std::string& help,
                             const std::string& arg,
                             const std::string& arg_help, bool many)
      -> CommandSpec {
    CommandSpec c;
    c.path = "set dhcp " + what;
    c.wire_command = wire;
    c.help = help;
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone whose DHCP server",
         .required = true},
        {.name = arg, .help = arg_help, .required = false},
    };
    c.variadic = many;
    return c;
  }

  static auto MakeSetDhcpStaticOnly() -> CommandSpec {
    CommandSpec c;
    c.path = "set dhcp static-only";
    c.wire_command = "dhcp_static_set";
    c.help = "Answer only devices that have a reservation. A device "
             "nobody listed with `set reservation` gets no address "
             "from this server.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone whose DHCP server",
         .required = true},
        {.name = "state", .help = "on or off", .required = true},
    };
    return c;
  }

  static auto MakeSetDhcpOption() -> CommandSpec {
    CommandSpec c;
    c.path = "set dhcp option";
    c.wire_command = "dhcp_option_set";
    c.help = "Send a DHCP option by its number, for what has no verb "
             "of its own: 66 and 67 for network boot, 121 for "
             "classless routes. Router, DNS, NTP, domain, search "
             "list and lease time have their own verbs and are "
             "refused here.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone whose DHCP server",
         .required = true},
        {.name = "number", .help = "Option number, 1 to 254",
         .required = true},
        {.name = "value",
         .help = "The value as dnsmasq reads it: an address, a "
                 "text, or several separated by commas",
         .required = true},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeNoDhcpOption() -> CommandSpec {
    CommandSpec c;
    c.path = "no dhcp option";
    c.wire_command = "dhcp_option_delete";
    c.help = "Stop sending a DHCP option that was set by number";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone whose DHCP server",
         .required = true},
        {.name = "number", .help = "Option number", .required = true},
    };
    return c;
  }

  static auto MakeShowDhcp() -> CommandSpec {
    CommandSpec c;
    c.path = "show dhcp";
    c.wire_command = "show_dhcp";
    c.help = "The DHCP server of each zone: its ranges, its lease "
             "time and everything it hands a client, defaults "
             "applied, with its reservations. `show leases` lists "
             "who holds an address.";
    c.args = {{
        .name = "zone",
        .help = "Only this zone's server",
        .required = false,
    }};
    return c;
  }

  static auto MakeSetDhcpDns() -> CommandSpec {
    CommandSpec c;
    c.path = "set dhcp dns";
    c.wire_command = "dhcp_dns_set";
    c.help = "Resolvers the DHCP server advertises to clients. With "
             "none named, clients are pointed at this box's own "
             "address on the zone when it forwards DNS there, and "
             "are handed no resolver when it does not.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone whose DHCP server",
         .required = true},
        {.name = "server",
         .help = "Resolvers to advertise, e.g. 9.9.9.9 1.1.1.1",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeSetHostname() -> CommandSpec {
    CommandSpec c;
    c.path = "set hostname";
    c.wire_command = "hostname_set";
    c.help = "Name this box. A bare host label, not a dotted name — "
             "the domain half belongs in DNS.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "name",
               .help = "Host label, e.g. f-plant-1",
               .required = true}};
    return c;
  }

  static auto MakeNoHostname() -> CommandSpec {
    CommandSpec c;
    c.path = "no hostname";
    c.wire_command = "hostname_clear";
    c.help = "Stop managing the name. The box keeps the one it has; "
             "the configuration stops governing it.";
    c.role = RoleGate::AdminOnly;
    return c;
  }

  static auto MakeNoTimezone() -> CommandSpec {
    CommandSpec c;
    c.path = "no timezone";
    c.wire_command = "timezone_clear";
    c.help = "Stop managing the timezone. The box keeps the one it "
             "has; the configuration stops governing it.";
    c.role = RoleGate::AdminOnly;
    return c;
  }

  static auto MakeSetTimezone() -> CommandSpec {
    CommandSpec c;
    c.path = "set timezone";
    c.wire_command = "timezone_set";
    c.help = "The zone this box reports its timestamps in. An IANA "
             "name like Europe/Berlin, or UTC.";
    c.role = RoleGate::AdminOnly;
    c.args = {{.name = "zone",
               .help = "IANA zone, e.g. Europe/Berlin",
               .required = true}};
    return c;
  }

  static auto MakeSetNtp() -> CommandSpec {
    CommandSpec c;
    c.path = "set ntp";
    c.wire_command = "ntp_set";
    c.help = "Where this box learns the time. With no upstream named "
             "it learns it from nowhere, which `show time` reports as "
             "untrusted rather than showing a clock that merely looks "
             "plausible.\n\n"
             "The word `serve` makes the box answer NTP for the zone "
             "as well: `set ntp lan serve 0.pool.ntp.org`. It has to "
             "be typed, and a `set ntp` without it says the box does "
             "not serve.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "zone", .help = "Zone the service belongs to",
         .required = true},
        {.name = "upstream",
         .help = "Time sources, e.g. 0.pool.ntp.org 1.pool.ntp.org, "
                 "and the word serve to answer NTP for the zone",
         .required = false},
    };
    c.variadic = true;
    return c;
  }

  static auto MakeNoNtp() -> CommandSpec {
    CommandSpec c;
    c.path = "no ntp";
    c.wire_command = "ntp_delete";
    c.help = "Stop learning and serving time on a zone";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "zone", .help = "Zone", .required = true}};
    return c;
  }

  static auto MakeNoDns() -> CommandSpec {
    CommandSpec c;
    c.path = "no dns";
    c.wire_command = "dns_delete";
    c.help = "Stop forwarding DNS for a zone";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "zone", .help = "Zone", .required = true}};
    return c;
  }

  static auto MakeSetMtu() -> CommandSpec {
    CommandSpec c;
    c.path = "set mtu";
    c.wire_command = "iface_set_mtu";
    c.help = "Set an interface's MTU on the live link, now. Immediate "
             "and NOT persisted: the system configuration has no MTU "
             "setting, so there is no confirm window, no revision, and "
             "the value is gone at the next reboot or networkd reload.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "interface", .help = "Interface name",
         .required = true},
        {.name = "mtu", .help = "MTU in bytes (e.g. 1500)",
         .required = true},
    };
    return c;
  }

  static auto MakeSetLink() -> CommandSpec {
    CommandSpec c;
    c.path = "set link";
    c.wire_command = "iface_set_state";
    c.help = "Bring an interface administratively up or down on the "
             "live link, now. Immediate and NOT persisted: no confirm "
             "window, no revision, and a reboot forgets it. Taking down "
             "the port you are connected through is not undone for "
             "you.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "interface", .help = "Interface name",
         .required = true},
        {.name = "state", .help = "up or down",
         .required = true},
    };
    return c;
  }

  static auto MakeNoAddress() -> CommandSpec {
    CommandSpec c;
    c.path = "no address";
    c.wire_command = "iface_del_address";
    c.help = "Remove an address from an interface.\n\n"
             "`no address lan0 2001:db8::1/64` removes exactly that "
             "address, IPv4 or IPv6. Without an address the only one "
             "the interface has is removed; an interface that has one "
             "of each family is refused until you name which.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "interface", .help = "Interface name",
         .required = true},
        {.name = "address",
         .help = "Address with prefix to remove (IPv4 or IPv6); "
                 "optional when the interface has only one",
         .required = false},
    };
    return c;
  }

  static auto MakeSetGateway() -> CommandSpec {
    CommandSpec c;
    c.path = "set gateway";
    c.wire_command = "iface_set_gateway";
    c.help = "Set the default gateway of a statically addressed "
             "interface: the router everything without a route of "
             "its own is sent to. It is the interface's `gateway:` in "
             "the system configuration.\n\n"
             "The gateway has to be a neighbour: an IPv4 address in "
             "the interface's own subnet, and not the interface "
             "itself. A DHCP interface is refused, because its lease "
             "names the router. A box has one default route, so a "
             "second gateway or one beside `set route 0.0.0.0/0` is "
             "refused, naming the first.\n\n"
             "IPv6: `set route ::/0 via <address> interface <name>`. "
             "`show routes` lists both.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "interface",
         .help = "the interface the gateway is reached on, e.g. wan0",
         .required = true},
        {.name = "address",
         .help = "the gateway, an IPv4 address in the interface's "
                 "subnet",
         .required = true},
    };
    return c;
  }

  static auto MakeNoGateway() -> CommandSpec {
    CommandSpec c;
    c.path = "no gateway";
    c.wire_command = "iface_del_gateway";
    c.help = "Remove an interface's default gateway. The box then "
             "reaches only the networks its interfaces and `show "
             "routes` name.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {{.name = "interface",
               .help = "the interface whose gateway to remove",
               .required = true}};
    return c;
  }

  static auto MakeReload() -> CommandSpec {
    CommandSpec c;
    c.path = "reload firewall";
    c.wire_command = "reload_firewall";
    c.help = "Recompile the policy source and hot-swap it.\n\n"
             "`reload firewall confirmed <minutes>` arms a revert "
             "timer: the new policy goes live, and unless "
             "`confirm firewall` arrives inside the window the box "
             "puts the previous one back. Use it for any change you "
             "are making over the network — a policy that loads "
             "cleanly and drops your own traffic looks, from inside "
             "the box, exactly like one that worked.";
    c.role = RoleGate::OperatorOrAdmin;
    c.args = {
        {.name = "confirmed",
         .help = "the literal word `confirmed`",
         .required = false},
        {.name = "minutes",
         .help = "revert window, 1 to 1440",
         .required = false},
    };
    return c;
  }

  static auto MakeConfirmFirewall() -> CommandSpec {
    CommandSpec c;
    c.path = "confirm firewall";
    c.wire_command = "confirm_firewall";
    c.help = "Keep the policy from the last `reload firewall "
             "confirmed` and disarm its revert timer.";
    c.role = RoleGate::OperatorOrAdmin;
    return c;
  }

};

}  // namespace

auto NewFwAdapter()
    -> std::unique_ptr<cli::ProductAdapter> {
  return std::make_unique<FwAdapter>();
}

auto NewFwAdapter(const ::f::sysconfig::FeatureSet& features)
    -> std::unique_ptr<cli::ProductAdapter> {
  return std::make_unique<FwAdapter>(features);
}

auto HiddenCommandAnswer(const ::f::sysconfig::FeatureSet& features,
                         const std::vector<std::string>& tokens)
    -> std::optional<std::string> {
  std::optional<std::string> answer;
  std::size_t best = 0;
  for (const auto& spec : FwAdapter::AllCommands()) {
    const auto why = RefusalFor(spec.wire_command, features);
    if (!why) continue;
    std::vector<std::string> words;
    std::istringstream path(spec.path);
    for (std::string w; path >> w;) words.push_back(w);
    if (words.size() > tokens.size() || words.size() <= best) continue;
    if (!std::equal(words.begin(), words.end(), tokens.begin())) {
      continue;
    }
    // What follows the path has to be something the command would
    // have taken. `confirm sytem` is a typing mistake for a command
    // this box has, not the hidden `confirm` with an argument.
    const auto extra = tokens.size() - words.size();
    if (extra > spec.args.size() && !spec.variadic) continue;
    best = words.size();
    answer = *why;
  }
  return answer;
}

}  // namespace einheit::adapters::fw
