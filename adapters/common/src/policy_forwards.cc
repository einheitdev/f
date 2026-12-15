/// @file policy_forwards.cc
/// @brief Port forwards read out of a policy, and their edits.

#include "adapters/fw/policy_forwards.h"

#include <arpa/inet.h>

#include <format>
#include <map>
#include <regex>
#include <set>
#include <utility>


namespace einheit::adapters::fw {
namespace {

using nlohmann::json;
namespace policy = ::f::policy;

auto Field(const json& j, const char* key) -> std::string {
  const auto it = j.find(key);
  if (it == j.end()) return {};
  if (it->is_string()) {
    auto s = it->get<std::string>();
    const auto a = s.find_first_not_of(" \t");
    if (a == std::string::npos) return {};
    return s.substr(a, s.find_last_not_of(" \t") - a + 1);
  }
  if (it->is_number_integer()) return std::to_string(it->get<long long>());
  return {};
}

auto IsIpv4(const std::string& s) -> bool {
  in_addr a{};
  return inet_pton(AF_INET, s.c_str(), &a) == 1;
}

// An IPv4 address, or a prefix with its length.
auto IsIpv4OrPrefix(const std::string& s) -> bool {
  const auto slash = s.find('/');
  if (slash == std::string::npos) return IsIpv4(s);
  const auto len = s.substr(slash + 1);
  if (len.empty() || len.size() > 2 ||
      len.find_first_not_of("0123456789") != std::string::npos ||
      std::stoi(len) > 32) {
    return false;
  }
  return IsIpv4(s.substr(0, slash));
}

// One port, 1 to 65535, or why not. A range has an answer of its own.
auto PortOf(const std::string& text, const char* what)
    -> std::expected<int, std::string> {
  if (text.empty()) {
    return std::unexpected(std::format("{}: which port?", what));
  }
  const auto sep = text.find_first_of("-:,");
  if (sep != std::string::npos || text.find("..") != std::string::npos) {
    return std::unexpected(std::format(
        "{}: '{}' is not one port. A forward is one port to one port: "
        "FWL's `dnat to <address>:<port>` names a single target port, "
        "so a range would land every port of it on that one. Add a "
        "forward for each port",
        what, text));
  }
  if (text.size() > 5 ||
      text.find_first_not_of("0123456789") != std::string::npos) {
    return std::unexpected(
        std::format("{}: '{}' is not a port number", what, text));
  }
  const int port = std::stoi(text);
  if (port < 1 || port > 65535) {
    return std::unexpected(
        std::format("{}: {} is outside 1-65535", what, port));
  }
  return port;
}

auto Label(const Forward& f) -> std::string {
  return std::format("{}/{}", f.proto, f.port);
}

auto Describe(const policy::ForwardSpec& s) -> std::string {
  return std::format("{}/{} -> {}:{} in {}{}", s.proto, s.port,
                     s.target_ip, s.target_port, s.inside_zone,
                     s.from.empty() ? std::string()
                                    : " from " + s.from);
}

}  // namespace

auto ReadForwards(std::string_view document) -> std::vector<Forward> {
  static const std::regex kDnat(
      R"(^dnat to (\d+\.\d+\.\d+\.\d+):(\d+)(?: if (.*))?$)");
  static const std::regex kGuard(
      R"(^pkt\.proto == (tcp|udp) and pkt\.dst_port == (\d+))"
      R"((?: and pkt\.src_ip (?:==|in) (\S+))?$)");
  static const std::regex kRedirect(
      R"(^redirect to ([A-Za-z_][A-Za-z0-9_]*)(?: if (.*))?$)");
  std::vector<Forward> out;
  const auto view = policy::ReadPolicy(document);
  for (const auto& zone : view.zones) {
    const auto stmts = view.InZone(zone);
    for (std::size_t i = 0; i < stmts.size(); ++i) {
      const auto* s = stmts[i];
      std::smatch m;
      if (s->verb != policy::Verb::kTranslate ||
          !std::regex_match(s->text, m, kDnat)) {
        continue;
      }
      Forward f;
      f.zone = zone;
      f.line = s->line;
      f.text = s->text;
      f.target_ip = m[1];
      f.target_port = m[2].length() <= 5 ? std::stoi(m[2]) : 0;
      const std::string guard = m[3];
      // The redirect that emits what this dnat rewrote: the next
      // statement of the block that is one.
      const policy::Statement* redirect = nullptr;
      std::string redirect_guard;
      for (std::size_t k = i + 1; k < stmts.size(); ++k) {
        if (stmts[k]->verb == policy::Verb::kTranslate) break;
        std::smatch r;
        if (stmts[k]->verb == policy::Verb::kRedirect &&
            std::regex_match(stmts[k]->text, r, kRedirect)) {
          redirect = stmts[k];
          f.inside_zone = r[1];
          redirect_guard = r[2];
          break;
        }
      }
      std::smatch g;
      const bool held = std::regex_match(guard, g, kGuard);
      if (held) {
        f.proto = g[1];
        f.port = g[2].length() <= 5 ? std::stoi(g[2]) : 0;
        f.from = g[3];
      }
      if (!held) {
        f.problem = guard.empty()
                        ? "it has no guard: every packet of the zone is "
                          "rewritten"
                        : "its guard is more than a protocol, a port and "
                          "a source";
      } else if (redirect == nullptr) {
        f.problem = "no redirect follows it: the rewrite happens and "
                    "nothing emits the frame into the inside zone";
      } else if (redirect_guard != guard) {
        f.problem = "its redirect has another guard: frames can reach "
                    "the inside zone untranslated";
      } else {
        f.whole = true;
      }
      out.push_back(std::move(f));
    }
  }
  // A hairpin (`AddForward`'s) is part of the forward it reaches, not
  // a forward of its own: its dnat, in the inside zone, carries the
  // forward's protocol, port and target with the public address.
  static const std::regex kHairpin(
      R"(^pkt\.proto == (tcp|udp) and pkt\.dst_ip == (\d+\.\d+\.\d+\.\d+))"
      R"( and pkt\.dst_port == (\d+)$)");
  static const std::regex kSnat(R"(^snat to (\S+) if (.*)$)");
  std::set<std::size_t> folded;
  for (auto& f : out) {
    if (!f.whole) continue;
    for (std::size_t k = 0; k < out.size(); ++k) {
      auto& h = out[k];
      if (h.whole || h.zone != f.inside_zone ||
          h.target_ip != f.target_ip || h.target_port != f.target_port) {
        continue;
      }
      const auto at = h.text.find(" if ");
      std::smatch m;
      const auto guard =
          at == std::string::npos ? std::string() : h.text.substr(at + 4);
      if (!std::regex_match(guard, m, kHairpin) || m[1] != f.proto ||
          m[3] != std::to_string(f.port)) {
        continue;
      }
      f.hairpin = m[2];
      const auto read = policy::ReadPolicy(document);
      for (const auto* s : read.InZone(h.zone)) {
        std::smatch sn;
        if (std::regex_match(s->text, sn, kSnat) && sn[2] == guard) {
          f.hairpin_source = sn[1];
        }
      }
      folded.insert(k);
    }
  }
  std::vector<Forward> kept;
  for (std::size_t k = 0; k < out.size(); ++k) {
    if (!folded.contains(k)) kept.push_back(std::move(out[k]));
  }
  return kept;
}

auto ForwardFromForm(const json& form)
    -> std::expected<ForwardAsk, std::string> {
  ForwardAsk ask;
  ask.zone = Field(form, "zone");
  if (ask.zone.empty()) {
    return std::unexpected(
        std::string("which zone does the traffic arrive on?"));
  }
  ask.spec.proto = Field(form, "proto");
  if (ask.spec.proto != "tcp" && ask.spec.proto != "udp") {
    return std::unexpected(std::format(
        "'{}' cannot be forwarded: a port forward is tcp or udp",
        ask.spec.proto));
  }
  const auto port = PortOf(Field(form, "port"), "port");
  if (!port) return std::unexpected(port.error());
  ask.spec.port = *port;
  // `10.10.0.20:8080` in one field is what the CLI takes; the form
  // has a field for each and takes either.
  auto target = Field(form, "target");
  auto target_port = Field(form, "target_port");
  if (const auto colon = target.rfind(':');
      colon != std::string::npos && target_port.empty()) {
    target_port = target.substr(colon + 1);
    target = target.substr(0, colon);
  }
  if (!IsIpv4(target)) {
    return std::unexpected(std::format(
        "'{}' is not an IPv4 address: a forward's target is one "
        "machine inside, by its address",
        target));
  }
  ask.spec.target_ip = target;
  // An empty target port is the port it arrived on.
  if (target_port.empty()) {
    ask.spec.target_port = ask.spec.port;
  } else {
    const auto tp = PortOf(target_port, "target port");
    if (!tp) return std::unexpected(tp.error());
    ask.spec.target_port = *tp;
  }
  ask.spec.from = Field(form, "from");
  if (!ask.spec.from.empty() && !IsIpv4OrPrefix(ask.spec.from)) {
    return std::unexpected(std::format(
        "'{}' is not an IPv4 address or prefix (203.0.113.0/24)",
        ask.spec.from));
  }
  const auto hairpin = form.find("hairpin");
  ask.hairpin = hairpin != form.end() &&
                ((hairpin->is_boolean() && hairpin->get<bool>()) ||
                 (hairpin->is_string() &&
                  (hairpin->get<std::string>() == "on" ||
                   hairpin->get<std::string>() == "true")));
  ask.hairpin_public = Field(form, "hairpin_public");
  if (!ask.hairpin_public.empty() && !IsIpv4(ask.hairpin_public)) {
    return std::unexpected(std::format(
        "'{}' is not an IPv4 address: the forward is reached from inside "
        "by its public IPv4 address",
        ask.hairpin_public));
  }
  ask.was_proto = Field(form, "was_proto");
  const auto was_port = Field(form, "was_port");
  if (!ask.was_proto.empty() || !was_port.empty()) {
    if (ask.was_proto != "tcp" && ask.was_proto != "udp") {
      return std::unexpected(
          std::string("which forward is being changed?"));
    }
    const auto wp = PortOf(was_port, "the forward being changed");
    if (!wp) return std::unexpected(wp.error());
    ask.was_port = *wp;
  }
  return ask;
}

auto DropForward(std::string_view document, const std::string& zone,
                 const std::string& proto, int port)
    -> std::expected<BuilderEdit, std::string> {
  auto edited = policy::RemoveForward(document, zone, proto, port);
  if (!edited) return std::unexpected(edited.error());
  return BuilderEdit{
      std::move(edited->document),
      std::format("remove forward from {}: {}/{}", zone, proto, port)};
}

auto SetForward(std::string_view document, const ForwardAsk& ask)
    -> std::expected<BuilderEdit, std::string> {
  if (const auto why = ask.spec.Refusal(); !why.empty()) {
    return std::unexpected(why);
  }
  std::string text(document);
  const bool change = !ask.was_proto.empty();
  if (change) {
    // Nothing differs: said, not staged as an edit that edits nothing.
    for (const auto& f : ReadForwards(document)) {
      if (f.zone == ask.zone && f.whole && f.proto == ask.was_proto &&
          f.port == ask.was_port && f.proto == ask.spec.proto &&
          f.port == ask.spec.port && f.target_ip == ask.spec.target_ip &&
          f.target_port == ask.spec.target_port &&
          f.inside_zone == ask.spec.inside_zone &&
          f.from == ask.spec.from &&
          f.hairpin == ask.spec.hairpin_public) {
        return std::unexpected(std::format(
            "nothing to change: {} already forwards {}", ask.zone,
            Describe(ask.spec)));
      }
    }
    auto dropped =
        DropForward(document, ask.zone, ask.was_proto, ask.was_port);
    if (!dropped) return std::unexpected(dropped.error());
    text = std::move(dropped->document);
  }
  auto added = policy::AddForward(text, ask.zone, ask.spec);
  if (!added) return std::unexpected(added.error());
  return BuilderEdit{
      std::move(added->document),
      change ? std::format("change forward in {}: {}/{} is now {}",
                           ask.zone, ask.was_proto, ask.was_port,
                           Describe(ask.spec))
             : std::format("add forward in {}: {}", ask.zone,
                           Describe(ask.spec))};
}

auto ForwardsView(std::string_view candidate, std::string_view loaded)
    -> json {
  const auto now = ReadForwards(candidate);
  const auto was = ReadForwards(loaded);
  // A forward is the same one while its zone, protocol and port are;
  // one the form does not hold is itself only as its own text.
  const auto key = [](const Forward& f) {
    return f.proto.empty() ? f.zone + " " + f.text
                           : std::format("{} {}/{}", f.zone, f.proto,
                                         f.port);
  };
  std::map<std::string, const Forward*> before;
  for (const auto& f : was) before[key(f)] = &f;
  std::map<std::string, json> by_zone;
  std::set<std::string> kept;
  std::size_t count = 0;
  for (const auto& f : now) {
    const auto id = key(f);
    kept.insert(id);
    const auto old = before.find(id);
    std::string state;
    if (old == before.end()) {
      state = "new";
    } else if (old->second->text != f.text ||
               old->second->inside_zone != f.inside_zone ||
               old->second->whole != f.whole ||
               old->second->hairpin != f.hairpin) {
      state = "changed";
    }
    const json form = {{"zone", f.zone},
                       {"proto", f.proto},
                       {"port", f.port},
                       {"target", f.target_ip},
                       {"target_port", f.target_port},
                       {"from", f.from},
                       {"was_proto", f.proto},
                       {"was_port", f.port},
                       {"hairpin", !f.hairpin.empty()},
                       {"hairpin_public", f.hairpin}};
    by_zone[f.zone].push_back(
        {{"proto", f.proto},
         {"port", f.port},
         {"what", f.proto.empty() ? std::string() : Label(f)},
         {"target", std::format("{}:{}", f.target_ip, f.target_port)},
         {"inside", f.inside_zone},
         {"from", f.from},
         {"from_text", f.from.empty() ? std::string("anyone") : f.from},
         {"whole", f.whole},
         {"problem", f.problem},
         {"hairpin", f.hairpin},
         {"hairpin_text",
          f.hairpin.empty()
              ? std::string()
              : std::format("{} reaches it by {} too (the server sees {})",
                            f.inside_zone, f.hairpin,
                            f.hairpin_source.empty() ? std::string("?")
                            : f.hairpin_source == f.hairpin
                                ? std::string("that address")
                                : f.hairpin_source)},
         {"state", state},
         {"line", f.line},
         {"text", f.text},
         {"form", form.dump()}});
    ++count;
  }
  json zones = json::array();
  for (const auto& zone : policy::ReadPolicy(candidate).zones) {
    const auto it = by_zone.find(zone);
    json rows = it != by_zone.end() ? it->second : json::array();
    zones.push_back({{"zone", zone},
                     {"count", rows.size()},
                     {"forwards", std::move(rows)}});
  }
  json removed = json::array();
  for (const auto& f : was) {
    if (kept.contains(key(f))) continue;
    removed.push_back(
        {{"zone", f.zone},
         {"what", f.proto.empty() ? f.text : Label(f)}});
  }
  return {{"zones", std::move(zones)},
          {"count", count},
          {"removed", std::move(removed)}};
}

}  // namespace einheit::adapters::fw
