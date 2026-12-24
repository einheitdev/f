/// @file recompile.cc
/// @brief The policy compiled again by the installed fwl (f/recompile.h).

#include "f/recompile.h"

#include <format>
#include <utility>

#include <spdlog/spdlog.h>

namespace f {

using json = nlohmann::json;

auto UpdateHoldFrom(std::string_view state_json) -> UpdateHold {
  const auto doc = json::parse(state_json, nullptr, false);
  if (!doc.is_object() || !doc.contains("pending")) return UpdateHold::kNone;
  const auto& pending = doc["pending"];
  if (pending.is_null() || (pending.is_object() && pending.empty()) ||
      (pending.is_boolean() && !pending.get<bool>())) {
    return UpdateHold::kNone;
  }
  if (pending.is_object() && pending.contains("recompile") &&
      pending["recompile"].is_boolean() &&
      pending["recompile"].get<bool>()) {
    return UpdateHold::kAccepts;
  }
  return UpdateHold::kHolds;
}

auto DecideRecompile(const RecompileFacts& facts) -> RecompileDecision {
  if (!facts.source_configured) {
    return {RecompileAction::kNone, "not_applicable",
            "no policy source is configured (fd.yaml watch.source): "
            "this fwd loads bundles compiled elsewhere"};
  }
  if (!facts.bundle_from_source) {
    return {RecompileAction::kNone, "not_applicable",
            "the running bundle was not compiled from this box's policy "
            "source (a Kubernetes node's are the agent's): it is left as "
            "it is"};
  }
  if (facts.degraded) {
    return {RecompileAction::kNone, "skipped",
            "fd fell back to its last-known-good bundle at this start: "
            "it is not compiled again until a reload"};
  }
  if (!facts.installed) {
    return {RecompileAction::kNone, "failed",
            std::format("cannot ask the installed fwl its version ({}); "
                        "the running bundle stays",
                        facts.installed.error())};
  }
  const std::string& installed = *facts.installed;
  if (facts.bundle_compiler == installed) {
    return {RecompileAction::kNone, "current",
            std::format("the running bundle was compiled by fwl {}, the "
                        "one installed", installed)};
  }
  const std::string by = facts.bundle_compiler.empty()
                             ? std::string("an fwl before 0.18.2")
                             : "fwl " + facts.bundle_compiler;
  if (facts.confirm_armed) {
    return {RecompileAction::kDefer, "deferred",
            std::format("the running bundle was compiled by {} and fwl {} "
                        "is installed; it is compiled again once the "
                        "policy change waiting to be confirmed is "
                        "confirmed or reverted", by, installed)};
  }
  if (facts.update == UpdateHold::kHolds) {
    return {RecompileAction::kDefer, "deferred",
            std::format("the running bundle was compiled by {} and fwl {} "
                        "is installed; it is compiled again once the "
                        "update is confirmed (the updater that installed "
                        "it checks that the bundle is the one it was)",
                        by, installed)};
  }
  return {RecompileAction::kRecompile, "",
          std::format("the running bundle was compiled by {} and fwl {} "
                      "is installed", by, installed)};
}

auto RecompileNeedsAttention(std::string_view state) -> bool {
  return state == "failed" || state == "source_changed" ||
         state == "deferred";
}

auto RecompileStatusJson(const RecompileStatus& status) -> json {
  return json{
      {"state", status.state},
      {"from", status.from},
      {"to", status.to},
      {"compiled_by", status.compiled_by},
      {"installed", status.installed},
      {"message", status.message},
      {"at_s", status.at_s},
      {"attention", RecompileNeedsAttention(status.state)},
  };
}

auto RecompileTick(RecompileStatus* status, const RecompileDeps& deps)
    -> bool {
  const std::int64_t now = deps.now_s();
  if (status->due_s < 0 || now < status->due_s) return false;
  const RecompileFacts facts = deps.facts();
  const RecompileDecision d = DecideRecompile(facts);
  status->compiled_by = facts.bundle_compiler;
  status->installed = facts.installed ? *facts.installed : std::string();
  status->at_s = now;

  if (d.action == RecompileAction::kDefer) {
    // Said once, when it starts to wait, not at every look.
    if (status->state != "deferred" || status->message != d.message) {
      spdlog::warn("recompile: {}", d.message);
    }
    status->state = d.state;
    status->message = d.message;
    status->due_s = now + kRecompileRecheckS;
    return true;
  }
  status->due_s = -1;
  if (d.action == RecompileAction::kNone) {
    status->state = d.state;
    status->message = d.message;
    if (d.state == "failed") {
      spdlog::error("recompile: {}", d.message);
    } else if (d.state == "skipped") {
      spdlog::warn("recompile: {}", d.message);
    } else {
      spdlog::info("recompile: {}", d.message);
    }
    return true;
  }

  status->from = deps.running();
  spdlog::warn("recompile: {}: compiling the policy again and loading it "
               "in place of {}", d.message, status->from);
  auto r = deps.recompile();
  status->at_s = deps.now_s();
  if (r) {
    status->state = "recompiled";
    status->to = r->version;
    status->message = std::format(
        "{} (compiled by {}) was compiled again by fwl {} as {}, from the "
        "same policy text, and is live",
        status->from,
        facts.bundle_compiler.empty() ? std::string("an fwl before 0.18.2")
                                      : "fwl " + facts.bundle_compiler,
        status->installed, r->version);
    spdlog::warn("recompile: {}", status->message);
    return true;
  }
  status->state = r.error().source_changed ? "source_changed" : "failed";
  status->message = std::format(
      "{} still runs, compiled by {}: {}", status->from,
      facts.bundle_compiler.empty() ? std::string("an fwl before 0.18.2")
                                    : "fwl " + facts.bundle_compiler,
      r.error().message);
  if (r.error().source_changed) {
    spdlog::warn("recompile: {}", status->message);
  } else {
    spdlog::critical("recompile: FAILED, {}", status->message);
  }
  return true;
}

}  // namespace f
