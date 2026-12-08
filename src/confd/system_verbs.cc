/// @file system_verbs.cc
/// @brief `stage_system` and the change rules in f-confd. See
/// system_verbs.h.

#include "f/confd/system_verbs.h"

#include <cmath>
#include <cstdlib>
#include <format>
#include <optional>
#include <string>
#include <utility>

#include <nlohmann/json.hpp>

#include "f/sysconfig/model.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"

namespace f::confd {
namespace {

namespace proto = einheit::cli::protocol;
namespace sc = f::sysconfig;

auto Refusal(std::string code, std::string message, std::string hint = "")
    -> proto::Response {
  proto::Response r;
  r.status = proto::ResponseStatus::Error;
  r.error = proto::ResponseError{std::move(code), std::move(message),
                                 std::move(hint)};
  return r;
}

// The first error of a list of diagnostics, and how many there are.
auto FirstError(const std::vector<sc::Diagnostic>& diagnostics)
    -> std::pair<std::string, int> {
  std::string first;
  int n = 0;
  for (const auto& d : diagnostics) {
    if (d.severity != sc::Severity::kError) continue;
    if (n++ == 0) first = d.Format();
  }
  return {first, n};
}

}  // namespace

auto StageSystemVerb(SystemBackend* backend,
                     std::function<sc::FeatureSet()> features)
    -> einheit::cli::confd::ProductVerb {
  return [backend, features = std::move(features)](
             const proto::Request& req) -> proto::Response {
    if (req.args.size() != 1) {
      return Refusal("bad_args",
                     "stage_system takes one argument, the system "
                     "configuration as text");
    }
    const auto& text = req.args[0];
    if (text.empty()) {
      return Refusal("bad_args", "an empty system configuration is not "
                                 "one; nothing was kept");
    }
    if (text.size() > kMaxSystemBytes) {
      return Refusal(
          "too_large",
          std::format("a system configuration of {} bytes is more than "
                      "the {} this daemon takes; nothing was kept",
                      text.size(), kMaxSystemBytes));
    }
    // Checked before it is kept, with the judgement the apply makes:
    // what is in the snapshot store was at least a configuration of
    // this box when it was put there.
    const auto parsed = sc::ParseSystemConfigString(text);
    if (!parsed) {
      const auto [first, n] = FirstError(parsed.error().diagnostics);
      return Refusal("invalid",
                     first.empty()
                         ? std::string("the configuration does not parse")
                         : first,
                     "nothing was kept");
    }
    const auto verdict = features ? sc::ValidateOnBox(*parsed, features())
                                  : sc::Validate(*parsed);
    if (verdict.HasErrors()) {
      const auto [first, n] = FirstError(verdict.diagnostics);
      return Refusal("invalid",
                     n > 1 ? std::format("{} (and {} more)", first, n - 1)
                           : first,
                     "nothing was kept");
    }
    const auto digest = backend->Snapshot(text);
    if (!digest) {
      return Refusal("store_failed",
                     std::format("the configuration could not be kept: {}",
                                 digest.error()));
    }
    proto::Response r;
    const std::string body = "digest=" + *digest;
    r.data.assign(body.begin(), body.end());
    return r;
  };
}

auto SystemCommitGuard(std::function<sc::ChangeRulesDoc()> rules,
                       std::function<std::string()> running_digest)
    -> einheit::cli::confd::CommitGuard {
  return [rules = std::move(rules),
          running_digest = std::move(running_digest)](
             const proto::Request& req,
             const einheit::cli::confd::CommitAsk& ask)
             -> std::optional<proto::ResponseError> {
    auto flag = [&req](const char* name) -> std::string {
      const auto it = req.flags.find(name);
      return it == req.flags.end() ? std::string() : it->second;
    };
    if (const auto base = flag(kBaseFlag);
        !base.empty() && running_digest) {
      const auto now = running_digest();
      if (!now.empty() && now != base) {
        return proto::ResponseError{
            "stale",
            "the configuration on the box changed after this candidate "
            "was started, so applying it would undo that change unseen; "
            "nothing was applied",
            "start again from the configuration as it runs now"};
      }
    }
    if (!rules) return std::nullopt;
    sc::ChangeFacts facts;
    const auto said =
        nlohmann::json::parse(flag(kEvidenceFlag), nullptr, false);
    if (said.is_object()) facts = sc::FactsFromJson(said, facts);
    // What this daemon knows itself is not the client's to say.
    facts.document = "system";
    facts.confirmed = ask.confirmed;
    // A window given as a fraction of a minute counts as the minute
    // it is part of.
    facts.minutes = ask.confirmed
                        ? static_cast<int>(
                              std::ceil(std::atof(ask.window.c_str())))
                        : 0;
    if (const auto comment = flag(kCommentFlag); !comment.empty()) {
      facts.comment = comment;
    }
    const auto no = sc::JudgeChange(rules(), facts);
    if (!no) return std::nullopt;
    return proto::ResponseError{"change_rule", no->message, no->hint};
  };
}

}  // namespace f::confd
