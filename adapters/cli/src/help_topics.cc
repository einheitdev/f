/// @file help_topics.cc
/// @brief The groups and the overview of `help`. See help_topics.h.

#include "adapters/fw/help_topics.h"

#include <map>
#include <string>
#include <utility>

#include "adapters/fw/reference.h"
#include "adapters/fw/verbs.h"

namespace einheit::adapters::fw {
namespace {

using einheit::cli::CommandSpec;

constexpr const char* kLook = "look";
constexpr const char* kPolicy = "policy";
constexpr const char* kSystem = "system";
constexpr const char* kApply = "apply";
constexpr const char* kNow = "now";

/// A command's place on the overview.
struct Topic {
  const char* group;
  /// Its position within the group, from 1.
  int rank;
  /// One line, short enough for the overview at 80 columns: 43
  /// characters, which a test holds it to.
  const char* brief;
  std::vector<std::string> examples;
};

/// The overview: at most eighteen commands, or it no longer fits on
/// one screen. The order within a group is the order a change goes
/// in.
auto Topics() -> const std::map<std::string, Topic>& {
  static const std::map<std::string, Topic> kTopics = {
      {"show status",
       {kLook, 1, "The daemons, what is attached, what waits",
        {"show status"}}},
      {"show policy",
       {kLook, 2, "The rules that are loaded, zone by zone",
        {"show policy", "show policy wan"}}},
      {"show drops",
       {kLook, 3, "Packets the policy dropped, and the rule",
        {"show drops", "show drops zone wan since 10m",
         "watch show drops"}}},
      {"show verdict",
       {kLook, 4, "What the policy does to one packet, and why",
        {"show verdict wan tcp from 203.0.113.7 to 10.0.0.1:22",
         "show verdict lan tcp from 10.9.0.20 to 203.0.113.9:443 sni "
         "www.tiktok.com",
         "show verdict lan udp from 10.9.0.20 to 203.0.113.9:443 sni "
         "www.tiktok.com"}}},

      {"configure",
       {kPolicy, 1, "Open a candidate: several edits, one commit",
        {"configure"}}},
      {"set rule",
       {kPolicy, 2, "Add a rule to a zone, or replace one",
        {"set rule lan allow tcp 9443",
         "set rule wan allow tcp 80 443 from 203.0.113.0/24",
         "set rule wan drop from table blocklist at 1",
         "set rule lan drop tls.sni ends_with .tiktok.com"}}},
      {"set forward",
       {kPolicy, 3, "Forward a port to a machine inside",
        {"set forward wan tcp 8443 10.9.0.2:443",
         "set forward wan tcp 2222 10.9.0.2:22 from 203.0.113.0/24"}}},
      {"edit",
       {kPolicy, 4, "The rules file in your editor", {"edit"}}},

      {"set address",
       {kSystem, 1, "An interface's address, or `dhcp`",
        {"set address lan0 10.9.0.1/24", "set address eth0 dhcp"}}},
      {"set zone",
       {kSystem, 2, "Declare a zone, or change one",
        {"set zone dmz", "set zone dmz interfaces eth2",
         "set zone wan drop-events on"}}},
      {"set dhcp",
       {kSystem, 3, "Serve DHCP on a zone",
        {"set dhcp lan 10.9.0.100-10.9.0.200 12h",
         "set dhcp lan 192.168.0.0/23",
         "set dhcp domain lan lab.example",
         "set dhcp option lan 66 10.9.0.5", "show dhcp"}}},

      {"show diff",
       {kApply, 1, "What the candidate changes", {"show diff"}}},
      {"check",
       {kApply, 2, "Compile the candidate, apply nothing", {"check"}}},
      {"test",
       {kApply, 3, "Run the policy's tests on the candidate", {"test"}}},
      {"commit confirmed",
       {kApply, 4, "Apply; reverts unless you `confirm`",
        {"commit confirmed", "commit confirmed 10"}}},
      {"confirm",
       {kApply, 5, "Keep the change that is waiting", {"confirm"}}},
      {"rollback now",
       {kApply, 6, "Put the previous configuration back now",
        {"rollback now"}}},
      {"extend",
       {kApply, 7, "Start the confirm window again",
        {"extend", "extend 10"}}},
  };
  return kTopics;
}

/// The group of a command that is not on the overview, from how it
/// relates to the pipeline.
auto GroupByPipeline(const CommandSpec& spec) -> std::string {
  // Writing the policy's files is changing the policy, whatever the
  // pipeline calls the step.
  static const std::map<std::string, const char*> kByPath = {
      {"configure force", kPolicy}, {"new file", kPolicy},
      {"rename file", kPolicy},     {"delete file", kPolicy},
      // The rules an apply is held to are read where applying is.
      {"show change-rules", kApply}, {"set change-rule", kApply},
  };
  if (const auto it = kByPath.find(spec.path); it != kByPath.end()) {
    return it->second;
  }
  const auto pipeline = PipelineOf(spec);
  if (pipeline.starts_with("reads")) return kLook;
  if (pipeline.starts_with("policy")) return kPolicy;
  if (pipeline.starts_with("system")) return kSystem;
  if (pipeline.starts_with("applies") || pipeline.starts_with("ends") ||
      pipeline.starts_with("works on the candidate")) {
    return kApply;
  }
  if (pipeline.starts_with("immediate")) return kNow;
  return {};
}

}  // namespace

auto FwHelpGroups() -> std::vector<einheit::cli::help::Group> {
  return {
      {kLook, "Look"},
      {kPolicy, "Change the policy"},
      {kSystem, "Change the system"},
      {kApply, "Apply and confirm"},
      {kNow, "At once, with no window"},
  };
}

auto AnnotateHelp(std::vector<CommandSpec> specs)
    -> std::vector<CommandSpec> {
  const auto& topics = Topics();
  for (auto& spec : specs) {
    const auto it = topics.find(spec.path);
    if (it == topics.end()) {
      if (spec.group.empty()) spec.group = GroupByPipeline(spec);
      continue;
    }
    spec.group = it->second.group;
    spec.overview = it->second.rank;
    spec.brief = it->second.brief;
    spec.examples = it->second.examples;
    // The arguments of `set rule` are a grammar, and `<action>
    // [match]...` does not say it.
    if (spec.path == "set rule") spec.usage = RuleUsage();
  }
  return specs;
}

}  // namespace einheit::adapters::fw
