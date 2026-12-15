/// @file l7_companion.cc
/// @brief The Layer 7 park's tc ingress companion: load and lifecycle.

#include "f/l7_companion.h"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <format>
#include <string>
#include <utility>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "f/l7_abi.h"

namespace f {

namespace {

// The companion's slot on clsact ingress: one fixed handle and
// priority, so that a reload replaces the filter instead of stacking a
// second one behind it (the egress tracker's rule, src/tc_egress.cc).
constexpr uint32_t kCompanionHandle = 0xF17;
constexpr uint32_t kCompanionPriority = 1;

auto MakeHook(int ifindex) -> struct bpf_tc_hook {
  struct bpf_tc_hook hook = {};
  hook.sz = sizeof(hook);
  hook.ifindex = ifindex;
  hook.attach_point = BPF_TC_INGRESS;
  return hook;
}

auto MakeOpts() -> struct bpf_tc_opts {
  struct bpf_tc_opts opts = {};
  opts.sz = sizeof(opts);
  opts.handle = kCompanionHandle;
  opts.priority = kCompanionPriority;
  return opts;
}

class Kernel final : public TcIngress {
 public:
  auto EnsureQdisc(int ifindex) -> int override {
    auto hook = MakeHook(ifindex);
    int err = bpf_tc_hook_create(&hook);
    if (err == 0) {
      return 1;
    }
    return err == -EEXIST ? 0 : err;
  }

  auto Attach(const TcSlot& slot) -> int override {
    auto hook = MakeHook(slot.ifindex);
    auto opts = MakeOpts();
    opts.prog_fd = slot.prog_fd;
    opts.flags = BPF_TC_F_REPLACE;
    return bpf_tc_attach(&hook, &opts);
  }

  auto Detach(int ifindex) -> void override {
    auto hook = MakeHook(ifindex);
    auto opts = MakeOpts();
    bpf_tc_detach(&hook, &opts);
  }

  auto DestroyQdisc(int ifindex) -> void override {
    auto hook = MakeHook(ifindex);
    // Both points: what libbpf's bpf_tc_hook_destroy takes for the
    // whole clsact qdisc, which its enum has no name for.
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    hook.attach_point = static_cast<enum bpf_tc_attach_point>(
        BPF_TC_INGRESS | BPF_TC_EGRESS);
    bpf_tc_hook_destroy(&hook);
  }
};

}  // namespace

auto ParseL7Companions(const nlohmann::json& manifest)
    -> std::expected<std::map<std::string, L7CompanionSpec>, std::string> {
  std::map<std::string, L7CompanionSpec> out;
  if (!manifest.contains("l7") || !manifest["l7"].is_object()) {
    return out;
  }
  const auto& l7 = manifest["l7"];
  if (!l7.contains("companions")) {
    return out;
  }
  const auto& comps = l7["companions"];
  if (!comps.is_object()) {
    return std::unexpected(
        "the manifest's l7.companions is not an object: a bundle this "
        "fwd cannot read; recompile the policy with this release's fwl");
  }
  for (const auto& [zone, held] :
       l7.value("zones", nlohmann::json::object()).items()) {
    // A park at an endpoints zone's @tc_ingress or @tc_egress strips
    // and resets itself: no companion goes beside it.
    if (held.is_object() &&
        (held.value("hook", std::string{}) == kParkAtTcIngress ||
         held.value("hook", std::string{}) == kParkAtTcEgress)) {
      continue;
    }
    if (!comps.contains(zone) || !comps[zone].is_object()) {
      return std::unexpected(std::format(
          "zone '{}' holds flows for f-l7 and the bundle names no tc "
          "companion for it",
          zone));
    }
    const auto& c = comps[zone];
    auto object = c.value("object", nlohmann::json());
    if (!object.is_string() || object.get<std::string>().empty()) {
      return std::unexpected(std::format(
          "zone '{}' holds flows for f-l7 and its tc companion did not "
          "compile (`\"object\": null`): its Fast Open SYNs and the "
          "resets while f-l7 is gone would have nothing to answer them. "
          "Recompile the bundle on a host with clang",
          zone));
    }
    out[zone] = L7CompanionSpec{
        .object = object.get<std::string>(),
        .program = c.value("program", std::string{l7::kCompanionProgram})};
  }
  // `proxy to`: a bundle that terminates flows gives every @xdp zone a
  // companion, held or not: the far side of a terminated flow arrives
  // on whichever port faces the server. One that did not compile is
  // refused as a held zone's is.
  if (!l7.contains("terminate")) {
    return out;
  }
  for (const auto& [zone, c] : comps.items()) {
    if (out.contains(zone)) {
      continue;
    }
    auto object = c.is_object() ? c.value("object", nlohmann::json())
                                : nlohmann::json();
    if (!object.is_string() || object.get<std::string>().empty()) {
      return std::unexpected(std::format(
          "zone '{}' needs a tc companion for the connections the bundle "
          "terminates, and it did not compile (`\"object\": null`). "
          "Recompile the bundle on a host with clang",
          zone));
    }
    out[zone] = L7CompanionSpec{
        .object = object.get<std::string>(),
        .program = c.value("program", std::string{l7::kCompanionProgram})};
  }
  return out;
}

auto KernelTcIngress() -> TcIngress& {
  static Kernel kernel;
  return kernel;
}

auto AttachL7Companion(TcIngress& tc, const std::vector<int>& ifindexes,
                       int prog_fd, const L7Companions* previous,
                       L7Companions& now) -> std::optional<std::string> {
  for (int ifindex : ifindexes) {
    int made = tc.EnsureQdisc(ifindex);
    if (made < 0) {
      return std::format("clsact qdisc on ifindex {}: {}", ifindex,
                         std::strerror(-made));
    }
    // Made here, or made by the companion being replaced: either way
    // this daemon's to remove.
    if (made == 1 ||
        (previous != nullptr && previous->created_qdisc.contains(ifindex))) {
      now.created_qdisc.insert(ifindex);
    }
    if (int err = tc.Attach({.ifindex = ifindex, .prog_fd = prog_fd});
        err != 0) {
      return std::format("attach the tc companion to ifindex {}: {}",
                         ifindex, std::strerror(-err));
    }
    now.attached[ifindex] = prog_fd;
  }
  return std::nullopt;
}

auto RollbackL7Companions(TcIngress& tc, const L7Companions& now,
                          const L7Companions* previous) -> void {
  for (const auto& [ifindex, _] : now.attached) {
    if (previous != nullptr) {
      auto it = previous->attached.find(ifindex);
      if (it != previous->attached.end() &&
          tc.Attach({.ifindex = ifindex, .prog_fd = it->second}) == 0) {
        continue;
      }
    }
    tc.Detach(ifindex);
  }
  for (int ifindex : now.created_qdisc) {
    if (previous == nullptr || !previous->created_qdisc.contains(ifindex)) {
      tc.DestroyQdisc(ifindex);
    }
  }
}

auto RetireL7Companions(TcIngress& tc, const L7Companions& previous,
                        const std::set<int>& covered, L7Companions& now)
    -> void {
  for (const auto& [ifindex, _] : previous.attached) {
    if (!now.attached.contains(ifindex)) {
      tc.Detach(ifindex);
    }
  }
  for (int ifindex : previous.created_qdisc) {
    if (now.attached.contains(ifindex) || covered.contains(ifindex)) {
      // Still this daemon's: a companion is on it, or the port carries
      // another of its programs, and perhaps the egress tracker's filter
      // on the same qdisc.
      now.created_qdisc.insert(ifindex);
    } else {
      tc.DestroyQdisc(ifindex);
    }
  }
}

auto DetachL7Companions(TcIngress& tc, const L7Companions& companions)
    -> void {
  for (const auto& [ifindex, _] : companions.attached) {
    tc.Detach(ifindex);
  }
  for (int ifindex : companions.created_qdisc) {
    tc.DestroyQdisc(ifindex);
  }
}

auto LoadL7Companion(const std::string& path, const std::string& pin_root,
                     const std::string& program)
    -> std::expected<LoadedL7Companion, std::string> {
  LIBBPF_OPTS(bpf_object_open_opts, open_opts);
  open_opts.pin_root_path = pin_root.c_str();
  struct bpf_object* obj = bpf_object__open_file(path.c_str(), &open_opts);
  if (obj == nullptr) {
    return std::unexpected(std::format("open {} failed", path));
  }
  if (int err = bpf_object__load(obj); err != 0) {
    bpf_object__close(obj);
    return std::unexpected(std::format(
        "load {} failed: {}. It shares the park's pinned tally and "
        "heartbeat map, so a definition mismatch here means it was "
        "built by another compiler than the zone objects",
        path, std::strerror(-err)));
  }
  struct bpf_program* prog =
      bpf_object__find_program_by_name(obj, program.c_str());
  if (prog == nullptr) {
    bpf_object__close(obj);
    return std::unexpected(
        std::format("{} has no program '{}'", path, program));
  }
  return LoadedL7Companion{.obj = obj, .prog_fd = bpf_program__fd(prog)};
}

auto CloseL7Companions(L7Companions& companions) -> void {
  for (auto* obj : companions.objs) {
    if (obj != nullptr) {
      bpf_object__close(obj);
    }
  }
  companions.objs.clear();
}

}  // namespace f
