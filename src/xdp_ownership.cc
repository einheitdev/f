/// @file xdp_ownership.cc
/// @brief Which XDP program on a port is fd's own (f/xdp_ownership.h).

#include "f/xdp_ownership.h"

#include <unistd.h>

#include <algorithm>
#include <bit>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "f/bpf_loader.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <net/if.h>

namespace f {

namespace {

class LibbpfXdpPorts : public XdpPortKernel {
 public:
  auto Slots(int ifindex) -> XdpPortSlots override {
    XdpPortSlots s;
    LIBBPF_OPTS(bpf_xdp_query_opts, opts);
    if (bpf_xdp_query(ifindex, 0, &opts) != 0) return s;
    s.drv_id = opts.drv_prog_id;
    s.skb_id = opts.skb_prog_id;
    s.hw_id = opts.hw_prog_id;
    return s;
  }

  auto Detach(int ifindex, uint32_t mode, int expected_fd) -> int override {
    LIBBPF_OPTS(bpf_xdp_attach_opts, opts);
    uint32_t flags = mode;
    if (expected_fd >= 0) {
      opts.old_prog_fd = expected_fd;
      flags |= XDP_FLAGS_REPLACE;
    }
    return bpf_xdp_detach(ifindex, flags, &opts);
  }
};

auto ModeName(uint32_t mode) -> std::string_view {
  switch (mode) {
    case XDP_FLAGS_SKB_MODE:
      return "generic";
    case XDP_FLAGS_DRV_MODE:
      return "native";
    case XDP_FLAGS_HW_MODE:
      return "offloaded";
    default:
      return "unknown";
  }
}

// The slot of `slots` that runs `id`, as an XDP_FLAGS_*_MODE flag; 0
// when none does.
auto SlotOf(const XdpPortSlots& slots, uint32_t id) -> uint32_t {
  if (id == 0) return 0;
  if (slots.skb_id == id) return XDP_FLAGS_SKB_MODE;
  if (slots.drv_id == id) return XDP_FLAGS_DRV_MODE;
  if (slots.hw_id == id) return XDP_FLAGS_HW_MODE;
  return 0;
}

// The first program in use on `slots` and its slot's flag.
auto FirstInUse(const XdpPortSlots& slots) -> std::pair<uint32_t, uint32_t> {
  if (slots.skb_id != 0) return {slots.skb_id, XDP_FLAGS_SKB_MODE};
  if (slots.drv_id != 0) return {slots.drv_id, XDP_FLAGS_DRV_MODE};
  return {slots.hw_id, XDP_FLAGS_HW_MODE};
}

// The program's kernel name and the maps it uses, from a descriptor
// opened with full privileges.
auto ReadProgram(int fd, XdpLeftover& out) -> bool {
  struct bpf_prog_info info = {};
  __u32 len = sizeof(info);
  if (bpf_prog_get_info_by_fd(fd, &info, &len) != 0) return false;
  out.prog_id = info.id;
  out.name = info.name;
  const uint32_t n = info.nr_map_ids;
  if (n == 0) return true;
  std::vector<uint32_t> ids(n);
  struct bpf_prog_info again = {};
  again.nr_map_ids = n;
  // The kernel's ABI: a user pointer carried in a __u64.
  again.map_ids =
      static_cast<__u64>(std::bit_cast<std::uintptr_t>(ids.data()));
  len = sizeof(again);
  if (bpf_prog_get_info_by_fd(fd, &again, &len) != 0) return true;
  ids.resize(std::min<uint32_t>(n, again.nr_map_ids));
  out.map_ids = std::move(ids);
  return true;
}

auto ReadFdinfo(int fd) -> std::string {
  std::ifstream in(std::format("/proc/self/fdinfo/{}", fd));
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

}  // namespace

auto KernelXdpPorts() -> XdpPortKernel& {
  static LibbpfXdpPorts ports;
  return ports;
}

auto DetachOwnXdp(XdpPortKernel& kernel, int ifindex, uint32_t our_id,
                  int our_fd) -> XdpDetachResult {
  const XdpPortSlots before = kernel.Slots(ifindex);
  if (!before.Any()) return {XdpDetachOutcome::kAlreadyGone, ""};
  uint32_t id = our_id;
  uint32_t mode = SlotOf(before, our_id);
  if (mode == 0) {
    const auto [other_id, other_mode] = FirstInUse(before);
    if (our_id != 0) {
      return {XdpDetachOutcome::kNotOurs,
              std::format("it runs program id {}, not id {} that fd "
                          "attached",
                          other_id, our_id)};
    }
    // fd could not read its own program's id. The kernel still refuses
    // to detach anything but `our_fd` (XDP_FLAGS_REPLACE), so trying
    // the slot that is in use is safe.
    id = other_id;
    mode = other_mode;
  }
  const int err = kernel.Detach(ifindex, mode, our_fd);
  // Asked again rather than trusting the return: a detach of the wrong
  // slot is a success that changed nothing.
  const XdpPortSlots after = kernel.Slots(ifindex);
  if (!after.Runs(id)) return {XdpDetachOutcome::kDetached, ""};
  if (err != 0) {
    return {XdpDetachOutcome::kFailed,
            std::format("the {} detach failed: {}", ModeName(mode),
                        std::strerror(-err))};
  }
  return {XdpDetachOutcome::kFailed,
          std::format("the kernel took the {} detach and program id {} is "
                      "still attached",
                      ModeName(mode), id)};
}

auto MayForgetAttachedXdp(XdpDetachOutcome outcome) -> bool {
  return outcome != XdpDetachOutcome::kFailed;
}

auto ProgramIdOf(int prog_fd) -> uint32_t {
  if (prog_fd < 0) return 0;
  struct bpf_prog_info info = {};
  __u32 len = sizeof(info);
  if (bpf_prog_get_info_by_fd(prog_fd, &info, &len) != 0) return 0;
  return info.id;
}

auto XdpOffCommand(std::string_view ifname, uint32_t mode) -> std::string {
  std::string_view slot = "xdp";
  if (mode == XDP_FLAGS_SKB_MODE) slot = "xdpgeneric";
  if (mode == XDP_FLAGS_DRV_MODE) slot = "xdpdrv";
  if (mode == XDP_FLAGS_HW_MODE) slot = "xdpoffload";
  return std::format("ip link set dev {} {} off", ifname, slot);
}

auto LeftoverRefusal(const XdpLeftover& leftover,
                     const std::set<uint32_t>& pinned_map_ids)
    -> std::string {
  if (leftover.prog_id == 0) return "no program";
  if (leftover.recorded) return "already recorded as fd's";
  if (!IsFwlXdpProgramName(leftover.name)) {
    return std::format("program id {} is named '{}', not as fwl names "
                       "its programs",
                       leftover.prog_id, leftover.name);
  }
  for (uint32_t id : leftover.map_ids) {
    if (pinned_map_ids.contains(id)) return "";
  }
  return std::format("program id {} '{}' uses none of the maps pinned in "
                     "fd's pin root, so nothing but its name says it is "
                     "fd's",
                     leftover.prog_id, leftover.name);
}

auto FdinfoMapId(std::string_view fdinfo) -> uint32_t {
  constexpr std::string_view kKey = "map_id:";
  size_t at = 0;
  while (at < fdinfo.size()) {
    size_t end = fdinfo.find('\n', at);
    if (end == std::string_view::npos) end = fdinfo.size();
    std::string_view line = fdinfo.substr(at, end - at);
    at = end + 1;
    if (!line.starts_with(kKey)) continue;
    line.remove_prefix(kKey.size());
    while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
      line.remove_prefix(1);
    }
    uint32_t id = 0;
    const auto parsed =
        std::from_chars(line.data(), line.data() + line.size(), id);
    return parsed.ec == std::errc() ? id : 0;
  }
  return 0;
}

auto PinnedMapIds(const std::string& pin_root) -> std::set<uint32_t> {
  namespace fs = std::filesystem;
  std::set<uint32_t> out;
  std::error_code ec;
  const fs::path records =
      fs::path(AttachedXdpPin(pin_root, 0)).parent_path();
  fs::recursive_directory_iterator it(
      pin_root, fs::directory_options::skip_permission_denied, ec);
  for (; !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    if (it->is_directory(ec)) {
      if (it->path() == records) it.disable_recursion_pending();
      continue;
    }
    int fd = bpf_obj_get(it->path().c_str());
    if (fd < 0) continue;
    if (uint32_t id = FdinfoMapId(ReadFdinfo(fd)); id != 0) {
      out.insert(id);
    }
    ::close(fd);
  }
  return out;
}

auto ReclaimLeftoverXdp(const std::string& pin_root,
                        const std::vector<std::string>& bundle_dirs)
    -> ReclaimReport {
  ReclaimReport report;
  // Every zone port either bundle names: the start loads `current`, or
  // the last-known-good when the guard falls back to it.
  std::set<std::string> ports;
  for (const auto& dir : bundle_dirs) {
    if (dir.empty()) continue;
    for (const auto& [zone, ifaces] : PlanBundleAttach(dir).zone_interfaces) {
      ports.insert(ifaces.begin(), ifaces.end());
    }
  }
  std::set<uint32_t> pinned;
  bool pinned_read = false;
  for (const auto& ifname : ports) {
    const int ifindex = static_cast<int>(if_nametoindex(ifname.c_str()));
    if (ifindex == 0) continue;
    const XdpPortSlots slots = KernelXdpPorts().Slots(ifindex);
    for (uint32_t id : {slots.skb_id, slots.drv_id}) {
      if (id == 0) continue;
      XdpLeftover found;
      found.ifindex = ifindex;
      found.ifname = ifname;
      found.prog_id = id;
      int fd = bpf_prog_get_fd_by_id(id);
      if (fd < 0) {
        report.left.push_back(std::format(
            "{}: program id {} cannot be opened by its id ({})", ifname, id,
            std::strerror(errno)));
        continue;
      }
      ReadProgram(fd, found);
      int rec = bpf_obj_get(AttachedXdpPin(pin_root, ifindex).c_str());
      if (rec >= 0) {
        found.recorded = ProgramIdOf(rec) == id;
        ::close(rec);
      }
      if (!pinned_read) {
        pinned = PinnedMapIds(pin_root);
        pinned_read = true;
      }
      const std::string why = LeftoverRefusal(found, pinned);
      if (why.empty()) {
        RecordAttachedXdp(pin_root, ifindex, fd);
        report.reclaimed.push_back(
            std::format("{}: program id {} '{}'", ifname, id, found.name));
      } else if (!found.recorded) {
        report.left.push_back(std::format("{}: {}", ifname, why));
      }
      ::close(fd);
    }
  }
  return report;
}

}  // namespace f
