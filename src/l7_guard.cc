/// @file l7_guard.cc
/// @brief The link guard (f/l7_guard.h).

#include "f/l7_guard.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>
#include <net/if.h>
#include <spdlog/spdlog.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <cstring>
#include <filesystem>
#include <format>
#include <map>
#include <string_view>
#include <utility>

#include "f/l7/handoff.h"
#include "f/l7_abi.h"

namespace f {

namespace {

constexpr uint8_t kTcp = 6;
// The pins' directory: root's alone, as the rest of bpffs.
constexpr mode_t kPinDirMode = 0700;
// The tally's slot the guard counts in.
constexpr uint32_t kRefusedSlot = l7::kStatNames.size() - 1;
static_assert(l7::kStatNames.back() == "link_refused");

auto ReasonName(uint32_t reason) -> std::string_view {
  return reason < l7::kRefusalReasons.size() ? l7::kRefusalReasons.at(reason)
                                             : l7::kRefusalReasons.at(0);
}

class BpfGuardAttacher : public GuardAttacher {
 public:
  BpfGuardAttacher(bpf_object* obj, bpf_program* prog, std::string dir)
      : obj_(obj), prog_(prog), dir_(std::move(dir)) {
    if (auto* m = bpf_object__find_map_by_name(
            obj_, std::string(l7::kStatsMap).c_str())) {
      stats_fd_ = bpf_map__fd(m);
    }
    if (auto* m = bpf_object__find_map_by_name(
            obj_, std::string(l7::kRefusalMap).c_str())) {
      refusal_fd_ = bpf_map__fd(m);
    }
  }

  BpfGuardAttacher(const BpfGuardAttacher&) = delete;
  BpfGuardAttacher(BpfGuardAttacher&&) = delete;
  auto operator=(const BpfGuardAttacher&) -> BpfGuardAttacher& = delete;
  auto operator=(BpfGuardAttacher&&) -> BpfGuardAttacher& = delete;

  ~BpfGuardAttacher() override {
    // The pins keep every attachment in force once this is gone.
    for (auto& [ifindex, link] : links_) {
      bpf_link__disconnect(link);
      bpf_link__destroy(link);
    }
    bpf_object__close(obj_);
  }

  auto Interfaces() -> std::vector<int> override {
    std::vector<int> out;
    if (struct if_nameindex* all = ::if_nameindex()) {
      // A C array that ends at an index of 0.
      // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
      for (struct if_nameindex* i = all; i->if_index != 0; ++i) {
        out.push_back(static_cast<int>(i->if_index));
      }
      ::if_freenameindex(all);
    }
    return out;
  }

  auto Attach(int ifindex) -> std::expected<void, std::string> override {
    LIBBPF_OPTS(bpf_tcx_opts, opts, .flags = BPF_F_BEFORE);
    bpf_link* link = bpf_program__attach_tcx(prog_, ifindex, &opts);
    if (link == nullptr) {
      return std::unexpected(std::format("tcx egress of interface {}: {}",
                                         ifindex, std::strerror(errno)));
    }
    // An earlier guard's pin, this daemon's or one before it: replaced,
    // and with its last reference its attachment goes.
    std::string path = PinPath(ifindex);
    ::unlink(path.c_str());
    if (int err = bpf_link__pin(link, path.c_str()); err != 0) {
      bpf_link__destroy(link);
      return std::unexpected(std::format("pin {}: {}", path,
                                         std::strerror(-err)));
    }
    if (auto it = links_.find(ifindex); it != links_.end()) {
      bpf_link__destroy(it->second);
    }
    links_[ifindex] = link;
    return {};
  }

  void Detach(int ifindex) override {
    if (auto it = links_.find(ifindex); it != links_.end()) {
      bpf_link__unpin(it->second);
      bpf_link__destroy(it->second);
      links_.erase(it);
    }
  }

  void Sweep(const std::set<int>& keep) override {
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(dir_, ec)) {
      auto name = entry.path().filename().string();
      int ifindex = 0;
      std::string_view text = name;
      auto [end, rc] = std::from_chars(text.begin(), text.end(), ifindex);
      if (rc != std::errc() || end != text.end() || keep.contains(ifindex)) {
        continue;
      }
      std::filesystem::remove(entry.path(), ec);
    }
  }

  auto Refusals(uint64_t* count, DropRecord* last, int* reason)
      -> bool override {
    if (stats_fd_ < 0 || refusal_fd_ < 0) {
      return false;
    }
    int cpus = libbpf_num_possible_cpus();
    if (cpus <= 0) {
      return false;
    }
    std::vector<uint64_t> per_cpu(static_cast<size_t>(cpus));
    uint32_t slot = kRefusedSlot;
    if (bpf_map_lookup_elem(stats_fd_, &slot, per_cpu.data()) != 0) {
      return false;
    }
    *count = 0;
    for (auto v : per_cpu) {
      *count += v;
    }
    uint32_t zero = 0;
    l7::RawRefusal r{};
    if (bpf_map_lookup_elem(refusal_fd_, &zero, &r) != 0) {
      return false;
    }
    *last = DropRecord{};
    last->timestamp_ns = r.ts_ns;
    last->ifindex = r.ifindex;
    last->hook = l7::kDropHookL7;
    last->rule_index = l7::kDropRuleRefused;
    last->family = r.family;
    last->proto = r.family != 0 ? kTcp : 0;
    last->src_port = r.sport;
    last->dst_port = r.dport;
    std::memcpy(&last->src[0], &r.saddr[0], sizeof(last->src));
    std::memcpy(&last->dst[0], &r.daddr[0], sizeof(last->dst));
    *reason = static_cast<int>(r.reason);
    last->name = std::format("link guard: {}", ReasonName(r.reason));
    return true;
  }

 private:
  [[nodiscard]] auto PinPath(int ifindex) const -> std::string {
    return std::format("{}/{}", dir_, ifindex);
  }

  bpf_object* obj_;
  bpf_program* prog_;
  std::string dir_;
  std::map<int, bpf_link*> links_;
  int stats_fd_ = -1;
  int refusal_fd_ = -1;
};

}  // namespace

auto MakeBpfGuardAttacher(const std::string& object_path,
                          const std::string& program,
                          const std::string& pin_root)
    -> std::expected<std::unique_ptr<GuardAttacher>, std::string> {
  std::string dir = pin_root + "/l7_guard";
  ::mkdir(dir.c_str(), kPinDirMode);
  LIBBPF_OPTS(bpf_object_open_opts, open_opts);
  open_opts.pin_root_path = pin_root.c_str();
  bpf_object* obj = bpf_object__open_file(object_path.c_str(), &open_opts);
  if (obj == nullptr) {
    return std::unexpected(std::format("open {}: {}", object_path,
                                       std::strerror(errno)));
  }
  if (int err = bpf_object__load(obj); err != 0) {
    bpf_object__close(obj);
    return std::unexpected(std::format("load {}: {}", object_path,
                                       std::strerror(-err)));
  }
  bpf_program* prog = bpf_object__find_program_by_name(obj, program.c_str());
  if (prog == nullptr) {
    bpf_object__close(obj);
    return std::unexpected(std::format("{}: no program {}", object_path,
                                       program));
  }
  return std::make_unique<BpfGuardAttacher>(obj, prog, dir);
}

auto L7LinkGuard::Load(std::unique_ptr<GuardAttacher> attacher)
    -> std::expected<void, std::string> {
  Close();
  std::set<int> done;
  for (int ifindex : attacher->Interfaces()) {
    auto ok = attacher->Attach(ifindex);
    if (!ok) {
      // What did attach stays (pinned): a guarded interface is never
      // worse than an unguarded one, and an f-l7 handed a socket
      // before may still hold it. The socket is not handed again.
      return std::unexpected(ok.error());
    }
    done.insert(ifindex);
  }
  if (done.empty()) {
    return std::unexpected("no interface to attach the link guard to");
  }
  attacher->Sweep(done);
  attacher_ = std::move(attacher);
  attached_ = std::move(done);
  breaches_.clear();
  // A new tally: what the last one counted is the last bundle's.
  refused_seen_ = 0;
  uint64_t count = 0;
  DropRecord last;
  int reason = 0;
  if (attacher_->Refusals(&count, &last, &reason)) {
    refused_seen_ = count;
  }
  return {};
}

void L7LinkGuard::Close() {
  attacher_.reset();
  attached_.clear();
  breaches_.clear();
}

void L7LinkGuard::OnLink(int ifindex, bool deleted) {
  if (attacher_ == nullptr) {
    return;
  }
  if (deleted) {
    // The kernel took the attachment with the interface.
    attacher_->Detach(ifindex);
    attached_.erase(ifindex);
    breaches_.erase(ifindex);
    return;
  }
  if (attached_.contains(ifindex)) {
    return;
  }
  if (auto ok = attacher_->Attach(ifindex); ok) {
    attached_.insert(ifindex);
    breaches_.erase(ifindex);
  } else {
    // f-l7 has the socket already, and nothing takes it back: said as
    // loudly as fwd says anything, and in `show l7`.
    breaches_.insert(ifindex);
    spdlog::error("f-l7: the link guard could not be attached to new "
                  "interface {} ({}): a frame f-l7's packet socket sends "
                  "there is not checked",
                  ifindex, ok.error());
  }
}

auto L7LinkGuard::DrainRefusals(std::vector<DropRecord>* out) -> uint64_t {
  if (attacher_ == nullptr) {
    return 0;
  }
  uint64_t count = 0;
  DropRecord last;
  int reason = 0;
  if (!attacher_->Refusals(&count, &last, &reason) ||
      count <= refused_seen_) {
    return 0;
  }
  uint64_t fresh = count - refused_seen_;
  refused_seen_ = count;
  refused_total_ += fresh;
  spdlog::warn("f-l7: the link guard dropped {} frame(s) from f-l7's "
               "packet socket; the last on interface {}, {}",
               fresh, last.ifindex, last.name);
  out->push_back(std::move(last));
  return fresh;
}

auto L7LinkGuard::Interfaces() -> std::vector<int> {
  return attacher_ ? attacher_->Interfaces() : std::vector<int>{};
}

auto L7LinkGuard::Status() const -> nlohmann::json {
  return {{"active", Active()},
          {"interfaces", attached_.size()},
          {"unguarded", std::vector<int>(breaches_.begin(), breaches_.end())},
          {"refused", refused_total_}};
}

}  // namespace f
