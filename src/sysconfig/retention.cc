/// @file retention.cc
/// @brief How much disk the logs may take. See retention.h.

#include "f/sysconfig/retention.h"

#include <algorithm>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>

#include "f/sysconfig/artifact.h"

namespace f::sysconfig {
namespace {

namespace fs = std::filesystem;

constexpr uint64_t kMiB = 1024 * 1024;

auto IsDigestName(const std::string& name) -> bool {
  if (!name.ends_with(".yaml") || name.size() != 16 + 5) return false;
  return std::all_of(name.begin(), name.begin() + 16, [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
  });
}

}  // namespace

auto RetentionBounds() -> const std::vector<RetentionBound>& {
  static const std::vector<RetentionBound> kBounds = {
      {"journal_mb", 32, 8192},  {"journal_days", 1, 3650},
      {"file_mb", 1, 256},       {"keep", 1, 50},
      {"history_mb", 0, 4096},   {"snapshots", 10, 100000},
  };
  return kBounds;
}

auto ResolveRetention(const LogRetention& r) -> RetentionLimits {
  RetentionLimits l;
  if (r.journal_mb > 0) l.journal_mb = r.journal_mb;
  if (r.journal_days > 0) l.journal_days = r.journal_days;
  if (r.file_mb > 0) l.file_mb = r.file_mb;
  if (r.keep > 0) l.keep = r.keep;
  if (r.history_mb > 0) l.history_mb = r.history_mb;
  if (r.snapshots > 0) l.snapshots = r.snapshots;
  return l;
}

auto PlanJournald(const RetentionLimits& l) -> std::string {
  std::ostringstream o;
  o << "# journald limits for the f appliance, from logging.retention.\n"
    << "#\n"
    << "# An appliance that fills its own disk stops working, and it\n"
    << "# will do it at the office rather than on the bench. These caps\n"
    << "# are what bounds the journal; each file is compressed (zstd).\n"
    << "\n"
    << "[Journal]\n"
    << "Storage=persistent\n"
    << "Compress=yes\n"
    << std::format("SystemMaxUse={}M\n", l.journal_mb)
    << std::format("SystemMaxFileSize={}M\n",
                   std::max(1, l.journal_mb / 10))
    << std::format("SystemKeepFree={}M\n", l.keep_free_mb)
    << std::format("MaxRetentionSec={}day\n", l.journal_days)
    << "\n"
    << "# The rate limiter stays off: a burst is what a storm looks\n"
    << "# like, and the caps above bound the disk.\n"
    << "RateLimitIntervalSec=30s\n"
    << "RateLimitBurst=0\n";
  return WrapWithDigest(o.str());
}

auto PathBytes(const std::string& path) -> uint64_t {
  std::error_code ec;
  const fs::path p(path);
  if (fs::is_regular_file(p, ec)) return fs::file_size(p, ec);
  if (!fs::is_directory(p, ec)) return 0;
  uint64_t total = 0;
  for (auto it = fs::recursive_directory_iterator(
           p, fs::directory_options::skip_permission_denied, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    if (it->is_regular_file(ec)) total += it->file_size(ec);
  }
  return total;
}

auto DiskUse(const RetentionLimits& l, const std::string& root)
    -> std::vector<DiskCategory> {
  const auto at = [&](const char* p) { return root + p; };
  std::vector<DiskCategory> out = {
      {"journal", at("/var/log/journal"), 0,
       static_cast<uint64_t>(l.journal_mb) * kMiB},
      {"history", at("/var/lib/f/ui/history"), 0,
       static_cast<uint64_t>(l.history_mb) * kMiB},
      {"changes", at("/var/lib/f/ui/changes.jsonl"), 0,
       static_cast<uint64_t>(l.file_mb) * kMiB *
           static_cast<uint64_t>(1 + l.keep)},
      {"leases", at("/var/lib/f/ui/leases"), 0, 0},
      {"updates", at("/var/lib/f/update"), 0, 0},
      {"snapshots", at("/var/lib/f/confd/snapshots"), 0, 0},
      {"syslog", at("/var/log/syslog"), 0, 0},
      {"f-logs", at("/var/log/f"), 0, 0},
  };
  for (auto& c : out) {
    c.bytes = PathBytes(c.path);
    // The change log's rotated generations sit beside it.
    if (c.name == "changes") {
      for (int i = 1; i <= l.keep + 1; ++i) {
        c.bytes += PathBytes(std::format("{}.{}.gz", c.path, i));
      }
    }
  }
  return out;
}

auto DiskTight(const std::vector<DiskCategory>& use, uint64_t fs_free,
               const RetentionLimits& l) -> bool {
  for (const auto& c : use) {
    if (c.limit > 0 && c.bytes * 10 > c.limit * 9) return true;
  }
  return fs_free > 0 &&
         fs_free < static_cast<uint64_t>(l.keep_free_mb) * kMiB;
}

auto DigestsNamedIn(const std::string& dir, const std::string& skip)
    -> std::function<bool(const std::string&)> {
  std::string all;
  std::error_code ec;
  for (auto it = fs::recursive_directory_iterator(
           dir, fs::directory_options::skip_permission_denied, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    if (!skip.empty() && it->path().string().starts_with(skip)) {
      if (it->is_directory(ec)) it.disable_recursion_pending();
      continue;
    }
    if (!it->is_regular_file(ec) || it->file_size(ec) > 64 * kMiB) continue;
    std::ifstream in(it->path(), std::ios::binary);
    all.append(std::istreambuf_iterator<char>(in),
               std::istreambuf_iterator<char>());
    all += '\n';
  }
  return [all = std::move(all)](const std::string& digest) {
    return all.find(digest) != std::string::npos;
  };
}

auto PruneSnapshots(const std::string& dir, int keep,
                    const std::function<bool(const std::string&)>& needed)
    -> SnapshotPrune {
  SnapshotPrune out;
  std::error_code ec;
  std::string baseline;
  {
    std::ifstream in(fs::path(dir) / "baseline");
    std::getline(in, baseline);
  }
  struct Snap {
    fs::path path;
    std::string digest;
    fs::file_time_type when;
  };
  std::vector<Snap> snaps;
  for (const auto& e : fs::directory_iterator(dir, ec)) {
    const auto name = e.path().filename().string();
    if (!e.is_regular_file(ec) || !IsDigestName(name)) continue;
    snaps.push_back({e.path(), name.substr(0, 16), e.last_write_time(ec)});
  }
  // Newest first: those within `keep` stay whatever names them.
  std::sort(snaps.begin(), snaps.end(),
            [](const Snap& a, const Snap& b) { return a.when > b.when; });
  for (size_t i = 0; i < snaps.size(); ++i) {
    const auto& s = snaps[i];
    if (static_cast<int>(i) < keep || s.digest == baseline ||
        (needed && needed(s.digest))) {
      continue;
    }
    const auto size = fs::file_size(s.path, ec);
    if (fs::remove(s.path, ec)) {
      out.removed.push_back(s.digest);
      out.reclaimed += size;
    }
  }
  return out;
}

}  // namespace f::sysconfig
