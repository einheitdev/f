/// @file history_store.cc
/// @brief The dashboard's history on disk. See history_store.h.

#include "adapters/fw/history_store.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <format>
#include <limits>
#include <utility>

namespace einheit::adapters::fw {
namespace {

namespace fs = std::filesystem;

constexpr char kMagic[8] = {'F', 'H', 'I', 'S', 'T', '0', '1', '\0'};
constexpr uint64_t kHead = 16;
constexpr uint64_t kTierHead = 32;
constexpr const char* kSuffix = ".hist";

struct TierHead {
  int32_t step_s = 0;
  uint32_t capacity = 0;
  int64_t first = 0;
  int64_t newest = 0;
  uint32_t flags = 0;
  uint32_t pad = 0;
};
static_assert(sizeof(TierHead) == kTierHead);

auto SlotOf(int64_t bucket, size_t capacity) -> size_t {
  const auto cap = static_cast<int64_t>(capacity);
  return static_cast<size_t>(((bucket % cap) + cap) % cap);
}

auto PreadAll(int fd, void* buf, size_t n, uint64_t at) -> bool {
  auto* p = static_cast<char*>(buf);
  while (n > 0) {
    const auto got = ::pread(fd, p, n, static_cast<off_t>(at));
    if (got <= 0) {
      if (got < 0 && errno == EINTR) continue;
      return false;
    }
    p += got;
    n -= static_cast<size_t>(got);
    at += static_cast<uint64_t>(got);
  }
  return true;
}

auto PwriteAll(int fd, const void* buf, size_t n, uint64_t at) -> bool {
  const auto* p = static_cast<const char*>(buf);
  while (n > 0) {
    const auto put = ::pwrite(fd, p, n, static_cast<off_t>(at));
    if (put <= 0) {
      if (put < 0 && errno == EINTR) continue;
      return false;
    }
    p += put;
    n -= static_cast<size_t>(put);
    at += static_cast<uint64_t>(put);
  }
  return true;
}

auto IsPlain(unsigned char c) -> bool {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '_';
}

}  // namespace

struct HistoryStore::File {
  int fd = -1;
  std::string path;
  std::vector<TierSpec> tiers;
  std::vector<TierHead> heads;
  // Where each tier's ring starts.
  std::vector<uint64_t> ring_at;
  ~File() {
    if (fd >= 0) ::close(fd);
  }
};

auto HistoryFileBytes(const std::vector<TierSpec>& tiers) -> uint64_t {
  uint64_t n = kHead + kTierHead * tiers.size();
  for (const auto& t : tiers) n += 4 * static_cast<uint64_t>(t.capacity);
  return n;
}

auto HistoryFileName(std::string_view series) -> std::string {
  std::string out;
  for (const char ch : series) {
    const auto c = static_cast<unsigned char>(ch);
    if (IsPlain(c)) {
      out += ch;
    } else {
      out += std::format("%{:02X}", c);
    }
  }
  return out + kSuffix;
}

auto HistorySeriesName(std::string_view file) -> std::string {
  if (!file.ends_with(kSuffix)) return {};
  file.remove_suffix(std::strlen(kSuffix));
  std::string out;
  for (size_t i = 0; i < file.size(); ++i) {
    const auto c = static_cast<unsigned char>(file[i]);
    if (IsPlain(c)) {
      out += file[i];
      continue;
    }
    if (file[i] != '%' || i + 2 >= file.size()) {
      return {};
    }
    const auto hex = std::string(file.substr(i + 1, 2));
    if (hex.size() != 2 ||
        hex.find_first_not_of("0123456789ABCDEF") != std::string::npos) {
      return {};
    }
    out += static_cast<char>(std::stoi(hex, nullptr, 16));
    i += 2;
  }
  return out;
}

HistoryStore::HistoryStore(std::string dir, uint64_t budget_bytes)
    : dir_(std::move(dir)), budget_(budget_bytes) {
  std::error_code ec;
  fs::create_directories(dir_, ec);
  if (ec) error_ = std::format("{}: {}", dir_, ec.message());
  Prune();
}

HistoryStore::~HistoryStore() = default;

auto HistoryStore::Prune() -> void {
  struct Seen {
    fs::path path;
    fs::file_time_type when;
    uint64_t size;
  };
  std::vector<Seen> seen;
  std::error_code ec;
  for (const auto& e : fs::directory_iterator(dir_, ec)) {
    if (!e.is_regular_file(ec)) continue;
    const auto name = e.path().filename().string();
    if (HistorySeriesName(name).empty()) continue;
    seen.push_back({e.path(), e.last_write_time(ec), e.file_size(ec)});
  }
  uint64_t total = 0;
  for (const auto& s : seen) total += s.size;
  // The least recently written first: a series nobody records any more
  // stops being written, and goes before the ones still in use.
  std::sort(seen.begin(), seen.end(),
            [](const Seen& a, const Seen& b) { return a.when < b.when; });
  for (const auto& s : seen) {
    if (total <= budget_) break;
    if (fs::remove(s.path, ec)) total -= s.size;
  }
  bytes_ = total;
}

auto HistoryStore::Admits(std::string_view name,
                          const std::vector<TierSpec>& tiers) -> bool {
  std::lock_guard<std::mutex> lk(mu_);
  if (files_.contains(std::string(name))) return true;
  std::error_code ec;
  const auto path = fs::path(dir_) / HistoryFileName(name);
  if (fs::exists(path, ec)) return true;
  return bytes_ + HistoryFileBytes(tiers) <= budget_;
}

auto HistoryStore::Open(const std::string& name,
                        const std::vector<TierSpec>& tiers) -> Series {
  Series series(tiers);
  auto f = std::make_shared<File>();
  f->path = (fs::path(dir_) / HistoryFileName(name)).string();
  f->tiers = tiers;
  const auto want = HistoryFileBytes(tiers);
  std::error_code ec;
  const auto had = fs::exists(f->path, ec) ? fs::file_size(f->path, ec) : 0;
  f->fd = ::open(f->path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0640);
  std::lock_guard<std::mutex> lk(mu_);
  if (f->fd < 0) {
    error_ = std::format("{}: {}", f->path, std::strerror(errno));
    return series;
  }
  uint64_t at = kHead + kTierHead * tiers.size();
  for (const auto& t : tiers) {
    f->ring_at.push_back(at);
    at += 4 * static_cast<uint64_t>(t.capacity);
  }
  // Read back a file of exactly these tiers.
  bool ok = had == want;
  char magic[8] = {};
  uint32_t n = 0;
  ok = ok && PreadAll(f->fd, magic, 8, 0) &&
       std::memcmp(magic, kMagic, 8) == 0 && PreadAll(f->fd, &n, 4, 8) &&
       n == tiers.size();
  f->heads.assign(tiers.size(), TierHead{});
  for (size_t i = 0; ok && i < tiers.size(); ++i) {
    ok = PreadAll(f->fd, &f->heads[i], kTierHead, kHead + kTierHead * i) &&
         f->heads[i].step_s == tiers[i].step_s &&
         f->heads[i].capacity == tiers[i].capacity;
  }
  if (ok) {
    for (size_t i = 0; i < tiers.size(); ++i) {
      if (!(f->heads[i].flags & 1)) continue;
      std::vector<float> ring(tiers[i].capacity);
      if (!PreadAll(f->fd, ring.data(), 4 * ring.size(), f->ring_at[i])) {
        continue;
      }
      series.Restore(i, f->heads[i].first, f->heads[i].newest,
                     std::move(ring));
    }
  } else {
    // A new file, or one of other tiers: made again, blank.
    if (::ftruncate(f->fd, 0) != 0 ||
        ::ftruncate(f->fd, static_cast<off_t>(want)) != 0) {
      error_ = std::format("{}: {}", f->path, std::strerror(errno));
    }
    char head[16] = {};
    std::memcpy(head, kMagic, 8);
    const auto count = static_cast<uint32_t>(tiers.size());
    std::memcpy(head + 8, &count, 4);
    PwriteAll(f->fd, head, sizeof(head), 0);
    for (size_t i = 0; i < tiers.size(); ++i) {
      f->heads[i] = TierHead{tiers[i].step_s,
                             static_cast<uint32_t>(tiers[i].capacity), 0, 0,
                             0, 0};
      PwriteAll(f->fd, &f->heads[i], kTierHead, kHead + kTierHead * i);
      const std::vector<float> nan(tiers[i].capacity,
                                   std::numeric_limits<float>::quiet_NaN());
      PwriteAll(f->fd, nan.data(), 4 * nan.size(), f->ring_at[i]);
    }
    bytes_ = bytes_ - std::min<uint64_t>(bytes_, had) + want;
  }
  files_[name] = f;
  series.SetSink([this, f](size_t tier, int64_t first,
                           const std::vector<float>& values) {
    Write(f.get(), tier, first, values);
  });
  return series;
}

auto HistoryStore::Write(File* f, size_t tier, int64_t first,
                         const std::vector<float>& values) -> void {
  if (f->fd < 0 || tier >= f->tiers.size() || values.empty()) return;
  const auto cap = f->tiers[tier].capacity;
  // More than a ring's worth: only the last lap can be kept.
  size_t skip = values.size() > cap ? values.size() - cap : 0;
  int64_t b = first + static_cast<int64_t>(skip);
  bool ok = true;
  while (skip < values.size()) {
    const auto slot = SlotOf(b, cap);
    const auto run = std::min(values.size() - skip, cap - slot);
    ok = ok && PwriteAll(f->fd, values.data() + skip, 4 * run,
                         f->ring_at[tier] + 4 * slot);
    skip += run;
    b += static_cast<int64_t>(run);
  }
  auto& h = f->heads[tier];
  const int64_t last = first + static_cast<int64_t>(values.size()) - 1;
  if (!(h.flags & 1)) {
    h.first = first;
    h.newest = last;
    h.flags |= 1;
  } else {
    h.first = std::min(h.first, first);
    h.newest = std::max(h.newest, last);
  }
  ok = ok && PwriteAll(f->fd, &h, kTierHead, kHead + kTierHead * tier);
  if (!ok) {
    std::lock_guard<std::mutex> lk(mu_);
    error_ = std::format("{}: {}", f->path, std::strerror(errno));
  }
}

auto HistoryStore::DiskBytes() const -> uint64_t {
  std::lock_guard<std::mutex> lk(mu_);
  return bytes_;
}

auto HistoryStore::Kept() const -> size_t {
  std::lock_guard<std::mutex> lk(mu_);
  return files_.size();
}

auto HistoryStore::Error() const -> std::string {
  std::lock_guard<std::mutex> lk(mu_);
  return error_;
}

}  // namespace einheit::adapters::fw
