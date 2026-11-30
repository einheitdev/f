/// @file ipam.cc
/// @brief host-local address allocation, in process.

#include "f/cni/ipam.h"

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <format>
#include <fstream>
#include <sstream>

namespace f::cni {
namespace {

namespace fs = std::filesystem;

constexpr const char* kLastReserved = "last_reserved_ip.0";

/// Closes the lock on scope exit.
class FdGuard {
 public:
  explicit FdGuard(int fd) : fd_(fd) {}
  ~FdGuard() {
    if (fd_ >= 0) ::close(fd_);
  }
  FdGuard(const FdGuard&) = delete;
  auto operator=(const FdGuard&) -> FdGuard& = delete;

 private:
  int fd_;
};

auto ReadText(const fs::path& p) -> std::optional<std::string> {
  std::ifstream in(p, std::ios::binary);
  if (!in) return std::nullopt;
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

/// "<id>\r\n<ifname>" -> {id, ifname}. Older host-local wrote the id
/// alone; such an entry matches any interface of that container.
auto SplitOwner(const std::string& text)
    -> std::pair<std::string, std::string> {
  std::string body = text;
  while (!body.empty() && (body.back() == '\n' || body.back() == '\r')) {
    body.pop_back();
  }
  const size_t nl = body.find('\n');
  if (nl == std::string::npos) return {body, ""};
  std::string id = body.substr(0, nl);
  if (!id.empty() && id.back() == '\r') id.pop_back();
  return {id, body.substr(nl + 1)};
}

auto IoError(std::string what) -> std::unexpected<CniError> {
  return std::unexpected(
      CniError{ErrorCode::kIoFailure, std::move(what), ""});
}

}  // namespace

HostLocalStore::HostLocalStore(fs::path dir, Range range)
    : dir_(std::move(dir)), range_(range) {}

auto HostLocalStore::Lock() -> std::expected<int, CniError> {
  std::error_code ec;
  fs::create_directories(dir_, ec);
  if (ec) {
    return IoError(
        std::format("cannot create {}: {}", dir_.string(), ec.message()));
  }
  const auto path = dir_ / "lock";
  int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (fd < 0) {
    return IoError(std::format("cannot open {}: {}", path.string(),
                               std::strerror(errno)));
  }
  if (::flock(fd, LOCK_EX) != 0) {
    const int err = errno;
    ::close(fd);
    return IoError(std::format("cannot lock {}: {}", path.string(),
                               std::strerror(err)));
  }
  return fd;
}

auto HostLocalStore::Entries() const -> std::vector<Entry> {
  std::vector<Entry> out;
  std::error_code ec;
  for (const auto& de : fs::directory_iterator(dir_, ec)) {
    const auto name = de.path().filename().string();
    const auto addr = ParseIpv4(name);
    if (!addr || !de.is_regular_file()) continue;
    const auto text = ReadText(de.path());
    if (!text) continue;
    auto [id, ifname] = SplitOwner(*text);
    out.push_back({*addr, std::move(id), std::move(ifname)});
  }
  return out;
}

auto HostLocalStore::Find(const std::string& id,
                          const std::string& ifname) const
    -> std::optional<Ipv4> {
  for (const auto& e : Entries()) {
    if (e.container_id == id && (e.ifname == ifname || e.ifname.empty())) {
      return e.address;
    }
  }
  return std::nullopt;
}

auto HostLocalStore::Count() const -> size_t { return Entries().size(); }

auto HostLocalStore::Allocate(const std::string& id,
                              const std::string& ifname)
    -> std::expected<Ipv4, CniError> {
  auto lock = Lock();
  if (!lock) return std::unexpected(lock.error());
  FdGuard guard(*lock);
  if (auto have = Find(id, ifname)) return *have;

  // Start after the last address handed out, so a just-released address
  // is the last one reused: a pod that is gone keeps its address out of
  // circulation for as long as the range allows, and a stale entry in
  // some peer's cache meets nobody.
  Ipv4 cursor = range_.end;
  if (auto last = ReadText(dir_ / kLastReserved)) {
    auto a = ParseIpv4(*last);
    if (a && *a >= range_.start && *a <= range_.end) cursor = *a;
  }
  const uint64_t span =
      static_cast<uint64_t>(range_.end) - range_.start + 1;
  for (uint64_t i = 0; i < span; ++i) {
    cursor = cursor >= range_.end ? range_.start : cursor + 1;
    if (cursor == range_.reserved) continue;
    const auto path = dir_ / FormatIpv4(cursor);
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                    0600);
    if (fd < 0) {
      if (errno == EEXIST) continue;
      return IoError(std::format("cannot reserve {}: {}", path.string(),
                                 std::strerror(errno)));
    }
    const std::string owner = id + "\r\n" + ifname;
    const bool wrote =
        ::write(fd, owner.data(), owner.size()) ==
            static_cast<ssize_t>(owner.size()) &&
        ::fsync(fd) == 0;
    ::close(fd);
    if (!wrote) {
      std::error_code ec;
      fs::remove(path, ec);
      return IoError(std::format("cannot write {}", path.string()));
    }
    std::ofstream(dir_ / kLastReserved, std::ios::trunc)
        << FormatIpv4(cursor);
    return cursor;
  }
  return std::unexpected(CniError{
      ErrorCode::kIpamExhausted,
      std::format("no free address in {}/{} ({} to {})",
                  FormatIpv4(range_.subnet.network), range_.subnet.prefix,
                  FormatIpv4(range_.start), FormatIpv4(range_.end)),
      std::format("{} addresses allocated in {}", Entries().size(),
                  dir_.string())});
}

auto HostLocalStore::Release(const std::string& id,
                             const std::string& ifname)
    -> std::expected<std::optional<Ipv4>, CniError> {
  std::error_code ec;
  if (!fs::exists(dir_, ec)) return std::optional<Ipv4>{};
  auto lock = Lock();
  if (!lock) return std::unexpected(lock.error());
  FdGuard guard(*lock);
  std::optional<Ipv4> freed;
  for (const auto& e : Entries()) {
    if (e.container_id != id || (e.ifname != ifname && !e.ifname.empty())) {
      continue;
    }
    fs::remove(dir_ / FormatIpv4(e.address), ec);
    if (ec) {
      return IoError(std::format("cannot release {}: {}",
                                 FormatIpv4(e.address), ec.message()));
    }
    freed = e.address;
  }
  return freed;
}

auto HostLocalStore::ReleaseAllExcept(const std::set<Attachment>& keep)
    -> std::expected<std::vector<Freed>, CniError> {
  std::vector<Freed> out;
  std::error_code ec;
  if (!fs::exists(dir_, ec)) return out;
  auto lock = Lock();
  if (!lock) return std::unexpected(lock.error());
  FdGuard guard(*lock);
  for (const auto& e : Entries()) {
    if (keep.contains(Attachment{e.container_id, e.ifname})) continue;
    fs::remove(dir_ / FormatIpv4(e.address), ec);
    if (ec) {
      return IoError(std::format("cannot release {}: {}",
                                 FormatIpv4(e.address), ec.message()));
    }
    out.push_back({e.container_id, e.ifname, e.address});
  }
  return out;
}

}  // namespace f::cni
