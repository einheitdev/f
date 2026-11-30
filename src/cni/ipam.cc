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

auto Ipv4Family::Parse(std::string_view text) -> std::optional<Address> {
  return ParseIpv4(text);
}

auto Ipv4Family::Format(const Address& a) -> std::string {
  return FormatIpv4(a);
}

auto Ipv4Family::Next(const RangeType& r, const Address& a) -> Address {
  return a >= r.end ? r.start : a + 1;
}

auto Ipv4Family::Skipped(const RangeType& r, const Address& a) -> bool {
  return a == r.reserved;
}

auto Ipv4Family::Describe(const RangeType& r) -> std::string {
  return std::format("{}/{} ({} to {})", FormatIpv4(r.subnet.network),
                     r.subnet.prefix, FormatIpv4(r.start), FormatIpv4(r.end));
}

auto Ipv6Family::Parse(std::string_view text) -> std::optional<Address> {
  return ParseIpv6(text);
}

auto Ipv6Family::Format(const Address& a) -> std::string {
  return FormatIpv6(a);
}

auto Ipv6Family::Next(const RangeType& r, const Address& a) -> Address {
  return a >= r.end ? r.start : NextIpv6(a);
}

auto Ipv6Family::Skipped(const RangeType& r, const Address& a) -> bool {
  return r.reserved && a == *r.reserved;
}

auto Ipv6Family::Describe(const RangeType& r) -> std::string {
  return std::format("{}/{} ({} to {})", FormatIpv6(r.subnet.network),
                     r.subnet.prefix, FormatIpv6(r.start), FormatIpv6(r.end));
}

template <typename Family>
BasicHostLocalStore<Family>::BasicHostLocalStore(fs::path dir,
                                                 RangeType range)
    : dir_(std::move(dir)), range_(std::move(range)) {}

template <typename Family>
auto BasicHostLocalStore<Family>::Lock() -> std::expected<int, CniError> {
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

template <typename Family>
auto BasicHostLocalStore<Family>::Entries() const -> std::vector<Entry> {
  std::vector<Entry> out;
  std::error_code ec;
  for (const auto& de : fs::directory_iterator(dir_, ec)) {
    const auto name = de.path().filename().string();
    // The other family's files share the directory; each store reads
    // only the names that parse as its own.
    const auto addr = Family::Parse(name);
    if (!addr || !de.is_regular_file()) continue;
    const auto text = ReadText(de.path());
    if (!text) continue;
    auto [id, ifname] = SplitOwner(*text);
    out.push_back({*addr, std::move(id), std::move(ifname)});
  }
  return out;
}

template <typename Family>
auto BasicHostLocalStore<Family>::Find(const std::string& id,
                                       const std::string& ifname) const
    -> std::optional<Address> {
  for (const auto& e : Entries()) {
    if (e.container_id == id && (e.ifname == ifname || e.ifname.empty())) {
      return e.address;
    }
  }
  return std::nullopt;
}

template <typename Family>
auto BasicHostLocalStore<Family>::Count() const -> size_t {
  return Entries().size();
}

template <typename Family>
auto BasicHostLocalStore<Family>::Allocate(const std::string& id,
                                           const std::string& ifname)
    -> std::expected<Address, CniError> {
  auto lock = Lock();
  if (!lock) return std::unexpected(lock.error());
  FdGuard guard(*lock);
  if (auto have = Find(id, ifname)) return *have;

  // Start after the last address handed out, so a just-released address
  // is the last one reused: a pod that is gone keeps its address out of
  // circulation for as long as the range allows, and a stale entry in
  // some peer's cache meets nobody.
  Address cursor = range_.end;
  if (auto last = ReadText(dir_ / Family::kLastReserved)) {
    auto a = Family::Parse(*last);
    if (a && *a >= range_.start && *a <= range_.end) cursor = *a;
  }
  // Every address of the range once, the cursor's own last: the walk
  // ends where it began. (An IPv6 /64 is never walked to the end; the
  // first free address is a few files away.)
  const Address first = cursor;
  do {
    cursor = Family::Next(range_, cursor);
    if (Family::Skipped(range_, cursor)) continue;
    const auto path = dir_ / Family::Format(cursor);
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
    std::ofstream(dir_ / Family::kLastReserved, std::ios::trunc)
        << Family::Format(cursor);
    return cursor;
  } while (cursor != first);
  return std::unexpected(CniError{
      ErrorCode::kIpamExhausted,
      std::format("no free address in {}", Family::Describe(range_)),
      std::format("{} addresses allocated in {}", Entries().size(),
                  dir_.string())});
}

template <typename Family>
auto BasicHostLocalStore<Family>::Release(const std::string& id,
                                          const std::string& ifname)
    -> std::expected<std::optional<Address>, CniError> {
  std::error_code ec;
  if (!fs::exists(dir_, ec)) return std::optional<Address>{};
  auto lock = Lock();
  if (!lock) return std::unexpected(lock.error());
  FdGuard guard(*lock);
  std::optional<Address> freed;
  for (const auto& e : Entries()) {
    if (e.container_id != id || (e.ifname != ifname && !e.ifname.empty())) {
      continue;
    }
    fs::remove(dir_ / Family::Format(e.address), ec);
    if (ec) {
      return IoError(std::format("cannot release {}: {}",
                                 Family::Format(e.address), ec.message()));
    }
    freed = e.address;
  }
  return freed;
}

template <typename Family>
auto BasicHostLocalStore<Family>::ReleaseAllExcept(
    const std::set<Attachment>& keep)
    -> std::expected<std::vector<Freed>, CniError> {
  std::vector<Freed> out;
  std::error_code ec;
  if (!fs::exists(dir_, ec)) return out;
  auto lock = Lock();
  if (!lock) return std::unexpected(lock.error());
  FdGuard guard(*lock);
  for (const auto& e : Entries()) {
    if (keep.contains(Attachment{e.container_id, e.ifname})) continue;
    fs::remove(dir_ / Family::Format(e.address), ec);
    if (ec) {
      return IoError(std::format("cannot release {}: {}",
                                 Family::Format(e.address), ec.message()));
    }
    out.push_back({e.container_id, e.ifname, e.address});
  }
  return out;
}

template class BasicHostLocalStore<Ipv4Family>;
template class BasicHostLocalStore<Ipv6Family>;

}  // namespace f::cni
