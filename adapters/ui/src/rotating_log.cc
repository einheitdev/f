/// @file rotating_log.cc
/// @brief A record file that rotates itself. See rotating_log.h.

#include "adapters/fw/rotating_log.h"

#include <zlib.h>

#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>
#include <utility>

namespace einheit::adapters::fw {
namespace {

namespace fs = std::filesystem;

auto ReadPlain(const std::string& path) -> std::string {
  std::ifstream in(path, std::ios::binary);
  std::ostringstream all;
  all << in.rdbuf();
  return all.str();
}

auto Lines(const std::string& text) -> std::vector<std::string> {
  std::vector<std::string> out;
  std::istringstream in(text);
  for (std::string line; std::getline(in, line);) {
    if (!line.empty()) out.push_back(line);
  }
  return out;
}

auto Generation(const std::string& path, int i) -> std::string {
  return std::format("{}.{}.gz", path, i);
}

}  // namespace

auto ReadGzip(const std::string& path) -> std::string {
  gzFile f = ::gzopen(path.c_str(), "rb");
  if (f == nullptr) return {};
  std::string out;
  char buf[16384];
  int n = 0;
  while ((n = ::gzread(f, buf, sizeof(buf))) > 0) {
    out.append(buf, static_cast<size_t>(n));
  }
  ::gzclose(f);
  return n < 0 ? std::string() : out;
}

auto WriteGzip(const std::string& path, const std::string& text) -> bool {
  const auto tmp = path + ".tmp";
  gzFile f = ::gzopen(tmp.c_str(), "wb6");
  if (f == nullptr) return false;
  const bool ok =
      text.empty() ||
      ::gzwrite(f, text.data(), static_cast<unsigned>(text.size())) ==
          static_cast<int>(text.size());
  if (::gzclose(f) != Z_OK || !ok) {
    std::error_code ec;
    fs::remove(tmp, ec);
    return false;
  }
  std::error_code ec;
  fs::rename(tmp, path, ec);
  return !ec;
}

RotatingLog::RotatingLog(std::string path,
                         std::function<RotationLimits()> limits)
    : path_(std::move(path)), limits_(std::move(limits)) {}

auto RotatingLog::Rotate(const RotationLimits& l) -> void {
  std::error_code ec;
  const int keep = std::max(1, l.keep);
  // Past `keep`: gone. Then each moves up one.
  for (int i = keep;; ++i) {
    if (!fs::exists(Generation(path_, i), ec)) break;
    if (i >= keep) fs::remove(Generation(path_, i), ec);
  }
  for (int i = keep - 1; i >= 1; --i) {
    if (fs::exists(Generation(path_, i), ec)) {
      fs::rename(Generation(path_, i), Generation(path_, i + 1), ec);
    }
  }
  // The live file, compressed into .1.gz, and only then emptied: a
  // failed compression keeps the lines where they were.
  if (WriteGzip(Generation(path_, 1), ReadPlain(path_))) {
    fs::remove(path_, ec);
  }
}

auto RotatingLog::Append(const std::string& line) -> bool {
  const auto l = limits_ ? limits_() : RotationLimits{};
  std::lock_guard<std::mutex> lk(mu_);
  std::error_code ec;
  fs::create_directories(fs::path(path_).parent_path(), ec);
  if (fs::exists(path_, ec) && fs::file_size(path_, ec) >= l.max_bytes) {
    Rotate(l);
  }
  std::ofstream out(path_, std::ios::app | std::ios::binary);
  out << line << '\n';
  out.flush();
  return static_cast<bool>(out);
}

auto RotatingLog::Files() const -> std::vector<std::string> {
  std::vector<std::string> out;
  std::error_code ec;
  if (fs::exists(path_, ec)) out.push_back(path_);
  for (int i = 1; fs::exists(Generation(path_, i), ec); ++i) {
    out.push_back(Generation(path_, i));
  }
  return out;
}

auto RotatingLog::Tail(size_t n) const -> std::vector<std::string> {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<std::string> out;
  for (const auto& file : Files()) {
    const auto lines =
        Lines(file == path_ ? ReadPlain(file) : ReadGzip(file));
    for (auto it = lines.rbegin(); it != lines.rend() && out.size() < n;
         ++it) {
      out.push_back(*it);
    }
    if (out.size() >= n) break;
  }
  return out;
}

auto RotatingLog::Bytes() const -> uint64_t {
  uint64_t total = 0;
  std::error_code ec;
  for (const auto& f : Files()) total += fs::file_size(f, ec);
  return total;
}

}  // namespace einheit::adapters::fw
