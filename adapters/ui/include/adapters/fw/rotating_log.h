/// @file rotating_log.h
/// @brief A record file of one line an entry that rotates itself: at a
/// size it becomes `<path>.1.gz`, the generations move up, and those
/// past `keep` go. Readers read across the generations, newest first.
///
/// For the files the console writes and keeps open for no longer than
/// one append (its change log): it is the only writer, so rotating is a
/// rename and a compression under its own lock, and no line can fall
/// between the two. A file another process keeps open is logrotate's,
/// with copytruncate (deploy/logrotate/f).
#ifndef INCLUDE_ADAPTERS_FW_ROTATING_LOG_H_
#define INCLUDE_ADAPTERS_FW_ROTATING_LOG_H_

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace einheit::adapters::fw {

/// How large and how many.
struct RotationLimits {
  /// The live file is rotated once it reaches this many bytes.
  uint64_t max_bytes = 4ULL * 1024 * 1024;
  /// Compressed generations kept.
  int keep = 5;
};

/// One rotating file. Thread-safe.
class RotatingLog {
 public:
  /// @param path The live file.
  /// @param limits Read at every append, so a changed setting counts at
  ///   once.
  RotatingLog(std::string path, std::function<RotationLimits()> limits);

  /// Add one line (without its newline). False when it could not be
  /// written.
  auto Append(const std::string& line) -> bool;

  /// The newest `n` lines, newest first, across the generations.
  auto Tail(size_t n) const -> std::vector<std::string>;

  /// The generations on disk, newest first: the live file, then
  /// `.1.gz` ... `.keep.gz` that exist.
  auto Files() const -> std::vector<std::string>;

  /// Bytes the file and its generations take.
  auto Bytes() const -> uint64_t;

 private:
  auto Rotate(const RotationLimits& l) -> void;

  std::string path_;
  std::function<RotationLimits()> limits_;
  mutable std::mutex mu_;
};

/// A gzip file's text, or "" when it cannot be read.
auto ReadGzip(const std::string& path) -> std::string;

/// Write `text` to `path` gzip-compressed (via a temporary and a
/// rename). False when it could not.
auto WriteGzip(const std::string& path, const std::string& text) -> bool;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_ROTATING_LOG_H_
