/// @file libbpf_log.h
/// @brief libbpf's own messages, in fd's log and at the right level.

#ifndef INCLUDE_F_LIBBPF_LOG_H_
#define INCLUDE_F_LIBBPF_LOG_H_

#include <string>
#include <string_view>

#include <spdlog/spdlog.h>

namespace f {

/// One libbpf message as fd logs it.
struct LibbpfLogLine {
  spdlog::level::level_enum level;
  std::string text;
};

/// How a libbpf message at `libbpf_level` (LIBBPF_WARN, LIBBPF_INFO,
/// LIBBPF_DEBUG as ints) is logged.
///
/// libbpf printed to stderr by itself, so its lines sat in fd's
/// journal between fd's own with no level. One of them reads like a
/// failure on every reload that worked: making the clsact qdisc for the
/// egress tracker or an endpoint asks the kernel to create it
/// exclusively, an interface that already has one answers EEXIST, and
/// libbpf prints the kernel's "Exclusivity flag on, cannot modify" at
/// WARN before fd treats EEXIST as "already there" and goes on. That
/// line is logged at debug, saying so; every other WARN stays a
/// warning.
auto ClassifyLibbpfMessage(int libbpf_level, std::string_view text)
    -> LibbpfLogLine;

/// Route libbpf's messages through `ClassifyLibbpfMessage` into spdlog.
/// Called once, at fd's start.
auto InstallLibbpfLogger() -> void;

}  // namespace f

#endif  // INCLUDE_F_LIBBPF_LOG_H_
