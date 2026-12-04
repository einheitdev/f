/// @file libbpf_log.cc
/// @brief libbpf's own messages, in fd's log and at the right level.

#include "f/libbpf_log.h"

#include <cstdarg>
#include <cstdio>
#include <string>
#include <string_view>

#include <bpf/libbpf.h>
#include <spdlog/spdlog.h>

namespace f {

namespace {

// The kernel's extack for a qdisc created with NLM_F_EXCL where one
// exists (net/sched/sch_api.c), which libbpf prints before returning
// -EEXIST.
constexpr std::string_view kExclusive = "Exclusivity flag on";

auto Print(enum libbpf_print_level level, const char* format,
           va_list args) -> int {
  char buf[1024];
  const int n = std::vsnprintf(buf, sizeof(buf), format, args);
  if (n < 0) return n;
  const auto line = ClassifyLibbpfMessage(static_cast<int>(level), buf);
  spdlog::log(line.level, "{}", line.text);
  return n;
}

}  // namespace

auto ClassifyLibbpfMessage(int libbpf_level, std::string_view text)
    -> LibbpfLogLine {
  while (!text.empty() && (text.back() == '\n' || text.back() == ' ')) {
    text.remove_suffix(1);
  }
  if (text.find(kExclusive) != std::string_view::npos) {
    return {spdlog::level::debug,
            std::string(text) +
                " (the clsact qdisc is already there, which is fine: "
                "fd uses it as it is)"};
  }
  switch (libbpf_level) {
    case LIBBPF_WARN:
      return {spdlog::level::warn, std::string(text)};
    case LIBBPF_INFO:
      return {spdlog::level::info, std::string(text)};
    default:
      return {spdlog::level::debug, std::string(text)};
  }
}

auto InstallLibbpfLogger() -> void { libbpf_set_print(Print); }

}  // namespace f
