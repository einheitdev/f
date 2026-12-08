/// @file f_probe.cc
/// @brief f-probe: path probes the console's Diagnostics runs without
/// privilege. See include/f/probe.h.

#include <cstdio>
#include <string>
#include <vector>

#include "f/probe.h"

auto main(int argc, char** argv) -> int {
  std::vector<std::string> args(argv + 1, argv + argc);
  if (args.empty() || args.front() != "trace") {
    std::fputs(
        "usage: f-probe trace [-4|-6] [-n] [-c CYCLES] [-m HOPS] "
        "[-i MS] [-W MS] [-I ADDRESS] [--] TARGET\n",
        stderr);
    return 2;
  }
  args.erase(args.begin());
  const auto opts = f::probe::ParseTraceArgs(args);
  if (!opts) {
    std::fprintf(stderr, "f-probe: %s\n", opts.error().c_str());
    return 2;
  }
  const auto ran = f::probe::RunTrace(*opts, [](const std::string& line) {
    std::fputs(line.c_str(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
  });
  if (!ran) {
    std::fprintf(stderr, "f-probe: %s\n", ran.error().c_str());
    return 1;
  }
  return 0;
}
