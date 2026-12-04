/// @file test_libbpf_log.cc
/// @brief libbpf's messages in fd's log: the qdisc-exists line is not
/// a warning, everything else keeps its level.

#include <gtest/gtest.h>

#include <bpf/libbpf.h>

#include "f/libbpf_log.h"

namespace f {
namespace {

TEST(LibbpfLog, AnExistingQdiscIsNotAWarning) {
  const auto line = ClassifyLibbpfMessage(
      LIBBPF_WARN,
      "libbpf: Kernel error message: Exclusivity flag on, cannot "
      "modify\n");
  EXPECT_EQ(line.level, spdlog::level::debug);
  EXPECT_NE(line.text.find("already there"), std::string::npos);
  EXPECT_EQ(line.text.find('\n'), std::string::npos);
}

TEST(LibbpfLog, OtherWarningsStayWarnings) {
  const auto line = ClassifyLibbpfMessage(
      LIBBPF_WARN, "libbpf: prog 'x': failed to load: -13\n");
  EXPECT_EQ(line.level, spdlog::level::warn);
  EXPECT_EQ(line.text, "libbpf: prog 'x': failed to load: -13");
}

TEST(LibbpfLog, LevelsMap) {
  EXPECT_EQ(ClassifyLibbpfMessage(LIBBPF_INFO, "i").level,
            spdlog::level::info);
  EXPECT_EQ(ClassifyLibbpfMessage(LIBBPF_DEBUG, "d").level,
            spdlog::level::debug);
}

}  // namespace
}  // namespace f
