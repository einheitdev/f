/// @file test_sysconfig_run.cc
/// @brief Helper programs as argument vectors: a word is one argument
/// whatever is in it, and no shell ever reads it.

#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "f/sysconfig/run.h"

namespace f::sysconfig {
namespace {

TEST(RunArgv, AWordIsOneArgumentAndNoShellReadsIt) {
  // What a shell would act on is printed as it is.
  const auto [rc, out] = RunArgv(
      {"printf", "%s|", "$(id)", "`id`", "a; echo b", "x > /tmp/y", "*"},
      Output::kStdout);
  EXPECT_EQ(rc, 0);
  EXPECT_EQ(out, "$(id)|`id`|a; echo b|x > /tmp/y|*|");
}

TEST(RunArgv, ExitStatusOutputAndWhatIsKept) {
  EXPECT_EQ(RunArgv({"false"}, Output::kStdout).first, 1);
  const auto both = RunArgv({"sh", "-c", "echo out; echo err >&2; exit 3"},
                            Output::kBoth);
  EXPECT_EQ(both.first, 3);
  EXPECT_EQ(both.second, "out\nerr\n");
  const auto only = RunArgv({"sh", "-c", "echo out; echo err >&2"},
                            Output::kStdout);
  EXPECT_EQ(only.second, "out\n");
  // Nothing to read: standard input is /dev/null.
  EXPECT_EQ(RunArgv({"cat"}, Output::kStdout), std::make_pair(0, ""));
  // A program that is not there, and no program at all.
  EXPECT_EQ(RunArgv({"no-such-program-anywhere"}, Output::kBoth).first,
            127);
  EXPECT_EQ(RunArgv({}, Output::kBoth).first, 127);
}

TEST(FillArgv, TheValueGoesWhereTheTemplateSaysAndStaysOneWord) {
  EXPECT_EQ(FillArgv({"systemctl", "show", "{}", "-p", "Result"},
                     "f-dnsmasq.service"),
            (std::vector<std::string>{"systemctl", "show",
                                      "f-dnsmasq.service", "-p",
                                      "Result"}));
  EXPECT_EQ(FillArgv({"x", "--unit={}.{}"}, "a b; c"),
            (std::vector<std::string>{"x", "--unit=a b; c.a b; c"}));
  EXPECT_EQ(FillArgv({"echo", "active"}, "u"),
            (std::vector<std::string>{"echo", "active"}));
  EXPECT_EQ(FillArgv({"{}"}, "{}"), (std::vector<std::string>{"{}"}));
}

TEST(SplitWords, ACommandLineIsItsWordsWithNoQuoting) {
  EXPECT_EQ(SplitWords("  chronyc -n\ttracking "),
            (std::vector<std::string>{"chronyc", "-n", "tracking"}));
  EXPECT_TRUE(SplitWords("").empty());
  EXPECT_EQ(SplitWords("echo 'a b'"),
            (std::vector<std::string>{"echo", "'a", "b'"}));
}

}  // namespace
}  // namespace f::sysconfig
