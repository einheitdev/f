/// @file test_fw_command_spec.cc
/// @brief The spec lookup the render tests share cannot dangle.
///
/// `ProductAdapter::Commands()` returns by value. The render tests used
/// to find a spec by looping over that temporary and returning `&c`,
/// which pointed into freed memory by the time RenderResponse read
/// `wire_command`. It passed whenever the allocator had not yet reused
/// the block, and on CI it occasionally rendered nothing at all. The
/// first half of this file makes that shape a compile error; the second
/// shows the spec found is one that outlives the lookup.

#include <gtest/gtest.h>

#include <string>
#include <utility>
#include <vector>

#include "adapters/fw/adapter.h"
#include "einheit/cli/command_tree.h"
#include "support/command_spec.h"

namespace {

namespace cli = einheit::cli;

using Specs = std::vector<cli::CommandSpec>;

template <typename V>
concept CanFindIn = requires(V&& v) {
  f::test::FindSpec(std::forward<V>(v), std::string{});
  // cpplint reads a requires-expression as a block.
  // NOLINTNEXTLINE(readability/braces)
};

// A held vector is fine to look up in.
static_assert(CanFindIn<Specs&>);
static_assert(CanFindIn<const Specs&>);
// `FindSpec(adapter->Commands(), ...)` must not compile: the pointer
// would outlive the temporary it points into.
static_assert(!CanFindIn<Specs>);
static_assert(!CanFindIn<Specs&&>);

TEST(FindSpec, FindsTheCommandInTheHeldVector) {
  auto adapter = einheit::adapters::fw::NewFwAdapter();
  const auto commands = adapter->Commands();
  const auto* spec = f::test::FindSpec(commands, "show leases");
  ASSERT_NE(spec, nullptr);
  EXPECT_EQ(spec->wire_command, "show_leases");
  EXPECT_GE(spec, commands.data());
  EXPECT_LT(spec, commands.data() + commands.size())
      << "the pointer must be into the vector the caller holds";
}

TEST(FindSpec, AnUnknownPathIsNull) {
  auto adapter = einheit::adapters::fw::NewFwAdapter();
  const auto commands = adapter->Commands();
  EXPECT_EQ(f::test::FindSpec(commands, "show no such thing"), nullptr);
}

TEST(FindSpec, TheSpecSurvivesFurtherAllocation) {
  // The shape of the CI failure: look up, then allocate before reading.
  // Under the old helper this read freed memory; ASan reports it as a
  // heap-use-after-free, and MALLOC_PERTURB_ turns it into the empty
  // render CI saw.
  auto adapter = einheit::adapters::fw::NewFwAdapter();
  const auto commands = adapter->Commands();
  const auto* spec = f::test::FindSpec(commands, "show leases");
  ASSERT_NE(spec, nullptr);
  std::vector<std::string> churn;
  for (int i = 0; i < 1000; ++i) churn.emplace_back(64, 'x');
  EXPECT_EQ(spec->wire_command, "show_leases");
}

}  // namespace
