/// @file command_spec.h
/// @brief Finding an adapter's CommandSpec by path, without dangling.
///
/// `ProductAdapter::Commands()` returns its vector by value. A helper
/// that loops over `adapter->Commands()` and returns `&c` hands back a
/// pointer into a temporary that is destroyed before the caller reads
/// it. Most of the time the freed memory still holds the old bytes and
/// the test passes; when the allocator has reused it, `wire_command`
/// matches nothing, RenderResponse renders nothing, and the test fails
/// with empty output. Keep the vector alive and look up into it here;
/// the rvalue overload is deleted so the old mistake does not compile.

#ifndef TESTS_SUPPORT_COMMAND_SPEC_H_
#define TESTS_SUPPORT_COMMAND_SPEC_H_

#include <string_view>
#include <vector>

#include "einheit/cli/command_tree.h"

namespace f::test {

/// The spec whose path is `path`, or nullptr.
/// @param commands The adapter's commands, held by the caller for as
///   long as the returned pointer is used.
/// @param path Space-separated command path, e.g. "show leases".
/// @returns A pointer into `commands`, or nullptr when none matches.
inline auto FindSpec(const std::vector<einheit::cli::CommandSpec>& commands,
                     std::string_view path)
    -> const einheit::cli::CommandSpec* {
  for (const auto& c : commands) {
    if (c.path == path) return &c;
  }
  return nullptr;
}

/// Deleted: the pointer would outlive the vector it points into.
/// Write `commands_ = adapter_->Commands();` and look up in that.
auto FindSpec(std::vector<einheit::cli::CommandSpec>&& commands,
              std::string_view path)
    -> const einheit::cli::CommandSpec* = delete;

}  // namespace f::test

#endif  // TESTS_SUPPORT_COMMAND_SPEC_H_
