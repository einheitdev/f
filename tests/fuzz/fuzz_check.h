/// @file fuzz_check.h
/// @brief An invariant a fuzz target holds the code to: a violation
/// aborts, which libFuzzer reports as a crash with its input.

#ifndef TESTS_FUZZ_FUZZ_CHECK_H_
#define TESTS_FUZZ_FUZZ_CHECK_H_

#include <cstdlib>
#include <iostream>
#include <source_location>

namespace f::l7::fuzz {

/// Aborts unless `ok`, naming the line of the check.
inline void Check(bool ok,
                  std::source_location at = std::source_location::current()) {
  if (!ok) {
    std::cerr << at.file_name() << ":" << at.line() << ": invariant failed\n";
    std::abort();
  }
}

}  // namespace f::l7::fuzz

#endif  // TESTS_FUZZ_FUZZ_CHECK_H_
