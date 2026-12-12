/// @file replay_main.cc
/// @brief A `main` for a fuzz target without libFuzzer: runs the
/// target once on every file under the paths it is given. ctest runs
/// each target over its seed corpus this way in every build, so a
/// corpus entry that once crashed stays a regression test.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <iostream>
#include <span>
#include <vector>

extern "C" auto LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) -> int;

namespace {

auto RunFile(const std::filesystem::path& path) -> bool {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    std::cerr << "cannot read " << path.string() << "\n";
    return false;
  }
  std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                             std::istreambuf_iterator<char>());
  LLVMFuzzerTestOneInput(bytes.data(), bytes.size());
  return true;
}

}  // namespace

auto main(int argc, char** argv) -> int {
  size_t files = 0;
  for (const char* arg :
       std::span(argv, static_cast<size_t>(argc)).subspan(1)) {
    std::filesystem::path root(arg);
    if (std::filesystem::is_directory(root)) {
      for (const auto& entry :
           std::filesystem::recursive_directory_iterator(root)) {
        if (!entry.is_regular_file()) {
          continue;
        }
        if (!RunFile(entry.path())) {
          return 1;
        }
        ++files;
      }
    } else {
      if (!RunFile(root)) {
        return 1;
      }
      ++files;
    }
  }
  std::cout << "replayed " << files << " inputs\n";
  return files > 0 ? 0 : 1;
}
