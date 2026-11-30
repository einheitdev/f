/// @file f_cni.cc
/// @brief f-cni, the CNI plugin: one invocation, one verb.
///
/// The container runtime runs this from /opt/cni/bin with the verb in
/// CNI_COMMAND and the configuration on stdin (include/f/cni/plugin.h).
/// It is linked statically: it runs on the node, outside f's image,
/// where the libraries f was built against may not exist.

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <iterator>
#include <string>

#include "f/cni/dataplane.h"
#include "f/cni/plugin.h"

int main() {
  std::string input((std::istreambuf_iterator<char>(std::cin)),
                    std::istreambuf_iterator<char>());
  auto dataplane = f::cni::MakeLinuxDataplane();
  f::cni::Plugin plugin(*dataplane, f::cni::ZmtpFdCall());
  const auto out = plugin.Run(
      [](const char* name) { return std::getenv(name); }, input);
  std::fputs(out.stdout_text.c_str(), stdout);
  std::fputs(out.stderr_text.c_str(), stderr);
  return out.exit_code;
}
