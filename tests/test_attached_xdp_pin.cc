/// @file test_attached_xdp_pin.cc
/// @brief Where fd pins what it attached, so the fd after it can adopt
///     it without reading programs by id (docs/architecture.md, rule 5).
///
/// The pin and the adoption need a kernel and bpffs and are proved on
/// the KVM guest (deploy/image/console_vm_chaos.py: fd killed five
/// times). What is held here is what needs neither.

#include <gtest/gtest.h>

#include <filesystem>
#include <string>

#include "f/bpf_loader.h"

namespace {

TEST(AttachedXdpPin, OnePinPerPortInADirectoryOfItsOwn) {
  EXPECT_EQ(f::AttachedXdpPin("/sys/fs/bpf/f", 3),
            "/sys/fs/bpf/f/attached/xdp-3");
  EXPECT_NE(f::AttachedXdpPin("/sys/fs/bpf/f", 3),
            f::AttachedXdpPin("/sys/fs/bpf/f", 4));
}

// Without a pin there is nothing to recognise, and the answer is the
// one an fd with no pin root gives: not fd's.
TEST(AttachedXdpPin, NoIncumbentIsNoAdoption) {
  // ifindex 0 is never an interface: nothing is attached there.
  const auto inc = f::QueryIncumbentXdp(0, "/nonexistent/pin/root");
  EXPECT_EQ(inc.id, 0u);
  EXPECT_FALSE(inc.pinned_by_fd);
}

TEST(AttachedXdpPin, ForgettingAPinThatIsNotThereIsHarmless) {
  const auto root = std::filesystem::temp_directory_path() /
                    "f_attached_pin_test";
  f::ForgetAttachedXdp(root.string(), 7);
  f::ForgetAttachedXdp("", 7);
  // Recording with no program is refused before it touches anything.
  f::RecordAttachedXdp(root.string(), 7, -1);
  EXPECT_FALSE(std::filesystem::exists(root / "attached"));
}

}  // namespace
