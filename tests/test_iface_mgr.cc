/// @file test_iface_mgr.cc
/// @brief IfaceMgr records every attached interface, not the first 16.
///
/// RELEASE_GAP_MAP.md IV-B. The record was `IfAttach interfaces[16]`
/// and both fill loops broke silently at the seventeenth, so status,
/// EngineStop's detach and neighbour resolution all saw a subset. A
/// Kubernetes node runs one veth per pod, 110 by default.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "f/iface_mgr.h"

namespace f {
namespace {

TEST(IfaceMgrTest, RecordsWellPastSixteen) {
  IfaceMgr m;
  std::vector<int> idx;
  // ifindex 1 is loopback on every Linux host; repeated, it stands in
  // for 110 attachments without needing 110 real devices.
  for (int i = 0; i < 110; i++) idx.push_back(1);
  m.Record(idx);
  EXPECT_EQ(m.count(), 110u);
  const auto j = m.GetState();
  EXPECT_EQ(j["count"].get<uint32_t>(), 110u);
  EXPECT_EQ(j["interfaces"].size(), 110u);
  EXPECT_EQ(j["interfaces"][109]["ifindex"].get<int>(), 1);
}

TEST(IfaceMgrTest, RecordReplacesRatherThanAppends) {
  // A reload re-records; a stale tail would make EngineStop detach
  // interfaces the new bundle never attached.
  IfaceMgr m;
  m.Record({1, 1, 1});
  m.Record({1});
  EXPECT_EQ(m.count(), 1u);
}

TEST(IfaceMgrTest, AVanishedInterfaceIsStillCountedAndNamed) {
  IfaceMgr m;
  m.Record({0x7ffffff0});
  ASSERT_EQ(m.count(), 1u);
  EXPECT_EQ(std::string(m.interfaces[0].name),
            "if" + std::to_string(0x7ffffff0));
}

}  // namespace
}  // namespace f
