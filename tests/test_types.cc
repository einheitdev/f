/// @file test_types.cc
/// @brief Struct layout and size assertions for shared types.
///
/// Seven of these covered `LpmKey`, `RuleKey`, `RuleValue`,
/// `RuleCounter`, `FwConfig` and `Action` — the map ABI of
/// `bpf/fw.bpf.c`, the v0.1 single-program datapath. They were checking
/// that two halves of one deleted program agreed with each other.
///
/// What is left is the ABI that still has two sides: these structs are
/// how the daemon reads maps the FWL emitter declares, so a layout
/// change here is a real compiler/daemon disagreement.

#include <gtest/gtest.h>

#include <cstddef>

#include "f/types.h"

namespace f {

TEST(TypesTest, ConnKeySize) {
  EXPECT_EQ(sizeof(ConnKey), 16);
}

TEST(TypesTest, ConnValueSize) {
  EXPECT_EQ(sizeof(ConnValue), 24);
}

TEST(TypesTest, ConnValueFieldOffsets) {
  // Byte-compatible with the emitter's `struct fwl_conn_value` and with
  // `l7_abi.CT_VALUE_OFFSETS`. The L7 half sits where `packets`' high
  // half and the pad were, so a pin an older datapath made is adopted.
  EXPECT_EQ(offsetof(ConnValue, last_seen_ns), 0);
  EXPECT_EQ(offsetof(ConnValue, packets), 8);
  EXPECT_EQ(offsetof(ConnValue, l7_base), 12);
  EXPECT_EQ(offsetof(ConnValue, state), 16);
  EXPECT_EQ(offsetof(ConnValue, l7_state), 17);
  EXPECT_EQ(offsetof(ConnValue, l7_guard), 18);
  EXPECT_EQ(offsetof(ConnValue, l7_copies), 20);
  EXPECT_EQ(offsetof(ConnValue, l7_rule), 21);
  EXPECT_EQ(offsetof(ConnValue, l7_released), 22);
  EXPECT_EQ(sizeof(ConnValue), 24);
}

TEST(TypesTest, ConnKeyFieldOffsets) {
  // Byte-compatible with the emitter's `struct conn_key`. The daemon's
  // conntrack GC deletes by this key, so a disagreement does not fail
  // loudly — it sweeps the wrong entries, or none.
  EXPECT_EQ(offsetof(ConnKey, src_addr), 0);
  EXPECT_EQ(offsetof(ConnKey, dst_addr), 4);
  EXPECT_EQ(offsetof(ConnKey, src_port), 8);
  EXPECT_EQ(offsetof(ConnKey, dst_port), 10);
  EXPECT_EQ(offsetof(ConnKey, proto), 12);
}

TEST(TypesTest, ConnKey6FieldOffsets) {
  // Byte-compatible with the emitter's `struct fwl_conn_key6` (the
  // `conntrack6` map): the GC walks and deletes by it.
  EXPECT_EQ(sizeof(ConnKey6), 40);
  EXPECT_EQ(offsetof(ConnKey6, src_addr), 0);
  EXPECT_EQ(offsetof(ConnKey6, dst_addr), 16);
  EXPECT_EQ(offsetof(ConnKey6, src_port), 32);
  EXPECT_EQ(offsetof(ConnKey6, dst_port), 34);
  EXPECT_EQ(offsetof(ConnKey6, proto), 36);
}

TEST(TypesTest, FwlNatKeyFieldOffsets) {
  // Byte-compatible with the emitter's `struct fwl_nat_key`; `show nat`
  // and the mapping GC both read the shared `fwl_nat` map through it.
  EXPECT_EQ(sizeof(FwlNatKey), 16);
  EXPECT_EQ(offsetof(FwlNatKey, src_addr), 0);
  EXPECT_EQ(offsetof(FwlNatKey, dst_addr), 4);
  EXPECT_EQ(offsetof(FwlNatKey, src_port), 8);
  EXPECT_EQ(offsetof(FwlNatKey, dst_port), 10);
  EXPECT_EQ(offsetof(FwlNatKey, proto), 12);
}

TEST(TypesTest, FwlNatValueFieldOffsets) {
  EXPECT_EQ(offsetof(FwlNatValue, last_seen_ns), 0);
  EXPECT_EQ(offsetof(FwlNatValue, new_addr), 8);
  EXPECT_EQ(offsetof(FwlNatValue, new_port), 12);
  EXPECT_EQ(offsetof(FwlNatValue, nat_type), 14);
  // The emitter's `flags` (FWL_NAT_F_CHAIN), the value's last byte.
  EXPECT_EQ(offsetof(FwlNatValue, flags), 15);
  EXPECT_EQ(sizeof(FwlNatValue), 16);
}

TEST(TypesTest, FwlNat6KeyFieldOffsets) {
  // Byte-compatible with the emitter's `struct fwl_nat6_key`: the
  // mapping GC walks `fwl_nat6` and deletes by it.
  EXPECT_EQ(sizeof(FwlNat6Key), 40);
  EXPECT_EQ(offsetof(FwlNat6Key, src_addr), 0);
  EXPECT_EQ(offsetof(FwlNat6Key, dst_addr), 16);
  EXPECT_EQ(offsetof(FwlNat6Key, src_port), 32);
  EXPECT_EQ(offsetof(FwlNat6Key, dst_port), 34);
  EXPECT_EQ(offsetof(FwlNat6Key, proto), 36);
}

TEST(TypesTest, FwlNat6ValueFieldOffsets) {
  EXPECT_EQ(sizeof(FwlNat6Value), 32);
  EXPECT_EQ(offsetof(FwlNat6Value, last_seen_ns), 0);
  EXPECT_EQ(offsetof(FwlNat6Value, new_addr), 8);
  EXPECT_EQ(offsetof(FwlNat6Value, new_port), 24);
  EXPECT_EQ(offsetof(FwlNat6Value, nat_type), 26);
  EXPECT_EQ(sizeof(FwlNat6Cfg), 16);
}

TEST(TypesTest, EndpointAddrValueFieldOffsets) {
  // Byte-compatible with the emitter's `struct fwl_ep_addr` (IV-A3) and
  // with fwl/endpoint_addrs.py encode_value, which the oracles use.
  EXPECT_EQ(sizeof(EndpointAddrValue), 24);
  EXPECT_EQ(offsetof(EndpointAddrValue, ifindex), 0);
  EXPECT_EQ(offsetof(EndpointAddrValue, ident), 4);
  EXPECT_EQ(offsetof(EndpointAddrValue, zone), 8);
  EXPECT_EQ(offsetof(EndpointAddrValue, mac), 12);
  EXPECT_EQ(offsetof(EndpointAddrValue, host_mac), 18);
}

TEST(TypesTest, ProtoValues) {
  EXPECT_EQ(static_cast<uint8_t>(Proto::kAny), 0);
  EXPECT_EQ(static_cast<uint8_t>(Proto::kIcmp), 1);
  EXPECT_EQ(static_cast<uint8_t>(Proto::kTcp), 6);
  EXPECT_EQ(static_cast<uint8_t>(Proto::kUdp), 17);
}

}  // namespace f
