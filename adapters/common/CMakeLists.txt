# What both clients know about a policy text, with no Crow, no ZMQ and
# no libbpf behind it: the rule builder's forms and the FWL they are
# (`policy_builder`), table and zone declarations (`policy_tables`,
# `policy_zones`), and the diff, check and tests a change goes through
# before it is applied (`policy_check`).
#
# It was the console's alone, and `einheit-f` had a second, smaller
# vocabulary of its own. One library, linked by both adapters, so a
# rule written at the console is the rule the CLI writes and a policy
# one of them refuses is refused by the other.
add_library(einheit_adapter_fw_policy STATIC
  src/policy_builder.cc
  src/policy_check.cc
  src/policy_forwards.cc
  src/policy_tables.cc
  src/policy_verdict.cc
  src/policy_zones.cc
  # Where the console listens, and whether the LAN and the uplink
  # have become one network: the console and the CLI both ask.
  src/console_listen.cc
)

target_include_directories(einheit_adapter_fw_policy PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# What the feature switches (`f/sysconfig/features.h`) mean for the two
# clients: which CLI commands and which console surfaces exist on this
# box. Its own library because it needs nothing of the policy and the
# console's views link it without the CLI.
add_library(einheit_adapter_fw_features STATIC
  src/feature_gate.cc
  # The DHCP servers as both clients show them. It rides here because
  # it needs what this library needs (the system model and JSON) and
  # both adapters already link it.
  src/dhcp_view.cc
  # Which zone an address lives in, for a forward's target: the system
  # model answers it for both clients.
  src/zone_holding.cc
  # The metrics endpoint as both clients show and change it.
  src/metrics_view.cc
  # A period of time in one grammar: the console's time range picker
  # and the CLI's `show log since ... until ...`.
  src/time_range.cc
)

target_include_directories(einheit_adapter_fw_features PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(einheit_adapter_fw_features PUBLIC
  libf-sysconfig
  nlohmann_json::nlohmann_json
  OpenSSL::Crypto
)

target_link_libraries(einheit_adapter_fw_policy PUBLIC
  libf-policy
  libf-sha256
  nlohmann_json::nlohmann_json
)
