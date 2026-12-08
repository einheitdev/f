/// @file validate.h
/// @brief Structural validation of the system config model.
///
/// The rules here are the compile-time-shaped errors from the design:
/// a DHCP server on an interface that is also a DHCP client,
/// overlapping subnets across zones, a service bound to a nonexistent
/// zone, a zone with services but no interfaces. Each one is named,
/// located and refused.
///
/// Diagnostic codes are stable — they are what an operator greps for
/// and what tests assert on.
///
/// | code  | meaning                                              |
/// |-------|------------------------------------------------------|
/// | SC001 | duplicate zone name                                  |
/// | SC002 | duplicate interface name                             |
/// | SC003 | two interfaces claim the same hardware identity       |
/// | SC004 | f-addressed interface has no hardware identity to pin |
/// | SC005 | interface references an undeclared zone               |
/// | SC010 | malformed static address                             |
/// | SC011 | gateway that is not a neighbour on the port's subnet  |
/// | SC012 | overlapping subnets across zones                      |
/// | SC020 | service bound to a zone that does not exist           |
/// | SC021 | zone has services bound but no interfaces             |
/// | SC022 | DHCP server in a zone that also holds a DHCP client   |
/// | SC023 | more than one DHCP server bound to one zone           |
/// | SC024 | DHCP zone has no statically addressed interface       |
/// | SC025 | malformed DHCP range                                  |
/// | SC026 | DHCP range outside the zone's subnet                  |
/// | SC027 | bad or out-of-subnet reservation                      |
/// | SC028 | more than one DNS forwarder bound to one zone         |
/// | SC029 | zone asks for IPv6 RAs but nothing can send them      |
/// | SC030 | zone asks for full IPv6, which this build refuses     |
/// | SC031 | zone asks for IPv6 RAs but has no prefix to advertise |
/// | SC032 | IPv6 address on a port whose zone says v6 is off      |
/// | SC040 | malformed NTP upstream                                |
/// | SC041 | more than one NTP server bound to one zone            |
/// | SC042 | NTP server in a zone that also holds a DHCP client    |
/// | SC043 | NTP zone has no statically addressed interface        |
/// | SC044 | (warning) nothing is configured to set the clock      |
/// | SC045 | (warning) DNS rebind protection exempts no domain     |
/// | SC046 | (warning) `rebind_ok` listed while protection is off  |
/// | SC050 | malformed route destination or metric                 |
/// | SC051 | route with a missing or malformed next hop            |
/// | SC052 | route destination and next hop are different families |
/// | SC053 | route interface unknown, ambiguous, or required       |
/// | SC054 | nothing on this box can reach the route's next hop    |
/// | SC055 | (warning) two IPv4 default routes of one metric       |
/// | SC060 | malformed or out-of-range vlan id, or a stray parent  |
/// | SC061 | VLAN subinterface with a bad, missing or stacked parent|
/// | SC062 | (warning) VLAN subinterface in a zone: XDP cannot filter|
/// | SC070 | malformed log target: host, port or protocol          |
/// | SC071 | the same log collector listed twice                   |
/// | SC072 | (warning) a UDP log target drops lines silently        |
/// | SC080 | `addressing:` is neither `f` nor `external` (parse)    |
/// | SC081 | an externally addressed interface sets an address     |
/// | SC082 | a route rides on an externally addressed interface    |
/// | SC083 | hostname or timezone set while addressing is external |
/// | SC084 | `ipv6: ra` in a document with external interfaces     |
/// | SC085 | an f-addressed VLAN on an externally addressed parent  |

#ifndef INCLUDE_F_SYSCONFIG_VALIDATE_H_
#define INCLUDE_F_SYSCONFIG_VALIDATE_H_

#include "f/sysconfig/model.h"

namespace f::sysconfig {

/// Validate a parsed config. Never throws; collects every finding so
/// the operator fixes them in one pass.
auto Validate(const SystemConfig& cfg) -> ValidationResult;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_VALIDATE_H_
