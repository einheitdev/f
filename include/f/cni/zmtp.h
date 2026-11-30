/// @file zmtp.h
/// @brief One request to `fd`'s control socket, without libzmq.
///
/// `fd` serves a ZMQ REP socket on `ipc:///run/f/control.sock`. f-cni
/// runs on the node itself -- the container runtime execs it from
/// `/opt/cni/bin` -- where nothing guarantees a libzmq, let alone the
/// version `fd` was built against, so f-cni is a static binary and
/// speaks the protocol itself. It needs exactly one exchange: connect
/// the Unix socket, ZMTP 3 greeting with the NULL mechanism, a READY
/// command naming the socket type REQ, then one request (an empty
/// delimiter frame and the body) and one reply in the same shape.
/// That is RFC 23 (ZMTP 3.0) and RFC 28 (REQ/REP) and nothing else: no
/// security mechanism, no heartbeats, no reconnect.
///
/// `tests/test_cni_zmtp.cc` holds this against a real libzmq REP socket,
/// which is the only test of a protocol implementation worth having.

#ifndef INCLUDE_F_CNI_ZMTP_H_
#define INCLUDE_F_CNI_ZMTP_H_

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>

namespace f::cni {

/// Why a request failed: no answer at all (the daemon is not there, or
/// did not answer in time), or an answer that was not ZMTP.
struct ZmtpError {
  /// True when `fd` could not be reached or did not answer in time: the
  /// caller should treat it as "try again later".
  bool unreachable = true;
  std::string message;
};

/// Send `request` to the REP socket at `socket_path` and return the
/// reply body. `timeout_ms` bounds each read and write.
auto ZmtpRequest(const std::string& socket_path, std::string_view request,
                 int timeout_ms) -> std::expected<std::string, ZmtpError>;

}  // namespace f::cni

#endif  // INCLUDE_F_CNI_ZMTP_H_
