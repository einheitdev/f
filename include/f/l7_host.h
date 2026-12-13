/// @file l7_host.h
/// @brief fwd's half of f-l7 (LAYER7_PHASE1.md milestone 4): it listens
/// on the handoff socket, makes f-l7's raw sockets, hands f-l7 the
/// bundle's park (f/l7/handoff.h), and reads the drop events f-l7 sends
/// back.
///
/// fwd keeps everything f-l7 needs a privilege for: the maps are its
/// bundle's, the raw sockets are made here with `SO_MARK`, and f-l7
/// gets descriptors. A handoff goes out when f-l7 connects and after
/// every load of a bundle that holds flows (`Offer`). The mark is also
/// written into `fwl_l7_cfg`, where the egress tracker reads it.

#ifndef INCLUDE_F_L7_HOST_H_
#define INCLUDE_F_L7_HOST_H_

#include <sys/types.h>

#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/bpf_loader.h"
#include "f/drop_events.h"

namespace f {

struct L7Settings {
  bool enabled = false;
  uint32_t mark = 0;
  std::string socket;
  /// The group allowed to connect; empty or unknown: owner only.
  std::string group;
};

/// Reads a file whole (the table files the ruleset names), or nothing.
using L7FileReader =
    std::function<std::optional<std::string>(const std::string& path)>;

/// The handoff document for a loaded bundle: the ruleset, the entries
/// of every table it names (read with `read`; one that cannot be read
/// is left out, which f-l7 refuses unless the table is writable), the
/// mark, the zones. Null when the bundle holds no flows or its
/// `l7.json` cannot be read.
auto L7OfferDocument(const ZoneBundleHandles& bundle,
                     const std::string& bundle_dir, uint32_t mark,
                     const L7FileReader& read) -> nlohmann::json;

class L7Host {
 public:
  L7Host() = default;
  L7Host(const L7Host&) = delete;
  auto operator=(const L7Host&) -> L7Host& = delete;
  L7Host(L7Host&&) = delete;
  auto operator=(L7Host&&) -> L7Host& = delete;
  ~L7Host();

  /// Listens and makes the raw sockets; nothing when not enabled.
  auto Start(const L7Settings& settings) -> std::expected<void, std::string>;
  /// Closes everything.
  void Stop();

  [[nodiscard]] auto Enabled() const -> bool { return settings_.enabled; }

  /// What to hand f-l7 from the bundle just loaded: sent now to a
  /// connected f-l7, and to the next one that connects.
  void Offer(const ZoneBundleHandles& bundle, const std::string& bundle_dir);

  /// The descriptors the engine's loop polls; -1 when there is none.
  [[nodiscard]] auto ListenFd() const -> int { return listen_fd_; }
  [[nodiscard]] auto PeerFd() const -> int { return peer_fd_; }
  [[nodiscard]] auto DropsFd() const -> int { return drops_fd_; }

  /// The listening socket is readable: take the connection (it replaces
  /// an earlier one) and hand it the current offer.
  void OnListen();
  /// The peer's socket is readable: f-l7 went away (it never writes).
  void OnPeer();
  /// Every drop event waiting, decoded; the count refused.
  auto DrainDrops(std::vector<DropRecord>* out) const -> size_t;

  /// For status: connected or not, handoffs sent, the last error.
  [[nodiscard]] auto Status() const -> nlohmann::json;

 private:
  void SendOffer();
  void DropPeer();

  L7Settings settings_;
  int listen_fd_ = -1;
  int peer_fd_ = -1;
  int drops_fd_ = -1;
  int peer_drops_fd_ = -1;
  int raw4_ = -1;
  int raw6_ = -1;
  nlohmann::json offer_;
  std::vector<std::pair<std::string, int>> offer_fds_;
  uint64_t handoffs_ = 0;
  uint64_t connections_ = 0;
  std::string last_error_;
};

}  // namespace f

#endif  // INCLUDE_F_L7_HOST_H_
