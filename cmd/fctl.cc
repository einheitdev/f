/// @file fctl.cc
/// @brief CLI tool for controlling the fd engine via ZMQ.

#include <signal.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <format>
#include <print>
#include <string>
#include <thread>

#include <CLI/CLI.hpp>
#include <nlohmann/json.hpp>
#include <zmq.hpp>

#include "f/control_socket.h"
#include "f/engine.h"
#include "f/health.h"
#include "f/protocol.h"

namespace {

/// The reply for a socket that gave no answer: why, as
/// `f/control_socket.h` words it, with the machine name of the reason
/// beside it and, for a refusal, the command that fixes it.
auto Unreachable(f::Reach reach, const std::string& addr) -> std::string {
  std::string text = f::ReachText(reach, addr, "fd");
  if (reach == f::Reach::kPermissionDenied) {
    text += std::format(
        ". Fix: sudo usermod -aG {} $USER, then log in again; or run "
        "fctl with sudo",
        f::kDefaultControlGroup);
  }
  return nlohmann::json{{"error", text},
                        {"reason", std::string(f::ReachName(reach))}}
      .dump();
}

auto SendCmd(const std::string& addr, f::Cmd cmd,
             const std::string& payload = "", int timeout_ms = 3000)
    -> std::string {
  // Asked of the socket file before anything is sent. A socket this
  // user may not open makes ZMQ retry in silence, and three seconds
  // later the answer used to be "is fd running?" about a daemon that
  // was.
  if (const auto reach = f::CheckSocketFile(addr);
      reach != f::Reach::kReachable) {
    return Unreachable(reach, addr);
  }
  zmq::context_t ctx(1);
  zmq::socket_t sock(ctx, zmq::socket_type::req);
  sock.set(zmq::sockopt::linger, 0);
  sock.set(zmq::sockopt::rcvtimeo, timeout_ms);
  sock.set(zmq::sockopt::sndtimeo, timeout_ms);

  try {
    sock.connect(addr);
  } catch (const zmq::error_t& e) {
    return std::format(
        "{{\"error\":\"connect: {}\"}}", e.what());
  }

  std::string msg;
  msg += static_cast<char>(static_cast<uint8_t>(cmd));
  msg += payload;

  zmq::message_t req(msg.size());
  std::memcpy(req.data(), msg.data(), msg.size());
  if (!sock.send(req, zmq::send_flags::none)) {
    return R"({"error":"send failed"})";
  }

  zmq::message_t reply;
  if (!sock.recv(reply, zmq::recv_flags::none)) {
    // Nothing bound, refused, or accepted and silent: one connect(2)
    // tells them apart.
    return Unreachable(f::DiagnoseSilence(addr), addr);
  }

  return std::string(
      static_cast<char*>(reply.data()), reply.size());
}

}  // namespace

int main(int argc, char** argv) {
  CLI::App app{"fctl — firewall engine control"};
  app.require_subcommand(1);
  app.fallthrough();

  std::string socket_addr =
      "ipc:///run/f/control.sock";
  app.add_option("-s,--socket", socket_addr,
                 "ZMQ IPC address");

  app.add_subcommand("status",
      "Show engine status (exit 2 if fd does not answer)");
  auto* health = app.add_subcommand("health",
      "Probe: exit 0 if the datapath is armed, 1 if fd answers but is "
      "not filtering, 2 if fd does not answer");
  bool quiet = false;
  health->add_flag("-q,--quiet", quiet, "Print nothing; exit status only");
  auto* l7 = app.add_subcommand(
      "l7", "f-l7, which decides connections by name: whether it is up, "
            "its heartbeat, what each zone holds, its counters "
            "(`status` carries the same under `l7`)");
  bool l7_flows = false;
  std::string l7_name;
  l7->add_flag("--flows", l7_flows,
               "The flows held or decided by name instead");
  l7->add_option("--name", l7_name,
                 "With --flows: only those whose name matches "
                 "(*.example.com, or part of a name)");
  app.add_subcommand("stop", "Stop engine");
  auto* load = app.add_subcommand(
      "load", "Load an already-compiled bundle under the compiled "
              "directory and make it current (no compile)");
  std::string load_version;
  load->add_option("version", load_version,
                   "The bundle's directory name, e.g. v-20261130T1015Z")
      ->required();

  CLI11_PARSE(app, argc, argv);

  auto* sub = app.get_subcommands().front();
  auto name = sub->get_name();

  if (name == "status") {
    const std::string reply = SendCmd(socket_addr, f::Cmd::kGetStatus);
    std::println("{}", reply);
    // The reply is printed either way, but a timeout is not a status:
    // scripts were told "0" for a daemon that never answered.
    const auto h = f::JudgeHealth(reply);
    return h.code == f::HealthCode::kUnreachable
               ? static_cast<int>(f::HealthCode::kUnreachable)
               : 0;
  }

  if (name == "l7") {
    nlohmann::json ask = nlohmann::json::object();
    if (l7_flows || !l7_name.empty()) {
      ask = {{"flows", true}, {"name", l7_name}};
    }
    const std::string reply = SendCmd(
        socket_addr, f::Cmd::kGetL7, ask.empty() ? "" : ask.dump());
    std::println("{}", reply);
    return reply.find("\"error\"") == std::string::npos ? 0 : 1;
  }

  if (name == "health") {
    const auto h =
        f::JudgeHealth(SendCmd(socket_addr, f::Cmd::kGetStatus));
    if (!quiet) {
      std::println(h.code == f::HealthCode::kHealthy ? stdout : stderr,
                   "{}: {}",
                   h.code == f::HealthCode::kHealthy ? "healthy"
                                                     : "unhealthy",
                   h.reason);
    }
    return static_cast<int>(h.code);
  }

  if (name == "load") {
    const std::string reply =
        SendCmd(socket_addr, f::Cmd::kLoadBundle,
                nlohmann::json{{"version", load_version}}.dump(),
                120000);
    std::println("{}", reply);
    return reply.find("\"error\"") == std::string::npos ? 0 : 1;
  }

  if (name == "stop") {
    auto resp = SendCmd(
        socket_addr, f::Cmd::kStop);
    std::println("{}", resp);
    // Wait for process to exit.
    int pid = f::ReadPidFile(f::kEnginePidPath);
    if (pid > 0) {
      for (int i = 0; i < 50; i++) {
        std::this_thread::sleep_for(
            std::chrono::milliseconds(100));
        if (!f::IsProcessRunning(pid)) {
          std::println("Engine stopped (pid {}).", pid);
          return 0;
        }
      }
      std::println(stderr,
          "Engine did not exit (pid {}).", pid);
      return 1;
    }
    return 0;
  }

  return 0;
}
