/// @file metrics_view.cc
/// @brief The metrics endpoint for both clients. See metrics_view.h.

#include "adapters/fw/metrics_view.h"

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <format>

namespace einheit::adapters::fw {
namespace {

auto Switch(const std::string& word) -> std::optional<bool> {
  if (word == "on" || word == "yes" || word == "true") return true;
  if (word == "off" || word == "no" || word == "false") return false;
  return std::nullopt;
}

auto Base64(const unsigned char* data, int n) -> std::string {
  std::string out(static_cast<size_t>(4 * ((n + 2) / 3)), '\0');
  const int len = EVP_EncodeBlock(
      reinterpret_cast<unsigned char*>(out.data()), data, n);
  out.resize(static_cast<size_t>(len));
  return out;
}

}  // namespace

auto ApplyMetricsWords(const std::vector<std::string>& words,
                       f::sysconfig::MetricsConfig* m)
    -> std::expected<void, std::string> {
  if (words.empty()) {
    return std::unexpected(
        "set metrics enabled on|off | port <n> | bind <address>|"
        "management | tls on|off | auth on|off");
  }
  auto next = *m;
  for (size_t i = 0; i < words.size(); i += 2) {
    const auto& key = words[i];
    if (i + 1 >= words.size()) {
      return std::unexpected(std::format("'{}' needs a value", key));
    }
    const auto& value = words[i + 1];
    if (key == "enabled" || key == "tls" || key == "auth") {
      const auto on = Switch(value);
      if (!on) {
        return std::unexpected(
            std::format("{} is on or off, not '{}'", key, value));
      }
      (key == "enabled" ? next.enabled
                        : key == "tls" ? next.tls : next.auth) = *on;
    } else if (key == "port") {
      if (value.empty() || value.size() > 5 ||
          value.find_first_not_of("0123456789") != std::string::npos) {
        return std::unexpected(
            std::format("port '{}' is not a number", value));
      }
      next.port = std::stoi(value);
    } else if (key == "bind") {
      if (value == "management") {
        next.bind.clear();
      } else {
        in_addr a{};
        if (::inet_pton(AF_INET, value.c_str(), &a) != 1) {
          return std::unexpected(std::format(
              "bind '{}' is not an IPv4 address or `management`", value));
        }
        next.bind = value;
      }
    } else {
      return std::unexpected(std::format(
          "unknown setting '{}': enabled, port, bind, tls or auth", key));
    }
  }
  next.stated = true;
  *m = next;
  return {};
}

auto ScrapeConfig(const std::string& host, int port, bool tls, bool auth)
    -> std::string {
  std::string out =
      "scrape_configs:\n"
      "  - job_name: f\n";
  if (tls) {
    out +=
        "    scheme: https\n"
        "    tls_config:\n"
        "      # The console's certificate (Settings, Console).\n"
        "      ca_file: /etc/prometheus/f-console.crt\n";
  }
  if (auth) {
    out +=
        "    basic_auth:\n"
        "      username: prometheus\n"
        "      password_file: /etc/prometheus/f-metrics.password\n";
  }
  out += std::format(
      "    static_configs:\n"
      "      - targets: ['{}:{}']\n",
      host, port);
  return out;
}

auto MetricsView(const f::sysconfig::MetricsConfig& m, bool feature,
                 const std::string& listen_address,
                 const std::string& listen_zone, const std::string& why)
    -> nlohmann::json {
  const std::string host = !m.bind.empty() ? m.bind : listen_address;
  // ChooseListen says it of the console; the rule is the same.
  std::string said = why;
  for (const std::string from : {"the console is", "the console "}) {
    for (auto at = said.find(from); at != std::string::npos;
         at = said.find(from, at)) {
      const std::string to =
          from == "the console is" ? "metrics are" : "metrics ";
      said.replace(at, from.size(), to);
      at += to.size();
    }
  }
  const bool loopback = host.empty() || host.starts_with("127.");
  nlohmann::json j = {
      {"enabled", m.enabled},
      {"port", m.port},
      {"tls", m.tls},
      {"auth", m.auth},
      {"bind", m.bind},
      {"feature", feature},
      {"listen", host.empty() ? std::string("127.0.0.1") : host},
      {"listen_zone", m.bind.empty() ? listen_zone : std::string()},
      {"why", m.bind.empty() ? said
                             : std::string("metrics.bind names it")},
      {"admitted", !loopback},
  };
  const auto shown = host.empty() ? std::string("127.0.0.1") : host;
  j["url"] = std::format("{}://{}:{}/metrics", m.tls ? "https" : "http",
                         shown, m.port);
  j["scrape_config"] = ScrapeConfig(shown, m.port, m.tls, m.auth);
  return j;
}

auto HashMetricsPassword(std::string_view password, int iterations)
    -> std::expected<std::string, std::string> {
  if (password.empty()) return std::unexpected("the password is empty");
  if (password.size() > 256) {
    return std::unexpected("the password is over 256 bytes");
  }
  std::array<unsigned char, 16> salt{};
  if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
    return std::unexpected("no random bytes for the salt");
  }
  std::array<unsigned char, 32> digest{};
  if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                        salt.data(), static_cast<int>(salt.size()),
                        iterations, EVP_sha256(),
                        static_cast<int>(digest.size()),
                        digest.data()) != 1) {
    return std::unexpected("PBKDF2 failed");
  }
  return std::format("pbkdf2-sha256${}${}${}", iterations,
                     Base64(salt.data(), static_cast<int>(salt.size())),
                     Base64(digest.data(),
                            static_cast<int>(digest.size())));
}

}  // namespace einheit::adapters::fw
