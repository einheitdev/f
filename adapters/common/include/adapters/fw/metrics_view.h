/// @file metrics_view.h
/// @brief The metrics endpoint as both clients show and change it:
/// `show metrics` / `set metrics` in the CLI, Settings, Monitoring in
/// the console.
///
/// One reading of `metrics:` (where it listens and why, the URL, the
/// scrape configuration a Prometheus needs) and one parser of the
/// words that change it, so the two clients cannot say different
/// things. The password is hashed here, on the client's side: f-confd
/// is handed a PBKDF2 hash and never the password (f/confd/
/// observe_verbs.h).
#ifndef INCLUDE_ADAPTERS_FW_METRICS_VIEW_H_
#define INCLUDE_ADAPTERS_FW_METRICS_VIEW_H_

#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "f/sysconfig/model.h"

namespace einheit::adapters::fw {

/// Apply `set metrics` words to `m`: pairs of `enabled on|off`,
/// `port <n>`, `bind <address>|management`, `tls on|off`,
/// `auth on|off`. Refused, with `m` unchanged: an unknown word, a word
/// without its value, a value that is not one.
auto ApplyMetricsWords(const std::vector<std::string>& words,
                       f::sysconfig::MetricsConfig* m)
    -> std::expected<void, std::string>;

/// What a page or `show metrics` says about the endpoint.
///
///     {"enabled": true, "port": 9890, "tls": true, "auth": true,
///      "bind": "", "feature": true, "listen": "192.168.0.1",
///      "listen_zone": "lan", "why": "zone lan admits TCP 9890 ...",
///      "admitted": true, "url": "https://192.168.0.1:9890/metrics",
///      "scrape_config": "scrape_configs:\n  - job_name: f ..."}
///
/// @param m The live `metrics:`.
/// @param feature Whether the `metrics` feature is on.
/// @param listen_address Where `--bind management` puts it ("" when
///   `m.bind` names one).
/// @param listen_zone The zone of that address, "" for none.
/// @param why The sentence ChooseListen said.
auto MetricsView(const f::sysconfig::MetricsConfig& m, bool feature,
                 const std::string& listen_address,
                 const std::string& listen_zone, const std::string& why)
    -> nlohmann::json;

/// A Prometheus `scrape_configs` entry for `url`'s target.
auto ScrapeConfig(const std::string& host, int port, bool tls, bool auth)
    -> std::string;

/// `password` as the metrics endpoint's credentials file holds it:
/// `pbkdf2-sha256$<iterations>$<salt>$<hash>`, salted from the system's
/// random source. Refused: an empty password, one over 256 bytes.
auto HashMetricsPassword(std::string_view password,
                         int iterations = 200000)
    -> std::expected<std::string, std::string>;

}  // namespace einheit::adapters::fw

#endif  // INCLUDE_ADAPTERS_FW_METRICS_VIEW_H_
