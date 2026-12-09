/// @file test_ui_monitoring.cc
/// @brief Settings, Monitoring and `show metrics`: the words that
/// change the endpoint, what is said about where it listens, the
/// scrape configuration, the password hash, and the page rendered.

#include <openssl/evp.h>

#include <string>
#include <vector>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include "adapters/fw/metrics_view.h"
#include "adapters/fw/views.h"
#include "einheit/ui/render/template_engine.h"
#include "f/sysconfig/features.h"

namespace einheit::adapters::fw {
namespace {

using json = nlohmann::json;
namespace sc = ::f::sysconfig;

TEST(MetricsWords, EachSettingAndItsValue) {
  sc::MetricsConfig m;
  ASSERT_TRUE(ApplyMetricsWords({"enabled", "on", "port", "9300", "tls",
                                 "off", "auth", "on", "bind",
                                 "192.168.0.1"},
                                &m));
  EXPECT_TRUE(m.enabled);
  EXPECT_EQ(m.port, 9300);
  EXPECT_FALSE(m.tls);
  EXPECT_TRUE(m.auth);
  EXPECT_EQ(m.bind, "192.168.0.1");
  ASSERT_TRUE(ApplyMetricsWords({"bind", "management"}, &m));
  EXPECT_TRUE(m.bind.empty());
}

TEST(MetricsWords, ARefusalChangesNothing) {
  sc::MetricsConfig m;
  for (const auto& words : std::vector<std::vector<std::string>>{
           {}, {"enabled"}, {"enabled", "maybe"}, {"port", "x"},
           {"port", "123456"}, {"bind", "lan0"}, {"colour", "red"},
           {"enabled", "on", "port"}}) {
    EXPECT_FALSE(ApplyMetricsWords(words, &m).has_value());
    EXPECT_FALSE(m.enabled);
    EXPECT_EQ(m.port, sc::kMetricsPortDefault);
  }
}

TEST(MetricsViewTest, ManagementAddressIsAdmittedLoopbackIsNot) {
  sc::MetricsConfig m;
  m.enabled = true;
  m.auth = true;
  auto v = MetricsView(m, true, "192.168.0.1", "lan", "zone lan admits");
  EXPECT_TRUE(v["admitted"].get<bool>());
  EXPECT_EQ(v["url"], "https://192.168.0.1:9890/metrics");
  const auto cfg = v["scrape_config"].get<std::string>();
  EXPECT_NE(cfg.find("scheme: https"), std::string::npos);
  EXPECT_NE(cfg.find("basic_auth"), std::string::npos);
  EXPECT_NE(cfg.find("'192.168.0.1:9890'"), std::string::npos);
  v = MetricsView(m, true, "", "",
                  "no zone admits TCP 9890, so the console is on loopback");
  EXPECT_EQ(v["why"], "no zone admits TCP 9890, so metrics are on loopback");
  EXPECT_FALSE(v["admitted"].get<bool>());
  EXPECT_EQ(v["listen"], "127.0.0.1");
  m.tls = false;
  m.auth = false;
  m.bind = "10.0.0.1";
  v = MetricsView(m, true, "", "", "");
  EXPECT_EQ(v["url"], "http://10.0.0.1:9890/metrics");
  EXPECT_EQ(v["scrape_config"].get<std::string>().find("basic_auth"),
            std::string::npos);
}

TEST(MetricsPasswordHash, IsPbkdf2AndChecksOut) {
  const auto h = HashMetricsPassword("s3cret", 1000);
  ASSERT_TRUE(h.has_value());
  ASSERT_TRUE(h->starts_with("pbkdf2-sha256$1000$"));
  // Recompute from the salt it carries: what f-metrics' check does.
  const auto salt_at = h->find('$', 15) + 1;
  const auto hash_at = h->find('$', salt_at) + 1;
  const auto salt_b64 = h->substr(salt_at, hash_at - salt_at - 1);
  unsigned char salt[64];
  const int n = EVP_DecodeBlock(
      salt, reinterpret_cast<const unsigned char*>(salt_b64.data()),
      static_cast<int>(salt_b64.size()));
  ASSERT_EQ(n, 18);  // 16 bytes, padded to a multiple of three.
  unsigned char digest[32];
  ASSERT_EQ(PKCS5_PBKDF2_HMAC("s3cret", 6, salt, 16, 1000, EVP_sha256(),
                              32, digest),
            1);
  unsigned char b64[64];
  const int m = EVP_EncodeBlock(b64, digest, 32);
  EXPECT_EQ(h->substr(hash_at),
            std::string(reinterpret_cast<char*>(b64), m));
  // Salted: the same password twice is two hashes.
  EXPECT_NE(*h, *HashMetricsPassword("s3cret", 1000));
  EXPECT_FALSE(HashMetricsPassword("").has_value());
  EXPECT_FALSE(HashMetricsPassword(std::string(300, 'a')).has_value());
}

auto Render(const json& data) -> std::string {
  ui::render::TemplateEngineConfig cfg;
  cfg.search_paths = {FW_TEMPLATES_DIR, FW_FRAMEWORK_TEMPLATES_DIR};
  ui::render::TemplateEngine eng(std::move(cfg));
  auto r = eng.Render("fw/monitoring", data);
  EXPECT_TRUE(r.has_value()) << (r ? "" : r.error().message);
  return r.value_or("");
}

auto PageData(bool may, bool admin, bool admitted) -> json {
  sc::MetricsConfig m;
  m.enabled = true;
  json d;
  d["live"] = MetricsView(m, true, admitted ? "192.168.0.1" : "",
                          admitted ? "lan" : "", "why it is there");
  d["form"] = {{"enabled", "on"}, {"port", 9890}, {"bind", "management"},
               {"tls", "on"}, {"auth", "off"}};
  d["candidate_differs"] = false;
  d["is_admin"] = admin;
  d["may_system"] = may;
  d["system_why"] = may ? "" : "Your role (viewer) may look";
  d["sys_candidate"] = {{"dirty", false}};
  d["net_pending"] = false;
  d["confd_up"] = true;
  d["confd_error"] = "";
  d["system_file"] = "system.yaml";
  d["parses"] = true;
  d["error"] = "";
  d["allow"] = ConsoleAllowJson(sc::FeatureSet());
  d["disk_known"] = true;
  d["disk_tight"] = !may;
  d["disk_free"] = "300 MiB";
  d["disk"] = json::array(
      {{{"name", "journal"}, {"path", "/var/log/journal"},
        {"bytes", "190 MiB"}, {"limit", "200 MiB"}, {"state", "warn"}},
       {{"name", "leases"}, {"path", "/var/lib/f/ui/leases"},
        {"bytes", "1 MiB"}, {"limit", ""}, {"state", ""}}});
  d["retention"] = {{"journal_mb", ""}, {"journal_days", "30"},
                    {"file_mb", ""}, {"keep", ""}, {"history_mb", ""},
                    {"snapshots", ""}};
  d["retention_default"] = {{"journal_mb", 200}, {"journal_days", 90},
                            {"file_mb", 4}, {"keep", 5},
                            {"history_mb", 64}, {"snapshots", 100}};
  return d;
}

auto Has(const std::string& html, const std::string& what) -> bool {
  return html.find(what) != std::string::npos;
}

TEST(MonitoringPage, AnAdminChangesSetsTheAccountAndCopiesTheConfig) {
  const auto html = Render(PageData(true, true, true));
  EXPECT_TRUE(Has(html, "id=\"metrics-save\""));
  EXPECT_TRUE(Has(html, "id=\"metrics-pw-form\""));
  EXPECT_TRUE(Has(html, "https://192.168.0.1:9890/metrics"));
  EXPECT_TRUE(Has(html, "zone lan"));
  EXPECT_TRUE(Has(html, "job_name: f"));
  EXPECT_TRUE(Has(html, "id=\"metrics-copy\""));
  // The disk and the limits, with the defaults said.
  EXPECT_TRUE(Has(html, "190 MiB"));
  EXPECT_TRUE(Has(html, "id=\"retention-save\""));
  EXPECT_TRUE(Has(html, "placeholder=\"200\""));
  EXPECT_TRUE(Has(html, "value=\"30\""));
  EXPECT_FALSE(Has(html, "id=\"disk-tight\""));
}

TEST(MonitoringPage, AViewerReadsAndChangesNothing) {
  const auto html = Render(PageData(false, false, false));
  EXPECT_FALSE(Has(html, "id=\"metrics-save\""));
  EXPECT_FALSE(Has(html, "id=\"metrics-pw-form\""));
  EXPECT_TRUE(Has(html, "loopback only"));
  EXPECT_TRUE(Has(html, "id=\"disk-tight\""));
  EXPECT_FALSE(Has(html, "id=\"retention-save\""));
  EXPECT_TRUE(Has(html, "disabled"));
}

}  // namespace
}  // namespace einheit::adapters::fw
