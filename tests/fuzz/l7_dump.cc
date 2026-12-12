/// @file l7_dump.cc
/// @brief What f-l7's parsers make of each file given, one JSON object
/// a line: the C++ side of the differential test against
/// `fwl/fwl/l7_parse.py` (tests/fuzz/differential.py), and a way to
/// look at a captured hello.

#include <cstdio>
#include <fstream>
#include <iterator>
#include <nlohmann/json.hpp>
#include <iostream>
#include <span>
#include <string>
#include <vector>

#include "f/l7/facts.h"
#include "f/l7/tls.h"

namespace {

auto StatusName(f::l7::FieldStatus s) -> const char* {
  switch (s) {
    case f::l7::FieldStatus::kAbsent:
      return "absent";
    case f::l7::FieldStatus::kValid:
      return "valid";
    case f::l7::FieldStatus::kMalformed:
      return "malformed";
  }
  return "?";
}

auto Bytes(const std::string& s) -> std::vector<uint8_t> {
  return {s.begin(), s.end()};
}

/// What `ExtractFacts` says, in the shape of `l7_parse.parse`'s Result:
/// status ok, incomplete or invalid; the reason; the facts; consumed.
auto Dump(const std::string& path, const std::vector<uint8_t>& bytes)
    -> nlohmann::json {
  nlohmann::json j;
  j["file"] = path;
  j["size"] = bytes.size();
  auto r = f::l7::ExtractFacts(bytes);
  bool ok = r.facts.tls_present || r.facts.http_present;
  if (ok) {
    j["status"] = "ok";
  } else if (r.status == f::l7::Extraction::kNeedMore) {
    j["status"] = "incomplete";
  } else {
    j["status"] = "invalid";
  }
  j["reason"] = ok ? nlohmann::json(nullptr) : nlohmann::json(r.reason);
  j["consumed"] = ok ? r.parsed : 0;
  j["kind"] = nullptr;
  if (r.facts.tls_present) {
    j["kind"] = "tls";
  } else if (r.facts.http_present) {
    j["kind"] = "http";
  }
  const auto& f = r.facts;
  j["sni"] = f.sni_status == f::l7::FieldStatus::kValid
                 ? nlohmann::json(f.sni)
                 : nlohmann::json(nullptr);
  nlohmann::json alpn = nlohmann::json::array();
  for (const auto& p : f.alpn) {
    // ALPN protocols are bytes: as numbers, so the JSON is exact.
    alpn.push_back(Bytes(p));
  }
  j["alpn"] = alpn;
  j["ech"] = f.ech == f::l7::Ech::kPresent;
  j["host"] = f.host_status == f::l7::FieldStatus::kValid
                  ? nlohmann::json(f.host)
                  : nlohmann::json(nullptr);
  auto tls = f::l7::ParseClientHello(bytes);
  if (tls.status == f::l7::TlsStatus::kHello) {
    j["versions"] = tls.hello.versions;
    j["records"] = tls.hello.records;
    j["grease"] = tls.hello.grease;
    j["sni_status"] = StatusName(tls.hello.sni_status);
  }
  return j;
}

}  // namespace

auto main(int argc, char** argv) -> int {
  auto args = std::span(argv, static_cast<size_t>(argc)).subspan(1);
  for (const char* path : args) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
      std::cerr << "cannot read " << path << "\n";
      return 1;
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
    std::cout << Dump(path, bytes).dump() << "\n";
  }
  return 0;
}
