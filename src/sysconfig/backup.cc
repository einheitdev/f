/// @file backup.cc
/// @brief Backup rendering, parsing, and what a load would mean here.

#include "f/sysconfig/backup.h"

#include <algorithm>
#include <format>
#include <sstream>

#include <yaml-cpp/yaml.h>

#include "f/sha256.h"
#include "f/sysconfig/parse.h"
#include "f/sysconfig/validate.h"

namespace f::sysconfig {

namespace {

/// Exactly one trailing newline on a non-empty document, none on an
/// empty one.
///
/// The digest is taken over this form and the YAML block scalars
/// round-trip to it, so what is hashed on save is what is hashed on
/// load. Without it the two disagreed by one byte -- `|-` strips the
/// final newline a text file ends with -- and every backup failed
/// its own integrity check the moment it was read back. A text file
/// ending in one newline is also what every other tool expects.
auto Normalise(const std::string& text) -> std::string {
  if (text.empty()) return text;
  std::string out = text;
  while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) {
    out.pop_back();
  }
  if (out.empty()) return out;
  out.push_back('\n');
  return out;
}

/// The bytes the digest covers: the three documents and nothing else.
///
/// Deliberately not the metadata. A backup whose hostname was edited
/// by hand is still the same configuration, and refusing it would
/// make the digest an obstacle rather than a check. What must not
/// change unnoticed is what gets written to the box.
auto DigestBody(const Backup& b) -> std::string {
  std::string body = Normalise(b.system_yaml) + "\x1e" +
                     Normalise(b.rules_fw) + "\x1e" + Normalise(b.fd_yaml);
  // A policy directory's files, when there are any: a backup without
  // them has the digest it always had.
  for (const auto& [name, text] : b.policy_files) {
    body += "\x1e" + name + "\x1f" + Normalise(text);
  }
  return body;
}

/// Emit `text` as a YAML block scalar under `key`.
///
/// A block scalar rather than a quoted string because the whole point
/// is that a human can read the backup and see their own
/// configuration in it. `|-` keeps every byte except the final
/// newline, which the reader adds back.
auto EmitBlock(std::ostringstream& o, const char* key,
               const std::string& text) -> void {
  if (text.empty()) {
    // An empty section is written as an empty quoted string rather
    // than an empty block: a block scalar with no content is a
    // parser edge case, and this file has to survive being read by
    // the next version of itself.
    o << key << ": \"\"\n";
    return;
  }
  // `|` and not `|-`: clip chomping keeps the single trailing
  // newline the normalised form ends with, so parse(render(x)) == x.
  o << key << ": |\n";
  const std::string body = Normalise(text);
  std::istringstream in(body);
  std::string line;
  while (std::getline(in, line)) {
    if (line.empty()) {
      o << "\n";
    } else {
      o << "  " << line << "\n";
    }
  }
}

}  // namespace

auto RenderBackup(const Backup& b) -> std::string {
  std::ostringstream o;
  o << "# f appliance configuration backup.\n";
  o << "#\n";
  o << "# Restore with `f load config <this file>`. That checks the\n";
  o << "# interface pins against the hardware in front of it before\n";
  o << "# writing anything: this configuration names ports by MAC,\n";
  o << "# so on replacement hardware some of them will not exist.\n";
  o << "#\n";
  o << "# The sections below are the box's own files, verbatim. It\n";
  o << "# is a readable document on purpose — a backup nobody can\n";
  o << "# inspect is one nobody trusts at the moment they need it.\n";
  o << "\n";
  o << "format: " << b.format << "\n";
  o << "taken_at: " << b.taken_at << "\n";
  o << "source_hostname: " << b.source_hostname << "\n";
  o << "source_version: " << b.source_version << "\n";
  o << "source_git_sha: " << b.source_git_sha << "\n";
  o << "digest: " << Sha256Hex(DigestBody(b)) << "\n";
  o << "# The digest covers the three documents below, normalised to\n";
  o << "# one trailing newline each. It does not cover the metadata:\n";
  o << "# a backup whose hostname was corrected by hand is still the\n";
  o << "# same configuration.\n";
  o << "\n";
  EmitBlock(o, "system_yaml", b.system_yaml);
  o << "\n";
  EmitBlock(o, "rules_fw", b.rules_fw);
  o << "\n";
  EmitBlock(o, "fd_yaml", b.fd_yaml);
  if (!b.policy_files.empty()) {
    // The same policy as rules_fw, as the files of its directory.
    o << "\n";
    o << "policy_files:\n";
    for (const auto& [name, text] : b.policy_files) {
      o << "  - name: " << name << "\n";
      std::ostringstream one;
      EmitBlock(one, "text", text);
      std::istringstream in(one.str());
      std::string line;
      while (std::getline(in, line)) {
        o << (line.empty() ? "" : "    ") << line << "\n";
      }
    }
  }
  return o.str();
}

auto ParseBackup(const std::string& text)
    -> std::expected<Backup, std::string> {
  YAML::Node doc;
  try {
    doc = YAML::Load(text);
  } catch (const YAML::Exception& ex) {
    return std::unexpected(
        std::format("not a readable backup: {}", ex.what()));
  }
  if (!doc || !doc.IsMap()) {
    return std::unexpected("not a backup document");
  }

  Backup b;
  try {
    b.format = doc["format"] ? doc["format"].as<int>() : 0;
    b.taken_at = doc["taken_at"].as<std::string>("");
    b.source_hostname = doc["source_hostname"].as<std::string>("");
    b.source_version = doc["source_version"].as<std::string>("");
    b.source_git_sha = doc["source_git_sha"].as<std::string>("");
    b.digest = doc["digest"].as<std::string>("");
    b.system_yaml = doc["system_yaml"].as<std::string>("");
    b.rules_fw = doc["rules_fw"].as<std::string>("");
    b.fd_yaml = doc["fd_yaml"].as<std::string>("");
    if (const auto files = doc["policy_files"]; files && files.IsSequence()) {
      for (const auto& f : files) {
        b.policy_files.emplace_back(f["name"].as<std::string>(""),
                                    f["text"].as<std::string>(""));
      }
    }
  } catch (const YAML::Exception& ex) {
    return std::unexpected(
        std::format("backup is malformed: {}", ex.what()));
  }

  if (b.format == 0) {
    return std::unexpected(
        "no `format:` key — this is not an f backup");
  }
  if (b.format > 1) {
    // Named rather than attempted. A newer backup may carry sections
    // this build would silently drop, and a restore that quietly
    // loses half the configuration is worse than one that refuses.
    return std::unexpected(std::format(
        "backup format {} is newer than this build understands "
        "(1) — restore it with the version it came from", b.format));
  }
  if (b.system_yaml.empty()) {
    return std::unexpected(
        "backup carries no system configuration");
  }
  if (b.digest.empty()) {
    return std::unexpected("backup carries no digest");
  }
  b.system_yaml = Normalise(b.system_yaml);
  b.rules_fw = Normalise(b.rules_fw);
  b.fd_yaml = Normalise(b.fd_yaml);
  for (auto& [name, text] : b.policy_files) text = Normalise(text);
  const auto actual = Sha256Hex(DigestBody(b));
  if (actual != b.digest) {
    return std::unexpected(std::format(
        "backup digest does not match its contents (recorded {}, "
        "computed {}) — it was truncated or edited",
        b.digest.substr(0, 12), actual.substr(0, 12)));
  }
  return b;
}

auto LoadPlan::Clean() const -> bool {
  // "Could not look" is not "everything matches". A box whose ports
  // could not be enumerated has not been checked against this
  // backup, and saying nothing stands in the way would be a claim
  // nobody made.
  if (!hardware_checked) return false;
  if (!missing_pins.empty()) return false;
  return std::none_of(
      diagnostics.begin(), diagnostics.end(),
      [](const Diagnostic& d) {
        return d.severity == Severity::kError;
      });
}

auto PlanLoad(const std::string& text, const PortTable& ports)
    -> std::expected<LoadPlan, std::string> {
  auto parsed = ParseBackup(text);
  if (!parsed) return std::unexpected(parsed.error());

  LoadPlan plan;
  plan.backup = *parsed;

  auto cfg = ParseSystemConfigString(plan.backup.system_yaml);
  if (!cfg) {
    return std::unexpected(
        "the system configuration inside the backup does not parse");
  }
  plan.diagnostics = Validate(*cfg).diagnostics;

  // The half that makes this more than a file copy. Names are pinned
  // to hardware identity, so a configuration from another box pins
  // names to MACs that are not here — every generated file would
  // name a device that does not exist, and the box would come up
  // with no interfaces and a policy attached to nothing.
  plan.hardware_checked =
      ports.availability == PortAvailability::kObserved;
  plan.interfaces = MatchInterfaces(*cfg, ports);
  for (const auto& p : plan.interfaces) {
    // A pending rename is not a mismatch: the port is here under
    // another name and the reboot fixes it. Absent and
    // taken-by-other are the ones that mean different hardware.
    if (p.presence == PortPresence::kAbsent ||
        p.presence == PortPresence::kNameTakenByOther) {
      plan.missing_pins.push_back(p.interface);
    }
  }
  return plan;
}

}  // namespace f::sysconfig
