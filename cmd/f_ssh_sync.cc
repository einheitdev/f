/// @file f_ssh_sync.cc
/// @brief `f-ssh-sync`: the OS accounts and key files of console users
/// with SSH keys, brought into the state the box's files imply.
///
/// Run as `f-ssh-sync.service` (root), started by f-confd after a key
/// changes or an `apply system` touches `ssh:`, and by
/// `f-ssh-sync.path` when the console's users file changes (`set ui
/// user`, `no ui user`). It is a process of its own because it writes
/// `/etc/passwd`, `/etc/shadow` and `/home`, which f-confd, sandboxed to
/// `/etc/f`, may not: the daemon that holds the revert timer keeps its
/// narrow sandbox, and this runs for a second and ends.
///
/// What it reads: the features, `system.yaml`'s `ssh:`, the console's
/// users and the key store. What it writes: the accounts it made (and
/// only those, `f/ssh/accounts.h`), `/etc/f/ssh/authorized_keys/`, and
/// its report, `/var/lib/f/ssh/sync.json`, which f-confd hands to the
/// console and the CLI. The exit code is 0 when everything ended as the
/// files say it should.

#include <iostream>
#include <string>

#include <CLI/CLI.hpp>

#include "f/ssh/accounts.h"
#include "f/ssh/files.h"
#include "f/ssh/keystore.h"
#include "f/sysconfig/features.h"
#include "f/sysconfig/parse.h"

auto main(int argc, char** argv) -> int {
  CLI::App app{"f-ssh-sync: OS accounts for console users with SSH keys"};
  std::string system_config = "/etc/f/system.yaml";
  std::string users_file = "/etc/f/ui-users";
  std::string store_path = f::ssh::kKeyStorePath;
  std::string report_path = "/var/lib/f/ssh/sync.json";
  f::sysconfig::FeaturePaths features;
  f::ssh::SyncOptions opts;
  app.add_option("--system-config", system_config, "system.yaml");
  app.add_option("--ui-users", users_file, "The console's accounts");
  app.add_option("--store", store_path, "The SSH key store");
  app.add_option("--report", report_path, "Where the report is written");
  app.add_option("--features", features.etc, "The feature switches");
  app.add_option("--packaged-features", features.packaged,
                 "The switches the image or package ships");
  app.add_option("--authorized-dir", opts.authorized_dir,
                 "Where the generated authorized_keys files go");
  app.add_option("--registry", opts.registry_path,
                 "The accounts f made");
  app.add_option("--shell", opts.shell, "The accounts' login shell");
  app.add_option("--home-base", opts.home_base, "Where homes are made");
  app.add_option("--control-group", opts.control_group,
                 "The group that reaches fd's and f-confd's sockets");
  CLI11_PARSE(app, argc, argv);

  f::ssh::SyncInputs in;
  const auto set = f::sysconfig::LoadFeatures(features);
  if (!set.Enabled(f::sysconfig::Feature::kSsh)) {
    in.why_not = set.WhyOff(f::sysconfig::Feature::kSsh);
  } else if (const auto text = f::ssh::ReadText(system_config);
             !text.empty()) {
    const auto parsed = f::sysconfig::ParseSystemConfigString(text);
    if (!parsed) {
      // A document that does not parse changes nothing: the accounts
      // stay as the last good one left them.
      std::cerr << "f-ssh-sync: " << system_config
                << " does not parse; nothing was changed\n";
      return 1;
    }
    in.managed = parsed->ssh.stated && parsed->ssh.enabled;
    if (!in.managed) {
      in.why_not = parsed->ssh.stated ? "SSH is off (ssh.enabled: off)"
                                      : "system.yaml does not manage SSH";
    }
  }
  if (!in.managed && in.why_not.empty()) {
    in.why_not = "system.yaml does not manage SSH";
  }
  in.users = f::ssh::LoadConsoleUsers(users_file);
  std::vector<std::string> pruned;
  {
    f::ssh::StoreLock lock(store_path);
    auto store = f::ssh::LoadKeyStore(store_path);
    if (!store) {
      std::cerr << "f-ssh-sync: " << store.error()
                << "; nothing was changed\n";
      return 1;
    }
    std::vector<std::string> names;
    for (const auto& u : in.users) names.push_back(u.name);
    pruned = f::ssh::PruneOrphans(&*store, names);
    if (!pruned.empty()) {
      if (auto w = f::ssh::SaveKeyStore(*store, store_path); !w) {
        std::cerr << "f-ssh-sync: " << w.error() << "\n";
        return 1;
      }
    }
    in.store = std::move(*store);
  }
  opts.ops = f::ssh::RealAccountOps();
  auto report = f::ssh::SyncAccounts(in, opts);
  report.done.insert(report.done.begin(), pruned.begin(), pruned.end());
  auto j = report.ToJson();
  j["why_not"] = in.why_not;
  j["time"] = f::ssh::NowIso();
  const auto text =
      j.dump(1, ' ', false, nlohmann::json::error_handler_t::replace);
  if (auto w = f::ssh::WriteFileAtomic(report_path, text + "\n", 0644, 0755);
      !w) {
    std::cerr << "f-ssh-sync: " << w.error() << "\n";
  }
  for (const auto& line : report.done) std::cout << line << "\n";
  for (const auto& line : report.errors) std::cerr << line << "\n";
  if (report.done.empty() && report.errors.empty()) {
    std::cout << "f-ssh-sync: nothing to change ("
              << (in.managed ? "f manages sshd" : in.why_not) << ")\n";
  }
  return report.Ok() ? 0 : 1;
}
