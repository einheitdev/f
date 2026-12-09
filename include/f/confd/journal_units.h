/// @file journal_units.h
/// @brief The units whose journal a client of f-confd may read: one
/// list, for f-confd's `journal` verb and the console's Logs page.
#ifndef INCLUDE_F_CONFD_JOURNAL_UNITS_H_
#define INCLUDE_F_CONFD_JOURNAL_UNITS_H_

#include <vector>

namespace f::confd {

/// The most entries one request asks journalctl for. What comes back is
/// also held to a mebibyte (f-confd's runner's cap), whichever is less.
inline constexpr int kJournalMost = 5000;

/// One unit a client may ask for: the word it uses, the unit (a pattern
/// journalctl matches for a templated one), and how a page names it.
struct JournalUnit {
  const char* word;
  const char* unit;
  const char* label;
  /// The SYSLOG_IDENTIFIER of a tool f-confd also runs itself (a backup
  /// taken now runs in f-confd.service, not in f-backup@): asked for
  /// alone, the word is read by identifier, which its units set too.
  const char* ident = nullptr;
};

/// The allow-list: f's daemons, the services f runs for the box, the
/// console, the metrics endpoint, backups, the configuration's history,
/// the SSH account sync, the console's terminal, sshd and rsyslog.
inline auto JournalUnits() -> const std::vector<JournalUnit>& {
  static const std::vector<JournalUnit> kUnits = {
      {"fd", "fd.service", "fd"},
      {"f-confd", "f-confd.service", "f-confd"},
      {"f-update", "f-update.service", "f-update"},
      {"dnsmasq", "f-dnsmasq.service", "dnsmasq"},
      {"chrony", "f-chrony.service", "chrony"},
      {"console", "einheit-f-ui.service", "console"},
      {"f-metrics", "f-metrics.service", "f-metrics"},
      {"firstboot", "f-firstboot.service", "firstboot"},
      {"f-backup", "f-backup*.service", "f-backup", "f-backup"},
      {"f-history", "f-history*.service", "f-history", "f-history"},
      {"f-ssh-sync", "f-ssh-sync.service", "f-ssh-sync"},
      {"f-terminal", "f-terminal@*.service", "f-terminal"},
      {"sshd", "ssh.service", "sshd"},
      {"rsyslog", "rsyslog.service", "rsyslog"},
  };
  return kUnits;
}

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_JOURNAL_UNITS_H_
