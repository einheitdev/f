/// @file system_verbs.h
/// @brief What f-confd adds to the confd runtime for a client that
/// may reach its socket and may not write `/etc/f`: a verb that takes
/// the system configuration as text, and the box's change rules held
/// against every apply.
///
/// `apply system` used to work one way only: the client wrote
/// `/etc/f/system.yaml` itself, handed f-confd the digest and asked
/// for a commit. That is root's way, and `einheit-f` under `sudo`
/// still works so. The console is not root. On a packaged box it runs
/// as `www-data` in a read-only file system, so every page that
/// changes the system configuration was read-only there.
///
/// `stage_system` is the other way in. The client sends the text; this
/// daemon checks its size, parses it, validates it as it will at the
/// apply (the model's own rules and the feature switches) and only
/// then keeps it, in the snapshot store, under its digest. Nothing a
/// client names is a path: the one file this can ever replace is the
/// system configuration this daemon was started with, and that only
/// at a commit, which validates again.
///
/// The change rules (`f/sysconfig/change_rules.h`) were held by the
/// two clients and by nobody else, so a third client, or a request
/// made by hand, was held to nothing. `SystemCommitGuard` makes the
/// judgement here, as `fd` makes it for the policy.
#ifndef INCLUDE_F_CONFD_SYSTEM_VERBS_H_
#define INCLUDE_F_CONFD_SYSTEM_VERBS_H_

#include <cstddef>
#include <functional>
#include <string>

#include "einheit/cli/confd/runtime.h"
#include "f/confd/system_backend.h"
#include "f/sysconfig/change_rules.h"
#include "f/sysconfig/features.h"

namespace f::confd {

/// The verb's name on the wire.
inline constexpr const char* kStageSystemVerb = "stage_system";

/// The most a system configuration may be. The largest one this
/// project has seen is under 20 KiB; a megabyte is a document nobody
/// wrote.
inline constexpr std::size_t kMaxSystemBytes = 1024 * 1024;

/// The flags a commit carries for the guard: what the change went
/// through (`FactsJson`), what it is for, and the digest of the
/// configuration the client's candidate was started from.
inline constexpr const char* kEvidenceFlag = "evidence";
inline constexpr const char* kCommentFlag = "comment";
inline constexpr const char* kBaseFlag = "base";

/// `stage_system <text>`: check, validate and keep a system
/// configuration, and answer `digest=<digest>`, the value a candidate's
/// `system.config` then names. Exactly one argument. Refused, with
/// nothing kept: an empty text, more than `kMaxSystemBytes`, a text
/// that does not parse, and one the validator has an error for on
/// this box.
/// @param backend Where the text is kept (borrowed; must outlive the
///   handler).
/// @param features Reads the feature switches, at every call.
auto StageSystemVerb(SystemBackend* backend,
                     std::function<sysconfig::FeatureSet()> features)
    -> einheit::cli::confd::ProductVerb;

/// The change rules, held against every apply f-confd is asked for.
///
/// The facts are the client's word (`kEvidenceFlag`, `kCommentFlag`)
/// except the two this daemon knows itself: whether the apply opens a
/// window, and of how many minutes. A client that sends no evidence
/// has reviewed nothing. With `kBaseFlag` the commit is also refused
/// when the running configuration is no longer the one the candidate
/// was started from.
/// @param rules Reads the rules, at every call.
/// @param running_digest The digest of the configuration on the box
///   now, or empty when there is none.
auto SystemCommitGuard(std::function<sysconfig::ChangeRulesDoc()> rules,
                       std::function<std::string()> running_digest)
    -> einheit::cli::confd::CommitGuard;

}  // namespace f::confd

#endif  // INCLUDE_F_CONFD_SYSTEM_VERBS_H_
