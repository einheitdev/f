/// @file reload.cc
/// @brief Reload pipeline implementation.

#include "f/reload.h"
#include "f/sockets.h"

#include <spawn.h>
#include <sys/wait.h>
#include <net/if.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <set>
#include <sstream>
#include <vector>

#include "f/sysconfig/storage.h"

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include "f/bundle_guard.h"
#include "f/engine.h"
#include "f/rules.h"
#include "f/xdp_ownership.h"

extern char** environ;

namespace f {
namespace {

using json = nlohmann::json;

auto ReadFileAll(const std::filesystem::path& p)
    -> std::expected<std::string, std::string> {
  std::ifstream in(p, std::ios::in | std::ios::binary);
  if (!in) {
    return std::unexpected(
        std::format("open {} failed", p.string()));
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

/// Generate a UTC version string: 20260414T200000Z.
/// A bundle directory name that is not already taken.
///
/// Second granularity alone is not enough. Two reloads inside one
/// second produced the SAME name, and `create_directories` on an
/// existing path succeeds -- so the second compile wrote over the
/// first bundle in place. That bundle can be the one `current`
/// points at, and it is the one a confirmed reload's revert target
/// names, so the way back could be quietly rewritten to be the thing
/// it was meant to undo. Found by two reloads in a test running fast
/// enough to land in the same second, which is also how an operator
/// pasting two commands would find it.
auto MakeVersionId(const std::filesystem::path& compiled_dir)
    -> std::string {
  auto now = std::chrono::system_clock::now();
  auto t = std::chrono::system_clock::to_time_t(now);
  struct tm tm_utc{};
  gmtime_r(&t, &tm_utc);
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y%m%dT%H%M%SZ", &tm_utc);
  std::string base = buf;
  if (compiled_dir.empty()) return base;
  std::error_code ec;
  if (!std::filesystem::exists(compiled_dir / base, ec)) {
    return base;
  }
  // A suffix rather than sub-second precision: the name stays
  // readable and sortable, and the retention sweep keeps ordering by
  // it. Bounded so a wedged caller cannot spin here.
  for (int n = 1; n < 100; ++n) {
    auto cand = std::format("{}-{}", base, n);
    if (!std::filesystem::exists(compiled_dir / cand, ec)) {
      return cand;
    }
  }
  return base;
}

}  // namespace

auto StageCurrentSymlink(const std::filesystem::path& compiled_dir,
                         std::string_view version)
    -> std::expected<void, std::string> {
  const auto tmp = compiled_dir / ".current.new";
  std::error_code ec;
  std::filesystem::remove(tmp, ec);
  std::filesystem::create_symlink(version, tmp, ec);
  if (ec) {
    return std::unexpected(std::format(
        "cannot write {}: {}", tmp.string(), ec.message()));
  }
  return {};
}

auto CommitCurrentSymlink(const std::filesystem::path& compiled_dir)
    -> std::expected<void, std::string> {
  const auto tmp = compiled_dir / ".current.new";
  const auto link = compiled_dir / "current";
  std::error_code ec;
  std::filesystem::rename(tmp, link, ec);
  if (ec) {
    std::error_code ignored;
    std::filesystem::remove(tmp, ignored);
    return std::unexpected(std::format(
        "cannot point {} at the new bundle: {}", link.string(),
        ec.message()));
  }
  return {};
}

auto ReloadErrorReply(const Error<ReloadError>& error) -> std::string {
  json reply = {{"error", error.message}};
  if (error.code == ReloadError::kCompileFailed) {
    reply["stage"] = "compile";
  }
  return reply.dump();
}

auto CompileFailureMessage(std::string_view output, int exit_code)
    -> std::string {
  // What the compiler said, which names the line, rather than how it
  // exited. Trailing newlines go so the CLI does not draw an empty
  // row; a runaway output is cut, since this travels in one reply.
  constexpr std::size_t kMaxOutput = 4096;
  std::string_view text = output;
  while (!text.empty() &&
         (text.back() == '\n' || text.back() == '\r' ||
          text.back() == ' ')) {
    text.remove_suffix(1);
  }
  if (text.empty()) {
    return std::format("compile exit={}", exit_code);
  }
  if (text.size() > kMaxOutput) {
    return std::format("{}\n... (compiler output cut at {} bytes)",
                       text.substr(0, kMaxOutput), kMaxOutput);
  }
  return std::string(text);
}

auto CompilerWarnings(std::string_view output) -> std::vector<std::string> {
  constexpr std::string_view kPrefix = "warning: ";
  std::vector<std::string> out;
  while (!output.empty()) {
    const auto nl = output.find('\n');
    auto line = output.substr(0, nl);
    output = nl == std::string_view::npos ? std::string_view()
                                          : output.substr(nl + 1);
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) {
      line.remove_suffix(1);
    }
    if (line.starts_with(kPrefix) && line.size() > kPrefix.size()) {
      out.emplace_back(line.substr(kPrefix.size()));
    }
  }
  return out;
}

auto RunCompiler(std::string_view fwl_path,
                 std::string_view source_path,
                 std::string_view output_dir)
    -> std::expected<std::string, Error<ReloadError>> {
  // Build argv: fwl compile <source> --bundle <output_dir>
  // [--geoip /etc/f/geoip.json]. The geoip data file is passed
  // whenever the conventional path exists — the compiler ignores it
  // for programs without geoip(), and a geoip() program without it
  // is a hard compile error (silently empty tries never match).
  std::string fwl(fwl_path);
  std::string src(source_path);
  std::string out(output_dir);
  static const std::string kGeoipData = "/etc/f/geoip.json";
  std::vector<char*> argv{
      fwl.data(),
      const_cast<char*>("compile"),
      src.data(),
      const_cast<char*>("--bundle"),
      out.data(),
  };
  if (std::filesystem::exists(kGeoipData)) {
    argv.push_back(const_cast<char*>("--geoip"));
    argv.push_back(const_cast<char*>(kGeoipData.c_str()));
  }
  argv.push_back(nullptr);

  // One pipe for stdout AND stderr. The compiler says what is wrong
  // with a policy on stderr (`error: 42:1: ...`), and only stdout used
  // to be read: a reload of a policy with a syntax error answered
  // `compile exit=1` and nothing else, and the operator had to run
  // `fwl check` by hand to learn which line. One pipe, not two, so a
  // compiler that fills one cannot block while this reads the other.
  int stdout_pipe[2] = {-1, -1};
  if (pipe(stdout_pipe) != 0) {
    return MakeError(ReloadError::kSpawnFailed,
                     std::format("pipe: {}", strerror(errno)));
  }

  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_adddup2(
      &actions, stdout_pipe[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(
      &actions, stdout_pipe[1], STDERR_FILENO);
  posix_spawn_file_actions_addclose(&actions, stdout_pipe[0]);
  posix_spawn_file_actions_addclose(&actions, stdout_pipe[1]);

  pid_t pid = 0;
  int rc = posix_spawnp(&pid, fwl.c_str(),
                        &actions, nullptr,
                        argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  close(stdout_pipe[1]);

  if (rc != 0) {
    close(stdout_pipe[0]);
    return MakeError(
        ReloadError::kSpawnFailed,
        std::format("spawn {}: {}", fwl, strerror(rc)));
  }

  // Drain stdout.
  std::string stdout_buf;
  char chunk[4096];
  ssize_t n;
  while ((n = read(stdout_pipe[0], chunk, sizeof(chunk))) > 0) {
    stdout_buf.append(chunk, static_cast<size_t>(n));
  }
  close(stdout_pipe[0]);

  int status = 0;
  waitpid(pid, &status, 0);

  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    return MakeError(
        ReloadError::kCompileFailed,
        CompileFailureMessage(
            stdout_buf, WIFEXITED(status) ? WEXITSTATUS(status) : -1));
  }

  return stdout_buf;
}

auto FwlVersion(std::string_view fwl_path)
    -> std::expected<std::string, std::string> {
  std::string fwl(fwl_path);
  std::vector<char*> argv{fwl.data(), const_cast<char*>("--version"),
                          nullptr};
  int out[2] = {-1, -1};
  if (pipe(out) != 0) {
    return std::unexpected(std::format("pipe: {}", strerror(errno)));
  }
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&actions, out[1], STDERR_FILENO);
  posix_spawn_file_actions_addclose(&actions, out[0]);
  posix_spawn_file_actions_addclose(&actions, out[1]);
  pid_t pid = 0;
  const int rc = posix_spawnp(&pid, fwl.c_str(), &actions, nullptr,
                              argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  close(out[1]);
  if (rc != 0) {
    close(out[0]);
    return std::unexpected(std::format("spawn {}: {}", fwl, strerror(rc)));
  }
  std::string text;
  char chunk[512];
  ssize_t n;
  while ((n = read(out[0], chunk, sizeof(chunk))) > 0 && text.size() < 4096) {
    text.append(chunk, static_cast<size_t>(n));
  }
  close(out[0]);
  int status = 0;
  waitpid(pid, &status, 0);
  while (!text.empty() && (text.back() == '\n' || text.back() == '\r' ||
                           text.back() == ' ')) {
    text.pop_back();
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    return std::unexpected(std::format(
        "{} --version exited {}{}", fwl,
        WIFEXITED(status) ? WEXITSTATUS(status) : -1,
        text.empty() ? std::string() : ": " + text.substr(0, 200)));
  }
  // The version is the last line: anything a Python warning printed
  // before it is not part of it.
  if (const auto nl = text.rfind('\n'); nl != std::string::npos) {
    text = text.substr(nl + 1);
  }
  if (text.empty() || text.find(' ') != std::string::npos) {
    return std::unexpected(std::format(
        "{} --version printed no version ('{}')", fwl, text.substr(0, 200)));
  }
  return text;
}

auto RevertPolicy(Engine& e, const std::string& version)
    -> std::expected<void, std::string> {
  if (version.empty()) {
    return std::unexpected("no version to revert to");
  }
  const auto dir =
      std::filesystem::path(e.watcher.compiled_dir) / version;
  if (!std::filesystem::exists(dir)) {
    // The retention sweep could in principle have taken it, though
    // it never prunes `current`. Say which version is missing --
    // "revert failed" alone leaves nobody able to act.
    return std::unexpected(std::format(
        "bundle {} is no longer on disk", dir.string()));
  }
  // Staged first: a revert whose `current` cannot be moved would run
  // the old policy now and boot into the abandoned one later.
  if (auto st = StageCurrentSymlink(e.watcher.compiled_dir, version);
      !st) {
    return std::unexpected(st.error());
  }
  auto applied = ApplyBundle(e, dir.string());
  if (!applied) {
    // The box keeps running whatever it has. A revert that cannot
    // attach must not also detach.
    return std::unexpected(applied.error().message);
  }
  // Only after the attach worked. Pointing `current` at a bundle
  // that failed to load would hand the next boot the same trap.
  if (auto c = CommitCurrentSymlink(e.watcher.compiled_dir); !c) {
    return std::unexpected(std::format(
        "reverted the running policy to {}, but {} -- the next boot "
        "would load the abandoned bundle", version, c.error()));
  }
  // The bundle a window goes back to is the one confirmed before it.
  NoteLive(e, version, Acceptance::kAccepted);
  return {};
}

auto NoteLive(Engine& e, const std::string& version, Acceptance acceptance)
    -> void {
  auto lkg = NoteBundleLive(e.guard, &e.guard_status, version,
                            DatapathArmed(e).armed, acceptance);
  if (!lkg) {
    spdlog::warn("bundle guard: '{}' is attached but the last-known-good "
                 "marker could not be written ({})",
                 version, lkg.error());
  } else if (*lkg) {
    spdlog::info("bundle guard: '{}' is attached and is now the "
                 "last-known-good.", version);
  }
}

auto ApplyBundle(Engine& e, std::string_view bundle_dir)
    -> std::expected<ReloadResult, Error<ReloadError>> {
  std::filesystem::path dir(bundle_dir);

  // Read manifest for metadata + validation.
  auto manifest_txt = ReadFileAll(dir / "manifest.json");
  if (!manifest_txt) {
    return MakeError(ReloadError::kManifestInvalid,
                     manifest_txt.error());
  }
  json manifest;
  try {
    manifest = json::parse(*manifest_txt);
  } catch (const std::exception& ex) {
    return MakeError(ReloadError::kManifestInvalid,
                     std::format("parse manifest: {}",
                                 ex.what()));
  }
  if (!manifest.contains("version")) {
    return MakeError(ReloadError::kManifestInvalid,
                     "manifest missing version");
  }

  // v0.4 § 6.2: a multi-zone bundle carries its policy compiled into
  // per-zone BPF objects (one `<zone>.bpf.o` per @xdp block) and shared
  // bpffs-pinned maps — there is no rules.json / map-based rule set to
  // apply. Route it to the zone loader instead of the single-program
  // rule-application path below.
  if (IsMultiZoneBundle(dir.string())) {
    // Hot reload: swap each already-attached interface to the new
    // bundle's program atomically (XDP_FLAGS_REPLACE). Detaching
    // first would reset the NIC (igb drops the link for seconds) and
    // leave a policy-off window — measured on the i350 rig.
    //
    // The new objects need fresh policy-scoped maps (their shape and
    // their slot meanings follow the new policy); the flow-keyed pins
    // — conntrack, fwl_nat — stay, so established connections survive
    // the policy change. That preservation is the point of the
    // distinction and must not be traded away: a firewall that drops
    // every established connection when a rule is edited is not
    // reloadable in production.
    //
    // kReload: a pin whose definition the new bundle disagrees with is
    // NOT removed here. The currently attached policy is still running
    // and is a real fallback, so the load is allowed to fail and say
    // which map and which numbers — see PinPolicy for why cold boot
    // decides that trade the other way.
    // Which table each table pin holds is known exactly here: it is
    // what the running bundle declares. The record on disk is only
    // needed across a restart, when there is no running bundle to ask.
    TablePinOwners table_owners;
    for (const auto& spec : e.zone_bundle.tables) {
      if (!spec.learned && !spec.map_name.empty()) {
        table_owners[spec.map_name] = spec.name;
      }
    }
    auto pins = ReconcilePinnedMaps(dir.string(), e.pin_path,
                                    PinPolicy::kReload,
                                    e.conntrack.timeouts.Longest(),
                                    &table_owners);
    spdlog::info("reload: pins adopted={} discarded={}",
                 pins.adopted.size(), pins.discarded.size());
    const ZoneBundleHandles* old =
        e.zone_bundle.programs.empty() ? nullptr : &e.zone_bundle;
    // The new programs go on hook by hook below, and f-l7 is handed
    // their ruleset only after (OfferL7). Each copy names the ruleset
    // its program was compiled with, and f-l7 decides it by that one or
    // waits for it; offered now, it is there before the first copy of
    // the new programs is, and a flow they park waits for nothing.
    e.l7.OfferAhead(dir.string());
    auto loaded = LoadZoneBundle(dir.string(), e.pin_path, old,
                                 e.l7.Enabled());
    if (!loaded) {
      // The old bundle is still attached and intact. Filtering by name
      // being off is said as the loader says it: it is the operator's
      // sentence, not a loader's failure.
      if (loaded.error().code == BpfError::kL7Off) {
        return MakeError(ReloadError::kApplyFailed, loaded.error().message);
      }
      return MakeError(ReloadError::kApplyFailed,
                       std::format("LoadZoneBundle: {}",
                                   loaded.error().message));
    }
    // Interfaces the old bundle covered but the new one does not:
    // nothing replaced them, detach explicitly.
    std::set<int> covered;
    for (const auto& np : loaded->programs) {
      covered.insert(np.ifindexes.begin(), np.ifindexes.end());
    }
    for (const auto& op : e.zone_bundle.programs) {
      for (int idx : op.ifindexes) {
        if (!covered.contains(idx)) {
          // The record goes only once the port is confirmed bare, as at
          // a stop (f/xdp_ownership.h).
          const auto off = DetachOwnXdp(KernelXdpPorts(), idx,
                                        ProgramIdOf(op.prog_fd), op.prog_fd);
          if (off.outcome == XdpDetachOutcome::kFailed) {
            spdlog::error("reload: zone '{}' could not be detached from "
                          "ifindex {}: {}", op.zone, idx, off.detail);
          }
          if (MayForgetAttachedXdp(off.outcome)) {
            ForgetAttachedXdp(e.pin_path, idx);
          }
          // Both attach points come off together. The new tracker was
          // attached to the interfaces the new bundle covers, so this
          // one still carries the OLD bundle's filter — a tracker with
          // no bundle behind it, writing conntrack entries that the
          // policy which would have read them is no longer on. The
          // qdisc goes with it when this daemon is the one that made
          // it; the old tracker's own record is what says so.
          RemoveEgressFrom(idx, e.zone_bundle.egress);
        }
      }
    }
    // IV-A4: every endpoint onto the new programs -- identity into the
    // new endpoint map, then an atomic replace on each hook -- while the
    // old bundle's programs still exist to be replaced.
    if (!e.endpoints.endpoints.empty()) {
      auto map = MakeBpfEndpointMap(loaded->endpoint_map_fd);
      // IV-A3: and every address into the new address maps, after the
      // programs are on.
      auto addrs = MakeBpfEndpointAddressMap(loaded->endpoint_addr4_fd,
                                             loaded->endpoint_addr6_fd);
      auto moved =
          RebindEndpoints(e.endpoints, *loaded, map.get(), addrs.get());
      spdlog::info("reload: {} endpoint(s) moved onto the new programs, "
                   "{} dropped", moved.moved, moved.dropped.size());
    }
    // Socket-level Services: the new programs into the old ones' places
    // on the cgroup, atomically per hook, while the old still exist.
    // Not a failed reload: the XDP and endpoint programs are already
    // the new bundle's. The old socket programs stay on, over the same
    // pinned tables, and `fctl status` shows them as not the running
    // bundle's.
    if (auto sock = AttachSockets(e.sockets, *loaded); !sock) {
      spdlog::error("reload: {}; the node's sockets keep the previous "
                    "bundle's programs", sock.error());
    }
    CloseZoneBundle(e.zone_bundle);
    e.zone_bundle = *loaded;
    // An IPv6 map comes and goes with the policy's IPv6 surface.
    e.conntrack.map6_fd = e.zone_bundle.conntrack6_fd;
    e.conntrack.marks = e.zone_bundle.ct_marks;
    if (e.zone_bundle.conntrack_fd >= 0 ||
        e.zone_bundle.conntrack6_fd >= 0) {
      e.conntrack.map_fd = e.zone_bundle.conntrack_fd;
      // Mirror EngineInit: a reload must not leave GC switched off
      // (see the note there — it never ran in bundle mode at all).
      e.conntrack.enabled = true;
    }
    // Same reason, same defect class: the NAT table's fds belong to the
    // bundle that was just swapped in. Left pointing at the old
    // bundle's maps, the sweep would collect a table nothing is using
    // and the status section would report it — the map is FLOW-lifetime
    // and its pin is adopted, so the numbers would look plausible.
    AttachNatMgr(e);
    // Same reason, second attach point. Left out, `e.egress.stats_fd`
    // still pointed into the object CloseZoneBundle had just closed:
    // every egress counter in `fctl status` read 0 for the rest of the
    // process's life and EgressMgr::Report could never fire, so the one
    // failure this whole feature exists to surface — a refused insert
    // because conntrack is full — was permanently silent after the
    // first reload. The manager's own doc comment said it was called
    // from both places; it was not.
    AttachEgressMgr(e, dir.string());
    // And the tables, whose fds died with the old objects. A reload
    // re-read every fed table from its file, and every runtime write
    // is already in that file, so the rebuilt store loses nothing.
    AttachTables(e);
    // f-l7's ruleset is this bundle's from now on; the rings and
    // conntrack are the pinned ones it has.
    OfferL7(e, dir.string());
    // Re-derive the tracked interface list from the bundle that is
    // now attached. Leaving it stale made `fctl status` describe the
    // boot-time topology forever, and gave EngineStop the wrong set
    // to detach.
    e.ifaces.Record(AttachedIfindexes(e.zone_bundle));
    // Third site of the defect the two calls above document, and it
    // was the one still open: RouteMgr was attached at cold boot only.
    // After a reload `stats_fd` pointed into the object
    // `CloseZoneBundle` had just closed, so every routed/bridged
    // number in `fctl status` read 0 for the rest of the process's
    // life and `Report()` could never fire — and routed-versus-bridged
    // is invisible in a capture, so nothing else would have said so.
    // It also resets the watermarks, which a POLICY-lifetime map needs
    // (the new bundle counts from zero).
    AttachRouteMgr(e);
    // Fourth site, and it is deliberately here rather than folded into
    // the call above: the queue is a POLICY-lifetime map, so after a
    // reload it is a NEW kernel map and the old fd names a closed
    // object. Left stale, this daemon would drain a queue nothing
    // writes to and the box would go back to healing only by luck —
    // silently, because a queue that is always empty and a box with
    // nothing to resolve read identically.
    AttachNeighMgr(e);
    // The datapath just changed shape, so the forwarding decision is
    // re-taken from the interface count above. A reload that ends up
    // attached to nothing closes the box; there is no reload path that
    // leaves a stale "yes" behind.
    SetForwardingFromDatapath(e, "reload");
    ReloadResult out{};
    out.version = manifest["version"].get<std::string>();
    out.language = out.version;
    out.program_updated = true;
    // The interface count is the one that answers "is the new policy
    // in the packet path". A program count on its own read the same
    // whether every interface had been swapped or none had.
    spdlog::info("reload: multi-zone bundle hot-swapped, "
                 "{} zone program(s) on {} interface(s), atomic swap",
                 e.zone_bundle.programs.size(), e.ifaces.count());
    return out;
  }

  // There is no other kind of bundle. What followed here read
  // `rules.json` into a ConfigMsg, called ApplyConfig and hot-swapped a
  // `main.bpf.o` — the v0.1 single-program apply. `fwl compile
  // --bundle` writes neither file: the grammar requires at least one
  // `@xdp` block (`program : zone_decl* function_def* xdp_block+`), so
  // `programs` is never empty and IsMultiZoneBundle is never false for
  // anything the compiler produces. Reaching here means the manifest
  // came from somewhere else.
  return MakeError(
      ReloadError::kManifestInvalid,
      std::format(
          "{} has a manifest with no @xdp programs in it. Every bundle "
          "`fwl compile --bundle` writes names at least one; this one "
          "was not written by it. The running policy is untouched.",
          dir.string()));
}

namespace {

/// The half of a reload after the compile: stage `current`, apply the
/// bundle, commit `current`, prune. Shared by ReloadFromSource and
/// LoadCompiledBundle so a bundle compiled elsewhere goes on through
/// exactly the steps one compiled here does.
auto InstallBundle(Engine& e, const std::string& version,
                   Acceptance acceptance)
    -> std::expected<ReloadResult, Error<ReloadError>> {
  const auto bundle_dir =
      std::filesystem::path(e.watcher.compiled_dir) / version;
  // `current` is what the next boot loads and what a confirmed reload
  // records as pending. It used to be moved AFTER the attach, with a
  // failure only logged: the kernel ran the new policy, `current`
  // still named the old one, the operator confirmed the old one, and a
  // reboot silently undid the change. Stage it before the kernel is
  // touched, so a directory that cannot be written refuses the reload
  // while the old policy is still attached.
  const std::string previous = CurrentVersion(e.watcher.compiled_dir);
  if (auto st = StageCurrentSymlink(e.watcher.compiled_dir, version);
      !st) {
    return MakeError(ReloadError::kIoError, st.error());
  }

  auto applied = ApplyBundle(e, bundle_dir.string());
  if (!applied) {
    return std::unexpected(applied.error());
  }
  // The bundle by its directory: what `current`, `show policy` and a
  // revert name, and what tells this policy from the last one.
  applied->version = version;

  if (auto c = CommitCurrentSymlink(e.watcher.compiled_dir); !c) {
    // The rename failed after the stage worked. Put the previous
    // bundle back rather than run a policy nothing on disk names.
    std::string undo = "no previous bundle to restore";
    if (!previous.empty()) {
      auto back = ApplyBundle(
          e, (std::filesystem::path(e.watcher.compiled_dir) / previous)
                 .string());
      undo = back ? std::format("restored {}", previous)
                  : std::format("restoring {} ALSO failed: {}",
                                previous, back.error().message);
    }
    return MakeError(ReloadError::kIoError,
                     std::format("{}; {}", c.error(), undo));
  }

  // The bundle is attached: `fctl status` says it runs, and if the
  // datapath is armed on it and no confirm window holds it, it is the
  // last-known-good, as at a cold boot. f-agent's bootstrap keeps a
  // `current` only when it is (reconcile.py `bootstrap`).
  // By its directory, the name `current` and the bootstrap compare.
  // A window that is already open holds whatever goes live inside it.
  NoteLive(e, version,
           e.confirm.armed ? Acceptance::kOnTrial : acceptance);

  // Bound the set here, because here is where it grows. Every reload
  // writes a new timestamped bundle and nothing ever removed the old
  // ones — the rig accumulated ~500. Pruning after the symlink move
  // means the running policy is already `current` and therefore
  // never a candidate: tidying up must not be able to cause an
  // outage. A failure to prune is logged and not propagated, because
  // a reload that worked did work.
  sysconfig::RetentionPolicy retention;
  retention.compiled_dir = e.watcher.compiled_dir;
  auto pruned = sysconfig::PruneBundles(retention);
  if (!pruned) {
    spdlog::warn("reload: could not prune old bundles: {}",
                 pruned.error());
  } else if (!pruned->removed.empty()) {
    spdlog::info(
        "reload: pruned {} old bundle(s), {} KiB reclaimed "
        "(keeping {})",
        pruned->removed.size(), pruned->reclaimed_bytes / 1024,
        retention.keep);
  }
  for (const auto& f : pruned ? pruned->failed
                              : std::vector<std::string>{}) {
    spdlog::warn("reload: could not remove {}", f);
  }

  spdlog::info("reload: ok version={}", applied->version);
  return applied;
}

}  // namespace

auto IsBundleVersionName(std::string_view version) -> bool {
  if (version.empty() || version.size() > 128 || version[0] == '.') {
    return false;
  }
  for (char c : version) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                    c == '-';
    if (!ok) return false;
  }
  return true;
}

namespace {

auto LoadCompiledBundleImpl(Engine& e, std::string_view version)
    -> std::expected<ReloadResult, Error<ReloadError>> {
  if (e.watcher.compiled_dir.empty()) {
    return MakeError(ReloadError::kIoError,
                     "no compiled directory is configured "
                     "(fd.yaml watch.compiled_dir)");
  }
  if (!IsBundleVersionName(version)) {
    return MakeError(
        ReloadError::kManifestInvalid,
        std::format("'{}' is not a bundle version: one directory name "
                    "under {}, of letters, digits, '.', '_' and '-'",
                    version, e.watcher.compiled_dir));
  }
  const auto dir = std::filesystem::path(e.watcher.compiled_dir) /
                   std::string(version);
  std::error_code ec;
  if (!std::filesystem::is_regular_file(dir / "manifest.json", ec)) {
    return MakeError(ReloadError::kManifestInvalid,
                     std::format("{} holds no manifest.json: not a "
                                 "compiled bundle",
                                 dir.string()));
  }
  spdlog::info("reload: loading the compiled bundle {}", dir.string());
  return InstallBundle(e, std::string(version), Acceptance::kAccepted);
}

using Clock = std::chrono::steady_clock;

auto MsSince(Clock::time_point t0) -> double {
  return std::chrono::duration<double, std::milli>(Clock::now() - t0)
      .count();
}

auto WallSeconds() -> int64_t {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace

auto LoadCompiledBundle(Engine& e, std::string_view version)
    -> std::expected<ReloadResult, Error<ReloadError>> {
  const auto t0 = Clock::now();
  auto r = LoadCompiledBundleImpl(e, version);
  ReloadOutcome out{.kind = ReloadKind::kLoad, .load_ms = MsSince(t0)};
  if (!r) out.error = r.error().message;
  RecordReload(e.reloads, out, WallSeconds());
  return r;
}

namespace {

/// What ReloadFromSource and RecompileRunning share: compile the
/// configured source into a new bundle directory and install it. With
/// `expect_sha256`, the new bundle is installed only when the policy
/// text it records is that one; a recompile cleans up after itself.
auto CompileAndInstall(Engine& e, Acceptance acceptance,
                       std::optional<std::string> expect_sha256,
                       std::string_view recompiled_from = {})
    -> std::expected<ReloadResult, Error<ReloadError>> {
  if (e.watcher.source_path.empty()
      || e.watcher.compiled_dir.empty()) {
    return MakeError(ReloadError::kIoError,
                     "watcher not configured");
  }

  auto version = MakeVersionId(e.watcher.compiled_dir);
  auto bundle_dir =
      std::filesystem::path(e.watcher.compiled_dir) / version;

  std::error_code ec;
  std::filesystem::create_directories(bundle_dir, ec);
  if (ec) {
    return MakeError(
        ReloadError::kIoError,
        std::format("mkdir {}: {}",
                    bundle_dir.string(), ec.message()));
  }
  // A recompile that does not go live leaves no directory behind: the
  // retention sweep orders bundles by name, and a refused one would
  // push a bundle that ran out of the kept set.
  const bool recompile = expect_sha256.has_value();
  auto discard = [&] {
    if (!recompile) return;
    std::error_code ignored;
    std::filesystem::remove_all(bundle_dir, ignored);
  };

  spdlog::info("reload: compiling {} -> {}",
               e.watcher.source_path, bundle_dir.string());

  // v0.4: `fwl compile --bundle` signals success via exit status
  // and the bundle's manifest.json (validated in ApplyBundle) —
  // there is no JSON envelope on stdout anymore.
  ReloadOutcome out{.kind = ReloadKind::kCompile};
  const auto t0 = Clock::now();
  auto compiled = RunCompiler(
      e.watcher.fwl_path,
      e.watcher.source_path,
      bundle_dir.string());
  out.compile_ms = MsSince(t0);
  if (!compiled) {
    out.compile_failed = true;
    out.error = compiled.error().message;
    RecordReload(e.reloads, out, WallSeconds());
    discard();
    return std::unexpected(compiled.error());
  }
  // The policy compiles and will load; what the compiler warned of
  // (an `allow` that takes connections past the masquerade, ...) is
  // said where the reload is.
  for (const auto& w : CompilerWarnings(*compiled)) {
    spdlog::warn("reload: the compiler warns: {}", w);
  }

  if (recompile) {
    // The text this compile read, by fwl's own digest of it, against
    // the running bundle's. Compared after the compile rather than by
    // hashing the files here, so a policy directory is weighed the way
    // fwl assembles it and there is one definition of the digest.
    PolicySource fresh;
    if (auto txt = ReadFileAll(bundle_dir / "manifest.json"); txt) {
      fresh = ParsePolicySource(json::parse(*txt, nullptr, false));
    }
    if (!fresh.known || fresh.sha256 != *expect_sha256) {
      discard();
      return MakeError(
          ReloadError::kSourceChanged,
          std::format("{} is not the policy text the running bundle was "
                      "compiled from (sha256 {} now, {} running): it "
                      "was changed and not reloaded. Nothing was "
                      "loaded; `einheit-f reload firewall` compiles "
                      "and loads it",
                      e.watcher.source_path,
                      fresh.known ? fresh.sha256.substr(0, 12)
                                  : std::string("unknown"),
                      expect_sha256->substr(0, 12)));
    }
    // Which bundle this one is, compiled again: written before it can
    // go live, so a bundle in force never lacks it. f-update's check
    // follows it back to the bundle that ran before an update, across
    // fwd's restarts (kRecompiledFromFile).
    if (!recompiled_from.empty()) {
      std::ofstream out(bundle_dir / kRecompiledFromFile,
                        std::ios::out | std::ios::trunc);
      out << recompiled_from << "\n";
      if (!out.flush()) {
        discard();
        return MakeError(ReloadError::kIoError,
                         std::format("cannot write {}",
                                     (bundle_dir / kRecompiledFromFile)
                                         .string()));
      }
    }
  }

  const auto t1 = Clock::now();
  auto installed = InstallBundle(e, version, acceptance);
  out.load_ms = MsSince(t1);
  if (!installed) {
    out.error = installed.error().message;
    discard();
  }
  RecordReload(e.reloads, out, WallSeconds());
  return installed;
}

}  // namespace

auto ReloadFromSource(Engine& e, Acceptance acceptance)
    -> std::expected<ReloadResult, Error<ReloadError>> {
  return CompileAndInstall(e, acceptance, std::nullopt);
}

auto RecompileRunning(Engine& e, std::string_view running_sha256,
                      std::string_view running_version)
    -> std::expected<ReloadResult, Error<ReloadError>> {
  if (running_sha256.empty()) {
    return MakeError(ReloadError::kSourceChanged,
                     "the running bundle records no policy text, so a "
                     "recompile could not show it compiled the same one");
  }
  return CompileAndInstall(e, Acceptance::kAccepted,
                           std::string(running_sha256), running_version);
}

}  // namespace f
