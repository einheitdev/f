/// @file verdicts.h
/// @brief The verdict counters: what each program returned, counted.
///
/// docs/FWL_V04_SPEC.md § Verdict counters. A zone declared with
/// `stats = on` has each of its programs count the packets and bytes of
/// every verdict it returns, in a per-CPU array of its own
/// (`fwl_verdicts_<zone>`, `fwl_verdicts_<zone>_<hook>` for an endpoints
/// zone's two programs). fd reads the rows, sums them across CPUs and
/// serves them: per zone in `zones` (opcode 9), per endpoints zone and
/// hook in `endpoints` (opcode 27).
///
/// The layout is `fwl/fwl/verdict_abi.py`'s: one row per verdict, in
/// `kVerdictNames` order, each row packets then bytes.

#ifndef INCLUDE_F_VERDICTS_H_
#define INCLUDE_F_VERDICTS_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <nlohmann/json.hpp>

namespace f {

/// `verdict_abi.VERDICTS`: what the program returned. `pass` is handed
/// on to the stack, `redirect` sent on to another interface without it,
/// `other` anything the policy language does not return today.
inline constexpr const char* kVerdictNames[] = {"pass", "drop",
                                                "redirect", "other"};

/// One row, as the datapath keeps it and as it reads summed.
struct VerdictRow {
  uint64_t packets = 0;
  uint64_t bytes = 0;
};

/// `verdict_abi.ROW_SIZE`.
inline constexpr size_t kVerdictRowSize = 16;

/// One slot's value as the kernel hands a per-CPU array's out -- one row
/// per possible CPU, back to back -- summed. Bytes past the last whole
/// row are ignored.
auto SumVerdictRows(std::span<const uint8_t> per_cpu) -> VerdictRow;

/// Every row of the per-CPU array behind `fd`, summed across CPUs, in
/// slot order. Empty when `fd` < 0, when the map cannot be read, or
/// when its value is not a verdict row (another layout read as this one
/// would be plausible wrong numbers).
auto ReadVerdictRows(int fd) -> std::vector<VerdictRow>;

/// What a consumer is told about one program's counters:
/// `{"enabled": true, "pass": {"packets": N, "bytes": N}, "drop": ...,
/// "redirect": ..., "other": ..., "allowed": {...}, "dropped": {...}}`
/// -- `allowed` is `pass` and `redirect` together (everything the
/// program let through), `dropped` is `drop` -- or `{"enabled": false}`
/// for no rows: a zone that does not count says so, and never reads as
/// a zone that saw nothing. A row past the names is left out (a newer
/// compiler's verdict this fd cannot name); a name past the rows reads
/// zero.
auto VerdictsToJson(std::span<const VerdictRow> rows) -> nlohmann::json;

}  // namespace f

#endif  // INCLUDE_F_VERDICTS_H_
