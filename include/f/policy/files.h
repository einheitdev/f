/// @file files.h
/// @brief A policy written as a directory: `main.fw` and one file per
/// zone, put together as the compiler puts them together.
///
/// A box's policy is one compilation unit, written as one file
/// (`/etc/f/rules.fw`) or as a directory (`/etc/f/policy/`):
///
///   main.fw            the `zone` / `endpoints` declarations, the
///                      tables, the helpers, and the comments between
///   zones/<zone>.fw    the blocks of one zone (its `@xdp` block, or an
///                      endpoints zone's `@tc_ingress` and `@tc_egress`
///                      blocks), with the comments above them
///
/// The compiler (`fwl/fwl/policydir.py`) assembles the files into one
/// text: `main.fw`, then the zone files in the order `main.fw` declares
/// their zones. This is the same assembly, for everything on the box
/// that needs the text without running the compiler: the digest that
/// says whether the loaded policy is the one on disk, the diff, a file
/// and line for a rule. `fwl/tests/unit/data/policydir_vectors.json`
/// holds both to the same cases.
///
/// And it is the way an edit made on the whole text (the Rules builder,
/// a table, a new zone) goes back into the files: `MapEdit` puts each
/// line where the same line was, so a file the edit did not touch keeps
/// its text byte for byte.

#ifndef INCLUDE_F_POLICY_FILES_H_
#define INCLUDE_F_POLICY_FILES_H_

#include <cstddef>
#include <expected>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace f::policy {

/// The file of the declarations.
inline constexpr std::string_view kMainFile = "main.fw";
/// The directory of the zone files.
inline constexpr std::string_view kZonesDir = "zones";
/// The most one file and all of them may hold, as the compiler has it.
inline constexpr std::size_t kMaxFileBytes = 4 * 1024 * 1024;
inline constexpr std::size_t kMaxPolicyBytes = 8 * 1024 * 1024;

/// One file of a policy directory: its name in it (`main.fw`,
/// `zones/wan.fw`) and its text.
struct PolicyFile {
  std::string name;
  std::string text;

  auto operator==(const PolicyFile&) const -> bool = default;
};
using PolicyFiles = std::vector<PolicyFile>;

/// True for a zone name a file may carry: the grammar's identifier,
/// at most 64 characters.
auto IsZoneName(std::string_view zone) -> bool;

/// True for `main.fw` and `zones/<zone>.fw`, and for no other name: no
/// other directory, no `..`, no other extension.
auto IsPolicyFileName(std::string_view name) -> bool;

/// `zones/<zone>.fw`.
auto ZoneFileName(std::string_view zone) -> std::string;

/// The zone of `zones/<zone>.fw`, or empty.
auto ZoneOfFile(std::string_view name) -> std::string;

/// The zones `main.fw` declares (`zone <name>` and `endpoints <name>`
/// lines), in the order it declares them.
auto DeclaredZones(std::string_view main) -> std::vector<std::string>;

/// `files` in the order they are assembled: `main.fw`, then the zone
/// files in the order of their declarations. Refused: a name that is
/// not a policy file's, no `main.fw`, a zone file for a zone `main.fw`
/// does not declare (unless it declares none and there is one).
auto OrderFiles(const PolicyFiles& files)
    -> std::expected<PolicyFiles, std::string>;

/// One file's lines in the assembled text.
struct Segment {
  std::string name;
  /// 1-based line of the assembled text that is the file's first.
  int first_line = 0;
  int lines = 0;
};

/// The text the compiler reads, and where each file is in it.
struct Assembled {
  std::string text;
  std::vector<Segment> segments;

  /// The file and its own line for line `line` of the text.
  auto Locate(int line) const -> std::pair<std::string, int>;
  /// The line of the text that is line `line` of file `name`, or 0.
  auto LineOf(std::string_view name, int line) const -> int;
};

/// The files one after the other, in `OrderFiles`'s order; a file that
/// does not end with a new line is given one, but the last.
auto Assemble(const PolicyFiles& files)
    -> std::expected<Assembled, std::string>;

/// True when `path` is a directory: the policy is written as one.
auto IsPolicyDir(const std::string& path) -> bool;

/// The policy files of directory `dir`: `main.fw` and `zones/*.fw`, in
/// assembly order. A `.fw` file anywhere else in it is refused, as the
/// compiler refuses it.
auto ReadPolicyDir(const std::string& dir)
    -> std::expected<PolicyFiles, std::string>;

/// The files of a policy, whichever way it is written: a directory's,
/// or one file as one entry named by its file name.
auto ReadPolicySource(const std::string& path)
    -> std::expected<PolicyFiles, std::string>;

/// The text of a policy as the compiler reads it: a file's text, or a
/// directory's files assembled.
auto PolicyText(const PolicyFiles& files) -> std::string;

/// Put a text that was edited as a whole back into files: each line
/// goes where the same line was in `before`, a new line where the
/// block it is in belongs (`main.fw` above the first block, a zone's
/// file from the comment lines directly above its first block), so a
/// file the edit did not touch keeps its text. A zone that is new gets
/// its file, and one whose blocks are gone has none. Refused when the
/// result would not assemble back to `after`: a zone's blocks apart, or
/// in another order than their declarations.
/// @param before The files as they are, or empty to split `after` as
///   `fwl split` does.
auto MapEdit(const PolicyFiles& before, std::string_view after)
    -> std::expected<PolicyFiles, std::string>;

/// `MapEdit({}, text)`: a one-file policy as a directory's files.
auto SplitPolicy(std::string_view text)
    -> std::expected<PolicyFiles, std::string>;

/// What changed between two sets of files: the names (in `after`'s
/// order, then those only `before` has) whose text differs or that
/// exist on one side only.
auto ChangedFiles(const PolicyFiles& before, const PolicyFiles& after)
    -> std::vector<std::string>;

/// The text of `name` in `files`, or nothing.
auto FileText(const PolicyFiles& files, std::string_view name)
    -> const std::string*;

}  // namespace f::policy

#endif  // INCLUDE_F_POLICY_FILES_H_
