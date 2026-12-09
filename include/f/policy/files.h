/// @file files.h
/// @brief A policy written as a directory: `main.fw` and the files it
/// imports, put together as the compiler puts them together.
///
/// A box's policy is one compilation unit, written as one file
/// (`/etc/f/rules.fw`) or as a directory (`/etc/f/policy/`) whose
/// `main.fw` names the files it is made of, one line each:
///
///   import "office.fw"
///   import "servers/web.fw"
///
/// The compiler (`fwl/fwl/policydir.py`) assembles the files into one
/// text: `main.fw` with each import line replaced by the file it names.
/// A `main.fw` with no import line is the older form, `main.fw` and
/// `zones/<zone>.fw` put together in the order `main.fw` declares their
/// zones. This is the same assembly, for everything on the box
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

/// The file that imports the others.
inline constexpr std::string_view kMainFile = "main.fw";
/// The directory of the zone files `split` writes.
inline constexpr std::string_view kZonesDir = "zones";
/// A file's path in a policy directory: at most this long in all and
/// in each part, and this many parts.
inline constexpr std::size_t kMaxPathBytes = 255;
inline constexpr std::size_t kMaxPathPartBytes = 64;
inline constexpr std::size_t kMaxPathParts = 8;
/// The most one file and all of them may hold, as the compiler has it.
inline constexpr std::size_t kMaxFileBytes = 4 * 1024 * 1024;
inline constexpr std::size_t kMaxPolicyBytes = 8 * 1024 * 1024;

/// One file of a policy directory: its name in it (`main.fw`,
/// `servers/web.fw`) and its text.
struct PolicyFile {
  std::string name;
  std::string text;

  auto operator==(const PolicyFile&) const -> bool = default;
};
using PolicyFiles = std::vector<PolicyFile>;

/// True for a zone name a file may carry: the grammar's identifier,
/// at most 64 characters.
auto IsZoneName(std::string_view zone) -> bool;

/// Why `name` cannot be a file of a policy directory, or empty. A name
/// is relative to the directory, `/` between its parts, and ends in
/// `.fw`; each part is letters, digits, `_`, `-` and `.`, starting with
/// neither `.` nor `-` (so no `.` or `..` and no hidden file), at most
/// `kMaxPathPartBytes` long; at most `kMaxPathParts` parts.
auto PathError(std::string_view name) -> std::string;

/// True for a name a file of a policy directory may have: `main.fw` or
/// one `PathError` takes.
auto IsPolicyFileName(std::string_view name) -> bool;

/// One import line of `main.fw`.
struct Import {
  std::string path;
  /// 1-based line of `main.fw`.
  int line = 0;
};

/// The import lines of `main` in order. Refused, naming the line: one
/// that looks like an import and is not one (`import "<file>.fw"` at
/// the start of its line, a comment after it at most), a path
/// `PathError` refuses, `main.fw` itself.
auto ImportLines(std::string_view main)
    -> std::expected<std::vector<Import>, std::string>;

/// True when `main` has an import line, well formed or not: the
/// directory is in the import form.
auto HasImports(std::string_view main) -> bool;

/// True for a line (with or without its new line) that is an import
/// line, or looks like one.
auto IsImportLine(std::string_view line) -> bool;

/// `import "<path>"` and a new line.
auto ImportLine(std::string_view path) -> std::string;

/// `zones/<zone>.fw`.
auto ZoneFileName(std::string_view zone) -> std::string;

/// The zone of `zones/<zone>.fw`, or empty.
auto ZoneOfFile(std::string_view name) -> std::string;

/// The zones `main.fw` declares (`zone <name>` and `endpoints <name>`
/// lines), in the order it declares them.
auto DeclaredZones(std::string_view main) -> std::vector<std::string>;

/// `files` in the order they are assembled: `main.fw`, then the files
/// it imports in the order of their lines, or in the older form the
/// zone files in the order of their declarations. Refused: a name that
/// is not a policy file's, no `main.fw`; with imports, a file imported
/// twice or not there, an import line outside `main.fw`, and a file
/// `main.fw` does not import; in the older form, a file other than a
/// zone file, or one for a zone `main.fw` does not declare (unless it
/// declares none and there is one).
auto OrderFiles(const PolicyFiles& files)
    -> std::expected<PolicyFiles, std::string>;

/// One run of a file's lines in the assembled text: `main.fw` is cut
/// into several where it imports.
struct Segment {
  std::string name;
  /// 1-based line of the assembled text that is the run's first.
  int first_line = 0;
  int lines = 0;
  /// The file's own line of the run's first.
  int file_line = 1;
};

/// The text the compiler reads, and where each file is in it.
struct Assembled {
  std::string text;
  std::vector<Segment> segments;
  /// True when `main.fw` imports its files.
  bool explicit_imports = false;

  /// The file and its own line for line `line` of the text.
  auto Locate(int line) const -> std::pair<std::string, int>;
  /// The line of the text that is line `line` of file `name`, or 0 (an
  /// import line, or no such line).
  auto LineOf(std::string_view name, int line) const -> int;
};

/// `main.fw` with each import line replaced by the file it names, which
/// is given a new line where it has none and `main.fw` goes on after
/// the import line. In the older form, the files one after the other
/// in `OrderFiles`'s order, each that does not end with a new line
/// given one, but the last.
auto Assemble(const PolicyFiles& files)
    -> std::expected<Assembled, std::string>;

/// True when `path` is a directory: the policy is written as one.
auto IsPolicyDir(const std::string& path) -> bool;

/// The policy files of directory `dir`: every `.fw` file in it, at any
/// depth, in assembly order. A file the assembly leaves out, a name a
/// policy file cannot have and a link out of `dir` are refused, as the
/// compiler refuses them.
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
/// goes where the same line was in `before`, so a file the edit did not
/// touch keeps its text.
///
/// In the older form a new line goes where the block it is in belongs
/// (`main.fw` above the first block, a zone's file from the comment
/// lines directly above its first block); a zone that is new gets its
/// file, and one whose blocks are gone has none.
///
/// With imports a new line goes with the line above it. A block of a
/// zone that had none, written where one file ends and another begins
/// (or at the end), starts a file of its own, `zones/<zone>.fw`, with
/// an import line in `main.fw`; a file whose lines are all gone is
/// removed with its import line; an empty file keeps its import.
///
/// Refused when the result would not assemble back to `after`: a zone's
/// blocks apart, or in another order than their declarations.
/// @param before The files as they are, or empty to split `after` as
///   `fwl split` does.
auto MapEdit(const PolicyFiles& before, std::string_view after)
    -> std::expected<PolicyFiles, std::string>;

/// A one-file policy as a directory's files, as `fwl split` writes
/// them: `main.fw` with an import line for each zone's file.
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

/// The older form's files in the import form: the same files, and
/// `main.fw` ending with an import line for each zone file in the order
/// they are assembled. The assembled text is the same. Files already
/// in the import form are returned as they are.
auto WithImports(const PolicyFiles& files)
    -> std::expected<PolicyFiles, std::string>;

/// A new file `path` holding `text`, imported by a line at the end of
/// `main.fw` (the directory taken to the import form first).
auto AddFile(const PolicyFiles& files, std::string_view path,
             std::string_view text = "")
    -> std::expected<PolicyFiles, std::string>;

/// File `from` named `to`, and the import line that names it changed to
/// match (a comment after it kept). The assembled text is the same.
auto RenameFile(const PolicyFiles& files, std::string_view from,
                std::string_view to)
    -> std::expected<PolicyFiles, std::string>;

/// File `path` gone, and the line that imports it. Not `main.fw`.
auto RemoveFile(const PolicyFiles& files, std::string_view path)
    -> std::expected<PolicyFiles, std::string>;

/// The file that holds zone `zone`'s first block, or empty when no file
/// does (or the files do not assemble).
auto FileOfZone(const PolicyFiles& files, std::string_view zone)
    -> std::string;

}  // namespace f::policy

#endif  // INCLUDE_F_POLICY_FILES_H_
