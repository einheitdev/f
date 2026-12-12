/// @file name.h
/// @brief Names as f-l7 compares them: an SNI or a Host, normalised.
///
/// The same canonical form an `fqdn` table entry has
/// (docs/FWL_V04_SPEC.md § DNS-observed tables, `ParseFqdnKey` in
/// src/tables.cc): lowercase, no trailing dot, labels of 1 to 63 of
/// `[a-z0-9_-]`, at most 253 bytes. A name that is not of that form is
/// malformed: a value, never an error.

#ifndef INCLUDE_F_L7_NAME_H_
#define INCLUDE_F_L7_NAME_H_

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace f::l7 {

/// The canonical form of `raw`, or nothing if it is not a name. One
/// trailing dot folds away; anything else outside the form refuses.
auto NormaliseName(std::span<const uint8_t> raw) -> std::optional<std::string>;
auto NormaliseName(std::string_view raw) -> std::optional<std::string>;

/// `NormaliseName`, but nothing for an address literal, which names a
/// host without being a name: a bracketed IPv6 literal, or an IPv4
/// dotted quad (one trailing dot aside). An SNI and a Host are read
/// this way, as `fwl/fwl/l7_parse.py` reads them.
auto NormaliseHostName(std::span<const uint8_t> raw)
    -> std::optional<std::string>;

/// True if `name` is already canonical.
auto IsCanonicalName(std::string_view name) -> bool;

/// `name` ends with `suffix` on a label boundary. `suffix` is
/// canonical with a leading dot (`.example.com`); `name` canonical.
/// `www.example.com` ends with `.example.com`; `example.com` and
/// `badexample.com` do not.
auto EndsWithLabels(std::string_view name, std::string_view suffix) -> bool;

}  // namespace f::l7

#endif  // INCLUDE_F_L7_NAME_H_
