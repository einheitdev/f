/// @file name.cc
/// @brief Name normalisation, as `fqdn` table entries are.

#include "f/l7/name.h"

#include "f/l7/bounds.h"

namespace f::l7 {

namespace {

auto LabelChar(uint8_t c) -> bool {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
         c == '_';
}

auto Lower(uint8_t c) -> uint8_t {
  return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c - 'A' + 'a') : c;
}

/// The canonical form of a name held as bytes or as chars.
template <typename Range>
auto Normalise(const Range& raw) -> std::optional<std::string> {
  size_t n = raw.size();
  if (n > 0 && raw[n - 1] == '.') {
    --n;
  }
  if (n == 0 || n > kNameMax) {
    return std::nullopt;
  }
  std::string out;
  out.reserve(n);
  size_t label = 0;
  for (size_t i = 0; i < n; ++i) {
    uint8_t c = Lower(static_cast<uint8_t>(raw[i]));
    if (c == '.') {
      if (label == 0) {
        return std::nullopt;
      }
      label = 0;
    } else if (!LabelChar(c) || ++label > kLabelMax) {
      return std::nullopt;
    }
    out.push_back(static_cast<char>(c));
  }
  if (label == 0) {
    return std::nullopt;
  }
  return out;
}

}  // namespace

auto NormaliseName(std::span<const uint8_t> raw) -> std::optional<std::string> {
  return Normalise(raw);
}

auto NormaliseName(std::string_view raw) -> std::optional<std::string> {
  return Normalise(raw);
}

namespace {

constexpr size_t kOctets = 4;
constexpr unsigned kOctetMax = 255;
constexpr size_t kOctetDigitsMax = 3;
constexpr unsigned kDecimal = 10;

/// An IPv4 dotted quad as the reference's pattern has it: four numbers
/// of 0 to 255, each of one or two digits (a leading zero allowed) or
/// of three that do not start with 0.
auto IsDottedQuad(std::span<const uint8_t> raw) -> bool {
  size_t octets = 0;
  size_t digits = 0;
  unsigned value = 0;
  bool leading_zero = false;
  for (size_t i = 0; i <= raw.size(); ++i) {
    if (i == raw.size() || raw[i] == '.') {
      if (digits == 0 || value > kOctetMax ||
          (digits == kOctetDigitsMax && leading_zero)) {
        return false;
      }
      ++octets;
      digits = 0;
      value = 0;
      continue;
    }
    if (digits == 0) {
      leading_zero = raw[i] == '0';
    }
    if (raw[i] < '0' || raw[i] > '9' || ++digits > kOctetDigitsMax) {
      return false;
    }
    value = (value * kDecimal) + (raw[i] - '0');
  }
  return octets == kOctets;
}

}  // namespace

auto NormaliseHostName(std::span<const uint8_t> raw)
    -> std::optional<std::string> {
  if (!raw.empty() && raw[0] == '[') {
    return std::nullopt;
  }
  auto stripped = raw;
  if (!stripped.empty() && stripped.back() == '.') {
    stripped = stripped.first(stripped.size() - 1);
  }
  if (IsDottedQuad(stripped)) {
    return std::nullopt;
  }
  return NormaliseName(raw);
}

auto IsCanonicalName(std::string_view name) -> bool {
  if (name.empty() || name.back() == '.') {
    return false;
  }
  auto norm = NormaliseName(name);
  return norm && *norm == name;
}

auto EndsWithLabels(std::string_view name, std::string_view suffix) -> bool {
  if (suffix.size() < 2 || suffix.front() != '.') {
    return false;
  }
  return name.size() > suffix.size() && name.ends_with(suffix);
}

}  // namespace f::l7
