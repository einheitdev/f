/// @file yaml_shape.cc
/// @brief system.yaml rewritten into the shape the line editor edits.

#include "f/sysconfig/yaml_shape.h"

#include <yaml-cpp/yaml.h>

#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace f::sysconfig {
namespace {

using Lines = std::vector<std::string>;

auto SplitLines(std::string_view text) -> Lines {
  Lines out;
  std::string cur;
  for (char c : text) {
    if (c == '\n') {
      out.push_back(cur);
      cur.clear();
    } else {
      cur.push_back(c);
    }
  }
  out.push_back(cur);
  return out;
}

auto Join(const Lines& lines) -> std::string {
  std::string out;
  for (std::size_t i = 0; i < lines.size(); ++i) {
    out += lines[i];
    if (i + 1 < lines.size()) out += '\n';
  }
  return out;
}

auto Indent(const std::string& line) -> std::size_t {
  std::size_t n = 0;
  while (n < line.size() && line[n] == ' ') ++n;
  return n;
}

auto IsBlankOrComment(const std::string& line) -> bool {
  const auto n = Indent(line);
  return n >= line.size() || line[n] == '#';
}

auto Trim(std::string s) -> std::string {
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
  std::size_t i = 0;
  while (i < s.size() && s[i] == ' ') ++i;
  return s.substr(i);
}

auto Load(const std::string& text) -> std::optional<YAML::Node> {
  try {
    return YAML::Load(text);
  } catch (const YAML::Exception&) {
    return std::nullopt;
  }
}

/// The same YAML: equal scalars, keys and order.
auto Same(const YAML::Node& a, const YAML::Node& b) -> bool {
  if (a.Type() != b.Type()) return false;
  switch (a.Type()) {
    case YAML::NodeType::Scalar:
      return a.Scalar() == b.Scalar();
    case YAML::NodeType::Sequence: {
      if (a.size() != b.size()) return false;
      for (std::size_t i = 0; i < a.size(); ++i) {
        if (!Same(a[i], b[i])) return false;
      }
      return true;
    }
    case YAML::NodeType::Map: {
      if (a.size() != b.size()) return false;
      auto ia = a.begin();
      auto ib = b.begin();
      for (; ia != a.end(); ++ia, ++ib) {
        if (!Same(ia->first, ib->first) || !Same(ia->second, ib->second)) {
          return false;
        }
      }
      return true;
    }
    default:
      return true;
  }
}

auto Scalar(const YAML::Node& n) -> std::string {
  YAML::Emitter e;
  e << n;
  return e.c_str();
}

auto AllScalars(const YAML::Node& seq) -> bool {
  for (const auto& item : seq) {
    if (!item.IsScalar()) return false;
  }
  return true;
}

auto FlowOf(const YAML::Node& seq) -> std::string {
  YAML::Emitter e;
  e << YAML::Flow << seq;
  return e.c_str();
}

/// A mapping as block lines at `indent`.
auto BlockMap(const YAML::Node& map, std::size_t indent) -> Lines;

/// The value of `key` at `indent`: on its line, or under it.
auto KeyLines(const std::string& key, const YAML::Node& value,
              std::size_t indent) -> Lines {
  const std::string pad(indent, ' ');
  if (value.IsMap() && value.size() > 0) {
    Lines out = {pad + key + ":"};
    for (auto& l : BlockMap(value, indent + 2)) out.push_back(std::move(l));
    return out;
  }
  if (value.IsSequence() && value.size() > 0 && !AllScalars(value)) {
    Lines out = {pad + key + ":"};
    for (const auto& item : value) {
      Lines body = item.IsMap()
                       ? BlockMap(item, indent + 4)
                       : Lines{std::string(indent + 4, ' ') + Scalar(item)};
      body[0] = std::string(indent + 2, ' ') + "- " + Trim(body[0]);
      for (auto& l : body) out.push_back(std::move(l));
    }
    return out;
  }
  if (value.IsSequence()) return {pad + key + ": " + FlowOf(value)};
  if (value.IsMap()) return {pad + key + ": {}"};
  if (value.IsNull()) return {pad + key + ":"};
  return {pad + key + ": " + Scalar(value)};
}

auto BlockMap(const YAML::Node& map, std::size_t indent) -> Lines {
  Lines out;
  for (const auto& kv : map) {
    for (auto& l : KeyLines(Scalar(kv.first), kv.second, indent)) {
      out.push_back(std::move(l));
    }
  }
  return out;
}

/// `key:` with nothing after it but a comment.
auto OpensBlock(const std::string& line, std::string* key) -> bool {
  if (IsBlankOrComment(line)) return false;
  auto body = Trim(line);
  if (body.rfind("- ", 0) == 0) return false;
  auto colon = body.find(':');
  if (colon == std::string::npos) return false;
  auto rest = Trim(body.substr(colon + 1));
  if (!rest.empty() && rest[0] != '#') return false;
  if (key != nullptr) *key = body.substr(0, colon);
  return true;
}

/// A sequence at the same column as its key (PyYAML's default) is moved
/// under it.
auto IndentSequences(Lines lines) -> Lines {
  for (std::size_t i = 0; i < lines.size(); ++i) {
    if (!OpensBlock(lines[i], nullptr)) continue;
    const auto k = Indent(lines[i]);
    std::size_t j = i + 1;
    while (j < lines.size() && IsBlankOrComment(lines[j])) ++j;
    if (j >= lines.size() || Indent(lines[j]) != k ||
        lines[j].compare(k, 2, "- ") != 0) {
      continue;
    }
    for (std::size_t m = i + 1; m < lines.size(); ++m) {
      if (IsBlankOrComment(lines[m])) continue;
      const auto ind = Indent(lines[m]);
      if (ind < k) break;
      if (ind == k && lines[m].compare(k, 2, "- ") != 0) break;
      lines[m] = "  " + lines[m];
    }
  }
  return lines;
}

/// Flow mappings, and flow sequences that hold mappings, as blocks.
auto ExpandFlow(const Lines& lines) -> Lines {
  Lines out;
  for (const auto& line : lines) {
    if (IsBlankOrComment(line)) {
      out.push_back(line);
      continue;
    }
    const auto ind = Indent(line);
    auto body = line.substr(ind);
    if (body.rfind("- ", 0) == 0) {
      auto value = Trim(body.substr(2));
      if (!value.empty() && value[0] == '{') {
        auto node = Load(value);
        if (node && node->IsMap() && node->size() > 0) {
          auto block = BlockMap(*node, ind + 2);
          block[0] = std::string(ind, ' ') + "- " + Trim(block[0]);
          for (auto& l : block) out.push_back(std::move(l));
          continue;
        }
      }
      // `- key: {...}`: the key is the item's first.
      auto colon = value.find(": ");
      if (colon != std::string::npos) {
        auto inner = Trim(value.substr(colon + 2));
        if (!inner.empty() && (inner[0] == '{' || inner[0] == '[')) {
          auto node = Load(inner);
          if (node && (node->IsMap() ||
                       (node->IsSequence() && !AllScalars(*node)))) {
            auto block = KeyLines(value.substr(0, colon), *node, ind + 2);
            block[0] = std::string(ind, ' ') + "- " + Trim(block[0]);
            for (auto& l : block) out.push_back(std::move(l));
            continue;
          }
        }
      }
      out.push_back(line);
      continue;
    }
    auto colon = body.find(": ");
    if (colon != std::string::npos) {
      auto value = Trim(body.substr(colon + 2));
      if (!value.empty() && (value[0] == '{' || value[0] == '[')) {
        auto node = Load(value);
        if (node && (node->IsMap() ||
                     (node->IsSequence() && !AllScalars(*node)))) {
          for (auto& l : KeyLines(body.substr(0, colon), *node, ind)) {
            out.push_back(std::move(l));
          }
          continue;
        }
      }
    }
    out.push_back(line);
  }
  return out;
}

/// A block list of plain values under a key, as one flow list.
auto CollapseScalarLists(const Lines& lines) -> Lines {
  Lines out;
  for (std::size_t i = 0; i < lines.size(); ++i) {
    std::string key;
    if (!OpensBlock(lines[i], &key)) {
      out.push_back(lines[i]);
      continue;
    }
    const auto k = Indent(lines[i]);
    std::vector<std::string> items;
    std::size_t m = i + 1;
    bool scalars = true;
    for (; m < lines.size(); ++m) {
      if (IsBlankOrComment(lines[m])) continue;
      if (Indent(lines[m]) <= k) break;
      auto body = Trim(lines[m]);
      if (body.rfind("- ", 0) != 0) {
        scalars = false;
        break;
      }
      auto node = Load(body.substr(2));
      if (!node || !node->IsScalar()) {
        scalars = false;
        break;
      }
      items.push_back(body.substr(2));
    }
    if (!scalars || items.empty()) {
      out.push_back(lines[i]);
      continue;
    }
    YAML::Node seq(YAML::NodeType::Sequence);
    for (const auto& item : items) seq.push_back(*Load(item));
    out.push_back(std::string(k, ' ') + key + ": " + FlowOf(seq));
    i = m - 1;
  }
  return out;
}

}  // namespace

auto EditorShape(std::string_view document) -> std::string {
  const std::string original(document);
  auto before = Load(original);
  if (!before) return original;
  auto lines = CollapseScalarLists(ExpandFlow(IndentSequences(
      SplitLines(document))));
  auto shaped = Join(lines);
  if (shaped == original) return original;
  auto after = Load(shaped);
  if (!after || !Same(*before, *after)) return original;
  return shaped;
}

}  // namespace f::sysconfig
