/// @file yaml_shape.h
/// @brief The one shape of system.yaml the line editor edits, reached
///     from any other shape that means the same.
///
/// The editor (f/sysconfig/edit.h) edits text line by line so that a
/// person's comments and order survive. It writes, and therefore
/// reads, one shape: mappings in block style, a sequence of mappings
/// as `- key: value` items indented under its key, and a list of plain
/// values in flow style (`upstream: [a, b]`). A document that says the
/// same in another valid shape (a flow mapping `lan0: {mac: ..., zone:
/// lan}`, a block list of upstreams, a sequence not indented under its
/// key, as PyYAML writes by default) used to be refused with "yaml
/// parse: end of map not found", or "the edit did not take", on every
/// edit near it. Found writing system.yaml with PyYAML for the KVM
/// chaos walk.

#ifndef INCLUDE_F_SYSCONFIG_YAML_SHAPE_H_
#define INCLUDE_F_SYSCONFIG_YAML_SHAPE_H_

#include <string>
#include <string_view>

namespace f::sysconfig {

/// `document` in the editor's shape. Lines already in it are kept
/// byte for byte, comments with them; a line that is rewritten loses a
/// comment at its end. When the rewrite would not mean exactly the same
/// YAML (or the document does not parse), the document is returned
/// unchanged, and the editor behaves as it did before.
auto EditorShape(std::string_view document) -> std::string;

}  // namespace f::sysconfig

#endif  // INCLUDE_F_SYSCONFIG_YAML_SHAPE_H_
