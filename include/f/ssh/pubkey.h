/// @file pubkey.h
/// @brief SSH public keys as this box takes them, and its own host keys.
///
/// Which keys are taken, and the sentence a refused one gets, is the
/// console's typed field `ssh-pubkey` (einheit-ui,
/// `einheit/ui/widgets/validate.h`): the browser says it where the key
/// is pasted, and this calls the same function, so the CLI, the console
/// and f-confd refuse a key with one sentence. In short: ed25519, ECDSA
/// (P-256, P-384, P-521), RSA of 3072 bits or more and the two security
/// key types; no options before the type (`command=`, `from=`), no
/// certificates, no DSA. A private key pasted by mistake is refused as
/// one, and nothing here keeps or logs the text it was given.
///
/// What this adds is what a key is, once taken: its type, its data, its
/// comment, its size and its SHA-256 fingerprint as `ssh-keygen -l`
/// prints it.
#ifndef INCLUDE_F_SSH_PUBKEY_H_
#define INCLUDE_F_SSH_PUBKEY_H_

#include <expected>
#include <string>
#include <string_view>
#include <vector>

namespace f::ssh {

/// One public key.
struct PublicKey {
  /// The wire type, e.g. `ssh-ed25519`.
  std::string type;
  /// The key in base64, as the line holds it.
  std::string data;
  /// What followed the key on its line; may be empty.
  std::string comment;
  /// `SHA256:` and the digest in unpadded base64, as `ssh-keygen -l`.
  std::string fingerprint;
  /// The key's size in bits (256 for ed25519).
  int bits = 0;

  /// `<type> <data>[ <comment>]`.
  auto Line() const -> std::string;
  /// What `ssh-keygen -l` calls the type: `ED25519`, `ECDSA`, `RSA`,
  /// `ED25519-SK`, `ECDSA-SK`.
  auto Family() const -> std::string;
};

/// Read one or more keys, one per line. Refused whole, with the typed
/// field's sentence, when any line is not a key this box takes.
auto ParsePublicKeys(std::string_view text)
    -> std::expected<std::vector<PublicKey>, std::string>;

/// Whether `text` holds a private key. A caller that is handed one says
/// so, and neither keeps nor logs it.
auto LooksPrivate(std::string_view text) -> bool;

/// `SHA256:<base64>` of a key's decoded data.
auto FingerprintOf(std::string_view blob) -> std::string;

/// A fingerprint as typed: `SHA256:abc...` or the digest alone. The
/// canonical `SHA256:` form, or empty when it is not one.
auto NormalizeFingerprint(std::string_view typed) -> std::string;

/// One of this box's own host keys.
struct HostKey {
  /// `ED25519`, `ECDSA`, `RSA`.
  std::string family;
  std::string type;
  std::string fingerprint;
  int bits = 0;
  /// The `.pub` file it was read from.
  std::string path;
};

/// Every `ssh_host_*_key.pub` under `dir`, in a stable order (ed25519,
/// ECDSA, RSA, then any other). A file that is not a key is skipped.
auto ReadHostKeys(const std::string& dir = "/etc/ssh")
    -> std::vector<HostKey>;

}  // namespace f::ssh

#endif  // INCLUDE_F_SSH_PUBKEY_H_
