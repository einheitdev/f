#!/usr/bin/env python3
"""First-boot provisioning for the f firewall appliance.

This runs once per device and decides what a new box is. Everything
after it is the operator changing something; this is the thing being
changed. It is therefore the least-exercised code in the tree and the
code with the most leverage over the box, and it is written on the
assumption that both of those stay true.

What it produces:

  * `/etc/f/system.yaml` — zones, and who owns each port's
    addressing. On the f appliance image f does, and each name is
    pinned to the bus path it was found on (or its MAC, where no path
    is known), so a name means the same port after every reboot and
    after every udev reordering. Anywhere else — the `.deb` on a host
    that already has a network — the host does: `addressing:
    external`, the ports keep the names the host gave them, and f
    writes nothing for them. See `decide_addressing`.
  * the derived artifacts — networkd `.link`/`.network` units, the
    forwarding sysctl, the IPv6 stance, and the dnsmasq/chrony configs
    for whatever services the model binds — via `f-sysconf apply`.
  * the policy, on the appliance image as the directory `/etc/f/policy`
    (main.fw and one file per zone, `policy.form`), elsewhere as
    `/etc/f/rules.fw`, and a compiled bundle under
    `/var/lib/f/compiled`, with `current` pointing at it, so `fd`
    cold-boots into a policy rather than into the built-in fallback.
  * the services that model needs, enabled and started.

The starting policy is `default drop`. The v0.1 provisioner wrote
`default allow`, which is a box that passes everything while every
counter and every dashboard says the firewall is up.

Where the provisioning document comes from, in order: `--provision
PATH` (or `-` for stdin), `--cloud-init` (the instance's user-data),
or, with neither, whichever of `/boot/f-provision.yaml` and a
`#f-provision` user-data part exists. Two found is a refusal, not a
choice. See `locate_provisioning`.

Three rules this file is built on:

  1. **Check the install before provisioning it.** A box missing
     `f-confd` cannot arm an anti-lockout timer, and finding that out
     during the change that locks you out is too late. `f-install
     verify` runs first and a missing required item stops the run.
  2. **Never mark provisioned after a failure.** The marker means "this
     box is what firstboot makes"; writing it after a half-run means
     the next boot skips the repair.
  3. **A step that could not do its job says so by name.** There is no
     `2>/dev/null || true` in this file. The version it replaces had
     six.
"""

import argparse
import dataclasses
import datetime
import email
import email.policy
import enum
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
import yaml

# Keys the v0.1 provisioning file used. They describe a box that no
# longer exists, and silently ignoring them would produce exactly the
# wrong box while looking like it worked.
SUPERSEDED_KEYS = {
  "management": "use `system.interfaces.<name>.address` and give the "
                "interface a zone",
  "interfaces": "use `system.interfaces`, which pins each name to a "
                "MAC and names its zone",
  "dns": "use `system.services.dns`, which binds to a zone",
}
DEFAULT_MANAGEMENT_PORTS = [22, 443]
# An inside zone's management rule, for one port: the box's own
# addresses only (`pkt.to_box`), so that the zone's connections to that
# port elsewhere reach the masquerade.
TO_BOX_MANAGEMENT = "pkt.to_box and pkt.proto == tcp and pkt.dst_port == {port}"
# The factory gateway: what an appliance with two ports or more is
# when nobody told it anything. The first port, by name, is the
# uplink and asks for an address; the second is the LAN, with this
# address, a DHCP server and a DNS forwarder, so a laptop plugged into
# it gets an address and reaches the console at https://192.168.0.1.
FACTORY_UPLINK_ZONE = "wan"
FACTORY_LAN_ZONE = "lan"
FACTORY_LAN_ADDRESS = "192.168.0.1/24"
FACTORY_DHCP_RANGE = "192.168.0.100-192.168.0.199"
FACTORY_DHCP_LEASE = "12h"
# The first line that marks a provisioning document, in a file, on
# stdin, or as one part of cloud-init user-data. cloud-init skips a
# part it has no handler for, so the same user-data can carry a
# `#cloud-config` part for the host and this one for f.
PROVISION_HEADER = "#f-provision"
# The MIME type a multipart user-data part may declare instead of
# starting with the header.
PROVISION_MIME = "text/x-f-provision"
# Where cloud-init keeps the instance's raw user-data.
CLOUD_INIT_USER_DATA = "/var/lib/cloud/instance/user-data.txt"
# Laid down by `deploy/image/build_image.py` and by nothing else. Its
# presence is what makes a box an appliance whose network f owns; see
# `decide_addressing`.
APPLIANCE_MARKER = "/usr/share/f/appliance-image"
ADDRESSING_VALUES = ("f", "external")
MATCH_VALUES = ("path", "mac")
class Outcome(enum.Enum):
  """What one provisioning step did.

  SKIPPED and FAILED are different answers, and so are FAILED and
  DEGRADED: "there was nothing to do", "I could not do it" and "I did
  part of it" lead an operator to three different places.
  """
  DONE = "done"
  SKIPPED = "skipped"
  DEGRADED = "degraded"
  FAILED = "failed"
@dataclasses.dataclass
class Step:
  """One step's name, result and the sentence that explains it."""
  name: str
  outcome: Outcome
  detail: str = ""
  hint: str = ""

  @property
  def fatal(self):
    """True when the run must not continue past this step."""
    return self.outcome is Outcome.FAILED
class Firstboot:
  """The provisioner.

  Every path and every external command is a constructor argument, so
  the whole thing can be run against a temporary directory and a fake
  command runner. That is not a testing convenience: it is the only
  way code that runs once per device gets exercised more than once.
  """

  def __init__(self, root="/", provision_file=None, run=None,
               sysfs_net=None, now=None, env=None, force=False,
               source=None, stdin=None, non_interactive=False,
               addressing=None, match=None):
    """Build a provisioner.

    Args:
      root: Filesystem root to write into. "/" is a real box.
      provision_file: Where `/boot/f-provision.yaml` is looked for
        when no source is named.
      run: subprocess.run-compatible callable.
      sysfs_net: The kernel's network device directory.
      now: Callable returning the current time, for reproducible
        bundle names in tests.
      env: The process environment, read for SSH_CONNECTION.
      force: Provision anyway over a remote session.
      source: The provisioning source the caller named, which must
        then exist: ("file", path), ("stdin", None) or
        ("cloud-init", path or None). None searches the default
        places and accepts finding nothing.
      stdin: Text stream read for ("stdin", None).
      non_interactive: No operator is at a terminal. The session
        check is skipped; everything else fails exactly as closed.
      addressing: "f" or "external", overriding the default.
      match: "path" or "mac": how an f-owned port is pinned.
    """
    self.env = os.environ if env is None else env
    self.force = force
    self.root = Path(root)
    self.run = run or subprocess.run
    self.now = now or datetime.datetime.now
    self.provision_file = Path(
      provision_file or self._at("/boot/f-provision.yaml"))
    self.source = source
    self.stdin = sys.stdin if stdin is None else stdin
    self.non_interactive = non_interactive
    self.addressing_flag = addressing
    self.match = match or "path"
    self.user_data = self._at(CLOUD_INIT_USER_DATA)
    self.appliance_marker = self._at(APPLIANCE_MARKER)
    self.udev_data = self._at("/run/udev/data")
    # Where the document came from, for relative `policy.source` and
    # for the provenance header. None when it did not come from a
    # file a relative path can be resolved against.
    self.provision_origin = None
    self.provision_dir = None
    self.addressing = None
    self.sysfs_net = Path(sysfs_net or self._at("/sys/class/net"))
    self.etc_f = self._at("/etc/f")
    self.system_yaml = self.etc_f / "system.yaml"
    self.fd_yaml = self.etc_f / "fd.yaml"
    self.fd_yaml_template = self._at(
      "/usr/share/f/fd.yaml")
    self.rules = self.etc_f / "rules.fw"
    # The policy as a directory (main.fw and one file per zone): what
    # the appliance image starts with.
    self.policy_dir = self.etc_f / "policy"
    self.compiled = self._at("/var/lib/f/compiled")
    self.marker = self.etc_f / ".provisioned"
    self.report_path = self._at("/var/lib/f/firstboot.json")
    self.f_install = self._at("/usr/bin/f-install")
    self.f_sysconf = "f-sysconf"
    self.fwl = "fwl"
    self.steps = []
    self.provision = {}
    self.model = {}
    self.units = []

  def _at(self, absolute):
    """Resolve an absolute appliance path under this run's root."""
    return self.root / Path(absolute).relative_to("/")

  # -- step plumbing --------------------------------------------------

  def record(self, name, outcome, detail="", hint=""):
    """Append a step result and print it as it happens.

    Printed rather than buffered because f-firstboot.service sends
    stdout to the console, and an operator watching a board come up
    for the first time should see where it stopped.
    """
    step = Step(name, outcome, detail, hint)
    self.steps.append(step)
    print(f"[{outcome.value:>8}] {name}"
          f"{': ' + detail if detail else ''}", flush=True)
    if hint:
      print(f"           {hint}", flush=True)
    return step

  def _exec(self, argv, **kwargs):
    """Run a command, returning a CompletedProcess."""
    return self.run(argv, capture_output=True, text=True, **kwargs)

  @staticmethod
  def _tail(proc):
    """The last useful line of a failed command."""
    text = (proc.stderr or proc.stdout or "").strip()
    return text.splitlines()[-1] if text else f"exit {proc.returncode}"

  # -- steps ----------------------------------------------------------

  def check_install(self):
    """Refuse to provision a box that is missing pieces.

    The failure this prevents is the one the deployment rehearsal
    found: a box with `fd` and no `f-confd`, which starts, filters,
    and has no way to undo a change that cuts your access.
    """
    if not self.f_install.exists():
      return self.record(
        "verify install", Outcome.FAILED,
        f"{self.f_install} is not installed",
        "It is part of the deployable set. Without it this box "
        "cannot say what else it is missing.")
    proc = self._exec([str(self.f_install), "verify", "--format",
                       "json", "--root", str(self.root)])
    try:
      report = json.loads(proc.stdout)
    except ValueError:
      return self.record("verify install", Outcome.FAILED,
                         f"f-install produced no report: "
                         f"{self._tail(proc)}")
    # `unusable` belongs in this list and was not in it, so a required
    # binary that is present, executable, the right size and dies at
    # exec did not stop provisioning. That is not hypothetical: the
    # first image ever built had six of them, because the package list
    # had no libzmq5 and no libyaml-cpp0.8, and this step passed it.
    # `Report.missing_required` has always counted the four states
    # together; this is the same list, and the message below names
    # which one each item is rather than calling them all missing.
    missing = [i for i in report["items"]
               if i["requirement"] == "required"
               and i["state"] in ("missing", "wrong-kind", "empty",
                                  "unusable")]
    if missing:
      lines = "; ".join(
        f"{i['id']} ({i['state']}: {i['dest']}"
        + (f" — {i['detail']}" if i.get("detail") else "")
        + f", needed by {i.get('needed_by', 'nothing named')})"
        for i in missing)
      return self.record(
        "verify install", Outcome.FAILED,
        f"{len(missing)} required item(s) unusable or missing: "
        f"{lines}",
        "Nothing was provisioned and the box is not marked "
        "provisioned, so fixing the install and rebooting runs this "
        "again. `f-install verify` prints the full list.")
    unchecked = [i for i in report["items"]
                 if i["state"] in ("not-checked", "unreadable")]
    if unchecked:
      return self.record(
        "verify install", Outcome.DEGRADED,
        f"{len(unchecked)} item(s) could not be checked: "
        f"{', '.join(i['id'] for i in unchecked)}",
        "Provisioning continues; these are not known to be missing, "
        "only unproven.")
    return self.record("verify install", Outcome.DONE,
                       f"{len(report['items'])} items present")

  def check_console(self):
    """Refuse to provision a box down the wire that it is provisioning.

    firstboot assigns every port an address. On a real first boot that
    is free — nothing is connected yet and the box has no address to
    lose. Run by hand over SSH it is a lockout with no timer behind
    it: `apply system confirmed` exists precisely because a network
    change can sever the session making it, and this script does not
    use it.

    Measured, not theorised. A run over SSH on a box with a static
    management address wrote `address: dhcp` for the port that address
    was on, reloaded networkd, and the session died mid-step. The box
    came back on a different address off a DHCP server that happened
    to exist; on a bench with no DHCP it would have needed a console.
    """
    if self.non_interactive:
      # A provisioning system ran this — cloud-init, a config
      # management run, an image pipeline. It may well be over SSH (an
      # agent's SSH_CONNECTION is in its environment), but there is no
      # operator at that terminal whose session is the thing at risk,
      # and refusing would only make the run that cloud images depend
      # on impossible. Whoever passed the flag owns that decision.
      return self.record(
        "session", Outcome.DONE,
        "non-interactive; the session check is for an operator at a "
        "terminal")
    remote = self.env.get("SSH_CONNECTION") or self.env.get("SSH_TTY")
    if not remote:
      return self.record("session", Outcome.DONE,
                         "local console; nothing to cut")
    if not self._owned_ports():
      # The refusal below exists because f assigns ports addresses. On
      # a host whose addressing is external it assigns none, so the
      # SSH session this runs in has nothing to lose.
      return self.record(
        "session", Outcome.DONE,
        "over SSH, but addressing is external: no port's address "
        "changes, so there is no session to cut")
    if not self.force:
      return self.record(
        "session", Outcome.FAILED,
        "this is an SSH session, and provisioning assigns every "
        "port an address",
        "Nothing was written. Run it from the console, or pass "
        "--force if you can reach the box another way. A first boot "
        "on a factory board has no session to lose, which is why "
        "there is no revert timer here — `apply system confirmed` is "
        "the command that has one.")
    return self.record(
      "session", Outcome.DEGRADED,
      "provisioning over SSH because --force was given",
      "If the address of the port you are connected on changes, this "
      "session ends and nothing puts it back.")

  def locate_provisioning(self):
    """Find the provisioning document's text, and say where it was.

    A source the caller NAMED must produce a document; finding nothing
    there is a failure, because a cloud-init run that lost its part
    would otherwise come up in the default shape and look provisioned.
    With no source named, the default places are searched and finding
    nothing is the ordinary "no provisioning" case. Finding a document
    in BOTH default places is refused: nothing says which was meant.

    Returns:
      (text, origin, step): `text` is None when there is no document;
      `step` is a FAILED Step when the search itself must stop the
      run, else None.
    """
    def fail(detail, hint=""):
      return None, None, self.record("read provisioning", Outcome.FAILED,
                                     detail, hint)

    kind, where = self.source or (None, None)
    if kind == "stdin":
      text = self.stdin.read()
      if not text.strip():
        return fail("--provision - was given and stdin was empty")
      return text, "stdin", None
    if kind == "file":
      path = Path(where)
      if not path.exists():
        return fail(f"--provision names {path}, and it does not exist")
      self.provision_dir = path.parent
      return self._read_file(path, fail)
    if kind == "cloud-init":
      path = Path(where) if where else self.user_data
      if not path.exists():
        return fail(f"--cloud-init was given and there is no {path}",
                    "Is cloud-init on this host, and has it run? "
                    "`cloud-init status` says.")
      text, err = self._user_data_part(path)
      if err:
        return fail(err)
      if text is None:
        return fail(
          f"{path} holds no `{PROVISION_HEADER}` document",
          f"Start the user-data (or one MIME part of it) with a "
          f"`{PROVISION_HEADER}` line, or give the part the type "
          f"{PROVISION_MIME}.")
      return text, f"cloud-init user-data ({path})", None

    found = []
    if self.provision_file.exists():
      found.append(("file", self.provision_file))
    if self.user_data.exists():
      text, err = self._user_data_part(self.user_data)
      if err:
        return fail(err)
      if text is not None:
        found.append(("cloud-init", text))
    if len(found) > 1:
      return fail(
        f"two provisioning documents: {self.provision_file} and a "
        f"`{PROVISION_HEADER}` part in {self.user_data}",
        "Nothing says which one is meant, so neither is used. Remove "
        "one, or name the one to use with --provision or "
        "--cloud-init.")
    if not found:
      return None, None, None
    kind, value = found[0]
    if kind == "file":
      self.provision_dir = value.parent
      return self._read_file(value, fail)
    return value, f"cloud-init user-data ({self.user_data})", None

  @staticmethod
  def _read_file(path, fail):
    """(text, origin, None) for a readable file, else fail()'s result."""
    try:
      return path.read_text(encoding="utf-8"), str(path), None
    except OSError as exc:
      return fail(f"{path}: {exc}")

  def _user_data_part(self, path):
    """The `#f-provision` document inside cloud-init user-data.

    Accepts the whole user-data being the document, or one part of a
    MIME multipart user-data that starts with the header or declares
    PROVISION_MIME. Gzipped user-data is unpacked first, as cloud-init
    does.

    Returns:
      (text, error): text is None when there is no such document;
      error is a sentence when the user-data could not be read, or
      holds more than one.
    """
    try:
      raw = path.read_bytes()
    except OSError as exc:
      return None, f"{path}: {exc}"
    if raw[:2] == b"\x1f\x8b":
      try:
        raw = gzip.decompress(raw)
      except OSError as exc:
        return None, f"{path} is gzipped and does not unpack: {exc}"
    text = raw.decode("utf-8", errors="replace")
    if _is_provision_document(text):
      return text, None
    head = text.lstrip()[:200].lower()
    if not (head.startswith("content-type:") or
            head.startswith("mime-version:")):
      return None, None
    message = email.message_from_string(text, policy=email.policy.default)
    parts = []
    for part in message.walk():
      if part.is_multipart():
        continue
      body = part.get_content()
      if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")
      if (part.get_content_type() == PROVISION_MIME or
          _is_provision_document(body)):
        parts.append(body)
    if len(parts) > 1:
      return None, (f"{path} holds {len(parts)} `{PROVISION_HEADER}` "
                    f"parts; nothing says which one is meant")
    return (parts[0] if parts else None), None

  def read_provisioning(self):
    """Load the provisioning document, refusing superseded keys."""
    text, origin, step = self.locate_provisioning()
    if step is not None:
      return step
    if text is None:
      return self.record(
        "read provisioning", Outcome.SKIPPED,
        f"no {self.provision_file} and no `{PROVISION_HEADER}` "
        f"user-data",
        "The box will be given the safe default shape: every port in "
        "one zone, and a policy that drops what it is not asked for.")
    self.provision_origin = origin
    try:
      doc = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
      return self.record("read provisioning", Outcome.FAILED,
                         f"{origin}: {exc}")
    if not isinstance(doc, dict):
      return self.record("read provisioning", Outcome.FAILED,
                         "the provisioning file is not a mapping")
    stale = [k for k in SUPERSEDED_KEYS if k in doc]
    if stale:
      lines = "; ".join(f"`{k}`: {SUPERSEDED_KEYS[k]}" for k in stale)
      return self.record(
        "read provisioning", Outcome.FAILED,
        f"the provisioning file uses key(s) this appliance no longer "
        f"has: {lines}",
        "Refused rather than ignored: a file describing a v0.1 box "
        "would otherwise provision a box that is not the one it "
        "describes. /usr/share/f/f-provision.yaml.example is "
        "the current shape.")
    self.provision = doc
    return self.record("read provisioning", Outcome.DONE,
                       f"read {origin}")

  def decide_addressing(self):
    """Decide who owns the ports' addressing, before anything is written.

    The rule, in order:

      1. `--addressing`, if given.
      2. The provisioning document's `system.addressing`, if it has a
         `system:` block that states one.
      3. `f` on the f appliance image (APPLIANCE_MARKER exists: the
         image builder lays it down, and the `.deb` does not ship it).
      4. `external` everywhere else.

    The choice is then written INTO system.yaml, whichever rule made
    it, so the document never depends on the parser's own default —
    which is `f`, for every appliance written before this key existed.

    A `--addressing` that contradicts the document's own statement is
    refused: two answers to "may f rewrite this host's network" is not
    something to pick between.
    """
    supplied = (self.provision.get("system") or {})
    if not isinstance(supplied, dict):
      supplied = {}
    stated = supplied.get("addressing")
    if self.system_yaml.exists():
      try:
        existing = yaml.safe_load(
          self.system_yaml.read_text(encoding="utf-8")) or {}
      except yaml.YAMLError:
        existing = {}
      stated = (existing or {}).get("addressing", "f")
      supplied = existing
    for value, where in ((self.addressing_flag, "--addressing"),
                         (stated, "system.addressing")):
      if value is not None and value not in ADDRESSING_VALUES:
        return self.record(
          "addressing", Outcome.FAILED,
          f"{where} is '{value}', not 'f' or 'external'")
    if (self.addressing_flag is not None and stated is not None and
        self.addressing_flag != stated):
      return self.record(
        "addressing", Outcome.FAILED,
        f"--addressing {self.addressing_flag} contradicts "
        f"system.addressing: {stated} in the provisioning document",
        "Nothing was written. Drop one of them.")
    if self.addressing_flag is not None:
      self.addressing, why = self.addressing_flag, "--addressing"
    elif stated is not None:
      self.addressing, why = stated, "the provisioning document"
    elif self.appliance_marker.exists():
      self.addressing, why = "f", (
        f"this is the f appliance image ({self.appliance_marker})")
    else:
      self.addressing, why = "external", (
        f"this is not the f appliance image (no "
        f"{self.appliance_marker}), so the host's network is the "
        f"host's")
    if self.addressing == "external":
      detail = (f"external, because {why}: f will write no networkd "
                f"unit and rename, address or reload nothing")
    else:
      detail = (f"f, because {why}: f generates each port's networkd "
                f"units and owns its address")
    owned = self._owned_ports(supplied)
    if self.addressing == "external" and owned:
      detail += f" (except {', '.join(owned)}, which say addressing: f)"
    return self.record("addressing", Outcome.DONE, detail)

  def _owned_ports(self, model=None):
    """Names of interfaces whose addressing f will own.

    Read from `model`, or from the document this run will install:
    the existing system.yaml, the supplied `system:` block, or — with
    neither — every port, under the decided default.
    """
    if model is None:
      if self.system_yaml.exists():
        try:
          model = yaml.safe_load(
            self.system_yaml.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
          model = {}
      elif isinstance(self.provision.get("system"), dict):
        model = self.provision["system"]
    default = self.addressing or "f"
    if model is None:
      return ["(every port)"] if default == "f" else []
    default = model.get("addressing", default)
    owned = []
    for name, body in (model.get("interfaces") or {}).items():
      if (body or {}).get("addressing", default) == "f":
        owned.append(name)
    return owned

  def set_hostname(self):
    """Apply the provisioned hostname, if there is one."""
    name = self.provision.get("hostname")
    if not name:
      return self.record("hostname", Outcome.SKIPPED,
                         "none in the provisioning data")
    if self.addressing == "external":
      # The same promise as SC083: with external addressing the
      # host's name is the host's. Refused rather than skipped, so a
      # document that asks for a rename does not appear to have got
      # one.
      return self.record(
        "hostname", Outcome.FAILED,
        f"the provisioning data asks for hostname '{name}', and "
        f"addressing is external, so the host's name is not f's to set",
        "Nothing was written. Set it where the host is provisioned "
        "(cloud-init `hostname:`), and drop `hostname:` here.")
    proc = self._exec(["hostnamectl", "set-hostname", str(name)])
    if proc.returncode != 0:
      return self.record("hostname", Outcome.DEGRADED,
                         f"hostnamectl: {self._tail(proc)}")
    return self.record("hostname", Outcome.DONE, str(name))

  def install_ssh_keys(self):
    """Append the provisioned authorized keys for root."""
    keys = self.provision.get("ssh_keys") or []
    if not keys:
      return self.record("ssh keys", Outcome.SKIPPED,
                         "none in the provisioning data")
    ssh_dir = self._at("/root/.ssh")
    ssh_dir.mkdir(parents=True, exist_ok=True)
    ssh_dir.chmod(0o700)
    authorized = ssh_dir / "authorized_keys"
    existing = (authorized.read_text(encoding="utf-8")
                if authorized.exists() else "")
    added = [k.strip() for k in keys if k.strip() not in existing]
    with open(authorized, "a", encoding="utf-8") as handle:
      for key in added:
        handle.write(key + "\n")
    authorized.chmod(0o600)
    return self.record("ssh keys", Outcome.DONE,
                       f"{len(added)} added, {len(keys) - len(added)} "
                       f"already present")

  def install_fd_config(self):
    """Put the daemon's own config in place from the shipped one."""
    self.etc_f.mkdir(parents=True, exist_ok=True)
    if self.fd_yaml.exists():
      return self.record("fd.yaml", Outcome.SKIPPED,
                         f"{self.fd_yaml} already exists")
    if not self.fd_yaml_template.exists():
      return self.record("fd.yaml", Outcome.FAILED,
                         f"no template at {self.fd_yaml_template}")
    shutil.copy2(self.fd_yaml_template, self.fd_yaml)
    # logrotate's rules for /var/log/f, as the package's postinst puts
    # them: a box made from an image never ran it.
    rotate = self._at("/etc/logrotate.d")
    shipped = self._at("/usr/share/f/logrotate.conf")
    if rotate.is_dir() and shipped.exists() and \
        not (rotate / "f").exists():
      shutil.copy2(shipped, rotate / "f")
    return self.record("fd.yaml", Outcome.DONE,
                       f"from {self.fd_yaml_template}")

  def features_profile(self):
    """The profile of this box's feature switches, `appliance` when no
    document says. Read here only to decide the factory shape: a
    `host` or `kubernetes` box never gets a LAN address or a DHCP
    server from a default."""
    for path in (self.etc_f / "features.yaml",
                 self._at("/usr/share/f/features.yaml")):
      try:
        doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
      except (OSError, yaml.YAMLError):
        continue
      if isinstance(doc, dict):
        return str(doc.get("profile", "appliance"))
    return "appliance"

  def build_system_config(self):
    """Write /etc/f/system.yaml and validate it.

    Either the provisioning file's `system:` block verbatim, or the
    safe default derived from the ports this box actually has.
    """
    self.etc_f.mkdir(parents=True, exist_ok=True)
    if self.system_yaml.exists():
      try:
        self.model = yaml.safe_load(
          self.system_yaml.read_text(encoding="utf-8")) or {}
      except yaml.YAMLError as exc:
        return self.record("system.yaml", Outcome.FAILED, str(exc))
      return self.record("system.yaml", Outcome.SKIPPED,
                         f"{self.system_yaml} already exists")

    supplied = self.provision.get("system")
    if supplied:
      if "addressing" not in supplied:
        # Stated in the file, so the document says what it means
        # without relying on the parser's default.
        supplied = {"addressing": self.addressing, **supplied}
      self.model = supplied
      text = render_supplied_system(supplied, self.provision_origin)
      note = f"from {self.provision_origin}"
    else:
      external = self.addressing == "external"
      ports = read_ports(self.sysfs_net, udev_data=self.udev_data,
                         virtual_fallback=external)
      if not ports:
        return self.record(
          "system.yaml", Outcome.FAILED,
          f"no ethernet ports found under {self.sysfs_net}",
          "A firewall with no ports is not a box that can be "
          "provisioned into anything. Check the driver loaded.")
      self.factory_gateway = factory_gateway_applies(
        ports, self.addressing, self.features_profile())
      if self.factory_gateway:
        self.model = factory_gateway_model(ports, self.match)
        text = render_factory_gateway(ports, self.now(), self.match)
        note = (f"factory gateway: uplink {ports[0].name} (DHCP "
                f"client), LAN {ports[1].name} at {FACTORY_LAN_ADDRESS} "
                f"with DHCP and DNS"
                + (f"; {', '.join(p.name for p in ports[2:])} in the "
                   f"LAN zone with no address" if len(ports) > 2 else ""))
      else:
        self.model = default_model(ports, self.addressing, self.match)
        text = render_default_system(ports, self.now(), self.addressing,
                                     self.match)
        note = (f"default shape for {len(ports)} port(s): "
                f"{', '.join(p.name for p in ports)}")

    self.system_yaml.write_text(text, encoding="utf-8")
    proc = self._exec([self.f_sysconf, "-c", str(self.system_yaml),
                       "check"])
    if proc.returncode != 0:
      return self.record(
        "system.yaml", Outcome.FAILED,
        f"f-sysconf check refused it: {self._tail(proc)}",
        f"The file is left at {self.system_yaml} so the message can "
        f"be acted on.")
    return self.record("system.yaml", Outcome.DONE, note)

  def apply_system_config(self):
    """Generate and install every artifact the model implies."""
    proc = self._exec([self.f_sysconf, "-c", str(self.system_yaml),
                       "apply"])
    if proc.returncode != 0:
      return self.record(
        "apply system", Outcome.FAILED,
        f"f-sysconf apply: {self._tail(proc)}",
        "Nothing downstream of the network configuration can be "
        "right if this failed, so the run stops here.")
    wrote = [line for line in proc.stdout.splitlines()
             if line.startswith("wrote ")]
    return self.record("apply system", Outcome.DONE,
                       f"{len(wrote)} artifact(s) written")

  def reload_networkd(self):
    """Make the generated units take effect now, not at next boot."""
    if not self._owned_ports(self.model):
      return self.record(
        "network", Outcome.SKIPPED,
        "addressing is external: f wrote no networkd unit, so "
        "networkd is not reloaded and no port is touched")
    proc = self._exec(["networkctl", "reload"])
    if proc.returncode != 0:
      proc = self._exec(["systemctl", "restart",
                         "systemd-networkd.service"])
    if proc.returncode != 0:
      return self.record("network", Outcome.DEGRADED,
                         f"could not reload networkd: "
                         f"{self._tail(proc)}",
                         "The units are written; a reboot applies "
                         "them.")
    return self.record("network", Outcome.DONE, "networkd reloaded")

  @property
  def policy_source(self):
    """Where the policy is: the directory when there is one, else the
    one file."""
    return self.policy_dir if self.policy_dir.is_dir() else self.rules

  def policy_form(self, supplied=False):
    """`directory` or `file`: what `policy.form` says, else for the
    policy firstboot writes a directory on the appliance image (each
    zone's rules a file of its own, which the console's editor and
    `edit <zone>` open) and one file elsewhere, as a host has always
    had it. A policy the provisioning supplies stays the file it is
    unless the form is named."""
    form = (self.provision.get("policy") or {}).get("form")
    if form in ("directory", "file"):
      return form
    if supplied:
      return "file"
    return "directory" if self.appliance_marker.exists() else "file"

  def write_policy(self):
    """Write the starting firewall policy."""
    supplied = (self.provision.get("policy") or {}).get("source")
    for existing in (self.rules, self.policy_dir):
      if existing.exists():
        return self.record("policy", Outcome.SKIPPED,
                           f"{existing} already exists")
    if supplied:
      source = Path(supplied)
      if not source.is_absolute():
        if self.provision_dir is None:
          # stdin and user-data have no directory to be relative to,
          # and guessing one (the cwd, /) installs whatever happens to
          # be there.
          return self.record(
            "policy", Outcome.FAILED,
            f"policy.source is the relative path '{supplied}', and "
            f"the provisioning document came from "
            f"{self.provision_origin}, which has no directory",
            "Give an absolute path, e.g. one cloud-init's "
            "`write_files:` put there.")
        source = self.provision_dir / source
      if not source.exists():
        return self.record(
          "policy", Outcome.FAILED,
          f"the provisioning file names a policy at {source} and "
          f"there is nothing there")
      self.rules.write_text(source.read_text(encoding="utf-8"),
                            encoding="utf-8")
      note = f"from {source}"
    else:
      policy = self.provision.get("policy") or {}
      if getattr(self, "factory_gateway", False):
        # The factory gateway knows which side is the outside.
        policy = {"uplink_zone": FACTORY_UPLINK_ZONE, **policy}
      self.rules.write_text(
        render_policy(self.model,
                      uplink_zone=policy.get("uplink_zone"),
                      management_ports=policy.get(
                        "management_ports",
                        DEFAULT_MANAGEMENT_PORTS),
                      uplink_management_ports=policy.get(
                        "uplink_management_ports", []),
                      when=self.now()),
        encoding="utf-8")
      note = "generated from the zones in system.yaml"
    proc = self._exec([self.fwl, "check", str(self.rules)])
    if proc.returncode != 0:
      return self.record(
        "policy", Outcome.FAILED,
        f"fwl refused the starting policy: {self._tail(proc)}",
        f"The source is at {self.rules}. The box is reachable and is "
        f"NOT filtering: no bundle was compiled and fd was not "
        f"started.")
    if self.policy_form(supplied=bool(supplied)) == "directory":
      failed = self.split_policy()
      if failed is not None:
        return failed
      note += f", as {self.policy_dir}: main.fw and one file per zone"
    return self.record("policy", Outcome.DONE, note)

  def split_policy(self):
    """The policy as a directory: `fwl split`, the same text in
    main.fw and one file per zone, and fd's `watch.source` pointed at
    it. On a failure the one file stays, and fd reads it."""
    proc = self._exec([self.fwl, "split", str(self.rules),
                       str(self.policy_dir)])
    if proc.returncode != 0 or not (self.policy_dir / "main.fw").exists():
      shutil.rmtree(self.policy_dir, ignore_errors=True)
      return self.record(
        "policy", Outcome.FAILED,
        f"fwl split: {self._tail(proc)}",
        f"The policy is at {self.rules} as one file instead.")
    proc = self._exec([self.fwl, "check", str(self.policy_dir)])
    if proc.returncode != 0:
      shutil.rmtree(self.policy_dir, ignore_errors=True)
      return self.record(
        "policy", Outcome.FAILED,
        f"fwl refused the split policy: {self._tail(proc)}",
        f"The policy is at {self.rules} as one file instead.")
    self.rules.unlink()
    self.point_fd_at(self.policy_dir)
    return None

  def point_fd_at(self, source):
    """Make `source` fd's `watch.source` in fd.yaml."""
    if not self.fd_yaml.exists():
      return
    text = self.fd_yaml.read_text(encoding="utf-8")
    line = re.compile(r"^(\s+source:\s*)\S+\s*$", re.M)
    block = re.search(r"^watch:\s*$", text, re.M)
    if block:
      # The `source:` of the watch block, not another block's.
      end = re.search(r"^\S", text[block.end():], re.M)
      stop = block.end() + (end.start() if end else len(text) - block.end())
      body = text[block.end():stop]
      if line.search(body):
        body = line.sub(lambda m: m.group(1) + str(source), body, count=1)
      else:
        body = f"\n  source: {source}" + body
      text = text[:block.end()] + body + text[stop:]
    else:
      text = text.rstrip("\n") + f"\nwatch:\n  source: {source}\n"
    self.fd_yaml.write_text(text, encoding="utf-8")

  def compile_policy(self):
    """Compile the policy into a bundle and point `current` at it."""
    stamp = self.now().strftime("v-%Y%m%dT%H%M%SZ")
    bundle = self.compiled / stamp
    bundle.mkdir(parents=True, exist_ok=True)
    proc = self._exec([self.fwl, "compile", str(self.policy_source),
                       "--bundle", str(bundle)])
    if proc.returncode != 0:
      return self.record(
        "compile", Outcome.FAILED,
        f"fwl compile: {self._tail(proc)}",
        "fd will not be started: a daemon that cold-boots into its "
        "built-in fallback is running a policy nobody wrote.")
    objects = sorted(bundle.glob("*.bpf.o"))
    if not objects:
      return self.record(
        "compile", Outcome.FAILED,
        f"{bundle} has a manifest and no .bpf.o in it",
        "That is what a compile without clang produces. `f-install "
        "verify` names clang as required for exactly this reason.")
    link = self.compiled / "current"
    tmp = self.compiled / ".current.new"
    if tmp.exists() or tmp.is_symlink():
      tmp.unlink()
    tmp.symlink_to(bundle.name)
    os.replace(tmp, link)
    return self.record("compile", Outcome.DONE,
                       f"{len(objects)} program(s) in {bundle.name}, "
                       f"current -> {bundle.name}")

  def plan_units(self):
    """Decide which units this box needs, from its own model.

    The always-on half is this list: the daemons an appliance is, which
    no model can turn off. The service half comes from `f-sysconf
    render units` — the same derivation the apply path acts on and
    `show services` reports against — so this file does not keep a
    second copy of a table that has to agree with C++ to be worth
    anything.

    Ordering is why this step still exists rather than being folded
    into `f-sysconf apply`: a DHCP server must not start before the
    policy is in the packet path, and `apply` runs several steps
    earlier.
    """
    units = ["fd.service", "f-confd.service", "einheit-f-ui.service",
             "f-terminal.socket"]
    proc = self._exec([self.f_sysconf, "-c", str(self.system_yaml),
                       "render", "units"])
    if proc.returncode != 0:
      # Guessing the list here is how the two derivations drift apart.
      # A box whose services cannot be derived is a box that stops.
      return self.record(
        "plan services", Outcome.FAILED,
        f"f-sysconf render units: {self._tail(proc)}",
        "Which service units this box needs is derived from the "
        "model by f-sysconf; without it this step would be guessing.")
    bound = []
    for line in proc.stdout.splitlines():
      state, _, unit = line.partition(" ")
      if state == "wanted" and unit:
        bound.append(unit)
    units += bound
    self.units = units
    return self.record(
      "plan services", Outcome.DONE,
      f"{', '.join(units)}",
      "" if bound else
      "No zone binds dhcp, dns or ntp, so neither f-dnsmasq nor "
      "f-chrony is enabled here. Their units are installed. Binding "
      "one later — `set dhcp`, `set dns`, or editing system.yaml and "
      "running `apply system` — enables and starts it as part of the "
      "apply, and reports what systemd says afterwards. Check it "
      "with `einheit-f show services`.")

  def unit_state(self, unit):
    """What systemd says this unit is actually doing.

    Not what `systemctl enable --now` returned. That command exits 0
    for a unit that started, crashed, and entered auto-restart — and a
    unit in auto-restart reports `activating`, not `failed`. The
    dashboard on the first box this provisioner built had restarted
    sixty-seven times before anybody looked, and every line of output
    up to that point said it had started.

    Returns:
      An (ok, description) pair.
    """
    proc = self._exec([
        "systemctl", "show", unit, "--property=ActiveState",
        "--property=SubState", "--property=NRestarts",
        "--property=Result"])
    fields = {}
    for line in proc.stdout.splitlines():
      key, _, value = line.partition("=")
      fields[key] = value
    active = fields.get("ActiveState", "?")
    sub = fields.get("SubState", "?")
    restarts = fields.get("NRestarts", "0")
    result = fields.get("Result", "?")
    if sub == "auto-restart" or active == "failed":
      return False, (f"{active}/{sub} after {restarts} restart(s), "
                     f"result={result}")
    if active in ("active", "activating") and sub != "auto-restart":
      if active == "activating":
        return False, f"still {active}/{sub} — it has not come up"
      if restarts not in ("0", ""):
        return False, (f"active, but only after {restarts} "
                       f"restart(s); it is crashing and recovering")
      return True, f"{active}/{sub}"
    return False, f"{active}/{sub}, result={result}"

  def start_units(self):
    """Enable and start the planned units, naming any that failed.

    Two questions, asked separately: did the command work, and is the
    service running. The second one is the one an operator meant.
    """
    self._exec(["systemctl", "daemon-reload"])
    failed = []
    for unit in self.units:
      proc = self._exec(["systemctl", "enable", "--now", unit])
      if proc.returncode != 0:
        failed.append(f"{unit} ({self._tail(proc)})")
        continue
      ok, detail = self.unit_state(unit)
      if not ok:
        failed.append(f"{unit} ({detail})")
    if failed:
      return self.record(
        "start services", Outcome.DEGRADED,
        f"{len(failed)} of {len(self.units)} are not running: "
        f"{'; '.join(failed)}",
        "`systemctl status <unit>` and `journalctl -u <unit>` say "
        "why. The rest of the box is provisioned.")
    return self.record("start services", Outcome.DONE,
                       f"{len(self.units)} unit(s) enabled and "
                       f"running")

  # -- the run --------------------------------------------------------

  def run_all(self):
    """Execute every step in order, stopping at the first fatal one.

    Returns:
      A process exit code: 0 provisioned, 1 stopped at a failure,
      2 provisioned with something degraded.
    """
    if self.marker.exists():
      print(f"Already provisioned on "
            f"{self.marker.read_text(encoding='utf-8').strip()}; "
            f"nothing to do.")
      return 0
    print("=== f first boot ===", flush=True)
    # The provisioning document is read, and the addressing decided,
    # BEFORE the session check: whether an SSH session is at risk
    # depends on whether this run will change any port's address.
    # Neither step writes anything.
    for step in (self.check_install,
                 self.read_provisioning,
                 self.decide_addressing,
                 self.check_console,
                 self.set_hostname,
                 self.install_ssh_keys,
                 self.install_fd_config,
                 self.build_system_config,
                 self.apply_system_config,
                 self.reload_networkd,
                 self.write_policy,
                 self.compile_policy,
                 self.plan_units,
                 self.start_units):
      if step().fatal:
        return self._finish(provisioned=False)
    return self._finish(provisioned=True)

  def _finish(self, provisioned):
    """Write the report, and the marker only if the run succeeded."""
    degraded = [s for s in self.steps
                if s.outcome is Outcome.DEGRADED]
    failed = [s for s in self.steps if s.outcome is Outcome.FAILED]
    report = {
      "provisioned": provisioned,
      "when": self.now().isoformat(),
      "steps": [dataclasses.asdict(s) | {"outcome": s.outcome.value}
                for s in self.steps],
    }
    self.report_path.parent.mkdir(parents=True, exist_ok=True)
    self.report_path.write_text(json.dumps(report, indent=2),
                                encoding="utf-8")
    print("")
    if not provisioned:
      print(f"=== first boot STOPPED at: {failed[-1].name} ===")
      print(f"    {failed[-1].detail}")
      print("    The box is NOT marked provisioned. Fix the cause "
            "and reboot, or run this script again by hand.")
      print(f"    Full report: {self.report_path}")
      return 1
    self.marker.write_text(self.now().isoformat() + "\n",
                           encoding="utf-8")
    if degraded:
      print(f"=== first boot complete, {len(degraded)} step(s) "
            f"degraded ===")
      for step in degraded:
        print(f"    {step.name}: {step.detail}")
      print(f"    Full report: {self.report_path}")
      return 2
    print("=== first boot complete ===")
    print(f"    Full report: {self.report_path}")
    return 0
def _is_provision_document(text):
  """True when `text`'s first non-blank line is PROVISION_HEADER."""
  for line in text.splitlines():
    if line.strip():
      return line.strip() == PROVISION_HEADER
  return False
@dataclasses.dataclass
class Port:
  """A physical ethernet port as the kernel currently presents it."""
  name: str
  mac: str
  carrier: bool
  # systemd's `Path=` spelling (udev ID_PATH), e.g. "pci-0000:00:05.0".
  # Empty when it is not known, and then the port is pinned by MAC.
  path: str = ""
def udev_id_path(entry, udev_data):
  """The ID_PATH udev recorded for a network device, or "".

  Read from udev's database (`/run/udev/data/n<ifindex>`), which is
  what networkd's `Path=` is matched against, so the value is the one
  that will match rather than a reconstruction of it. Where the
  database has none, the PCI address is derived from the sysfs device
  link the way udev's path_id does for the two shapes that matter:
  a PCI function, and virtio-net hanging off one.

  Args:
    entry: The device's /sys/class/net/<name> directory.
    udev_data: The udev database directory.

  Returns:
    The path, or "" when neither source gives one.
  """
  try:
    ifindex = (entry / "ifindex").read_text(encoding="utf-8").strip()
    for line in (Path(udev_data) / f"n{ifindex}").read_text(
        encoding="utf-8").splitlines():
      if line.startswith("E:ID_PATH="):
        return line.split("=", 1)[1].strip()
  except OSError:
    pass
  return pci_path_from_link(os.path.realpath(entry / "device"))
def pci_path_from_link(target):
  """"pci-dddd:bb:dd.f" from a resolved sysfs device path, or "".

  Mirrors `DevicePathFromLink` in src/sysconfig/observe.cc, which
  `show system` uses to check the pin.
  """
  parts = [p for p in str(target).split("/") if p]
  if parts and parts[-1].startswith("virtio") and parts[-1][6:].isdigit():
    parts = parts[:-1]
  if not parts:
    return ""
  leaf = parts[-1]
  hexdigits = set("0123456789abcdefABCDEF")
  if (len(leaf) == 12 and leaf[4] == ":" and leaf[7] == ":" and
      leaf[10] == "." and all(c in hexdigits for i, c in enumerate(leaf)
                              if i not in (4, 7, 10))):
    return "pci-" + leaf
  return ""
def read_ports(sysfs_net, udev_data="/run/udev/data",
               virtual_fallback=False):
  """Enumerate the box's ethernet ports.

  Ports backed by a device are returned: `lo`, bridges, veths and
  every other virtual interface are not things a firewall zone can be
  pinned to. A port enslaved to another (a bond member, or the VF
  under Azure's accelerated-networking NIC, which shares its MAC) is
  not one either: its master is.

  Args:
    sysfs_net: Path to /sys/class/net or a fake of it.
    udev_data: udev's database directory, for each port's ID_PATH.
    virtual_fallback: With no device-backed port at all, return the
      non-bridge virtual ethernet interfaces instead. A container's
      netns holds only a veth, and with external addressing there is
      no pinning to protect, only a name the host already gave it.

  Returns:
    Ports sorted by name, so the same hardware produces the same file
    every time.
  """
  ports = _scan_ports(Path(sysfs_net), udev_data, need_device=True)
  if not ports and virtual_fallback:
    ports = _scan_ports(Path(sysfs_net), udev_data, need_device=False)
  return ports
def _scan_ports(root, udev_data, need_device):
  """One pass over sysfs; see read_ports."""
  ports = []
  if not root.is_dir():
    return ports
  for entry in sorted(root.iterdir()):
    if need_device and not (entry / "device").exists():
      continue
    if (entry / "master").exists() or (entry / "bridge").exists():
      continue
    try:
      if (entry / "type").read_text(encoding="utf-8").strip() != "1":
        continue
      mac = (entry / "address").read_text(encoding="utf-8").strip()
    except OSError:
      continue
    if not mac or mac == "00:00:00:00:00:00":
      continue
    carrier = False
    try:
      carrier = (entry / "carrier").read_text(
        encoding="utf-8").strip() == "1"
    except OSError:
      # EINVAL from a down interface. Not knowing is fine; it only
      # decides a comment in the generated file.
      carrier = False
    path = udev_id_path(entry, udev_data) if need_device else ""
    ports.append(Port(entry.name, mac, carrier, path))
  return ports
def port_pin(port, match="path"):
  """("path", value) or ("mac", value): how an f-owned port is pinned.

  Path first. A MAC belongs to the NIC, and an autoscaling group's
  replacement instance has new ones: a model pinned by MAC attaches to
  nothing on the box that replaces it, and fd never arms. The bus path
  belongs to the slot, which the replacement has too. MAC is the
  fallback where no path is known, and the choice with `--match mac`.
  """
  if match == "path" and port.path:
    return "path", port.path
  return "mac", port.mac
def default_model(ports, addressing="f", match="path"):
  """The model a box gets when nobody told it what it is.

  One zone holding every port. With f's addressing each port asks for
  a DHCP address; with external addressing it keeps whatever the host
  gave it. Either way it filters and does not route, which is the
  only shape that is safe without knowing which side of the box faces
  the world.
  """
  if addressing == "external":
    interfaces = {p.name: {"zone": "mgmt"} for p in ports}
  else:
    interfaces = {}
    for p in ports:
      key, value = port_pin(p, match)
      interfaces[p.name] = {key: value, "address": "dhcp",
                            "zone": "mgmt"}
  return {
    "addressing": addressing,
    "zones": {"mgmt": {"ipv6": "off"}},
    "interfaces": interfaces,
    "services": {},
  }
def factory_gateway_applies(ports, addressing, profile):
  """Whether a box nobody provisioned becomes the factory gateway: f
  owns its ports (the appliance image), its features are the
  appliance's, and it has a port for each side."""
  return addressing == "f" and profile == "appliance" and len(ports) >= 2

def factory_gateway_model(ports, match="path"):
  """The factory gateway's model. `ports` is sorted by name: the first
  is the uplink, the second the LAN, and any further port is in the
  LAN zone with no address (two ports cannot hold one subnet without
  a bridge, which f does not make; give it an address of its own)."""
  interfaces = {}
  for i, p in enumerate(ports):
    key, value = port_pin(p, match)
    entry = {key: value}
    if i == 0:
      entry.update({"address": "dhcp", "zone": FACTORY_UPLINK_ZONE})
    elif i == 1:
      entry.update({"address": FACTORY_LAN_ADDRESS,
                    "zone": FACTORY_LAN_ZONE})
    else:
      entry.update({"zone": FACTORY_LAN_ZONE})
    interfaces[p.name] = entry
  return {
    "addressing": "f",
    "zones": {FACTORY_UPLINK_ZONE: {"ipv6": "off"},
              FACTORY_LAN_ZONE: {"ipv6": "off"}},
    "interfaces": interfaces,
    "services": {
      "dhcp": [{"zone": FACTORY_LAN_ZONE, "range": FACTORY_DHCP_RANGE,
                "lease": FACTORY_DHCP_LEASE}],
      "dns": [{"zone": FACTORY_LAN_ZONE}],
    },
  }

def render_factory_gateway(ports, when, match="path"):
  """The factory gateway's system.yaml, with the reasoning in it."""
  lines = [
    "# f system configuration, written by firstboot because nobody",
    "# said what this box is.",
    f"# {when.isoformat(timespec='seconds')}.",
    "#",
    "# THE FACTORY GATEWAY. The first port by name is the uplink and",
    "# asks its network for an address. The second is the LAN: it has",
    f"# {FACTORY_LAN_ADDRESS}, hands out addresses and forwards DNS, so",
    "# a machine plugged into it reaches the console at",
    f"# https://{FACTORY_LAN_ADDRESS.split('/')[0]}/ . If the uplink's",
    "# own network is 192.168.0.0/24 too, the two sides are the same",
    "# network and nothing is routed: `einheit-f show status` says so,",
    "# and how to move the LAN.",
    "#",
    "#   f-sysconf -c /etc/f/system.yaml check",
    "#   f-sysconf -c /etc/f/system.yaml apply",
    "",
    "addressing: f",
    "",
    "zones:",
    f"  {FACTORY_UPLINK_ZONE}:",
    "    ipv6: off",
    f"  {FACTORY_LAN_ZONE}:",
    "    ipv6: off",
    "",
    "interfaces:",
  ]
  for i, port in enumerate(ports):
    carrier = "link up" if port.carrier else "no link at first boot"
    key, value = port_pin(port, match)
    role = ("the uplink" if i == 0 else "the LAN" if i == 1
            else "in the LAN zone, with no address yet")
    lines += [
      f"  {port.name}:",
      f"    # {role}",
      f"    # {carrier}" + (f", MAC {port.mac}" if key == "path" else ""),
      f"    {key}: \"{value}\"",
    ]
    if i == 0:
      lines += ["    address: dhcp", f"    zone: {FACTORY_UPLINK_ZONE}"]
    elif i == 1:
      lines += [f"    address: {FACTORY_LAN_ADDRESS}",
                f"    zone: {FACTORY_LAN_ZONE}"]
    else:
      lines += [f"    zone: {FACTORY_LAN_ZONE}"]
  lines += [
    "",
    "services:",
    "  dhcp:",
    f"    - zone: {FACTORY_LAN_ZONE}",
    f"      range: {FACTORY_DHCP_RANGE}",
    f"      lease: {FACTORY_DHCP_LEASE}",
    "  dns:",
    f"    - zone: {FACTORY_LAN_ZONE}",
    "",
  ]
  return "\n".join(lines)

def render_default_system(ports, when, addressing="f", match="path"):
  """Render the default system.yaml, with the reasoning in it."""
  if addressing == "external":
    return _render_external_system(ports, when)
  lines = [
    "# f appliance system configuration — written by firstboot on",
    f"# {when.isoformat(timespec='seconds')}.",
    "#",
    "# There was no /boot/f-provision.yaml, so this box was given the",
    "# only shape that is safe without knowing which port faces the",
    "# world: every port in one zone, each asking for an address,",
    "# nothing forwarded between them.",
    "#",
    "# THIS BOX FILTERS AND DOES NOT ROUTE. To make it a gateway,",
    "# split these ports into zones, put the uplink in its own one,",
    "# and add `masquerade` / `redirect to <uplink>` to the inside",
    "# zone's block in /etc/f/rules.fw. See",
    "# /usr/share/f/system.yaml.example and docs/howto/.",
    "#",
    "# Each name below is pinned to the bus path it was found on (or",
    "# to its MAC, where no path was known), so it keeps meaning the",
    "# same port. A path survives replacing the NIC or the instance;",
    "# a MAC does not. Renaming one here means the box renames the",
    "# port at the next boot.",
    "#",
    "#   f-sysconf -c /etc/f/system.yaml check",
    "#   f-sysconf -c /etc/f/system.yaml apply",
    "",
    "# f owns these ports' addressing: it writes their networkd",
    "# units. This is the f appliance image.",
    "addressing: f",
    "",
    "zones:",
    "  mgmt:",
    "    ipv6: off",
    "",
    "interfaces:",
  ]
  for port in ports:
    carrier = "link up" if port.carrier else "no link at first boot"
    key, value = port_pin(port, match)
    lines += [
      f"  {port.name}:",
      f"    # {carrier}" + (f", MAC {port.mac}" if key == "path" else ""),
      f"    {key}: \"{value}\"",
      "    address: dhcp",
      "    zone: mgmt",
    ]
  lines += [
    "",
    "# No service is bound to any zone. A zone with no dhcp entry",
    "# hands out no addresses, and f-dnsmasq is not enabled — which",
    "# is deliberate: an appliance that starts a DHCP server on an",
    "# office network it was plugged into by mistake is the worst",
    "# first impression available.",
    "services: {}",
    "",
  ]
  return "\n".join(lines)
def _render_external_system(ports, when):
  """The default system.yaml on a host that addresses its own ports."""
  lines = [
    "# f system configuration — written by firstboot on",
    f"# {when.isoformat(timespec='seconds')}.",
    "#",
    "# This host already had a network, and it keeps it.",
    "# `addressing: external` means f maps the ports below to zones and",
    "# attaches the firewall to them, and that is all: it writes no",
    "# networkd unit for them, never changes their addresses, MTU or",
    "# routes, and runs no networkctl, hostnamectl or timedatectl.",
    "# Whatever configured them (netplan, cloud-init, NetworkManager)",
    "# still does.",
    "#",
    "# Every port is in one zone, nothing is forwarded between them.",
    "# THIS BOX FILTERS AND DOES NOT ROUTE. See",
    "# /usr/share/f/system.yaml.example and docs/howto/.",
    "#",
    "# The names are the ones the host gave the ports. An address,",
    "# gateway or route here is refused (SC081, SC082): put it where",
    "# the host's network is configured.",
    "#",
    "#   f-sysconf -c /etc/f/system.yaml check",
    "#   f-sysconf -c /etc/f/system.yaml show",
    "",
    "addressing: external",
    "",
    "zones:",
    "  mgmt:",
    "    ipv6: off",
    "",
    "interfaces:",
  ]
  for port in ports:
    carrier = "link up" if port.carrier else "no link at first boot"
    lines += [
      f"  {port.name}:",
      f"    # {carrier}, MAC {port.mac}",
      "    zone: mgmt",
    ]
  lines += [
    "",
    "services: {}",
    "",
  ]
  return "\n".join(lines)
def render_supplied_system(model, source):
  """Render an operator-supplied model, keeping its provenance."""
  header = (
    "# f system configuration — installed by firstboot\n"
    f"# from the `system:` block of {source}.\n"
    "#\n"
    "# Edit it here from now on; the provisioning file is read once.\n"
    "#\n"
    "#   f-sysconf -c /etc/f/system.yaml check\n"
    "#   f-sysconf -c /etc/f/system.yaml apply\n\n")
  return header + yaml.safe_dump(model, default_flow_style=False,
                                 sort_keys=False)
def _zone_interfaces(model):
  """Map zone name to the interfaces in it, in a stable order."""
  zones = {name: [] for name in (model.get("zones") or {})}
  for name, iface in (model.get("interfaces") or {}).items():
    zone = (iface or {}).get("zone")
    if zone is None:
      continue
    zones.setdefault(zone, []).append(name)
  return {z: sorted(i) for z, i in zones.items()}
def _zone_addresses(model, zone):
  """Static addresses the appliance itself holds in a zone."""
  out = []
  for iface in (model.get("interfaces") or {}).values():
    if (iface or {}).get("zone") != zone:
      continue
    address = (iface or {}).get("address")
    if address and address != "dhcp" and "/" in str(address):
      out.append(str(address).split("/", 1)[0])
  return out
def render_policy(model, uplink_zone=None,
                  management_ports=None, when=None,
                  uplink_management_ports=None):
  """Generate a starting policy from the zones in the model.

  The policy is `default drop` in every zone. What each zone admits
  beyond that is: replies to flows it started, the appliance's own
  client traffic, and the management ports.

  The appliance's own outbound traffic: XDP sees ingress only, but a
  bundle whose policy reads conntrack carries an egress tracker
  (FWL_V04_SPEC.md § 6.9) that enters every
  IPv4 flow this box's own sockets start, so the answers to its DNS,
  NTP and HTTP are `established`. Until 0.14 the generated policy
  still admitted DNS and NTP answers by source port, from before the
  tracker; those holes are gone. DHCP keeps one: a client's DISCOVER
  goes from 0.0.0.0 to the broadcast address, and the server's answer
  matches no flow that was tracked.

  IPv6 is said, not implied. A block that names no IPv6 field does not
  parse IPv6, so every v6 frame meets `default drop`, and `fwl check`
  warns that the conntrack rule covers IPv4 only. Each conntrack block
  therefore drops IPv6 first, explicitly: the same behaviour, written
  down, and a policy `fwl check` passes without a warning.

  A multi-zone gateway used to be unloadable, and this is where it was
  generated: with `uplink_zone` named and more than one other zone,
  every one of them gets `redirect to <uplink>` and so declares
  `fwl_devmap_<uplink>`. While devmaps were pinned by name the SECOND
  such object failed to load — the kernel forces BPF_F_RDONLY_PROG in
  `dev_map_alloc`, so libbpf's pin-reuse check compared the object's
  declared 0 against the pinned map's 128 and refused with "parameter
  mismatch" — and a box provisioned that way came up with `fd` in
  auto-restart. Devmaps are no longer pinned (FWL_V04_SPEC.md 6.3);
  `fd` fills each object's own copy. Three zones load, attach and
  forward, proved on the wire by
  `fwl/tests/system/three_zone_gateway_netns.py`.

  Args:
    model: The parsed system.yaml.
    uplink_zone: The zone facing the world. When named, every other
      zone masquerades out through it and the box becomes a gateway.
    management_ports: TCP ports reachable on the box itself, on every
      zone EXCEPT the one named as the uplink.
    when: Timestamp for the header.
    uplink_management_ports: TCP ports reachable on the uplink zone.
      Defaults to NOTHING, and the default is the point. Until
      2026-08-16 the uplink got `management_ports` like every other
      zone, so a stock box published its dashboard to the internet:
      firstboot enables `einheit-f-ui` on every box, its unit bound
      `0.0.0.0:443`, the binary has no TLS option at all, and nothing
      in the UI or the framework path it links authenticates anything.
      Four unconditional links, none of them gated by a flag. Opening
      a port here is now something an operator has to write down.

  Returns:
    The .fw source as a string.
  """
  ports = management_ports or DEFAULT_MANAGEMENT_PORTS
  uplink_ports = uplink_management_ports or []
  zones = _zone_interfaces(model)
  stamp = (when or datetime.datetime.now()).isoformat(
    timespec="seconds")
  out = [
    "# f firewall policy — written by firstboot on " + stamp + ".",
    "#",
    "# `default drop` in every zone. The provisioner this replaces",
    "# started a box with an allow-everything default, which is a box",
    "# that passes every packet while every counter, every dashboard",
    "# and every status line says the firewall is up.",
    "#",
    "# Edit this file and run `einheit-f reload firewall`, or change",
    "# it with `einheit-f set rule`, which applies it with a confirm",
    "# window (`einheit-f confirm` keeps the change). Either",
    "# way the compiler checks it before anything is loaded, so a",
    "# policy that does not compile never replaces the one that is",
    "# running. `fwl check /etc/f/rules.fw` is the same check.",
    "",
  ]
  for zone, interfaces in zones.items():
    if not interfaces:
      continue
    out.append(f"zone {zone} = [{', '.join(interfaces)}]")
  out.append("")

  for zone, interfaces in zones.items():
    if not interfaces:
      out += [f"# The zone `{zone}` has no interfaces in",
              "# system.yaml and so gets no block here: a program",
              "# attached to nothing inspects nothing, and a count of",
              "# loaded programs would say otherwise.", ""]
      continue
    inside = uplink_zone is not None and zone != uplink_zone
    # The zone the operator NAMED as facing the world is the only one
    # that gets the uplink's management list. Every other zone — an
    # inside zone, or any zone at all on a box with no uplink declared
    # — keeps the ordinary one, because on a non-gateway box this is
    # the only thing that makes the box reachable at all.
    is_uplink = uplink_zone is not None and zone == uplink_zone
    out += _zone_block(model, zone,
                       uplink_ports if is_uplink else ports,
                       inside, uplink_zone, is_uplink)
  return "\n".join(out)
def _stance_word(stance):
  """A zone's `ipv6:` as system.yaml spells it (PyYAML reads `off` as
  False)."""
  if stance is False or stance is None:
    return "off"
  return str(stance)


def _zone_block(model, zone, management_ports, inside, uplink_zone,
                is_uplink=False):
  """One @xdp block: what this zone admits and what it does after."""
  out = [f"@xdp({zone})", ""]
  out += [f"count {zone}_total", ""]

  if inside:
    out += [
      "# 1. Traffic addressed to THIS BOX is delivered to this box.",
      "#    These come first because the two verbs at the bottom of",
      "#    this block are unconditional: anything that reaches them",
      "#    leaves on the uplink, including a DHCP DISCOVER that was",
      "#    never going anywhere.",
      "#    DHCP by port, because a client with no lease cannot",
      "#    address us and broadcasts instead.",
      "allow if pkt.proto == udp and pkt.dst_port == 67",
    ]
    # Everything else to the box itself (DNS, NTP, ping): by its static
    # address in the zone, or, where the zone has none (DHCP's, or
    # `addressing: external`), by `pkt.to_box`, the addresses the
    # kernel lists for the box, which fwd keeps.
    addresses = _zone_addresses(model, zone)
    for address in addresses:
      out.append(f"allow if pkt.dst_ip == {address}")
    if not addresses:
      out.append("allow if pkt.to_box")
      # The box's own DHCP client on this zone. Its server answers to
      # the address it offers, which is not yet the box's, or to the
      # broadcast address, so neither `pkt.to_box` nor anything above
      # takes the answer, and it would be masqueraded out of the uplink:
      # the zone would never get its first lease, nor one after a
      # reboot. The same rule as the uplink's.
      out.append("allow if pkt.proto == udp and pkt.src_port == 67 "
                 "and pkt.dst_port == 68")
    # The management ports of THE BOX, on any of its addresses. By port
    # alone (0.17.0) the rule also took every connection the zone made
    # to that port anywhere: HTTPS and SSH from the LAN went up to the
    # kernel, past the masquerade below, and never came back, and a
    # rule by name on 443 never saw them. One form whatever the zone's
    # addressing, and the one the upgrade rewrites 0.17.0's lines to
    # (`fwl upgrade-policy`). The rule repeats the one above on purpose: it
    # is what says the zone is a management zone, to a reader and to the
    # console (console_listen.h).
    for port in management_ports:
      out.append(f"allow if {TO_BOX_MANAGEMENT.format(port=port)}")
    out += [
      "",
      "# 2. This zone's own noise stays inside this zone. None of it",
      "#    is routable and all of it would otherwise be masqueraded",
      "#    onto the uplink one frame at a time.",
      "drop if pkt.dst_ip in 224.0.0.0/4",
      "drop if pkt.dst_ip == 255.255.255.255",
      "drop if pkt.proto == udp and (pkt.dst_port == 137 "
      "or pkt.dst_port == 138)",
      "",
      "# 3. Only what is left goes out, wearing the uplink's address.",
      f"count {zone}_out",
      "masquerade",
      f"redirect to {uplink_zone}",
      "",
      "default drop",
      "",
    ]
    return out

  stance = ((model.get("zones") or {}).get(zone) or {}).get("ipv6", "off")
  out += [
    f"# IPv6: none. This zone's stance is `{_stance_word(stance)}` in "
    "system.yaml,",
    "# and this block admits no IPv6 at all. Without this rule it",
    "# would not parse IPv6 and every v6 frame would meet `default",
    "# drop` anyway; written down, it is a decision rather than a",
    "# side effect. To admit IPv6, replace it with rules that do.",
    "drop if pkt.src_ip6 in ::/0",
    "",
    "# Replies to flows this zone started, and to this box's own:",
    "# the egress tracker enters every IPv4 flow the box's sockets",
    "# start (DNS, NTP, apt), so their answers are `established`.",
    "# `related` is not optional: an ICMP error carries no ports so",
    "# it is never `established`, and the frag-needed that path-MTU",
    "# discovery runs on is one. Without it every large transfer",
    "# hangs with nothing logged.",
    "allow if conntrack(pkt).state in [established, related]",
    "",
    "# This box's DHCP client. A DISCOVER goes from 0.0.0.0 to the",
    "# broadcast address, so the server's answer matches no tracked",
    "# flow; it is admitted by its ports.",
    "allow if pkt.proto == udp and pkt.src_port == 67 "
    "and pkt.dst_port == 68",
    "",
  ]
  if is_uplink and not management_ports:
    out += [
      "# NOTHING is admitted here for management, and that is",
      "# deliberate. This is the zone facing the world. A box",
      "# provisioned before 2026-08-16 admitted the management ports",
      "# on this block too, which put an unauthenticated cleartext",
      "# dashboard — the whole ruleset, the zone topology, the NAT",
      "# table and live conntrack — on the internet, because",
      "# firstboot enables einheit-f-ui on every box and its unit",
      "# bound 0.0.0.0:443 with no TLS option to set.",
      "#",
      "# Reach this box from an inside zone, or over a tunnel. If you",
      "# genuinely need a port open on the uplink, name it:",
      "#   policy: { uplink_management_ports: [22] }",
      "# in the provisioning file, and understand that whatever you",
      "# name is reachable by everyone.",
    ]
  else:
    out.append("# Reaching the box to configure it.")
    for port in management_ports:
      out.append(
        f"allow if pkt.proto == tcp and pkt.dst_port == {port}")
  out += [
    "",
    "# So that a box that is up can be seen to be up.",
    "allow if pkt.proto == icmp",
    "",
    "default drop",
    "",
  ]
  return out
def build_parser():
  """Construct the argument parser."""
  parser = argparse.ArgumentParser(
    prog="firstboot.py",
    description="Provision an f appliance on its first boot.")
  parser.add_argument("--root", default="/",
                      help="Filesystem root to provision into")
  source = parser.add_mutually_exclusive_group()
  source.add_argument("--provision", metavar="PATH",
                      help="Provisioning document; '-' reads stdin. "
                           "Must exist. Without this or --cloud-init, "
                           "<root>/boot/f-provision.yaml and a "
                           f"`{PROVISION_HEADER}` part of the "
                           "cloud-init user-data are looked for")
  source.add_argument("--cloud-init", nargs="?", const="",
                      metavar="USER_DATA",
                      help="Take the document from cloud-init "
                           "user-data (default <root>"
                           f"{CLOUD_INIT_USER_DATA}). Must hold one")
  parser.add_argument("--non-interactive", action="store_true",
                      help="No operator at a terminal: skip the "
                           "refusal to run over SSH. Everything else "
                           "still fails closed")
  parser.add_argument("--addressing", choices=ADDRESSING_VALUES,
                      help="Who owns the ports' addressing. Default: "
                           "f on the f appliance image, external "
                           "everywhere else")
  parser.add_argument("--match", choices=MATCH_VALUES, default="path",
                      help="How an f-owned port is pinned (default "
                           "path, falling back to MAC)")
  parser.add_argument("--force", action="store_true",
                      help="Run even if the box is marked "
                           "provisioned, and even over SSH")
  return parser
def source_from_args(args):
  """The (kind, where) source a parsed command line names, or None."""
  if args.provision == "-":
    return ("stdin", None)
  if args.provision is not None:
    return ("file", args.provision)
  if args.cloud_init is not None:
    return ("cloud-init", args.cloud_init or None)
  return None
def main(argv=None, stdin=None):
  """Entry point. Returns a process exit code."""
  args = build_parser().parse_args(argv)
  boot = Firstboot(root=args.root, force=args.force,
                   source=source_from_args(args), stdin=stdin,
                   non_interactive=args.non_interactive,
                   addressing=args.addressing, match=args.match)
  if args.force and boot.marker.exists():
    boot.marker.unlink()
  return boot.run_all()
if __name__ == "__main__":
  sys.exit(main())
