"""A policy as a directory: assembly, order, errors in their files, and
split and join giving back exactly the one file.

The round trip is held on every policy in the repository: the examples
and every `source_fw:` of the corpus that splits. A policy split and
assembled again is the same text byte for byte, so it is the same
program; this checks it anyway, by the emitted C of every object and by
the rules of the manifest, whose lines in the files lead back to the
lines of the one file.
"""
import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from fwl import analyzer, cli, emitter, parser, policydir, rulemeta
from fwl.errors import FwlError, FwlException

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / "data" / "policydir_vectors.json").read_text())
FWL = HERE.parents[1]

DIR_POLICY = {
  "main.fw": "# the box\n"
             "table banned {\n"
             "  kind = ipv4\n"
             "  max = 64\n"
             "  ttl = 60\n"
             "}\n"
             "zone wan = [eth0]\n"
             "zone lan = [eth1]\n",
  "zones/wan.fw": "@xdp(wan)\n"
                  "drop if pkt.src_ip in banned\n"
                  "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
                  "default drop\n",
  "zones/lan.fw": "# the inside\n"
                  "@xdp(lan)\n"
                  "allow if pkt.proto == udp and pkt.dst_port == 53\n"
                  "default drop\n",
}


def write(tmp_path: Path, files: dict[str, str]) -> Path:
  """Write a policy directory and return it."""
  d = tmp_path / "policy"
  policydir.write_dir(d, files)
  return d


@pytest.mark.parametrize("case", VECTORS["assemble"],
                         ids=lambda c: c["name"])
def test_assembly_vectors(case):
  """The shared vectors: order, text and where each file is."""
  got = policydir.assemble(case["files"])
  assert got.names() == case["order"]
  assert got.text == case["text"]
  got_segments = [[s.name, s.first_line, s.lines, s.file_line]
                  for s in got.segments]
  assert got_segments == case["segments"]
  # Every line of every file but an import line is a line of the text,
  # and the text's line leads back to it.
  for name, text in case["files"].items():
    for i, line in enumerate(text.splitlines(), start=1):
      if policydir.IMPORT.match(line):
        assert got.line_of(name, i) == 0
        continue
      at = got.line_of(name, i)
      assert got.locate(at) == (name, i)
      assert got.text.splitlines()[at - 1] == line


@pytest.mark.parametrize("case", VECTORS["refuse"], ids=lambda c: c["name"])
def test_refusal_vectors(case):
  """The shared vectors: what is refused, and the refusal names it, in
  its file and at its line."""
  with pytest.raises(policydir.LayoutError) as err:
    policydir.assemble(case["files"])
  assert case["word"].lower() in err.value.error.format().lower()
  if "file" in case:
    assert err.value.error.file == case["file"]
  if "line" in case:
    assert err.value.error.span.line == case["line"]


@pytest.mark.parametrize("case", VECTORS["split"], ids=lambda c: c["name"])
def test_split_vectors(case):
  """The shared vectors: where a one-file policy is cut."""
  assert policydir.split(case["text"]) == case["files"]
  assert policydir.join(case["files"]) == case["text"]


def test_locate_maps_every_line_to_its_file():
  a = policydir.assemble(DIR_POLICY)
  assert a.locate(1) == ("main.fw", 1)
  assert a.locate(8) == ("main.fw", 8)
  assert a.locate(9) == ("zones/wan.fw", 1)
  assert a.locate(13) == ("zones/lan.fw", 1)
  assert a.locate(16) == ("zones/lan.fw", 4)
  # The parser's end of input is the last file's end.
  assert a.locate(17) == ("zones/lan.fw", 5)


def test_a_syntax_error_is_in_its_file(tmp_path):
  files = dict(DIR_POLICY)
  files["zones/lan.fw"] = files["zones/lan.fw"].replace(
    "pkt.proto == udp", "pkt.prot == udp")
  d = write(tmp_path, files)
  out = CliRunner().invoke(cli.main, ["check", str(d)])
  assert out.exit_code == 1
  want = "error: zones/lan.fw:3:10: `pkt.prot` is not a field"
  assert want in out.output


def test_a_semantic_error_is_in_its_file(tmp_path):
  files = dict(DIR_POLICY)
  files["zones/wan.fw"] = files["zones/wan.fw"].replace(
    "in banned", "in nosuch")
  d = write(tmp_path, files)
  out = CliRunner().invoke(cli.main, ["check", str(d)])
  assert out.exit_code == 1
  assert out.output.startswith("error: zones/wan.fw:2:")
  assert "nosuch" in out.output


def test_a_line_named_in_a_message_is_named_in_its_file():
  a = policydir.assemble(DIR_POLICY)
  err = policydir.locate_error(
    FwlError("semantic", "as declared at line 7", None), a)
  assert err.message == "as declared at line 7 of main.fw"
  err = policydir.locate_error(
    FwlError("semantic", "see line 10", None), a)
  assert err.message == "see line 2 of zones/wan.fw"


@pytest.mark.parametrize("change,where,word", [
  # A block in another zone's file.
  (lambda f: f.update({"zones/wan.fw": f["zones/wan.fw"] +
                       f.pop("zones/lan.fw")}),
   "zones/wan.fw:6:", "its file is zones/lan.fw"),
  # A declaration in a zone's file.
  (lambda f: f.update({"zones/wan.fw": "table t {\n  kind = ipv4\n"
                       "  max = 4\n  ttl = 9\n}\n" + f["zones/wan.fw"]}),
   "zones/wan.fw:1:", "go in main.fw"),
  # A zone file with no block of its zone.
  (lambda f: f.update({"zones/lan.fw": "# nothing yet\n"}),
   "zones/lan.fw", "holds no block"),
  # A block in main.fw.
  (lambda f: f.update({"main.fw": f["main.fw"] + f.pop("zones/wan.fw")}),
   "main.fw:9:", "its file is zones/wan.fw"),
])
def test_what_is_in_the_wrong_file_is_refused(
    tmp_path, change, where, word):
  files = dict(DIR_POLICY)
  change(files)
  d = write(tmp_path, files)
  out = CliRunner().invoke(cli.main, ["check", str(d)])
  assert out.exit_code == 1, out.output
  assert where in out.output and word in out.output, out.output


def test_a_stray_fw_file_is_refused_not_left_out(tmp_path):
  d = write(tmp_path, DIR_POLICY)
  (d / "old.fw").write_text("@xdp(x)\n")
  out = CliRunner().invoke(cli.main, ["check", str(d)])
  assert out.exit_code == 1
  assert "old.fw is not compiled" in out.output
  # Anything that is not a .fw is not policy, and is left alone.
  (d / "old.fw").unlink()
  (d / "README").write_text("notes\n")
  (d / "zones" / ".lan.fw.swp").write_text("x")
  assert CliRunner().invoke(cli.main, ["check", str(d)]).exit_code == 0


def test_sizes_are_capped():
  files = dict(DIR_POLICY)
  files["zones/lan.fw"] += "# " + "x" * policydir.MAX_FILE_BYTES + "\n"
  with pytest.raises(policydir.LayoutError) as err:
    policydir.assemble(files)
  assert "at most" in err.value.error.message


@pytest.mark.parametrize("text,word", [
  ("zone a = [e0]\nzone b = [e1]\n@xdp(b)\nallow\n@xdp(a)\nallow\n",
   "order the blocks"),
  ("endpoints p\nendpoints q\n@tc_ingress(p)\nallow\n@tc_ingress(q)\n"
   "allow\n@tc_egress(p)\nallow\n", "not together"),
  ("zone a = [e0]\n@xdp(a) allow\n", None),
])
def test_split_refuses_what_files_could_not_keep(text, word):
  if word is None:
    # One block on the header's own line splits like any other.
    assert policydir.join(policydir.split(text)) == text
    return
  with pytest.raises(policydir.LayoutError) as err:
    policydir.split(text)
  assert word in err.value.error.message


def test_split_and_join_commands(tmp_path):
  src = tmp_path / "rules.fw"
  src.write_text(policydir.join(DIR_POLICY))
  out = CliRunner().invoke(cli.main, ["split", str(src),
                                      str(tmp_path / "p")])
  assert out.exit_code == 0, out.output
  assert "main.fw, zones/wan.fw, zones/lan.fw" in out.output
  # What split writes says how it is put together: main.fw imports
  # the zone files, and they are what the older form had.
  written = policydir.read_dir(tmp_path / "p")
  assert written["main.fw"] == DIR_POLICY["main.fw"] + (
    'import "zones/wan.fw"\nimport "zones/lan.fw"\n')
  assert {k: v for k, v in written.items() if k != "main.fw"} == {
    k: v for k, v in DIR_POLICY.items() if k != "main.fw"}
  out = CliRunner().invoke(cli.main, ["join", str(tmp_path / "p")])
  assert out.output == src.read_text()
  as_json = CliRunner().invoke(cli.main, ["split", str(src), "--json"])
  assert json.loads(as_json.output) == written
  # A directory that holds something is not written over.
  again = CliRunner().invoke(cli.main, ["split", str(src),
                                        str(tmp_path / "p")])
  assert again.exit_code == 1 and "not empty" in again.output


def test_test_runs_against_a_directory(tmp_path):
  d = write(tmp_path, DIR_POLICY)
  tests = tmp_path / "tests"
  tests.mkdir()
  (tests / "ssh.pkt").write_text(
    "name: ssh from the uplink\ningress_zone: wan\ntest_packet:\n"
    "  builder: tcp(src_ip=\"192.0.2.10\", dst_ip=\"192.0.2.1\", "
    "dst_port=22, syn=true)\nexpected:\n  bpf_action: allow\n")
  out = CliRunner().invoke(cli.main, ["test", "--source", str(d),
                                      str(tests)])
  assert "PASS" in out.output, out.output


def test_the_manifest_names_each_rules_file_and_line(tmp_path):
  d = write(tmp_path, DIR_POLICY)
  text, assembled = cli._read_policy(d)  # pylint: disable=protected-access
  program = analyzer.analyze(policydir.parse(assembled))
  manifest = {"programs": [{"zone": zp.zone_name,
                            "rules": rulemeta.zone_rules(zp)}
                           for zp in program.programs],
              "policy_source": rulemeta.source_identity(str(d), text)}
  cli._place_in_files(manifest, assembled)  # pylint: disable=W0212
  wan = manifest["programs"][0]["rules"]
  places = [(r["file"], r["line"]) for r in wan["rules"]]
  assert places == [("zones/wan.fw", 2), ("zones/wan.fw", 3)]
  default = (wan["default"]["file"], wan["default"]["line"])
  assert default == ("zones/wan.fw", 4)
  src = manifest["policy_source"]
  assert src["form"] == "directory"
  names = [f["name"] for f in src["files"]]
  assert names == ["main.fw", "zones/wan.fw", "zones/lan.fw"]
  # The digest is the assembled text's: the same as the one file's.
  assert src["sha256"] == rulemeta.source_identity(
    "x", policydir.join(DIR_POLICY))["sha256"]


# ---- files named and organised by the owner, by import ----------------------

IMPORTED = {
  "main.fw": "# the box\n"
             "zone wan = [eth0]\n"
             "zone lan = [eth1]\n"
             "import \"tables.fw\"\n"
             "\n"
             "# the uplink first\n"
             "import \"zones/wan.fw\"\n"
             "import \"servers/web.fw\"  # the inside\n",
  "tables.fw": "table banned {\n"
               "  kind = ipv4\n"
               "  max = 64\n"
               "  ttl = 60\n"
               "}\n",
  "zones/wan.fw": DIR_POLICY["zones/wan.fw"],
  "servers/web.fw": DIR_POLICY["zones/lan.fw"],
}


def test_imports_put_files_where_their_lines_are():
  """The text is main.fw with each import line replaced by its file, so
  a table may be in a file of its own and a zone's blocks in any."""
  a = policydir.assemble(IMPORTED)
  assert a.explicit
  assert a.names() == ["main.fw", "tables.fw", "zones/wan.fw",
                       "servers/web.fw"]
  assert a.text == ("# the box\nzone wan = [eth0]\nzone lan = [eth1]\n" +
                    IMPORTED["tables.fw"] + "\n# the uplink first\n" +
                    IMPORTED["zones/wan.fw"] + IMPORTED["servers/web.fw"])
  # main.fw is cut where it imports, and keeps its own line numbers.
  assert a.locate(4) == ("tables.fw", 1)
  assert a.locate(9) == ("main.fw", 5)
  assert a.locate(10) == ("main.fw", 6)
  assert a.line_of("main.fw", 7) == 0
  program = analyzer.analyze(policydir.parse(a))
  assert [zp.zone_name for zp in program.programs] == ["wan", "lan"]


def test_an_imported_layout_compiles_as_its_one_file(tmp_path):
  d = write(tmp_path, IMPORTED)
  out = CliRunner().invoke(cli.main, ["check", str(d)])
  assert out.exit_code == 0, out.output
  one = tmp_path / "rules.fw"
  one.write_text(policydir.join(IMPORTED))
  _, assembled = cli._read_policy(d)  # pylint: disable=protected-access
  program = analyzer.analyze(policydir.parse(assembled))
  assert emitter.emit_bundle(program) == emitter.emit_bundle(
    analyzer.analyze(parser.parse(one.read_text())))


def test_an_error_in_an_imported_file_is_in_that_file(tmp_path):
  files = dict(IMPORTED)
  files["servers/web.fw"] = files["servers/web.fw"].replace(
    "pkt.proto == udp", "pkt.prot == udp")
  files["main.fw"] += "@xdp(nosuch)\n"
  d = write(tmp_path, files)
  out = CliRunner().invoke(cli.main, ["check", str(d)])
  want = "error: servers/web.fw:3:10: `pkt.prot` is not a field"
  assert want in out.output
  files["servers/web.fw"] = IMPORTED["servers/web.fw"]
  files["tables.fw"] = files["tables.fw"].replace("max = 64", "max = x")
  d2 = write(tmp_path / "2", files)
  out = CliRunner().invoke(cli.main, ["check", str(d2)])
  assert out.exit_code == 1
  assert out.output.startswith("error: tables.fw:3:"), out.output


def test_an_imported_layout_names_rules_in_their_files(tmp_path):
  d = write(tmp_path, IMPORTED)
  text, assembled = cli._read_policy(d)  # pylint: disable=protected-access
  program = analyzer.analyze(policydir.parse(assembled))
  manifest = {"programs": [{"zone": zp.zone_name,
                            "rules": rulemeta.zone_rules(zp)}
                           for zp in program.programs],
              "policy_source": rulemeta.source_identity(str(d), text)}
  cli._place_in_files(manifest, assembled)  # pylint: disable=W0212
  lan = manifest["programs"][1]["rules"]
  assert [(r["file"], r["line"]) for r in lan["rules"]] == [
    ("servers/web.fw", 3)]
  files = manifest["policy_source"]["files"]
  assert [(f["name"], f["file_line"]) for f in files] == [
    ("main.fw", 1), ("tables.fw", 1), ("main.fw", 5), ("zones/wan.fw", 1),
    ("servers/web.fw", 1)]
  stripped = _without_places(manifest)
  line = stripped["programs"][1]["rules"]["rules"][0]["line"]
  assert line == assembled.line_of("servers/web.fw", 3)


def test_interpret_names_the_file(tmp_path):
  d = write(tmp_path, IMPORTED)
  case = tmp_path / "dns.pkt"
  case.write_text(
    "name: dns\ningress_zone: lan\ntest_packet:\n"
    "  builder: udp(src_ip=\"10.0.0.2\", dst_ip=\"10.0.0.1\", "
    "dst_port=53)\nexpected:\n  bpf_action: allow\n")
  out = CliRunner().invoke(cli.main, ["interpret", str(d), str(case)])
  assert out.exit_code == 0, out.output
  assert "at line 3 of servers/web.fw" in out.output, out.output


def test_a_directory_may_hold_any_names_main_imports(tmp_path):
  d = write(tmp_path, IMPORTED)
  (d / "servers" / "README").write_text("notes\n")
  assert policydir.read_dir(d) == IMPORTED
  # A file main.fw does not import is a rule nobody enforces.
  (d / "servers" / "old.fw").write_text("@xdp(lan)\n")
  out = CliRunner().invoke(cli.main, ["check", str(d)])
  assert out.exit_code == 1
  assert "servers/old.fw is not compiled" in out.output
  (d / "servers" / "old.fw").unlink()
  # A name a policy file cannot have is refused, not left out.
  (d / "servers" / ".web.fw").write_text("x\n")
  with pytest.raises(policydir.LayoutError) as err:
    policydir.read_dir(d)
  assert "servers/.web.fw is not compiled" in err.value.error.message


def test_a_link_out_of_the_directory_is_refused(tmp_path):
  d = write(tmp_path, IMPORTED)
  outside = tmp_path / "elsewhere.fw"
  outside.write_text(IMPORTED["tables.fw"])
  (d / "tables.fw").unlink()
  (d / "tables.fw").symlink_to(outside)
  with pytest.raises(policydir.LayoutError) as err:
    policydir.read_dir(d)
  assert "link out of the policy directory" in err.value.error.message
  # One to a file of the directory is the file.
  (d / "tables.fw").unlink()
  (d / "t").mkdir()
  (d / "t" / "real.fw").write_text(IMPORTED["tables.fw"])
  (d / "tables.fw").symlink_to(d / "t" / "real.fw")
  files = policydir.read_dir(d)
  assert files["tables.fw"] == IMPORTED["tables.fw"]
  # A linked directory out of it, too.
  (tmp_path / "far").mkdir()
  (d / "far").symlink_to(tmp_path / "far")
  with pytest.raises(policydir.LayoutError) as err:
    policydir.read_dir(d)
  assert "far is a link out" in err.value.error.message


def test_the_older_form_says_how_to_import_a_stray_file():
  files = dict(DIR_POLICY)
  files["office.fw"] = "# more\n"
  with pytest.raises(policydir.LayoutError) as err:
    policydir.assemble(files)
  assert 'import "office.fw"' in err.value.error.message


def test_an_import_in_a_one_file_policy_says_what_import_is():
  with pytest.raises(FwlException) as err:
    parser.parse("zone wan = [eth0]\nimport \"wan.fw\"\n")
  assert err.value.error.span.line == 2
  assert "main.fw" in err.value.error.message


def test_path_rules():
  for good in ["a.fw", "zones/wan.fw", "servers/Web-1.v2.fw", "_x/y_.fw",
               "a/b/c/d/e/f/g/h.fw"]:
    assert policydir.path_error(good) is None, good
  for bad in ["", "/a.fw", "a.txt", "a", ".fw", ".a.fw", "-a.fw", "a/../b.fw",
              "./a.fw", "a//b.fw", "a b.fw", "a/b/c/d/e/f/g/h/i.fw",
              "x" * 62 + "/" + "y" * 65 + ".fw", "a\\b.fw", "a\n.fw"]:
    assert policydir.path_error(bad) is not None, bad


# ---- the round trip on every policy in the repository ----------------------


def _sources():
  """Every policy text of the examples and the corpus, once each."""
  seen = {}
  for p in sorted((FWL / "examples").glob("*.fw")):
    seen.setdefault(p.read_text(), p.name)
  for p in sorted((FWL / "tests" / "corpus").glob("*/*.pkt")):
    try:
      case = yaml.safe_load(p.read_text())
    except yaml.YAMLError:
      continue
    if isinstance(case, dict) and isinstance(case.get("source_fw"), str):
      seen.setdefault(case["source_fw"], f"{p.parent.name}/{p.name}")
  return [(name, text) for text, name in seen.items()]


SOURCES = _sources()


def _program(text):
  try:
    return analyzer.analyze(parser.parse(text))
  except FwlException:
    return None


def test_round_trip_on_every_policy_in_the_repository():
  """Split, then assemble: the same text, the same C, the same rules."""
  split = refused = skipped = 0
  for name, text in SOURCES:
    program = _program(text)
    if program is None:
      skipped += 1
      continue
    try:
      files = policydir.split(text)
    except policydir.LayoutError:
      refused += 1
      continue
    split += 1
    assembled = policydir.assemble(files)
    assert assembled.text == text, name
    program2 = analyzer.analyze(policydir.parse(assembled))
    same_c = emitter.emit_bundle(program2) == emitter.emit_bundle(program)
    assert same_c, name
    for zp, zp2 in zip(program.programs, program2.programs):
      rules = rulemeta.zone_rules(zp)
      rules2 = rulemeta.zone_rules(zp2)
      assert rules == rules2, name
      # Each rule's place in its file leads back to the one file's line.
      for r in rules2["rules"]:
        f, line = assembled.locate(r["line"])
        assert assembled.line_of(f, line) == r["line"], name
  # The corpus is mostly the one block of an interface; what is refused
  # are the few whose blocks are not in their zones' order, which
  # `split` says how to fix.
  assert split >= 750, (split, refused, skipped)
  assert refused < 10, (split, refused, skipped)


def _bundle(tmp_path, source: Path, name: str) -> Path:
  """Compile `source` into `<tmp>/bundle` and keep it as `<tmp>/<name>`.

  The same directory for both: clang writes the path of the C it
  compiled into an object's debug information, so two compiles of the
  same text into two directories differ there and nowhere else.
  """
  out = tmp_path / "bundle"
  got = CliRunner().invoke(cli.main, ["compile", str(source), "--bundle",
                                      str(out)])
  assert got.exit_code == 0, got.output
  return out.rename(tmp_path / name)


def _without_places(manifest: dict) -> dict:
  """A manifest with what a directory adds taken off and its lines put
  back to the one file's."""
  src = manifest.get("policy_source") or {}
  segments = tuple(policydir.Segment(f["name"], f["first_line"], f["lines"],
                                     f["file_line"])
                   for f in src.get("files", []))
  where = policydir.Assembled(text="", segments=segments)

  def back(entry):
    if isinstance(entry, dict) and "file" in entry:
      entry["line"] = where.line_of(entry.pop("file"), entry["line"])

  for p in manifest.get("programs", []):
    for r in p["rules"].get("rules", []):
      back(r)
    back(p["rules"].get("default"))
  for p in (manifest.get("endpoints") or {}).get("programs", []):
    for r in p["rules"].get("rules", []):
      back(r)
    back(p["rules"].get("default"))
  for key in ("path", "name", "form", "files"):
    src.pop(key, None)
  return manifest


@pytest.mark.parametrize("example", [
  "examples/ssh_brute_force.fw", "examples/storm_shield.fw",
  "examples/trap_ban.fw",
  # Two @xdp zones and an endpoints zone: the console's dev box.
  "../tests/ui/devbox/rules.fw"])
def test_the_bundle_of_a_split_policy_is_the_one_files(tmp_path, example):
  """Through `fwl compile --bundle`: every object byte for byte, and the
  manifest the same but for where the source is."""
  src = FWL / example
  if not src.exists():
    # The core's own source (f-firewall-core) has no console dev box.
    pytest.skip(f"{example} is not in this tree")
  d = tmp_path / "policy"
  policydir.write_dir(d, policydir.split(src.read_text()))
  one = _bundle(tmp_path, src, "one")
  many = _bundle(tmp_path, d, "many")
  names = sorted(p.name for p in one.iterdir())
  assert names == sorted(p.name for p in many.iterdir())
  for n in names:
    if n == "manifest.json":
      continue
    assert (one / n).read_bytes() == (many / n).read_bytes(), n
  m1 = json.loads((one / "manifest.json").read_text())
  m2 = json.loads((many / "manifest.json").read_text())
  assert m2["policy_source"]["form"] == "directory"
  assert _without_places(m2) == _without_places(m1)
