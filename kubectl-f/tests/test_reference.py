"""docs/reference/kubectl-f.md is what the parser says."""

import os
import pathlib

from kubectl_f import cli
from kubectl_f import reference

PAGE = (pathlib.Path(__file__).resolve().parents[2] / "docs" /
        "reference" / "kubectl-f.md")

def test_the_checked_in_page_is_what_the_parser_generates():
  want = reference.render()
  if os.environ.get("F_UPDATE_KUBECTL_F_REFERENCE") == "1":
    PAGE.write_text(want, encoding="utf-8")
  have = PAGE.read_text(encoding="utf-8") if PAGE.exists() else ""
  assert have == want, (
    f"{PAGE} is not what kubectl-f's parser generates: a command or an "
    "option was added, removed or reworded. Regenerate it and commit "
    "the result:\n  F_UPDATE_KUBECTL_F_REFERENCE=1 python3 -m pytest "
    "kubectl-f/tests/test_reference.py")

def test_every_command_and_every_option_is_on_the_page():
  page = reference.render()
  parser = cli.build_parser()

  def walk(path, p):
    assert f"kubectl f {' '.join(path)}" in page, path
    for a in p._actions:
      for flag in a.option_strings:
        if flag in ("-h", "--help"):
          continue
        assert f"`{flag}`" in page, (path, flag)
    for name, _, sub in reference._subparsers(p):
      walk(path + [name], sub)

  for name, _, sub in reference._subparsers(parser):
    walk([name], sub)

def test_the_page_does_not_depend_on_the_terminal(monkeypatch):
  first = reference.render()
  monkeypatch.setenv("COLUMNS", "40")
  assert reference.render() == first

def test_a_cell_never_ends_its_own_table():
  assert reference._cell("a | b\n  c") == "a \\| b c"
  assert "—" not in reference.render()

def test_main_writes_the_page(tmp_path, capsys):
  target = tmp_path / "page.md"
  assert reference.main([str(target)]) == 0
  assert target.read_text(encoding="utf-8") == reference.render()
  assert reference.main([]) == 0
  assert capsys.readouterr().out == reference.render()
