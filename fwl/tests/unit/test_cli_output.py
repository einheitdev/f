"""`fwl compile -o`: a path it cannot write is an error, not a stack."""
from pathlib import Path

from click.testing import CliRunner

from fwl import cli

POLICY = """\
@xdp(eth0)

drop if pkt.proto == tcp and pkt.dst_port == 23
default allow
"""


def _run(tmp_path: Path, output: Path):
  src = tmp_path / "p.fw"
  src.write_text(POLICY)
  return CliRunner().invoke(cli.main, ["compile", str(src), "-o",
                                       str(output)])


def test_output_file_is_written(tmp_path):
  out = tmp_path / "p.c"
  result = _run(tmp_path, out)
  assert result.exit_code == 0, result.output
  assert "SEC(" in out.read_text()


def test_a_directory_is_refused_by_name(tmp_path):
  result = _run(tmp_path, tmp_path)
  assert result.exit_code != 0
  assert "directory" in result.output
  assert "Traceback" not in result.output
  assert result.exception is None or isinstance(result.exception,
                                                SystemExit)


def test_a_missing_parent_is_an_error_message(tmp_path):
  result = _run(tmp_path, tmp_path / "nope" / "p.c")
  assert result.exit_code == 1
  assert "cannot write" in result.output
  assert isinstance(result.exception, SystemExit)
