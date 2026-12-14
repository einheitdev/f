"""The name lists f ships for the ECH fallback recipe.

`deploy/tables/ech_public_names.txt` and `doh_resolver_names.txt` are
`kind = fqdn` table files a policy may feed from
(docs/howto/filter-by-name-with-ech.md). Each line must be an entry fd
loads, and the ECH outer names must be the ones `fwl interpret --sni`
(`l7_explain.ECH_PUBLIC_NAMES`) and the console's Names page
(`adapters/ui/src/names_page.cc`) call an ECH provider's.
"""

from pathlib import Path

import pytest

from fwl import l7_explain, table_entries

_REPO = Path(__file__).resolve().parents[3]
_TABLES = _REPO / "deploy" / "tables"


def _entries(name: str) -> list:
  out = []
  for line in (_TABLES / name).read_text(encoding="utf-8").splitlines():
    line = line.split("#", 1)[0].strip()
    if not line:
      continue
    key, value = line.split()
    out.append(table_entries.parse("fqdn", "ident", f"{key}={value}"))
  return out


@pytest.mark.parametrize("name", ["ech_public_names.txt",
                                  "doh_resolver_names.txt"])
def test_every_line_is_an_fqdn_entry(name):
  entries = _entries(name)
  assert entries
  assert len({e.key for e in entries}) == len(entries)


def test_the_ech_names_are_the_ones_f_calls_ech_providers():
  shipped = {e.key for e in _entries("ech_public_names.txt")}
  assert shipped == set(l7_explain.ECH_PUBLIC_NAMES)
  page = _REPO / "adapters" / "ui" / "src" / "names_page.cc"
  if not page.exists():
    # The core's own source tree (f-firewall-core) has no console.
    pytest.skip("no console source in this tree")
  console = page.read_text(encoding="utf-8")
  for name in shipped:
    assert f'"{name}"' in console, name


def test_no_resolver_name_is_an_ech_outer_name():
  # A resolver behind ECH could not be blocked by name; none of these is.
  ech = {e.key for e in _entries("ech_public_names.txt")}
  for e in _entries("doh_resolver_names.txt"):
    assert table_entries.fqdn_match(
      _entries("ech_public_names.txt"), e.key.lstrip("*.")) is None, e.key
    assert e.key not in ech
