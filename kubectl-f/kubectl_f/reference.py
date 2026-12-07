"""`docs/reference/kubectl-f.md`, written from the command line itself.

The page is generated from the argparse parser `kubectl f` runs
(`cli.build_parser`): every command, its positional arguments and its
options with their defaults and help. A test fails while the checked-in
page differs from what the parser generates, so an option that is
added, removed or reworded cannot merge without its line.

  python3 -m kubectl_f.reference          print the page
  python3 -m kubectl_f.reference <path>   write it
"""

import argparse
import sys

from kubectl_f import cli

HEADER = """# kubectl f reference

<!-- GENERATED from kubectl-f's argparse parser. Do not edit: change \
the help in kubectl-f/kubectl_f/cli.py and run \
`F_UPDATE_KUBECTL_F_REFERENCE=1 python3 -m pytest \
kubectl-f/tests/test_reference.py`. That test fails while this file \
differs. -->

`kubectl f` is f as the cluster's CNI from the workstation: install \
it, see whether it is healthy, test it, and ask it why a packet was \
dropped. It is a kubectl plugin (`kubectl-f` on the PATH) and talks to \
the cluster the way kubectl does. What the commands are for is in \
[kubernetes.md](../kubernetes.md), [observability.md]\
(../observability.md), [explain.md](../explain.md) and [simulate.md]\
(../simulate.md); this page is every command and option, as \
`--help` prints them.

Every command also takes the cluster options, before or after its \
name.
"""

def _cell(text):
  """Text for a table cell: one line, with no bar to end the cell."""
  return " ".join((text or "").split()).replace("|", "\\|")

def _default(action):
  """What an option is when it is not given, or nothing worth saying."""
  if isinstance(action, (argparse._StoreTrueAction,
                         argparse._StoreFalseAction,
                         argparse._HelpAction,
                         argparse._VersionAction)):
    return ""
  d = action.default
  if d is None or d is argparse.SUPPRESS or d == [] or d == "":
    return ""
  return f"`{d}`"

def _option(action):
  """An option as it is typed: its flags and what it takes."""
  flags = ", ".join(f"`{f}`" for f in action.option_strings)
  if action.nargs == 0 or isinstance(
      action, (argparse._StoreTrueAction, argparse._StoreFalseAction,
               argparse._HelpAction, argparse._VersionAction)):
    return flags
  meta = action.metavar or action.dest.upper()
  if action.choices:
    meta = "{" + ",".join(str(c) for c in action.choices) + "}"
  return f"{flags} `{meta}`"

def _positional(action):
  """A positional argument as usage shows it."""
  name = action.metavar or action.dest
  if action.nargs in ("?",):
    return f"[{name}]"
  if action.nargs in ("*",):
    return f"[{name}...]"
  if action.nargs in ("+",):
    return f"{name}..."
  return str(name)

def _subparsers(parser):
  """The parser's subcommands as (name, help, parser), in the order
  they were added; empty when it has none."""
  for action in parser._actions:
    if isinstance(action, argparse._SubParsersAction):
      helps = {a.dest: a.help for a in action._choices_actions}
      return [(name, helps.get(name, ""), sub)
              for name, sub in action.choices.items()]
  return []

def _options_table(actions, skip=()):
  """A table of options, without those named in `skip`."""
  rows = []
  for a in actions:
    if not a.option_strings or a.dest in skip:
      continue
    if isinstance(a, argparse._HelpAction):
      continue
    rows.append(f"| {_option(a)} | {_default(a)} | {_cell(a.help)} |")
  if not rows:
    return ""
  return ("| Option | Default | Meaning |\n|---|---|---|\n" +
          "\n".join(rows) + "\n")

def _command(path, help_text, parser, common, out):
  """One command's section, and its subcommands' after it."""
  subs = _subparsers(parser)
  positionals = [a for a in parser._actions
                 if not a.option_strings and
                 not isinstance(a, argparse._SubParsersAction)]
  usage = "kubectl f " + " ".join(path)
  if subs:
    usage += " <" + "|".join(name for name, _, _ in subs) + ">"
  for a in positionals:
    usage += " " + _positional(a)
  out.append(f"\n{'#' * (len(path) + 1)} {' '.join(path)}\n")
  out.append(f"```\n{usage}\n```\n")
  text = parser.description or help_text
  if text:
    out.append(" ".join(text.split()) + "\n")
  if positionals:
    rows = [f"| `{a.metavar or a.dest}` | {_cell(a.help)} |"
            for a in positionals]
    out.append("| Argument | Meaning |\n|---|---|\n" + "\n".join(rows) +
               "\n")
  table = _options_table(parser._actions, skip=common)
  if table:
    out.append(table)
  for name, sub_help, sub in subs:
    _command(path + [name], sub_help, sub, common, out)

def render():
  """The whole page."""
  parser = cli.build_parser()
  out = [HEADER]
  out.append("\n## Cluster options\n")
  common_actions = [a for a in parser._actions if a.option_strings and
                    not isinstance(a, argparse._HelpAction)]
  common = {a.dest for a in common_actions
            if not isinstance(a, argparse._VersionAction)}
  out.append(_options_table(common_actions))
  subs = _subparsers(parser)
  out.append("\n## Commands\n")
  out.append("| Command | What it does |\n|---|---|\n" + "\n".join(
      f"| [`kubectl f {name}`](#{name}) | {_cell(help_text)} |"
      for name, help_text, _ in subs) + "\n")
  for name, help_text, sub in subs:
    _command([name], help_text, sub, common, out)
  return "\n".join(part.rstrip("\n") + "\n" for part in out)

def main(argv=None):
  """Print the page, or write it to the path given."""
  argv = sys.argv[1:] if argv is None else argv
  text = render()
  if argv:
    with open(argv[0], "w", encoding="utf-8") as f:
      f.write(text)
  else:
    sys.stdout.write(text)
  return 0

if __name__ == "__main__":
  sys.exit(main())
