"""Kubernetes label selectors: matchLabels and matchExpressions."""

import json

class SelectorError(ValueError):
  """A selector the API would have refused."""

def matches(selector, labels):
  """Whether `labels` satisfy a LabelSelector.

  `selector` is the API's form; `{}` matches everything. Every
  requirement must hold: each matchLabels pair, and each expression --
  `In` (the key has one of the values), `NotIn` (it has none of them,
  or the key is absent), `Exists`, `DoesNotExist`.
  """
  if selector is None:
    raise SelectorError("a missing selector selects nothing; the caller "
                        "decides what absence means")
  for key, value in (selector.get("matchLabels") or {}).items():
    if labels.get(key) != value:
      return False
  for expr in selector.get("matchExpressions") or []:
    key = expr.get("key")
    op = expr.get("operator")
    values = expr.get("values") or []
    if op == "In":
      if key not in labels or labels[key] not in values:
        return False
    elif op == "NotIn":
      if key in labels and labels[key] in values:
        return False
    elif op == "Exists":
      if key not in labels:
        return False
    elif op == "DoesNotExist":
      if key in labels:
        return False
    else:
      raise SelectorError(f"operator {op!r} is not In, NotIn, Exists or "
                          "DoesNotExist")
  return True

def canonical(selector):
  """A canonical form: equal for selectors that mean the same."""
  if selector is None:
    return None
  exprs = []
  for e in selector.get("matchExpressions") or []:
    exprs.append({"key": e.get("key"), "operator": e.get("operator"),
                  "values": sorted(e.get("values") or [])})
  exprs.sort(key=lambda e: json.dumps(e, sort_keys=True))
  out = {}
  if selector.get("matchLabels"):
    out["matchLabels"] = dict(sorted(selector["matchLabels"].items()))
  if exprs:
    out["matchExpressions"] = exprs
  return out
