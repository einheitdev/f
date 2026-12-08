"""Error types for the FWL compiler.

Errors carry source spans (line, column) so messages can point at the
exact location in the .fw source. Constructed once at the point of
detection, not propagated as exceptions across module boundaries.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Span:
  """A source location: line and column, both 1-based."""
  line: int
  column: int


@dataclass(frozen=True)
class FwlError:
  """A compilation error.

  Categories:
    - syntax: produced by the parser when the input doesn't match the
      grammar.
    - semantic: produced by the analyzer (protocol guards, type checks,
      etc.).
    - codegen: produced by the emitter, e.g. when the BPF verifier
      rejects the generated program.
  """
  category: str
  message: str
  span: Span | None = None
  # The file of a policy directory the span is in (`main.fw`,
  # `zones/wan.fw`); None for a one-file policy, whose span is the
  # file's own.
  file: str | None = None

  def format(self) -> str:
    """Format as a single-line error message."""
    where = f"{self.file}:" if self.file else ""
    if self.span is None:
      return f"error: {where} {self.message}" if where else \
          f"error: {self.message}"
    return (
      f"error: {where}{self.span.line}:{self.span.column}: "
      f"{self.message}"
    )


@dataclass(frozen=True)
class FwlWarning:
  """A non-fatal diagnostic.

  A warning never stops a compile — it names a construct whose
  behaviour is legal but is more permissive (or otherwise more
  surprising) than a naive reading of the source suggests. The
  analyzer collects them on the Program; the CLI prints them to
  stderr.
  """
  message: str
  span: Span | None = None
  # As FwlError.file.
  file: str | None = None

  def format(self) -> str:
    """Format as a single-line warning message."""
    where = f"{self.file}:" if self.file else ""
    if self.span is None:
      return f"warning: {where} {self.message}" if where else \
          f"warning: {self.message}"
    return (
      f"warning: {where}{self.span.line}:{self.span.column}: "
      f"{self.message}"
    )


class FwlException(Exception):
  """Raised when the compiler encounters an error.

  Carries one or more FwlError instances. The first error is fatal per
  the spec (FWL_V01_SPEC.md:402); the compiler does not attempt to
  recover and continue parsing.
  """

  def __init__(self, error: FwlError):
    super().__init__(error.format())
    self.error = error
