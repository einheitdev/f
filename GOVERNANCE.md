# Governance

How decisions about f are made, written down as it actually is today. It will change when the project does.

## The maintainer

f has one maintainer, who has the final say on what goes in and what a release contains, in the way of a project led by its author (sometimes called BDFL-style). The maintainer is whoever holds that role in the [einheitdev](https://github.com/einheitdev) organisation on GitHub; this document names a role, not a person.

One maintainer is a real limit, and it is better stated than hidden: reviews, releases and answers to issues move at one person's pace, and there is no second reviewer for the maintainer's own changes. The tests, CI and the release checks in [docs/releasing.md](docs/releasing.md) make up for part of that; they are not a second pair of eyes.

## How decisions are made

- **In the open, in issues.** A proposal, a bug or a question about direction is an issue on [einheitdev/f](https://github.com/einheitdev/f/issues). Anyone may open one and argue for or against it. Security problems are the exception: they are reported privately ([SECURITY.md](SECURITY.md)).
- **The maintainer decides**, after hearing the arguments in the issue or the pull request, and says which way and why.
- **The rationale is recorded** where the next person will look for it: in the issue or pull request, in the documentation the decision shapes (the FWL specifications, [kubernetes.md](docs/kubernetes.md), [IPV6_STANCE.md](docs/IPV6_STANCE.md) and the notes in [docs/design/](docs/design/README.md) are examples), and in the [changelog](CHANGELOG.md) and the release notes for what a user will notice.
- **A decision can be revisited.** New evidence (a measurement, a failing test, a case nobody considered) is a reason to reopen one; asking again without it is not.

Changes are made by pull request and merged by the maintainer, as [CONTRIBUTING.md](CONTRIBUTING.md) describes. Conduct in the project's spaces is governed by the [code of conduct](CODE_OF_CONDUCT.md), which the maintainer enforces.

## Releases

The maintainer makes releases, by the procedure in [docs/releasing.md](docs/releasing.md): a release branch that sets the version, images built as the release workflow builds them, every check on kind, the changelog and release notes, then the tag, from which the release workflow tests, packages and publishes. f is pre-1.0; which versions get fixes is in [SECURITY.md](SECURITY.md#supported-versions).

## Becoming a maintainer

There is no fixed quota or timetable. Someone who has contributed changes over a sustained period, reviewed others' pull requests well, and shown judgement about f's design and its tests may be invited by the maintainer to become a maintainer, or may ask. A new maintainer is given write access to the repository and agrees on which parts of f they review and merge.

## Changing this document

This describes a project with one maintainer. When a second maintainer joins, it will be revised to say how maintainers decide together, how disagreements between them are settled, and how a maintainer steps down or is removed. Until then, changes to it are made like any other change: a pull request, merged by the maintainer.
