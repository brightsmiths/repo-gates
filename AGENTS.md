# Working on repo-gates

Every Brightsmiths repository runs this code in CI. A bug here can block every repository, or let
a bad change through in all of them.

## Rules

- Use only the Python standard library, and support Python 3.11.
- Fail closed. Missing or unreadable input exits with 2, never with 0.
- Exit with 0 for a pass, 1 for a failed gate and 2 when the gate could not run.
- Take settings from the repository being checked. Paths are relative to the working directory,
  never to the installed package.
- Print failures as GitHub annotations (`::error file=...,line=...::message`) that say how to fix
  the problem. Escape text that comes from outside, as `osv_policy.py` does.
- Every rule needs a test for input that passes and one for input that fails.

Making a gate stricter, renaming a command or changing its arguments or settings files is a
breaking change, because it can fail a repository that passed before. Use a `!` in the pull
request title, for example `feat(coverage)!: require branch coverage`.

## Add a command

1. Add a module in `src/repo_gates/` with `main(argv: list[str] | None = None) -> int`.
2. Register it in `COMMANDS` in `src/repo_gates/cli.py`.
3. Add tests in `tests/` and a row to the table in `README.md`.

## Check a change

```sh
.venv/bin/python -m unittest discover -s tests
.venv/bin/repo-gates allowed-actions
.venv/bin/repo-gates ci-result-needs
.venv/bin/repo-gates deferred-work
```

The `lint` job in `.github/workflows/ci.yml` shows how to run ruff, markdownlint, actionlint,
zizmor and gitleaks.

Pull requests need a Conventional Commits title and a `Fixes #<issue>` line.
