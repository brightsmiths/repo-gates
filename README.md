# repo-gates

The CI gates shared by Brightsmiths repositories, packaged as one command. CI and local runs use
the same pinned version, so a change that passes locally passes in CI.

This repository holds the rules. Each repository that uses them keeps its own settings, such as
its coverage floor and its exceptions.

## Commands

| Command | What it does | Settings it reads |
| --- | --- | --- |
| `advisories` | Judges osv-scanner results against the advisory policy | The file given with `--exceptions` |
| `allowed-actions` | Requires every action to be allowlisted and pinned to a commit SHA | `.github/allowed-actions.txt` |
| `ci-result-needs` | Requires `ci-result` to need every other CI job | none |
| `coverage` | Requires the line coverage floor | `.config/quality.toml` |
| `deferred-work` | Requires an allowlist entry for each unfinished-work marker | `.todo-gate/allowlist.yaml` |
| `hotspots` | Lists the files that change most often | none |
| `debt-findings` | Merges debt-scan tool output into one file | none |
| `debt-issues` | Files GitHub issues for debt findings | none |
| `package-binary` | Builds and archives a Rust release binary | none |

`repo-gates <command> --help` describes the arguments. Every command exits with 0 for a pass, 1
when the gate failed, and 2 when the gate could not run.

## Use it in a repository

You need Python 3.11 or later, git and [pipx](https://pipx.pypa.io). GitHub's runners have all
three. The first run of a version needs network access.

1. Put the version in a file named `.gates-version`:

   ```text
   v0.1.0
   ```

2. Run the gates from the root of the repository, in CI and locally:

   ```sh
   pipx run --spec "git+https://github.com/brightsmiths/repo-gates@$(cat .gates-version)" \
     repo-gates coverage lcov.info
   ```

   In GitHub Actions on Windows, set `shell: bash` for this step.

3. Add `.gates-version` and the settings files above to `CODEOWNERS`. Whoever can change them can
   weaken the gates.

4. Let Renovate update the version, with this entry in `customManagers`:

   ```json
   {
     "customType": "regex",
     "managerFilePatterns": ["/^\\.gates-version$/"],
     "matchStrings": ["(?<currentValue>v\\d+\\.\\d+\\.\\d+)"],
     "depNameTemplate": "brightsmiths/repo-gates",
     "datasourceTemplate": "github-tags"
   }
   ```

Repositories pin a tag, so a published tag must never move. A tag ruleset on this repository has
to block tag updates and deletions.

## Develop

The package uses only the Python standard library. Install it in a virtual environment and run the
tests:

```sh
python3 -m venv .venv
.venv/bin/pip install --editable .
.venv/bin/python -m unittest discover -s tests
```

See [AGENTS.md](AGENTS.md) for the rules on changing a gate.

## Release

Release Regent opens a release pull request that updates `version` in `pyproject.toml`. Merging it
creates the tag. The package is not published to PyPI.
