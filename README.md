# Threat Driven Development

Every merge to `main` carries a threat model change, or an explicit, justified "no threat delta"
declaration. Threat models live in the repo as [AWS Threat Composer](https://github.com/awslabs/threat-composer)
`.tc.json` files.

It works like test driven development. A threat statement is a failing test: it is **red** until a
mitigation exists and that mitigation links to a **check** that passes.

| layer | keeps honest | how |
|---|---|---|
| Claude Code plugin | the agent, while it writes code | SessionStart context, `.tc.json` validation after each edit, a Stop hook that won't end the turn until the change carries a delta or declaration |
| git hooks | humans, at commit and push | `commit-msg` (advisory by default), `pre-push` (blocking by default) |
| GitHub Action | everyone | `tdd ci` on every PR. Nobody can skip it. |

All three call the same `tdd` CLI (Python 3.9+, standard library only, nothing to install).

## The loop

```console
$ tdd add-threat --source "authenticated tenant user" --prerequisites "who can guess an invoice id" \
    --action "fetch another tenant's invoice" --impact "disclosure of billing data" \
    --goal confidentiality --asset invoices --stride I --priority High --strategy mitigate
added T-4 ... state: red (no mitigation yet)

$ tdd add-mitigation --threat T-4 --content "Invoice lookups are scoped by the session tenant" --check invoice-scope
$ tdd add-check invoice-scope --run "pytest -q tests/test_invoices.py::test_cross_tenant_denied"
$ tdd sync
threats/billing.tc.json: M-2 mitigationInProgress -> mitigationResolved (its checks pass (invoice-scope))
threats/billing.tc.json: T-4 threatIdentified -> threatResolved (it is green (verified by invoice-scope))
$ git commit -am "Scope invoice lookups by tenant"   # code and status changes in one commit
```

### Risk handling strategy

A threat is resolved only under exactly one explicit strategy tag. This matches Threat Composer's
own definition of "Resolved": all agreed risk responses (mitigation, transfer, avoidance,
acceptance) are complete.

| tag | resolved when |
|---|---|
| `risk:mitigate` | a linked mitigation's checks all pass |
| `risk:accept` | a reason is recorded in the threat's Comments |
| `risk:transfer` | a reason names who carries the risk |
| `risk:avoid` | a reason says what was removed or redesigned |

Set it with `tdd strategy --threat T-4 <strategy> ["reason"]`. A threat that doesn't apply at all
is dismissed instead: `tdd dismiss --threat T-4 "reason"` sets Threat Composer's "Not Useful".

### Progress tracking

Threat Composer's status fields track progress, and `tdd sync` keeps them in step with the checks:

- mitigations: `mitigationIdentified` (planned) → `mitigationInProgress` (its check exists and
  fails) → `mitigationResolved` (its checks pass). `tdd progress` sets in-progress or
  will-not-action (with a reason) by hand. `resolved` is only ever set when the checks pass.
- threats: `threatIdentified` → `threatResolved` once green or handled under a strategy tag.

Each mitigation also carries a `priority:high|medium|low` tag: the highest Priority of the
threats it's linked to, so work can be ordered by what it protects. `tdd` sets it on every save,
and `tdd sync --no-checks` repairs it after edits in the editor. A stale tag fails lint (TDD150).

The statuses change in the same commit as the work. CI (`policy.status_sync`) fails when a status
lags behind the checks, or claims more than they prove. A failing check on an in-progress
mitigation is the expected red test. On a resolved mitigation it's a regression.

When a change genuinely adds no attack surface:

```console
$ tdd declare "Extracts the CSV formatter into its own module; same inputs, outputs and callers."
wrote .tdd/declarations/2026-11-02-feature-csv-refactor.md (commit it with your change)
```

or use a commit trailer `No-Threat-Delta: <reason>`, or put that line in the PR body. Boilerplate
("n/a", "none", "trivial") and short reasons are rejected.

## Install

### Claude Code plugin

It is published in the [kevcooper marketplace](https://github.com/kevcooper/claude-plugins):

```
/plugin marketplace add kevcooper/claude-plugins
/plugin install tdd@kevcooper
```

The merge gate is inert in repos without `.tdd/config.json`, so the plugin is safe to install
globally. The dependency hook is the exception: it acts in every directory. It adds:

- `/tdd:status`, `/tdd:model`, `/tdd:declare`, `/tdd:check`, `/tdd:lint`, `/tdd:dep`
- the `threat-driven-development` skill (workflow, file format, rules for the agent)
- the `threat-reviewer` agent, which reads a diff and proposes threats, mitigations and checks
- hooks: SessionStart, PreToolUse (the dependency hook, active everywhere), PostToolUse
  (`Edit|Write|MultiEdit`), Stop

### In a repository

```console
$ git clone https://github.com/kevcooper/threat-driven-development ~/.tdd-src   # or pip install git+https://...
$ ~/.tdd-src/bin/tdd init --hooks
created .tdd/config.json
created threats/<repo>.tc.json
installed .git/hooks/commit-msg
installed .git/hooks/pre-push
installed .git/hooks/post-commit
```

`tdd hooks install --shared` writes the hooks to a committed `.githooks/` directory instead and
sets `core.hooksPath`. Existing hooks are preserved and chained. Teams on the
[pre-commit](https://pre-commit.com) framework can use the `tdd-commit-msg`, `tdd-pre-push` and
`tdd-post-commit` hook ids from `.pre-commit-hooks.yaml`.

### GitHub Action

```yaml
on:
  pull_request:
    types: [opened, synchronize, reopened, edited]   # edited: re-run when the PR body changes
jobs:
  threat-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: kevcooper/threat-driven-development@main
        with:
          run-checks: true
```

Then make `threat-gate` a required status check on `main`. The job writes a summary table of the
delta, declarations and per-threat state.

To tag `main` after merges (see [Mitigation tags](#mitigation-tags)), add a job that runs only on
pushes to `main`, so pull requests never get a write token:

```yaml
  tag-mitigations:
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: kevcooper/threat-driven-development@main
        with:
          tag-mitigations: "true"
```

### Mitigation tags

The commit that resolves a mitigation is where it landed, since the status flips in the same
commit as the code. `tdd` marks that commit with an annotated git tag, `tdd/<model>/M-<n>`.
The model is its file name without `.tc.json`, and `M-<n>` is the mitigation's id as shown in
Threat Composer. The `tdd/` namespace keeps these apart from release tags:

```console
$ git show tdd/billing/M-2
tag tdd/billing/M-2
M-2 resolved: Invoice lookups are scoped by the session tenant

Model: threats/billing.tc.json
Threat: T-4 (High): An authenticated tenant user who can guess an invoice id can fetch ...
Checks: invoice-scope
Priority: high
Mitigation id: 3b1c2a4e-5d6f-4a7b-8c9d-0e1f2a3b4c5d
```

- **Created by:** the `post-commit` hook (`tdd hooks install`), which also sets
  `push.followTags` so the tags go out with a normal `git push`. Run `tdd tag` to tag by hand:
  `--base REV` covers a range, `--all` the whole history, and `--dry-run` and `--push` do what
  they say.
- **Amends and rebases:** an amended or rebased commit moves the tag to the new commit.
- **Squash merges** create new commits on `main`, so tag `main` in CI with
  `tag-mitigations: "true"` (above). Branch tags then move to the squashed commit. With merge
  commits, the branch commit that did the work keeps its tag.
- **Regressions:** a mitigation that is resolved, regresses and is resolved again gets
  `tdd/billing/M-2-r2` on the later commit.
- **Configuration:** `"tags": {"prefix": "tm"}` in `.tdd/config.json` changes the namespace to
  `tm/billing/M-2`, and `"prefix": ""` drops it. `"mitigations": false` turns tagging off.
- **Name clashes:** two model files with the same name in different folders would share tag
  names. The first mitigation to claim a name keeps it, and the other is skipped with a warning.
  So is a name already used by a tag `tdd` didn't create. Give such model files distinct names.

## What the gate checks

1. **Delta or declaration.** If the change touches any path not in `ignore`, it must change the
   threat model semantically (threats, mitigations, assumptions or links; reformatting does not
   count) or include a valid declaration.
2. **Valid models.** Every `.tc.json` passes the official Threat Composer JSON Schema, the
   editor's own stricter rules, and the TDD rules (unique ids, links that resolve, one strategy
   tag on resolved threats, reasons where required). See `tdd lint`.
3. **Red policy** (`policy.red`), CI only:
   - `block-new` (default): threats added by the change must be green, and any failing linked check
     fails the build. Pre-existing unmitigated threats are reported, not blocking, so you can adopt
     this on a repo with a backlog.
   - `block`: any red threat fails. `warn`: never fails on red.

CI reads policy from the **base** branch, so a PR cannot loosen its own gate. Check definitions
come from the head so new checks can land with the code they test.

## Third-party dependencies

A clean code review is not a trust decision. Before a package is added, the plugin makes the
agent answer "who publishes this?" with registry facts, and it does so **in any directory**, not
only in TDD repos:

```console
$ tdd dep-check npm:<package>
npm:<package>@1.4.0
  publisher         <maintainer>
  maintainers       1
  first published   2026-05-02
  this version      2026-06-10
  weekly downloads  120
  licence           MIT
  RISK FLAGS (4):
    - first published 41 day(s) ago (2026-05-02); younger than 90 days
    - version 1.4.0 was published 2 day(s) ago; newer than 7 days
    - 1 maintainer(s) (<maintainer>); fewer than 2
    - about 120 downloads a week; fewer than 1000
```

- **The dependency hook** (PreToolUse) watches package-manager commands (`npm`/`pnpm`/`yarn`/`bun`
  add and install, `npx`, `pip`, `uv`, `uvx`, `poetry`, `pipx`, `go get`, `cargo add`,
  `brew install`) and edits to `package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod`
  and `Cargo.toml`.
  - A package nobody has checked is refused until `tdd dep-check` has run.
  - A checked package with risk flags prompts **you** for approval, showing the flags.
  - A clean or trusted package proceeds silently. Lockfile installs (`npm ci`,
    `pip install -r`) are untouched.
  - Sources with no registry facts (brew, direct URLs, custom indexes) always prompt you.
- **Flags:** first published under 90 days ago, a version under 7 days old, a single maintainer,
  under 1,000 weekly downloads, a change of publisher, install scripts, deprecated or yanked.
  Registries: npm, PyPI, crates.io and the Go proxy. PyPI and Go don't expose maintainer counts,
  so those show as unknown.
- **Policy** lives under `dependencies` in `.tdd/config.json`, and for work outside repos in
  `~/.config/tdd/dependencies.json`: `trusted` globs (e.g. `npm:@aws-sdk/*`, `npm:@azure/*`),
  `allow` (approved by name), and `thresholds`. `hooks.dependency` (or `"hook"` in the user file)
  is `block`, `warn` or `off`.
- **In a TDD repo,** `tdd init` seeds a supply-chain threat (CWE-1357, CWE-829, CWE-494) whose
  mitigation is checked by `tdd dep-audit`: it fails when a declared dependency isn't on
  `dependencies.allow`. Existing dependencies are grandfathered for review, and
  `tdd dep-allow npm:<package>` records the owner's approval. `tdd init --supply-chain` adds this to a
  repo that's already set up.
- **Models without TDD.** If a repo has `.tc.json` models but no `.tdd/config.json`, the session
  starts with a notice that the gates are off, and `tdd init` adopts the existing models.
- **Limits.** The hook reads commands and manifest edits it can see. A manifest written through
  shell redirection, or transitive dependencies in a lockfile, get past it. In a TDD repo
  `dep-audit` in CI catches the first; nothing here vets transitive dependencies.

## Weaknesses (CWE)

Threats are tagged with the weakness that makes them possible, from the MITRE CWE list bundled
with the plugin (version 5.0, trimmed to about 400 KB; see `threat_tdd/data/CWE-TERMS.md`):

```console
$ tdd cwe search idor
CWE-639   Authorization Bypass Through User-Controlled Key  [Base, Allowed]
$ tdd cwe add --threat T-4 639
T-4 in threats/billing.tc.json: CWE-639: Authorization Bypass Through User-Controlled Key
```

- **Validation.** CWE ids are checked against the dictionary, so an agent can't invent one. An
  unknown id is lint error TDD160.
- **MITRE's guidance on specificity.** Deprecated entries (TDD161) and broad entries that MITRE
  marks Discouraged or Prohibited for mapping (TDD162, e.g. CWE-20 or CWE-284) are flagged, with
  more specific children suggested. Search leaves them out unless you pass `--all`, and
  `tdd cwe add` refuses them without `--force`.
- **Mitigations inherit.** A mitigation carries the CWE tags of the threats it's linked to,
  derived like its priority tag (TDD151 if stale). Its git tag message lists them.
- **Advisory, not a gate.** A threat without a CWE is only a warning (TDD163). Process threats
  often have no honest CWE, and a vague one is worse than none.
- **Checklists, not full coverage.** tdd doesn't walk every CWE for a change. `tdd cwe checklist
  <dependency|input|auth|secrets|files|network|ci>` lists the usual weaknesses for that kind of
  change as a prompt.
- **Commands:** `tdd cwe search <words>`, `tdd cwe show <id>`,
  `tdd cwe add|remove --threat T-n <id>`, `tdd cwe info`, and `tdd add-threat --cwe <id>`.
- **Updating:** `scripts/build_cwe.py` rebuilds the data from MITRE's XML.

## Schema validation and lint

`tdd lint` checks every model against the official Threat Composer JSON Schema (vendored in
`threat_tdd/schemas/`, Apache-2.0) and the editor's stricter load rules, then lints it:

```console
$ tdd lint
threats/billing.tc.json: T-3 error TDD110: marked threatResolved without a risk strategy tag; ...
threats/billing.tc.json: M-5 warning TDD120: not linked to any threat
1 model(s): 1 error(s), 1 warning(s)
```

- `--schema-only` runs only the schema and editor-compatibility rules (`TC001` to `TC004`).
- `--strict` makes warnings fail.
- `--disable TDD130,TDD131` skips rules; `lint.disable` in the config does the same permanently.
- `--rules` lists every rule.
- `tdd validate` runs the error rules the gate, hooks and CI use.
- `tdd schema` prints the schema's path, and `--export PATH` copies it (e.g. for editor validation).

## Works with the Threat Composer editor

`tdd` writes `.tc.json` files in exactly the form the Threat Composer editor in the
[AWS Toolkit for VS Code](https://marketplace.visualstudio.com/items?itemName=AmazonWebServices.aws-toolkit-vscode)
saves them. Opening a model there to read it doesn't dirty the file. Without this, the editor
rewrites files on open: it reorders keys, re-sorts lists as you browse the Threats, Mitigations
and Assumptions views, strips `<tags>` and escapes `&`.

- `tdd fmt` rewrites models into that form, and `tdd fmt --check` only reports.
- CI fails on unformatted models (`policy.format`: `block`, `warn` or `off`).
- Angle-bracket tags the editor would delete are kept as curly braces: `<api key>` becomes
  `{api key}` and `<b>bold</b>` becomes `{b}bold{/b}`. `tdd fmt`, the CLI and the agent hook all
  do this, and the editor leaves braces alone.
- When the agent edits a model, the plugin reformats it right away. If the agent wrote text
  Threat Composer would escape (`&`, or a stray `<` or `>`), the plugin asks it to rephrase.
- The CLI refuses `&` and stray `<` or `>` in threat and mitigation text, and check names longer
  than 24 characters (tags are capped at 30).
- Canonical files have no trailing newline. If an editor or a pre-commit end-of-file fixer adds
  one, `tdd fmt --check` fails. Exclude `*.tc.json` from it (this repo's `.editorconfig` shows how).

## Configuration: `.tdd/config.json`

```json
{
  "base_branch": "main",
  "models": ["threats/**/*.tc.json"],
  "ignore": ["**/*.md", "docs/**", "LICENSE*", ".gitignore"],
  "declaration": { "min_length": 30 },
  "policy": { "red": "block-new", "config_from_base": true, "format": "block", "status_sync": "block" },
  "lint": { "disable": [] },
  "hooks": { "commit_msg": "warn", "pre_push": "block", "claude_stop": "block" },
  "checks": {
    "invoice-scope": { "run": "pytest -q tests/test_invoices.py::test_cross_tenant_denied", "timeout": 300 }
  }
}
```

Mitigations point at checks with a `check:<name>` tag, which you can also edit in the Threat
Composer UI. Mitigations never contain commands.

## CLI reference

```
tdd init [--hooks] [--shared-hooks]      set up config and a starter model
tdd status [--run-checks] [--json]       state per threat, strategy, mitigation progress
tdd sync [--dry-run] [--no-checks]       run checks; update statuses and mitigation priority tags
tdd lint [PATHS] [--schema-only] [--strict] [--disable CODES] [--rules]
tdd schema [--print | --export PATH]     the vendored official Threat Composer schema
tdd strategy --threat T-n <mitigate|accept|transfer|avoid> ["reason"]
tdd dismiss --threat T-n "reason"        not applicable (Not Useful)
tdd progress --mitigation M-n <identified|in-progress|resolved|will-not-action> ["reason"]
tdd gate [--staged | --head REF] [--base REF]
tdd delta                                semantic model diff vs the base branch
tdd check [NAMES] [--threat T-n] [--all] [--resolve]
tdd ci --base origin/main [--no-checks]  the full CI gate
tdd declare "<reason>"
tdd add-threat [--strategy S] | add-mitigation | link | waive | add-check
tdd validate [PATHS]
tdd fmt [PATHS] [--check]                write models exactly as the Threat Composer editor does
tdd tag [--base REV | --all] [--dry-run] [--push]   git-tag commits that resolved mitigations
tdd cwe search <words> | show <id> | add|remove --threat T-n <id> | checklist [type] | info
tdd dep-check <eco>:<name>[@ver] [--fail-on-flags]   registry facts and risk flags
tdd dep-allow <eco>:<name> | dep-audit [--baseline]  the repo's dependency allow-list
tdd init [--supply-chain | --no-supply-chain]
tdd hooks install|uninstall [--shared]
```

## This repo gates itself

`threats/tdd.tc.json` models threats to this tool (PR-body injection into CI, policy weakening,
boilerplate declarations, commands smuggled through model files, hooks executing repo code,
skipped local hooks, an agent gaming the Stop hook, the editor silently rewriting a model, a
mitigation status that misstates what is implemented, a threat resolved without a recorded risk
strategy, a model the editor refuses to open, injection or token leaks through mitigation tagging). Each mitigation links to a unit test, and
`.github/workflows/ci.yml` runs the action against this repository.

See [docs/design.md](docs/design.md) for the design decisions behind v0.
