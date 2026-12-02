"""The ``tdd`` command line. Shared by Claude Code hooks, git hooks and CI."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from threat_tdd import __version__
from threat_tdd import checks as checks_mod
from threat_tdd import ci as ci_mod
from threat_tdd import canonical, claude_hooks, declare, git_hooks, gitutil, status
from threat_tdd import config as config_mod
from threat_tdd import delta as delta_mod
from threat_tdd import gate as gate_mod
from threat_tdd.model import empty_model, load_all, load_file, mitigation_label, model_paths, validate, Model


def _root() -> str:
    root = gitutil.repo_root(os.getcwd())
    if not root:
        raise SystemExit("tdd: not inside a git repository")
    return root


def _cfg(root: str) -> config_mod.Config:
    cfg = config_mod.load(root)
    if cfg is None:
        raise SystemExit(f"tdd: {config_mod.CONFIG_PATH} not found. Run `tdd init` first.")
    return cfg


def _print_json(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _head(args) -> str:
    if getattr(args, "staged", False):
        return gitutil.INDEX
    if getattr(args, "head", None):
        return args.head
    return gitutil.WORKTREE


def _base(root: str, cfg: config_mod.Config, args) -> Optional[str]:
    head = _head(args)
    if args.base:
        if not gitutil.rev_exists(root, args.base):
            raise SystemExit(f"tdd: base '{args.base}' not found")
        if head in (gitutil.INDEX, gitutil.WORKTREE):
            return gitutil.merge_base(root, args.base, "HEAD") or args.base
        return args.base
    if head == gitutil.INDEX:
        return "HEAD" if gitutil.has_commits(root) else None
    return gate_mod.default_base(root, cfg)


def _pick_model(root: str, cfg: config_mod.Config, path: Optional[str]) -> Model:
    if path:
        return load_file(root, path)
    paths = model_paths(root, gitutil.WORKTREE, cfg.models)
    if len(paths) == 1:
        return load_file(root, paths[0])
    if not paths:
        raise SystemExit("tdd: no threat model found; run `tdd init` or pass --file")
    raise SystemExit("tdd: several threat models exist; pass --file:\n  " + "\n  ".join(paths))


# ---- commands ------------------------------------------------------------------


SUPPLY_CHAIN_CHECK = "dep-allowlist"
SUPPLY_CHAIN_CWES = [1357, 829, 494]


def _config_data(root: str) -> dict:
    with open(os.path.join(root, config_mod.CONFIG_PATH), encoding="utf-8") as fh:
        return json.load(fh)


def _baseline_deps(root: str) -> List[str]:
    from threat_tdd import deps
    manifests = deps.repo_manifest_deps(root, gitutil.list_files(root, gitutil.WORKTREE))
    return sorted({d.key for found in manifests.values() for d in found})


def seed_supply_chain(root: str) -> List[str]:
    """Add the supply-chain threat, its mitigation and the dep-audit check. Idempotent."""
    from threat_tdd import cwe
    from threat_tdd.model import check_names

    done = []
    data = _config_data(root)
    dep_cfg = data.setdefault("dependencies", {})
    for key, default in config_mod.DEFAULTS["dependencies"].items():
        dep_cfg.setdefault(key, json.loads(json.dumps(default)))
    if SUPPLY_CHAIN_CHECK not in data.setdefault("checks", {}):
        data["checks"][SUPPLY_CHAIN_CHECK] = {
            "run": 'python3 "$TDD_BIN" dep-audit',
            "description": "every declared third-party dependency is on dependencies.allow",
        }
        baseline = [k for k in _baseline_deps(root) if k not in dep_cfg["allow"]]
        dep_cfg["allow"] += baseline
        done.append(f"check '{SUPPLY_CHAIN_CHECK}' (tdd dep-audit)"
                    + (f"; {len(baseline)} existing dependencies grandfathered into dependencies.allow: "
                       "review them" if baseline else ""))
    config_mod.write(root, data)

    cfg = _cfg(root)
    models = load_all(root, gitutil.WORKTREE, cfg.models).models
    if not models or any(SUPPLY_CHAIN_CHECK in check_names(m) for model in models for m in model.mitigations):
        return done
    model = models[0]
    threat = model.add_threat(
        "package publisher, or an attacker who compromises one",
        "whose package, action, image or other build input this project depends on",
        "ship malicious or vulnerable code into the project's build or runtime",
        "arbitrary code execution in development, CI or production",
        ["integrity", "confidentiality"], ["build pipeline", "deployed artifacts"],
        stride=["T", "E"], priority="High",
    )
    threat["tags"] += [cwe.tag(i) for i in SUPPLY_CHAIN_CWES]
    model.set_strategy(threat, "mitigate")
    mitigation = model.add_mitigation(
        "Third-party dependencies are approved by name by the owner (dependencies.allow), come from "
        "established publishers (tdd dep-check before adding), are pinned exactly with lockfile or hash "
        "integrity checks, and are never loaded from a CDN at runtime.",
        checks=[SUPPLY_CHAIN_CHECK],
    )
    model.link(mitigation["id"], threat["id"])
    model.save(root)
    done.append(f"supply-chain threat T-{threat['numericId']} and mitigation M-{mitigation['numericId']} in {model.path}")
    return done


def cmd_init(args) -> int:
    root = _root()
    created = []
    fresh = not config_mod.is_initialized(root)
    if fresh:
        data = json.loads(json.dumps(config_mod.DEFAULTS))
        data["base_branch"] = args.base_branch or data["base_branch"]
        data["checks"] = {}
        # Keep threat models the repo already has, wherever they live.
        existing = [p for p in gitutil.list_files(root, gitutil.WORKTREE)
                    if p.endswith(".tc.json") and "node_modules/" not in p]
        if existing:
            data["models"] = sorted({(os.path.dirname(p) + "/**/*.tc.json") if os.path.dirname(p) else "*.tc.json"
                                     for p in existing})
        config_mod.write(root, data)
        created.append(config_mod.CONFIG_PATH)
    gi = os.path.join(root, ".tdd", ".gitignore")
    if not os.path.exists(gi):
        with open(gi, "w", encoding="utf-8") as fh:
            fh.write("state/\n")
        created.append(".tdd/.gitignore")
    decl_keep = os.path.join(root, config_mod.DECLARATIONS_DIR, ".gitkeep")
    if not os.path.exists(decl_keep):
        os.makedirs(os.path.dirname(decl_keep), exist_ok=True)
        open(decl_keep, "w").close()
        created.append(os.path.relpath(decl_keep, root))
    cfg = _cfg(root)
    found = model_paths(root, gitutil.WORKTREE, cfg.models)
    if not found:
        name = args.name or os.path.basename(root)
        rel = f"threats/{declare.slugify(name)}.tc.json"
        m = Model(rel, empty_model(name, args.description or ""))
        m.save(root)
        created.append(rel)
    elif fresh:
        print(f"using existing threat model(s): {', '.join(found)}")
    if (fresh and not args.no_supply_chain) or args.supply_chain:
        created += seed_supply_chain(root)
    if args.hooks:
        created += git_hooks.install(root, shared=args.shared_hooks)
    for c in created:
        print(f"created {c}")
    if not created:
        print("already initialized")
    print("\nNext: open the .tc.json in Threat Composer (https://awslabs.github.io/threat-composer) or use"
          " `tdd add-threat`, and define checks in .tdd/config.json.")
    return 0


def _parse_dep_args(args_list: List[str]):
    """`npm:left-pad@1.3.0`, or an ecosystem word followed by specs: `npm left-pad@1.3.0 express`."""
    from threat_tdd import deps

    out, eco = [], None
    for tok in args_list:
        if tok in deps.ECOSYSTEMS or tok in ("brew", "url"):
            eco = tok
            continue
        if ":" in tok and tok.split(":", 1)[0] in deps.ECOSYSTEMS + ("brew", "url"):
            e, spec = tok.split(":", 1)
        elif eco:
            e, spec = eco, tok
        else:
            raise ValueError(f"'{tok}': say which ecosystem, e.g. npm:{tok} (one of {', '.join(deps.ECOSYSTEMS)})")
        dep = deps.parse_spec(e, spec) if e != "url" else deps.Dep("url", spec)
        if dep is None:
            raise ValueError(f"'{tok}' is not a package name")
        out.append(dep)
    if not out:
        raise ValueError("name at least one package, e.g. `tdd dep-check npm:left-pad@1.3.0`")
    return out


def cmd_dep_check(args) -> int:
    from threat_tdd import cwe, deps

    root = gitutil.repo_root(os.getcwd())
    cfg = config_mod.load(root) if root and config_mod.is_initialized(root) else None
    policy = deps.load_policy(cfg)
    results, failed = [], False
    for dep in _parse_dep_args(args.packages):
        if deps.is_allowed(dep, policy) and not args.json:
            print(f"{dep}: on this {'repo' if cfg else 'user'}'s trusted or allow list")
        try:
            a = deps.check(dep.ecosystem, dep.name, dep.version, policy["thresholds"])
        except deps.RegistryError as exc:
            failed = True
            results.append({"dep": dep.key, "error": str(exc)})
            if not args.json:
                print(f"{dep}: not checked: {exc}")
                print("  Don't add it on this basis. A name the public registry doesn't have may be private, "
                      "misspelt, or free for anyone to register. Tell the user; if it is theirs or they trust "
                      "it, they can list it under dependencies.trusted (.tdd/config.json, or "
                      "~/.config/tdd/dependencies.json outside a repo).")
            continue
        deps.save_assessment(a)
        results.append(a.as_dict())
        if not args.json:
            print(deps.render(a))
    if args.json:
        _print_json(results)
    else:
        flagged = [r for r in results if r.get("flags")]
        print()
        if flagged:
            print(f"{len(flagged)} package(s) have risk flags. Show the user these facts, leading with publisher, "
                  "age and maintainer count, before adding anything. The user decides.")
        print("Registry facts answer \"who publishes this?\", not \"is the code safe?\". Both need an answer. "
              "Weaknesses to consider: " + ", ".join(cwe.tag(i) for i in cwe.checklist("dependency")) + ".")
    if failed:
        return 2
    return 1 if args.fail_on_flags and any(r.get("flags") for r in results) else 0


def cmd_dep_audit(args) -> int:
    from threat_tdd import deps

    root = _root()
    cfg = _cfg(root)
    manifests = deps.repo_manifest_deps(root, gitutil.list_files(root, gitutil.WORKTREE))
    if args.baseline:
        data = _config_data(root)
        allow = data.setdefault("dependencies", {}).setdefault("allow", [])
        new = sorted({d.key for found in manifests.values() for d in found} - set(allow))
        allow += new
        config_mod.write(root, data)
        print(f"added {len(new)} declared dependencies to dependencies.allow; review them")
        return 0
    missing = deps.audit(manifests, deps.load_policy(cfg))
    total = sum(len(v) for v in manifests.values())
    if args.json:
        _print_json({"manifests": {k: [str(d) for d in v] for k, v in manifests.items()},
                     "unapproved": [{"manifest": p, "dep": d.key} for p, d in missing]})
    else:
        for path, dep in missing:
            print(f"{path}: {dep.key} is not on dependencies.allow")
        print(f"{total} declared dependencies in {len(manifests)} manifest(s): "
              + (f"{len(missing)} not approved. Check each with `tdd dep-check`, get the owner's approval by "
                 "name, then `tdd dep-allow <ecosystem:name>`." if missing else "all approved"))
    return 1 if missing else 0


def cmd_dep_allow(args) -> int:
    root = _root()
    _cfg(root)
    deps_ = _parse_dep_args(args.packages)
    data = _config_data(root)
    allow = data.setdefault("dependencies", {}).setdefault("allow", [])
    added = [d.key for d in deps_ if d.key not in allow]
    allow += added
    config_mod.write(root, data)
    print(("added to dependencies.allow: " + ", ".join(added)) if added else "already allowed")
    print("This is the owner's approval by name: only record packages the user has approved.")
    return 0


def _progress_table(models) -> List[str]:
    """Mitigation progress, by Threat Composer status."""
    order = ["mitigationIdentified", "mitigationInProgress", "mitigationResolved", "mitigationResolvedWillNotAction"]
    names = {"mitigationIdentified": "identified", "mitigationInProgress": "in progress",
             "mitigationResolved": "resolved", "mitigationResolvedWillNotAction": "will not action"}
    tally = {k: 0 for k in order}
    for m in models:
        for mit in m.mitigations:
            tally[str(mit.get("status") or "mitigationIdentified")] = tally.get(str(mit.get("status")), 0) + 1
    total = sum(tally.values())
    return [f"{total} mitigations: " + ", ".join(f"{tally[k]} {names[k]}" for k in order)] if total else []


def cmd_status(args) -> int:
    root = _root()
    cfg = _cfg(root)
    loaded = load_all(root, gitutil.WORKTREE, cfg.models)
    if args.run_checks:
        res = checks_mod.run_many(cfg, status.linked_checks(loaded.models), echo=None if args.json else print)
        results = {k: v.outcome for k, v in res.items()}
    else:
        results = checks_mod.load_cache(root)
    states = status.evaluate(loaded.models, results, cfg.checks.keys())
    issues = status.status_issues(loaded.models, results, cfg.checks.keys())
    if args.json:
        _print_json({"counts": status.counts(states), "threats": [s.as_dict() for s in states],
                     "status_issues": [i.message for i in issues], "parse_errors": loaded.errors})
        return 0
    for path, msg in loaded.errors:
        print(f"{path}: {msg}")
    sym = {"green": "GREEN ", "unverified": "UNVER ", "red": "RED   ", "handled": "HANDLD", "dismissed": "DISMSD"}
    current = None
    for s in states:
        if s.path != current:
            current = s.path
            print(f"\n{s.path}")
        strategy = (f" [risk:{s.strategy}]" if s.strategy else "") + (f" [{', '.join(s.cwes)}]" if s.cwes else "")
        print(f"  {sym[s.state]} {s.label:6} {s.statement[:100]}")
        print(f"         {s.reason}{strategy}" + (f"  [mitigations: {', '.join(s.mitigations)}]" if s.mitigations else ""))
    print("\n" + status.summary(states))
    for line in _progress_table(loaded.models):
        print(line)
    for i in issues:
        print(f"status: {i.path}: {i.message}")
    if not args.run_checks and status.counts(states)[status.UNVERIFIED]:
        print("run `tdd status --run-checks` to verify linked checks")
    return 0


def cmd_validate(args) -> int:
    from threat_tdd.model import Issue
    root = _root()
    cfg = config_mod.load(root)
    patterns = cfg.models if cfg else ["**/*.tc.json"]
    known = cfg.checks.keys() if cfg else None
    issues: List[Issue] = []
    if args.paths:
        for p in args.paths:
            rel = os.path.relpath(os.path.abspath(p), root).replace(os.sep, "/")
            try:
                issues += validate(load_file(root, rel), known)
            except (ValueError, OSError) as exc:
                issues.append(Issue(rel, "error", str(exc)))
    else:
        loaded = load_all(root, gitutil.WORKTREE, patterns)
        issues += [Issue(p, "error", m) for p, m in loaded.errors]
        for m in loaded.models:
            issues += validate(m, known)
    errors = [i for i in issues if i.level == "error"]
    if args.json:
        _print_json([i.__dict__ for i in issues])
    else:
        for i in issues:
            print(i)
        print("valid" if not errors else f"{len(errors)} error(s)")
    return 1 if errors else 0


def format_file(root: str, rel: str, check_only: bool) -> dict:
    """Rewrite one model in Threat Composer's canonical form. Returns a summary dict."""
    full = os.path.join(root, rel)
    with open(full, encoding="utf-8", newline="") as fh:
        text = fh.read()
    res = canonical.format_text(text)
    summary = {
        "path": rel,
        "changed": res.changed,
        "written": False,
        "errors": res.report.errors,
        "uncertain": res.report.uncertain,
        "text_rewrites": res.report.changes,
        "braced": res.report.braced,
    }
    if res.text is not None and res.changed and not check_only:
        with open(full, "w", encoding="utf-8", newline="") as fh:
            fh.write(res.text)
        summary["written"] = True
    return summary


def cmd_fmt(args) -> int:
    root = _root()
    cfg = config_mod.load(root)
    if args.paths:
        paths = [os.path.relpath(os.path.abspath(p), root).replace(os.sep, "/") for p in args.paths]
    else:
        paths = model_paths(root, gitutil.WORKTREE, cfg.models if cfg else ["**/*.tc.json"])
    results = [format_file(root, p, args.check) for p in paths]
    if args.json:
        _print_json(results)
    else:
        for r in results:
            if r["errors"]:
                print(f"{r['path']}: Threat Composer would refuse this file; not formatted:")
                print("".join(f"  {e}\n" for e in r["errors"]), end="")
                continue
            state = "formatted" if r["written"] else ("needs formatting" if r["changed"] else "ok")
            print(f"{r['path']}: {state}")
            for b in r["braced"]:
                print(f"  tag kept as curly braces (the editor would delete it): {b}")
            for c in r["text_rewrites"]:
                print(f"  text rewritten the way Threat Composer would: {c}")
            for u in r["uncertain"]:
                print(f"  left as is, rephrase (Threat Composer's rewrite is not reproduced): {u}")
    bad = any(r["errors"] or r["uncertain"] for r in results)
    unformatted = args.check and any(r["changed"] for r in results)
    return 1 if bad or unformatted else 0


def cmd_delta(args) -> int:
    root = _root()
    cfg = _cfg(root)
    base = _base(root, cfg, args)
    head = _head(args)
    d = delta_mod.compute(root, base, head, cfg.models) if base else delta_mod.empty_source_delta(root, head, cfg.models)
    if args.json:
        _print_json({"base": base, "changes": [c.as_dict() for c in d.changes], "errors": d.errors})
        return 0
    if d.empty:
        print("no threat model delta")
    for c in d.changes:
        print(f"{c.path}: {c}")
    for p, m in d.errors:
        print(f"{p}: {m}")
    return 0


def cmd_gate(args) -> int:
    root = _root()
    cfg = _cfg(root)
    pr_body = os.environ.get(args.pr_body_env) if args.pr_body_env else None
    result = gate_mod.run(root, cfg, _base(root, cfg, args), _head(args), pr_body=pr_body)
    if args.json:
        _print_json(result.as_dict())
    else:
        print(gate_mod.render(result, verbose=args.verbose))
    return 0 if result.passed else 1


def cmd_check(args) -> int:
    root = _root()
    cfg = _cfg(root)
    loaded = load_all(root, gitutil.WORKTREE, cfg.models)
    names = list(args.names)
    if args.threat:
        for m in loaded.models:
            try:
                t = m.find_threat(args.threat)
            except KeyError:
                continue
            from threat_tdd.model import check_names
            for mit in m.mitigations_for(t["id"]):
                names += check_names(mit)
    if not names and not args.threat:
        names = status.linked_checks(loaded.models) if not args.all else list(cfg.checks)
    if not names:
        print("no checks to run")
        return 0
    res = checks_mod.run_many(cfg, names, echo=None if args.json else print)
    outcomes = {k: v.outcome for k, v in res.items()}
    applied, remaining, _ = _sync(root, cfg, loaded.models, outcomes, write=args.resolve)
    if args.json:
        _print_json({"checks": [r.as_dict() for r in res.values()],
                     "status_changes": [f"{i.label}: {i.current} -> {i.expected}" for i in applied],
                     "status_issues": [i.message for i in remaining]})
    else:
        for r in res.values():
            if r.outcome != "pass":
                print(f"\n--- {r.name} ({r.outcome}) ---\n{r.output[-3000:]}")
        _print_sync(applied, remaining)
    return 0 if all(r.outcome == "pass" for r in res.values()) else 1


def _sync(root, cfg, models, outcomes, write: bool):
    """Compute status issues; when ``write``, apply lagging/progress fixes and derived
    priority tags, and save."""
    issues = status.status_issues(models, outcomes, cfg.checks.keys())
    tag_changes = 0
    if not write:
        for m in models:
            for mit, current, expected in m.cwe_tag_drift():
                tag_changes += 1
                print(f"{m.path}: {mitigation_label(mit)} CWE tags {', '.join(current) or '(none)'} "
                      f"-> {', '.join(expected) or '(none)'}")
            for mit, current, expected in m.priority_tag_drift():
                tag_changes += 1
                print(f"{m.path}: {mitigation_label(mit)} priority tag {', '.join(current) or '(none)'} "
                      f"-> {expected or '(none)'}")
        return [], issues, tag_changes
    applied = status.apply_status_fixes(models, issues)
    touched = {i.path for i in applied}
    for m in models:
        for line in m.sync_derived_tags():
            print(f"{m.path}: {line}")
            touched.add(m.path)
            tag_changes += 1
    for path in sorted(touched):
        next(m for m in models if m.path == path).save(root)
    return applied, [i for i in issues if i not in applied], tag_changes


def _print_sync(applied, remaining) -> None:
    for i in applied:
        print(f"{i.path}: {i.label} {i.current} -> {i.expected} ({i.detail})")
    if applied:
        print("commit the model change together with the work it records")
    for i in remaining:
        print(f"{i.path}: {i.message}")


def cmd_sync(args) -> int:
    root = _root()
    cfg = _cfg(root)
    loaded = load_all(root, gitutil.WORKTREE, cfg.models)
    outcomes = {}
    if not args.no_checks:
        res = checks_mod.run_many(cfg, status.linked_checks(loaded.models), echo=None if args.json else print)
        outcomes = {k: v.outcome for k, v in res.items()}
    applied, remaining, tag_changes = _sync(root, cfg, loaded.models, outcomes, write=not args.dry_run)
    if args.json:
        _print_json({"status_changes": [f"{i.label}: {i.current} -> {i.expected}" for i in applied],
                     "status_issues": [i.message for i in remaining]})
    else:
        if args.dry_run:
            for i in remaining:
                print(f"{i.path}: {i.message}")
            if not remaining and not tag_changes:
                print("statuses and derived tags are in sync")
        else:
            _print_sync(applied, remaining)
            if not applied and not remaining and not tag_changes:
                print("statuses and derived tags are in sync")
            elif tag_changes and not applied:
                print("commit the model change together with the work it records")
    return 1 if any(i.kind == "overclaim" for i in remaining) else 0


def cmd_strategy(args) -> int:
    root = _root()
    cfg = _cfg(root)
    m = _pick_model(root, cfg, args.file)
    t = m.find_threat(args.threat)
    m.set_strategy(t, args.strategy, " ".join(args.reason) if args.reason else None)
    m.save(root)
    label = f"T-{t.get('numericId')}"
    if args.strategy == "mitigate":
        print(f"{label} tagged risk:mitigate in {m.path}. It resolves once a linked mitigation's checks pass "
              "(`tdd sync` sets threatResolved).")
    else:
        print(f"{label} tagged risk:{args.strategy} and resolved in {m.path}; the reason is in its Comments")
    return 0


def cmd_dismiss(args) -> int:
    root = _root()
    cfg = _cfg(root)
    reason = " ".join(args.reason)
    problem = declare.judge(reason, cfg.min_declaration_length)
    if problem:
        raise ValueError(problem)
    m = _pick_model(root, cfg, args.file)
    t = m.find_threat(args.threat)
    m.dismiss(t, reason)
    m.save(root)
    print(f"T-{t.get('numericId')} marked not applicable (threatResolvedNotUseful) in {m.path}")
    return 0


def cmd_progress(args) -> int:
    root = _root()
    cfg = _cfg(root)
    m = _pick_model(root, cfg, args.file)
    mit = m.find_mitigation(args.mitigation)
    reason = " ".join(args.reason) if args.reason else None
    if args.state == "resolved":
        from threat_tdd.model import check_names
        names = check_names(mit)
        if not names:
            raise ValueError("a mitigation is resolved when its checks pass; add a check first "
                             "(tdd link --mitigation ... --check <name>)")
        res = checks_mod.run_many(cfg, names, echo=print)
        failing = [n for n, r in res.items() if r.outcome != "pass"]
        if failing:
            raise ValueError(f"not resolved: check(s) failing: {', '.join(failing)}")
    if args.state == "will-not-action" and reason:
        problem = declare.judge(reason, cfg.min_declaration_length)
        if problem:
            raise ValueError(problem)
    m.set_progress(mit, args.state, reason)
    m.save(root)
    print(f"M-{mit.get('numericId')} -> {mit['status']} in {m.path}")
    return 0


def cmd_lint(args) -> int:
    from threat_tdd import lint as lint_mod

    if args.rules:
        for code, (level, title) in lint_mod.RULES.items():
            print(f"{code:7} {level:8} {title}")
        return 0
    root = _root()
    cfg = config_mod.load(root)
    patterns = cfg.models if cfg else ["**/*.tc.json"]
    known = cfg.checks.keys() if cfg else None
    disable = list((cfg.data.get("lint") or {}).get("disable", []) if cfg else []) + _split(args.disable)
    rules = lint_mod.SCHEMA_ONLY if args.schema_only else None
    models, errors = [], []
    if args.paths:
        for p in args.paths:
            rel = os.path.relpath(os.path.abspath(p), root).replace(os.sep, "/")
            try:
                models.append(load_file(root, rel))
            except (ValueError, OSError) as exc:
                errors.append(lint_mod.LintIssue("TC002", "error", rel, "", f"cannot parse: {exc}"))
    else:
        loaded = load_all(root, gitutil.WORKTREE, patterns)
        models = loaded.models
        errors = [lint_mod.LintIssue("TC002", "error", p, "", m) for p, m in loaded.errors]
    issues = errors + lint_mod.lint(models, known, rules, disable)
    n_err = sum(i.level == "error" for i in issues)
    n_warn = len(issues) - n_err
    if args.json:
        _print_json([i.as_dict() for i in issues])
    else:
        for i in issues:
            print(i)
        print(f"{len(models)} model(s): {n_err} error(s), {n_warn} warning(s)")
    return 1 if n_err or (args.strict and n_warn) else 0


def cmd_schema(args) -> int:
    from threat_tdd import jsonschema_lite

    path = jsonschema_lite.THREAT_COMPOSER_SCHEMA
    if args.print:
        with open(path, encoding="utf-8") as fh:
            sys.stdout.write(fh.read())
        return 0
    if args.export:
        import shutil
        shutil.copyfile(path, args.export)
        print(f"wrote {args.export}")
        return 0
    print(path)
    print("Official Threat Composer JSON Schema (vendored; see threat_tdd/schemas/README.md).")
    print("Validate models against it with `tdd lint --schema-only` or `tdd validate`.")
    return 0


def _cwe_ids(refs: List[str], force: bool) -> List[int]:
    """Validate CWE references for tagging; unknown always fails, unsuitable unless forced."""
    from threat_tdd import cwe

    ids = []
    for ref in _split(refs):
        cid = cwe.parse_ref(ref)
        found = cwe.problem(cid)
        if found and (found[0] == "unknown" or not force):
            hint = "" if found[0] == "unknown" else " (use --force to tag it anyway)"
            raise ValueError(found[1] + hint)
        ids.append(cid)
    return ids


def _apply_cwe(threat, add_ids=(), remove_ids=()):
    from threat_tdd import cwe

    keep = [t for t in threat.get("tags") or [] if not (cwe.is_cwe_tag(t) and cwe.parse_ref(t) in set(remove_ids))]
    present = set(cwe.tag_ids({"tags": keep}))
    threat["tags"] = keep + [cwe.tag(i) for i in add_ids if i not in present]
    return threat


def cmd_cwe(args) -> int:
    from threat_tdd import cwe

    if args.cwe_command == "checklist":
        if not args.change_type:
            for name, (what, ids) in cwe.CHECKLISTS.items():
                print(f"{name:<11} {what} ({len(ids)} weaknesses)")
            return 0
        ids = cwe.checklist(args.change_type)
        print(f"Weaknesses to consider when the change involves {cwe.CHECKLISTS[args.change_type][0]}:")
        for i in ids:
            print(f"  CWE-{i:<5} {cwe.get(i)['name']}")
        print("A prompt list, not a complete review: tdd does not consider every CWE for you. "
              "Model the ones that apply as threats (`tdd add-threat --cwe <id>`).")
        return 0
    if args.cwe_command == "info":
        print(f"{cwe.version()}, {len(cwe.entries())} entries")
        print(cwe._data()["notice"])
        return 0
    if args.cwe_command == "search":
        hits = cwe.search(" ".join(args.query), args.limit, args.all)
        if args.json:
            _print_json([{**cwe.describe(i), "score": s} for i, s in hits])
            return 0
        if not hits:
            print("no matching CWE entries; try other words, or --all to include broad and deprecated entries")
            return 1
        for i, _ in hits:
            e = cwe.get(i)
            extra = f"  [{e.get('abstraction') or e['kind']}, {e.get('usage')}]"
            print(f"CWE-{i:<5} {e['name']}{extra}")
        if not args.all:
            # Say when a broad or deprecated entry matched better than what's shown.
            floor = min(s for _, s in hits)
            hidden = [(i, s) for i, s in cwe.search(" ".join(args.query), 5, include_all=True)
                      if s > floor and i not in dict(hits) and cwe.get(i)["kind"] == "weakness"]
            for i, _ in hidden[:2]:
                print(f"(left out: {cwe.label(i)}, marked {cwe.get(i).get('usage')}; "
                      f"`tdd cwe show {i}` lists more specific entries)")
        return 0
    if args.cwe_command == "show":
        cid = cwe.parse_ref(args.id)
        e = cwe.get(cid)
        if e is None:
            raise ValueError(f"CWE-{cid} is not in {cwe.version()}")
        d = cwe.describe(cid)
        if args.json:
            _print_json(d)
            return 0
        print(f"CWE-{cid}: {e['name']}")
        print(f"  {e.get('abstraction') or e['kind']}, status {e.get('status')}, mapping usage {e.get('usage')}")
        if e.get("description"):
            print(f"  {e['description']}")
        if e.get("alternate_terms"):
            print(f"  also known as: {'; '.join(e['alternate_terms'])}")
        for p in e.get("parents", []):
            print(f"  parent: {cwe.label(p)}")
        kids = cwe.children(cid)
        for k in kids[:15]:
            print(f"  child:  {cwe.label(k)}")
        if len(kids) > 15:
            print(f"  ... {len(kids) - 15} more children")
        found = cwe.problem(cid)
        if found:
            print(f"  note: {found[1]}")
        print(f"  {cwe.url(cid)}")
        return 0

    root = _root()
    cfg = _cfg(root)
    m = _pick_model(root, cfg, args.file)
    t = m.find_threat(args.threat)
    if args.cwe_command == "add":
        ids = _cwe_ids(args.ids, args.force)
        _apply_cwe(t, add_ids=ids)
    else:
        ids = [cwe.parse_ref(r) for r in _split(args.ids)]
        _apply_cwe(t, remove_ids=ids)
    m.save(root)  # also refreshes the linked mitigations' derived CWE tags
    now = [cwe.label(i) for i in cwe.tag_ids(t)]
    print(f"T-{t.get('numericId')} in {m.path}: " + ("; ".join(now) if now else "no CWE tags"))
    return 0


def cmd_tag(args) -> int:
    from threat_tdd import tagging

    root = _root()
    cfg = _cfg(root)
    head = args.head
    if args.base or args.all:
        done = tagging.tag_range(root, cfg, None if args.all else args.base, head, args.dry_run)
    else:  # just this commit
        commit = gitutil.rev_parse(root, head)
        done = [tagging.apply(root, cfg, tagging.plan(root, cfg, r), args.dry_run)
                for r in tagging.resolved_in(root, cfg, commit)]
    if args.push and not args.dry_run:
        tagging.push(root, done, args.remote)
    if args.json:
        _print_json([r.as_dict() for r in done])
    else:
        for r in done:
            if r.action == "skipped":
                print(f"{'skipped':12} {r.label} in {r.model_path}: {r.reason}")
            else:
                print(f"{r.action:12} {r.tag}  ({r.label} resolved in {r.commit[:10]})")
        if not done:
            print("no mitigations resolved in that range")
    return 0


def cmd_ci(args) -> int:
    root = _root()
    base = args.base
    if not base:
        cfg = _cfg(root)
        base = gitutil.resolve_base(root, cfg["base_branch"])
        if not base:
            raise SystemExit("tdd ci: cannot find the base branch; pass --base")
    pr_body = os.environ.get(args.pr_body_env) if args.pr_body_env else None
    try:
        res = ci_mod.run(root, base, args.head, run_checks=not args.no_checks, pr_body=pr_body,
                         trust_head_config=args.trust_head_config, echo=print if not args.json else None)
    except ValueError as exc:
        print(f"tdd ci: {exc}", file=sys.stderr)
        return 2
    ci_mod.write_summary(res, args.summary)
    if args.json:
        _print_json({"passed": res.passed, "gate": res.gate.as_dict(),
                     "blocking": [s.as_dict() for s in res.blocking],
                     "threats": [s.as_dict() for s in res.states],
                     "issues": [str(i) for i in res.issues]})
    else:
        print(ci_mod.markdown(res))
    return 0 if res.passed else 1


def cmd_declare(args) -> int:
    root = _root()
    cfg = _cfg(root)
    text = " ".join(args.justification)
    try:
        path = declare.write(root, text, gitutil.current_branch(root), cfg.min_declaration_length)
    except ValueError as exc:
        print(f"tdd declare: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {path} (commit it with your change)")
    return 0


def _split(values: Optional[List[str]]) -> List[str]:
    out = []
    for v in values or []:
        out += [x.strip() for x in v.split(",") if x.strip()]
    return out


def cmd_add_threat(args) -> int:
    root = _root()
    cfg = _cfg(root)
    m = _pick_model(root, cfg, args.file)
    t = m.add_threat(
        args.source, args.prerequisites or "", args.action, args.impact or "",
        _split(args.goal), _split(args.asset), stride=_split(args.stride) or None,
        priority=args.priority, comments=args.comments, tags=_split(args.tag),
    )
    if args.strategy:
        m.set_strategy(t, args.strategy, args.strategy_reason)
    if args.cwe:
        _apply_cwe(t, add_ids=_cwe_ids(args.cwe, force=False))
    m.save(root)
    print(f"added T-{t['numericId']} to {m.path}: {t['statement']}")
    print("state: red (no mitigation yet). Next: tdd add-mitigation --threat "
          f"T-{t['numericId']} --content \"...\" --check <name>")
    return 0


def cmd_add_mitigation(args) -> int:
    root = _root()
    cfg = _cfg(root)
    m = _pick_model(root, cfg, args.file)
    threats = []
    for ref in args.threat or []:
        try:
            threats.append(m.find_threat(ref))
        except KeyError as exc:
            raise SystemExit(f"tdd: {exc.args[0]}")
    mit = m.add_mitigation(args.content, checks=_split(args.check), comments=args.comments)
    for t in threats:
        m.link(mit["id"], t["id"])
    m.save(root)
    linked = ", ".join(f"T-{t.get('numericId')}" for t in threats) or "nothing"
    print(f"added M-{mit['numericId']} to {m.path}, linked to {linked}")
    for c in _split(args.check):
        if c not in cfg.checks:
            print(f"note: check '{c}' is not defined yet; add it under \"checks\" in {config_mod.CONFIG_PATH}")
    return 0


def cmd_link(args) -> int:
    root = _root()
    cfg = _cfg(root)
    m = _pick_model(root, cfg, args.file)
    try:
        mit = m.find_mitigation(args.mitigation)
        t = m.find_threat(args.threat) if args.threat else None
    except KeyError as exc:
        raise SystemExit(f"tdd: {exc.args[0]}")
    if t is not None:
        m.link(mit["id"], t["id"])
    for c in _split(args.check):
        m.add_check_tag(mit, c)
    m.save(root)
    print(f"updated {m.path}")
    return 0


def cmd_waive(args) -> int:
    """Accept the risk: risk:accept tag, Comments reason, threatResolved."""
    root = _root()
    cfg = _cfg(root)
    reason = " ".join(args.reason)
    problem = declare.judge(reason, cfg.min_declaration_length)
    if problem:
        print(f"tdd waive: {problem}", file=sys.stderr)
        return 1
    m = _pick_model(root, cfg, args.file)
    t = m.find_threat(args.threat)
    m.set_strategy(t, "accept", reason)
    m.save(root)
    print(f"T-{t.get('numericId')} tagged risk:accept and resolved in {m.path}")
    return 0


def cmd_add_check(args) -> int:
    root = _root()
    _cfg(root)
    path = os.path.join(root, config_mod.CONFIG_PATH)
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    spec = {"run": args.run}
    if args.timeout:
        spec["timeout"] = args.timeout
    if args.description:
        spec["description"] = args.description
    data.setdefault("checks", {})[args.name] = spec
    config_mod.write(root, data)
    print(f"defined check '{args.name}' in {config_mod.CONFIG_PATH}")
    return 0


def cmd_hooks(args) -> int:
    root = _root()
    if args.action == "install":
        for p in git_hooks.install(root, shared=args.shared, force=args.force):
            print(f"installed {p}")
        if args.shared:
            print("set core.hooksPath=.githooks; commit .githooks/ and ask teammates to run "
                  "`git config core.hooksPath .githooks`")
    else:
        removed = git_hooks.uninstall(root)
        print("\n".join(f"removed {p}" for p in removed) or "no tdd hooks installed")
    return 0


# ---- parser --------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="tdd", description="Threat Driven Development")
    p.add_argument("--version", action="version", version=f"tdd {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="<command>")

    s = sub.add_parser("init", help="set up .tdd/config.json and a starter threat model")
    s.add_argument("--name")
    s.add_argument("--description")
    s.add_argument("--base-branch")
    s.add_argument("--supply-chain", action="store_true",
                   help="add the supply-chain threat and dep-audit check to an already-initialized repo")
    s.add_argument("--no-supply-chain", action="store_true", help="don't seed the supply-chain threat")
    s.add_argument("--hooks", action="store_true", help="also install git hooks")
    s.add_argument("--shared-hooks", action="store_true", help="with --hooks: write to .githooks/")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("status", help="red/green state of every threat")
    s.add_argument("--run-checks", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("validate", help="schema, editor-compatibility and reference errors (`tdd lint` for all rules)")
    s.add_argument("paths", nargs="*")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_validate)

    def range_args(sp):
        sp.add_argument("--base", help="base ref (default: merge base with the configured base branch)")
        g = sp.add_mutually_exclusive_group()
        g.add_argument("--head", help="head commit (default: the working tree)")
        g.add_argument("--staged", action="store_true", help="compare the index instead of the working tree")
        sp.add_argument("--json", action="store_true")

    s = sub.add_parser("fmt", help="rewrite models exactly as the Threat Composer editor would save them")
    s.add_argument("paths", nargs="*")
    s.add_argument("--check", action="store_true", help="report, don't write; exit 1 if anything would change")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_fmt)

    s = sub.add_parser("delta", help="semantic threat model diff")
    range_args(s)
    s.set_defaults(func=cmd_delta)

    s = sub.add_parser("gate", help="does this change carry a threat delta or a declaration?")
    range_args(s)
    s.add_argument("--pr-body-env", metavar="VAR", help="read a PR body from this environment variable")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_gate)

    s = sub.add_parser("check", help="run checks linked to mitigations")
    s.add_argument("names", nargs="*")
    s.add_argument("--threat", help="only checks linked to this threat")
    s.add_argument("--all", action="store_true", help="every check in the config, linked or not")
    s.add_argument("--resolve", action="store_true",
                   help="also update statuses to match (same as `tdd sync`)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("ci", help="full CI gate: validate, gate, run checks, red policy")
    s.add_argument("--base", help="base ref, e.g. origin/main")
    s.add_argument("--head", default="HEAD")
    s.add_argument("--no-checks", action="store_true")
    s.add_argument("--pr-body-env", metavar="VAR", default="TDD_PR_BODY")
    s.add_argument("--summary", help="append markdown here (default: $GITHUB_STEP_SUMMARY)")
    s.add_argument("--trust-head-config", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_ci)

    s = sub.add_parser("declare", help="record a justified no-threat-delta declaration")
    s.add_argument("justification", nargs="+")
    s.set_defaults(func=cmd_declare)

    s = sub.add_parser("add-threat", help="append a threat using the Threat Composer grammar")
    s.add_argument("--file")
    s.add_argument("--source", required=True, help="threat source, e.g. 'external actor'")
    s.add_argument("--prerequisites", help="e.g. 'with a valid low-privilege account'")
    s.add_argument("--action", required=True, help="e.g. 'read other tenants' invoices'")
    s.add_argument("--impact", help="e.g. 'disclosure of billing data'")
    s.add_argument("--goal", action="append", help="impacted goal(s): confidentiality, integrity, availability")
    s.add_argument("--asset", action="append", help="impacted asset(s)")
    s.add_argument("--stride", action="append", help="STRIDE letters, e.g. I,E")
    s.add_argument("--priority", choices=["High", "Medium", "Low", "high", "medium", "low"])
    s.add_argument("--comments")
    s.add_argument("--tag", action="append")
    s.add_argument("--strategy", choices=["mitigate", "accept", "transfer", "avoid"],
                   help="risk handling strategy, recorded as a risk:<strategy> tag")
    s.add_argument("--strategy-reason", help="required for accept, transfer and avoid")
    s.add_argument("--cwe", action="append", help="CWE id(s) for the weakness behind the threat, e.g. 639")
    s.set_defaults(func=cmd_add_threat)

    s = sub.add_parser("add-mitigation", help="append a mitigation, link it to threats and checks")
    s.add_argument("--file")
    s.add_argument("--content", required=True)
    s.add_argument("--threat", action="append", help="threat to link (T-3, 3 or id prefix); repeatable")
    s.add_argument("--check", action="append", help="check name(s) from .tdd/config.json")
    s.add_argument("--comments")
    s.set_defaults(func=cmd_add_mitigation)

    s = sub.add_parser("link", help="link a mitigation to a threat and/or a check")
    s.add_argument("--file")
    s.add_argument("--mitigation", required=True)
    s.add_argument("--threat")
    s.add_argument("--check", action="append")
    s.set_defaults(func=cmd_link)

    s = sub.add_parser("waive", help="accept a threat's risk (same as `tdd strategy accept`)")
    s.add_argument("--file")
    s.add_argument("--threat", required=True)
    s.add_argument("reason", nargs="+")
    s.set_defaults(func=cmd_waive)

    s = sub.add_parser("strategy", help="record a threat's risk handling strategy as a risk:<strategy> tag")
    s.add_argument("--file")
    s.add_argument("--threat", required=True)
    s.add_argument("strategy", choices=["mitigate", "accept", "transfer", "avoid"])
    s.add_argument("reason", nargs="*", help="required for accept, transfer and avoid")
    s.set_defaults(func=cmd_strategy)

    s = sub.add_parser("dismiss", help="mark a threat not applicable (threatResolvedNotUseful) with a reason")
    s.add_argument("--file")
    s.add_argument("--threat", required=True)
    s.add_argument("reason", nargs="+")
    s.set_defaults(func=cmd_dismiss)

    s = sub.add_parser("progress", help="set a mitigation's progress status")
    s.add_argument("--file")
    s.add_argument("--mitigation", required=True)
    s.add_argument("state", choices=["identified", "in-progress", "resolved", "will-not-action"])
    s.add_argument("reason", nargs="*", help="required for will-not-action")
    s.set_defaults(func=cmd_progress)

    s = sub.add_parser("sync", help="run checks and move statuses along with the work")
    s.add_argument("--no-checks", action="store_true", help="don't run checks (strategy statuses only)")
    s.add_argument("--dry-run", action="store_true", help="report, don't write")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_sync)

    s = sub.add_parser("lint", help="validate against the Threat Composer schema and lint the threat model")
    s.add_argument("paths", nargs="*")
    s.add_argument("--schema-only", action="store_true", help="only schema and editor-compatibility rules")
    s.add_argument("--strict", action="store_true", help="warnings fail too")
    s.add_argument("--disable", action="append", help="rule codes to skip, e.g. TDD130,TDD131")
    s.add_argument("--rules", action="store_true", help="list the rules")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_lint)

    s = sub.add_parser("schema", help="the vendored official Threat Composer JSON Schema")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--print", action="store_true", help="print the schema")
    g.add_argument("--export", metavar="PATH", help="copy the schema to PATH (e.g. for editor validation)")
    s.set_defaults(func=cmd_schema)

    s = sub.add_parser("cwe", help="look up CWE weaknesses and tag threats with them")
    cs = s.add_subparsers(dest="cwe_command", required=True, metavar="<cwe command>")
    c = cs.add_parser("search", help="find CWE entries by words, e.g. `tdd cwe search idor`")
    c.add_argument("query", nargs="+")
    c.add_argument("--limit", type=int, default=10)
    c.add_argument("--all", action="store_true", help="include broad, prohibited and deprecated entries")
    c.add_argument("--json", action="store_true")
    c = cs.add_parser("show", help="details, parents and children of one entry")
    c.add_argument("id")
    c.add_argument("--json", action="store_true")
    c = cs.add_parser("add", help="tag a threat with CWE ids")
    c.add_argument("--file")
    c.add_argument("--threat", required=True)
    c.add_argument("ids", nargs="+")
    c.add_argument("--force", action="store_true", help="allow deprecated or too-broad entries")
    c = cs.add_parser("remove", help="remove CWE tags from a threat")
    c.add_argument("--file")
    c.add_argument("--threat", required=True)
    c.add_argument("ids", nargs="+")
    c = cs.add_parser("checklist", help="weaknesses to walk through for a kind of change")
    c.add_argument("change_type", nargs="?", help="dependency, input, auth, secrets, files, network or ci")
    cs.add_parser("info", help="dictionary version and MITRE's terms")
    s.set_defaults(func=cmd_cwe)

    s = sub.add_parser("dep-check", help="registry facts and risk flags for a third-party package, before adding it")
    s.add_argument("packages", nargs="+", help="e.g. npm:left-pad@1.3.0 pypi:requests, or: npm left-pad express")
    s.add_argument("--fail-on-flags", action="store_true", help="exit 1 when any package has risk flags")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_dep_check)

    s = sub.add_parser("dep-audit", help="fail if a declared dependency is not on dependencies.allow")
    s.add_argument("--baseline", action="store_true", help="add everything currently declared to the allow-list")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_dep_audit)

    s = sub.add_parser("dep-allow", help="record the owner's approval of a dependency by name")
    s.add_argument("packages", nargs="+", help="e.g. npm:express pypi:requests")
    s.set_defaults(func=cmd_dep_allow)

    s = sub.add_parser("tag", help="git-tag the commits that resolved mitigations")
    s.add_argument("--head", default="HEAD")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--base", help="tag every commit in base..head (first parent), e.g. for CI on main")
    g.add_argument("--all", action="store_true", help="walk the whole history up to head")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--push", action="store_true", help="push created or moved tags")
    s.add_argument("--remote", default="origin")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_tag)

    s = sub.add_parser("add-check", help="define a named check command in .tdd/config.json")
    s.add_argument("name")
    s.add_argument("--run", required=True, help="shell command; exit 0 means pass")
    s.add_argument("--timeout", type=int)
    s.add_argument("--description")
    s.set_defaults(func=cmd_add_check)

    s = sub.add_parser("hooks", help="install or remove the git hooks")
    s.add_argument("action", choices=["install", "uninstall"])
    s.add_argument("--shared", action="store_true", help="write to .githooks/ and set core.hooksPath")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_hooks)

    s = sub.add_parser("git-hook")
    s.add_argument("name")
    s.add_argument("args", nargs="*")
    s.set_defaults(func=lambda a: git_hooks.main(a.name, a.args))

    s = sub.add_parser("claude-hook")
    s.add_argument("event")
    s.set_defaults(func=lambda a: claude_hooks.main(a.event))
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except gitutil.GitError as exc:
        print(f"tdd: {exc}", file=sys.stderr)
        return 2
    except (ValueError, KeyError) as exc:
        print(f"tdd: {exc.args[0] if exc.args else exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 0
