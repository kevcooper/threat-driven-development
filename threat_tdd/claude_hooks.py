"""Claude Code hook handlers. Each reads the hook JSON payload on stdin.

  session-start  injects threat model status and the TDD workflow as context
  post-tool-use  validates a .tc.json right after the agent edits it and puts it in
                 Threat Composer's canonical form so the VS Code editor won't rewrite it
  pre-tool-use   stops a third-party dependency being added, in ANY directory, until
                 `tdd dep-check` has run; asks the user when it raised risk flags
  stop           refuses to end the turn when the session changed code but the
                 branch carries neither a threat delta nor a declaration

The gate handlers are silent no-ops in repositories without .tdd/config.json, so the
plugin can be installed globally. Two things act everywhere, because that is where
they were missed: the dependency hook, and a session-start notice when a repo has
threat models but TDD was never switched on.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, Optional, Tuple

from threat_tdd import checks as checks_mod
from threat_tdd import config as config_mod
from threat_tdd import gate as gate_mod
from threat_tdd import canonical, gitutil, globs, status
from threat_tdd.config import STATE_DIR
from threat_tdd.model import load_all, parse, validate

TDD_BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "tdd")


def _emit(obj: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj))
    sys.stdout.write("\n")


def _context(payload: Dict[str, Any]) -> Optional[Tuple[str, config_mod.Config]]:
    if os.environ.get("TDD_DISABLE"):
        return None
    cwd = payload.get("cwd") or os.getcwd()
    root = gitutil.repo_root(cwd)
    if not root or not config_mod.is_initialized(root):
        return None
    try:
        cfg = config_mod.load(root)
    except ValueError:
        return None
    return (root, cfg) if cfg else None


def _fingerprint(root: str) -> str:
    h = hashlib.sha256()
    if gitutil.has_commits(root):
        h.update(gitutil.rev_parse(root, "HEAD").encode())
        h.update(gitutil.git(["diff", "HEAD", "--", ".", f":(exclude){STATE_DIR}"], cwd=root, check=False).encode())
    for path in gitutil.git(["ls-files", "--others", "--exclude-standard"], cwd=root, check=False).splitlines():
        full = os.path.join(root, path)
        try:
            st = os.stat(full)
            h.update(f"{path}:{st.st_size}:{st.st_mtime_ns}".encode())
        except OSError:
            pass
    return h.hexdigest()


def _snapshot_path(root: str, session_id: str) -> str:
    safe = "".join(c for c in session_id if c.isalnum() or c in "-_") or "default"
    return os.path.join(root, STATE_DIR, f"session-{safe}.json")


def _ensure_state_ignored(root: str) -> None:
    path = os.path.join(root, ".tdd", ".gitignore")
    if not os.path.exists(path):
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("state/\n")
        except OSError:
            pass


def _not_enabled_notice(payload: Dict[str, Any]) -> None:
    """A repo with .tc.json models but no .tdd/config.json: the gates are off. Say so."""
    if os.environ.get("TDD_DISABLE"):
        return
    root = gitutil.repo_root(payload.get("cwd") or os.getcwd())
    if not root or config_mod.is_initialized(root):
        return
    try:
        models = [p for p in gitutil.list_files(root, gitutil.WORKTREE) if p.endswith(".tc.json")
                  and "node_modules/" not in p]
    except gitutil.GitError:
        return
    if not models:
        return
    shown = ", ".join(models[:3]) + (f" and {len(models) - 3} more" if len(models) > 3 else "")
    _emit({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": (
        f"This repository has Threat Composer threat models ({shown}) but Threat Driven Development is NOT "
        "enabled here: there is no .tdd/config.json, so the tdd merge gate, Stop hook and CI checks do "
        "nothing in this repo. Tell the user this once, early, and offer to enable it with "
        f"`python3 {TDD_BIN} init` (it keeps the existing models). Until then, model security-relevant "
        "changes by hand; the dependency hook still applies."
    )}})


def session_start(payload: Dict[str, Any]) -> int:
    ctx = _context(payload)
    if not ctx:
        _not_enabled_notice(payload)
        return 0
    root, cfg = ctx
    _ensure_state_ignored(root)
    session_id = str(payload.get("session_id") or "default")
    try:
        os.makedirs(os.path.join(root, STATE_DIR), exist_ok=True)
        with open(_snapshot_path(root, session_id), "w", encoding="utf-8") as fh:
            json.dump({"fingerprint": _fingerprint(root)}, fh)
    except OSError:
        pass

    loaded = load_all(root, gitutil.WORKTREE, cfg.models)
    states = status.evaluate(loaded.models, checks_mod.load_cache(root), cfg.checks.keys())
    base = gate_mod.default_base(root, cfg)
    result = gate_mod.run(root, cfg, base, gitutil.WORKTREE)

    lines = [
        "Threat Driven Development is active in this repository.",
        f"Threat model: {len(loaded.models)} file(s) matching {', '.join(cfg.models)}; "
        f"{status.summary(states)}.",
        f"Merge gate for this branch vs {cfg['base_branch']}: {'PASS' if result.passed else 'FAIL'} ({result.reason}).",
        "Rule: every change that reaches main carries a threat model delta (.tc.json, AWS Threat Composer format) "
        "or a justified no-threat-delta declaration. Work threat-first: when a change adds an input, output, "
        "dependency, data store, permission or trust boundary, add the threat statement (red), then the mitigation, "
        "then a check that proves it (green). A threat is resolved only with an explicit risk strategy tag "
        "(risk:mitigate, risk:accept, risk:transfer or risk:avoid); `tdd sync` moves statuses along with the work.",
        f"CLI: {TDD_BIN} (status | gate | add-threat | add-mitigation | link | declare | check). "
        "Use the threat-driven-development skill for the details.",
    ]
    red = [s for s in states if s.state == status.RED][:5]
    if red:
        lines.append("Red threats: " + "; ".join(f"{s.label} ({s.reason})" for s in red))
    _emit({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "\n".join(lines)}})
    return 0


def post_tool_use(payload: Dict[str, Any]) -> int:
    ctx = _context(payload)
    if not ctx:
        return 0
    root, cfg = ctx
    tool_input = payload.get("tool_input") or {}
    file_path = tool_input.get("file_path") or tool_input.get("notebook_path")
    if not file_path:
        return 0
    full = os.path.abspath(os.path.join(payload.get("cwd") or root, file_path))
    rel = os.path.relpath(full, root).replace(os.sep, "/")
    if rel.startswith(".."):
        return 0

    if rel == config_mod.CONFIG_PATH:
        try:
            config_mod.load(root)
        except ValueError as exc:
            _emit({"decision": "block", "reason": f"{config_mod.CONFIG_PATH} is invalid: {exc}"})
        return 0
    if not globs.match_any(rel, cfg.models):
        return 0

    try:
        with open(full, encoding="utf-8", newline="") as fh:
            text = fh.read()
    except OSError:
        return 0
    res = canonical.format_text(text)
    r = res.report
    priority_changes = []
    if res.text is not None and not r.errors:
        # Derived priority tags are kept current on agent edits too.
        try:
            m = parse(rel, res.text)
            priority_changes = m.sync_derived_tags()
            if priority_changes:
                canon, _ = canonical.canonicalize(m.data)
                if canon is not None:
                    res.text = canonical.dumps(canon)
                    res.changed = res.text != text
        except ValueError:
            pass
    problems = [f"Threat Composer would refuse to open this file: {e}" for e in r.errors]
    if res.text is not None:
        try:
            model = parse(rel, res.text)
            problems += [i.message for i in validate(model, cfg.checks.keys()) if i.level == "error"]
        except ValueError as exc:
            problems.append(str(exc))
    if problems:
        _emit({
            "decision": "block",
            "reason": f"The threat model file you just edited ({rel}) is invalid. Fix it before continuing:\n"
            + "\n".join(f"- {p}" for p in problems),
        })
        return 0
    if r.changes or r.uncertain:
        _emit({
            "decision": "block",
            "reason": f"{rel} contains text that Threat Composer rewrites when the file is opened "
            "(it escapes &, < and >). Rephrase these values without those characters, e.g. 'and' "
            "instead of '&' (tags like <name> are fine: tdd turns them into {name}):\n"
            + "\n".join(f"- {c}" for c in r.changes + r.uncertain),
        })
        return 0
    if res.changed:
        with open(full, "w", encoding="utf-8", newline="") as fh:
            fh.write(res.text)
        _emit({"hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": f"tdd reformatted {rel} into Threat Composer's canonical form (key order, "
            "list order, 2-space JSON, no trailing newline) so opening it in the VS Code extension won't "
            "rewrite it."
            + (" Angle-bracket tags were kept as curly braces, since the editor would delete them: "
               + "; ".join(r.braced) + "." if r.braced else "")
            + (" Mitigation tags derived from their linked threats were updated: "
               + "; ".join(priority_changes) + "."
               if priority_changes else "")
            + " Re-read the file before editing it again.",
        }})
    return 0


_PM_HINT = re.compile(r"\b(npm|pnpm|yarn|bun|bunx|npx|pnpx|pip[0-9.]*|uv|uvx|poetry|pdm|pipx|go|cargo|brew)\b")


def _edited_text(tool: str, tool_input: Dict[str, Any], old: str) -> Optional[str]:
    """The file's text after an Edit / Write / MultiEdit, or None if it can't be worked out."""
    if tool == "Write":
        return tool_input.get("content") if isinstance(tool_input.get("content"), str) else None
    edits = tool_input.get("edits") if tool == "MultiEdit" else [tool_input]
    text = old
    for e in edits or []:
        a, b = e.get("old_string"), e.get("new_string")
        if not isinstance(a, str) or not isinstance(b, str):
            return None
        text = text.replace(a, b) if e.get("replace_all") else text.replace(a, b, 1)
    return text


def pre_tool_use(payload: Dict[str, Any]) -> int:
    """Third-party dependency additions, anywhere: publisher trust before code."""
    if os.environ.get("TDD_DISABLE"):
        return 0
    from threat_tdd import cwe, deps

    tool = payload.get("tool_name") or ""
    tool_input = payload.get("tool_input") or {}
    cwd = payload.get("cwd") or os.getcwd()
    where = cwd
    if tool == "Bash":
        command = tool_input.get("command")
        if not isinstance(command, str) or not _PM_HINT.search(command):
            return 0
        found = deps.deps_in_command(command, cwd)
    elif tool in ("Edit", "Write", "MultiEdit"):
        path = tool_input.get("file_path")
        kind = deps.manifest_kind(path) if isinstance(path, str) else None
        if not kind:
            return 0
        full = os.path.abspath(os.path.join(cwd, path))
        where = os.path.dirname(full)
        try:
            with open(full, encoding="utf-8") as fh:
                old = fh.read()
        except (OSError, UnicodeDecodeError):
            old = ""
        new = _edited_text(tool, tool_input, old)
        found = deps.added_deps(kind, old, new) if new is not None else []
    else:
        return 0
    if not found:
        return 0

    root = gitutil.repo_root(where) if os.path.isdir(where) else None
    cfg = None
    if root and config_mod.is_initialized(root):
        try:
            cfg = config_mod.load(root)
        except ValueError:
            cfg = None
    mode = cfg.hook_mode("dependency") if cfg is not None else deps.user_hook_mode()
    if mode == "off":
        return 0
    decision = deps.decide(found, deps.load_policy(cfg))
    if decision.action == "allow":
        return 0

    tdd = f"python3 {TDD_BIN}"
    in_repo = (f" This repo uses Threat Driven Development: once the user approves, record it with "
               f"`{tdd} dep-allow <ecosystem:name>` and update the supply-chain threat in the threat model "
               "(the gate needs a threat delta for a new dependency)." if cfg is not None else
               " This directory is not a Threat Driven Development repo, so no gate will catch this later; "
               "work that feeds a deployed artifact belongs in one.")
    if decision.action == "deny":
        names = " ".join(str(d) for d in decision.unchecked)
        reason = (
            f"tdd: this would add third-party package(s) nobody has vetted: {names}. "
            "A clean code review is not a trust decision. Assess the publisher before the code:\n"
            f"1. Run `{tdd} dep-check {names}` (registry facts: publisher, first-published date, maintainers, "
            "downloads, licence, install scripts).\n"
            "2. Show the user that result, LEADING with publisher, age and maintainer count, and say why a "
            "first-party or established alternative won't do. If the user asked for a first-party or "
            "official component and none exists, say so plainly and stop; don't substitute a similar one.\n"
            "3. Retry only if the user still wants it. Flagged packages will prompt the user for approval.\n"
            f"Weaknesses to consider (`{tdd} cwe checklist dependency`): "
            + ", ".join(cwe.label(i) for i in cwe.checklist("dependency")[:5]) + "." + in_repo
        )
    else:
        parts = [f"{a.dep}@{a.version}: " + "; ".join(a.flags) for a in decision.flagged]
        parts += [f"{d}: tdd has no registry facts for this source, so nothing about its publisher was checked"
                  for d in decision.unverifiable]
        reason = ("tdd supply-chain check. Approve only if you trust the publisher. " + " | ".join(parts) + "." + in_repo)
    if mode == "warn":
        _emit({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": reason}})
    else:
        _emit({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision.action,
                                      "permissionDecisionReason": reason}})
    return 0


def stop(payload: Dict[str, Any]) -> int:
    if payload.get("stop_hook_active"):
        return 0  # we already blocked once this turn; don't loop
    ctx = _context(payload)
    if not ctx:
        return 0
    root, cfg = ctx
    mode = cfg.hook_mode("claude_stop")
    if mode == "off":
        return 0

    session_id = str(payload.get("session_id") or "default")
    snap = _snapshot_path(root, session_id)
    if os.path.exists(snap):
        try:
            with open(snap, encoding="utf-8") as fh:
                if json.load(fh).get("fingerprint") == _fingerprint(root):
                    return 0  # this session has not changed anything
        except (OSError, ValueError):
            pass

    result = gate_mod.run(root, cfg, gate_mod.default_base(root, cfg), gitutil.WORKTREE)
    if result.passed:
        return 0
    message = (
        "Threat Driven Development gate is failing for this branch.\n"
        + gate_mod.render(result)
        + "\n\nBefore finishing: review what the change does to attack surface. If it introduces or changes "
        "threats, add them to the threat model with mitigations and checks. If it truly does not, run "
        f"`{TDD_BIN} declare \"<specific reason>\"`. Do not write a vague declaration to get past this check."
    )
    if mode == "block":
        _emit({"decision": "block", "reason": message})
    else:
        _emit({"systemMessage": message})
    return 0


HANDLERS = {"session-start": session_start, "pre-tool-use": pre_tool_use,
            "post-tool-use": post_tool_use, "stop": stop}


def main(event: str) -> int:
    handler = HANDLERS.get(event)
    if handler is None:
        sys.stderr.write(f"unknown hook event {event}\n")
        return 0
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        payload = {}
    try:
        return handler(payload)
    except Exception as exc:  # a broken hook must never wedge the agent
        sys.stderr.write(f"tdd {event} hook error: {exc}\n")
        return 0
