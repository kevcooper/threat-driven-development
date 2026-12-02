"""Third-party dependency trust: who publishes a package, before whether its code looks safe.

A clean code review is not a trust decision. This module answers the publisher
question with registry facts, and gives the Claude Code PreToolUse hook what it
needs to stop a dependency being added before that question is asked. It works in
any directory, not only in TDD repos.

  detect      package-manager commands (npm, pnpm, yarn, bun, npx, pip, uv, uvx,
              poetry, pipx, go, cargo, brew) and edits to dependency manifests
              (package.json, requirements*.txt, pyproject.toml, go.mod, Cargo.toml)
  dep-check   reads registry metadata (npm, PyPI, crates.io, Go proxy) and flags:
              first published recently, a very new version, a single maintainer,
              low downloads, a change of publisher, install scripts, deprecated or
              yanked versions. Results are cached per user for the hook to read.
  decide      trusted or allow-listed -> proceed; checked and clean -> proceed;
              checked with flags -> ask the user, showing the flags; not checked
              -> refuse until `tdd dep-check` has run
  audit       every dependency declared in a repo's manifests must be on the
              repo's allow-list (`tdd dep-audit`, usable as a check)

The hook never touches the network; only an explicit `tdd dep-check` does. Registry
text is reduced to a safe character set before it is shown to an agent.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import json
import os
import re
import shlex
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

ECOSYSTEMS = ("npm", "pypi", "crates", "go")
DEFAULT_THRESHOLDS = {
    "min_age_days": 90,  # since the package was first published
    "min_version_age_days": 7,  # since this version was published
    "min_maintainers": 2,
    "min_weekly_downloads": 1000,
    "cache_days": 7,  # how long a dep-check result satisfies the hook
}
DEFAULT_POLICY: Dict[str, Any] = {
    # Globs of "<ecosystem>:<name>" from publishers trusted without a check,
    # e.g. "npm:@aws-sdk/*", "npm:aws-cdk-lib", "npm:@azure/*", "pypi:boto3".
    "trusted": [],
    # Dependencies approved by name for this repo (same format; globs allowed).
    "allow": [],
    "thresholds": dict(DEFAULT_THRESHOLDS),
}
USER_CONFIG = os.path.join("tdd", "dependencies.json")
# Release automation publishing on the maintainers' behalf, not a change of hands.
CI_PUBLISHERS = {"GitHub Actions", "GitLab CI/CD"}


# ---- specs ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Dep:
    ecosystem: str  # npm | pypi | crates | go | brew | url
    name: str
    version: Optional[str] = None  # exact version when pinned

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.name}"

    def __str__(self) -> str:
        return self.key + (f"@{self.version}" if self.version else "")


def normalize(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem in ("npm", "crates"):
        return name.lower() if ecosystem == "npm" else name
    return name


_EXACT = re.compile(r"^v?\d+(\.\d+)*([-+.][0-9A-Za-z.+-]+)?$")


def _dep(ecosystem: str, name: str, version: Optional[str] = None) -> Dep:
    version = version if version and _EXACT.match(version) else None
    return Dep(ecosystem, normalize(ecosystem, name), version)


def parse_spec(ecosystem: str, spec: str) -> Optional[Dep]:
    """One package argument or manifest entry -> Dep. None for local paths and noise."""
    spec = spec.strip().strip("'\"")
    if not spec or spec.startswith(("-", ".", "/", "~", "file:", "link:", "workspace:")):
        return None
    if "://" in spec or spec.startswith(("git+", "github:", "git@")):
        return Dep("url", spec[:200])
    if spec.endswith((".whl", ".tar.gz", ".tgz", ".zip")):
        return None  # a local archive
    if ecosystem == "npm":
        m = re.match(r"^(@[A-Za-z0-9._~-]+/[A-Za-z0-9._~-]+|[A-Za-z0-9._~-]+)(?:@(.+))?$", spec)
        return _dep("npm", m.group(1), m.group(2)) if m else None
    if ecosystem == "pypi":
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:(==|===)\s*([^\s;,]+))?", spec)
        return _dep("pypi", m.group(1), m.group(3)) if m else None
    if ecosystem == "crates":
        m = re.match(r"^([A-Za-z0-9_-]+)(?:@=?(.+))?$", spec)
        return _dep("crates", m.group(1), m.group(2)) if m else None
    if ecosystem == "go":
        m = re.match(r"^([A-Za-z0-9._~/-]+\.[A-Za-z0-9._~/-]+)(?:@(.+))?$", spec)
        if not m:
            return None
        version = m.group(2) if m.group(2) not in (None, "latest", "upgrade", "patch", "none") else None
        return _dep("go", m.group(1).rstrip("/"), version)
    if ecosystem == "brew":
        m = re.match(r"^([A-Za-z0-9@._+/-]+)$", spec)
        return Dep("brew", m.group(1)) if m else None
    return None


# ---- detecting additions in shell commands ---------------------------------------------

# flags that consume the next token
_VALUE_FLAGS = {
    "pypi": {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
             "--extra-index-url", "-t", "--target", "--prefix", "--root", "-f", "--find-links",
             "--python", "-p", "--group", "--extra", "--optional", "--script", "--with", "--from"},
    "npm": {"--prefix", "--registry", "-w", "--workspace", "--filter", "-C", "--dir", "--cwd", "-p", "--package"},
    "crates": {"--features", "-F", "--path", "--git", "--branch", "--tag", "--rev", "--registry",
               "-p", "--package", "--manifest-path", "--rename", "--root", "--version", "--vers"},
    "go": {"-C", "-modfile", "-tags"},
    "brew": set(),
}
_SOURCE_FLAGS = {"--git": "url", "--index-url": "index", "-i": "index", "--extra-index-url": "index",
                 "--registry": "index"}


def _segments(command: str) -> List[List[str]]:
    """Split a shell command line into simple commands' tokens (best effort)."""
    out: List[List[str]] = []
    for part in re.split(r"&&|\|\||[;\n|]|\$\(|`", command):
        part = part.strip().strip("()")
        if not part:
            continue
        try:
            tokens = shlex.split(part, comments=True)
        except ValueError:
            tokens = part.split()
        while tokens and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]) or tokens[0] in ("sudo", "env", "command", "exec", "time", "nohup")):
            tokens = tokens[1:]
        if tokens:
            out.append(tokens)
    return out


def _classify(tokens: List[str]) -> Optional[Tuple[str, List[str], str]]:
    """(ecosystem, argument tokens, kind) for a package-adding command; kind is add|run."""
    cmd = os.path.basename(tokens[0])
    rest = [t for t in tokens[1:] if t != "--"]
    sub = next((t for t in rest if not t.startswith("-")), "")
    after = rest[rest.index(sub) + 1:] if sub in rest else []
    if cmd in ("npm", "pnpm", "yarn", "bun"):
        if sub in ("install", "i", "add", "in", "isntall") or (cmd == "yarn" and sub == "global" and "add" in after):
            if sub == "global":
                after = after[after.index("add") + 1:]
            return "npm", after, "add"
        if sub in ("dlx", "x", "exec") and cmd in ("pnpm", "yarn", "bun", "npm"):
            return "npm", after[:1] if not any(a in ("-p", "--package") for a in after) else after, "run"
        return None
    if cmd in ("npx", "bunx", "pnpx"):
        return "npm", [t for t in rest if not t.startswith("-")][:1], "run"
    if re.match(r"^pip(3(\.\d+)?)?$", cmd):
        return ("pypi", after, "add") if sub == "install" else None
    if re.match(r"^python(3(\.\d+)?)?$", cmd) and rest[:2] == ["-m", "pip"]:
        return ("pypi", rest[3:], "add") if len(rest) > 2 and rest[2] == "install" else None
    if cmd == "uv":
        if sub == "add":
            return "pypi", after, "add"
        if sub == "pip" and after[:1] == ["install"]:
            return "pypi", after[1:], "add"
        if sub == "tool" and after[:1] in (["install"], ["run"]):
            return "pypi", after[1:2], "add" if after[0] == "install" else "run"
        return None
    if cmd == "uvx":
        return "pypi", [t for t in rest if not t.startswith("-")][:1], "run"
    if cmd in ("poetry", "pdm") and sub == "add":
        return "pypi", after, "add"
    if cmd == "pipx" and sub in ("install", "run", "inject"):
        return "pypi", after if sub != "run" else after[:1], "add" if sub != "run" else "run"
    if cmd == "go" and sub in ("get", "install"):
        return "go", after, "add"
    if cmd == "cargo" and sub in ("add", "install"):
        return "crates", after, "add"
    if cmd == "brew" and sub in ("install", "reinstall") or (cmd == "brew" and sub == "cask"):
        return "brew", after, "add"
    return None


def deps_in_command(command: str, cwd: Optional[str] = None) -> List[Dep]:
    """Third-party packages a shell command would add or fetch-and-run."""
    found: List[Dep] = []
    for tokens in _segments(command):
        hit = _classify(tokens)
        if not hit:
            continue
        ecosystem, args, kind = hit
        skip = False
        for i, tok in enumerate(args):
            if skip:
                skip = False
                continue
            flag = tok.split("=", 1)[0]
            if tok.startswith("-"):
                if flag in _SOURCE_FLAGS and ("=" in tok or i + 1 < len(args)):
                    value = tok.split("=", 1)[1] if "=" in tok else args[i + 1]
                    found.append(Dep("url", f"{_SOURCE_FLAGS[flag]} {value}"[:200]))
                if flag in _VALUE_FLAGS.get(ecosystem, ()) and "=" not in tok:
                    skip = True
                continue
            dep = parse_spec(ecosystem, tok)
            if dep is None:
                continue
            if kind == "run" and ecosystem == "npm" and cwd and dep.ecosystem == "npm" and os.path.exists(
                    os.path.join(cwd, "node_modules", ".bin", dep.name.split("/")[-1])):
                continue  # a locally installed tool, not a download
            found.append(dep)
    return _unique(found)


def _unique(deps: Iterable[Dep]) -> List[Dep]:
    seen, out = set(), []
    for d in deps:
        if (d.key, d.version) not in seen:
            seen.add((d.key, d.version))
            out.append(d)
    return out


# ---- dependency manifests --------------------------------------------------------------


def manifest_kind(path: str) -> Optional[str]:
    name = os.path.basename(path)
    if name == "package.json":
        return "package.json"
    if re.match(r"^(requirements|constraints)[A-Za-z0-9._-]*\.(txt|in)$", name) or (
            name.endswith(".txt") and os.path.basename(os.path.dirname(path)) == "requirements"):
        return "requirements"
    if name == "pyproject.toml":
        return "pyproject"
    if name == "go.mod":
        return "go.mod"
    if name == "Cargo.toml":
        return "cargo"
    return None


def _toml(text: str) -> Optional[Dict[str, Any]]:
    try:
        import tomllib  # Python 3.11+
    except ImportError:
        return None
    try:
        return tomllib.loads(text)
    except Exception:
        return None


def _exact_from_range(spec: Any) -> Optional[str]:
    return spec if isinstance(spec, str) and _EXACT.match(spec) else None


def manifest_deps(kind: str, text: str) -> List[Dep]:
    """Dependencies declared in a manifest's text. Tolerant: unparseable text gives []."""
    out: List[Dep] = []
    if kind == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return []
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for name, spec in (data.get(section) or {}).items() if isinstance(data, dict) else []:
                if isinstance(spec, str) and spec.startswith(("file:", "link:", "workspace:")):
                    continue
                if isinstance(spec, str) and ("://" in spec or spec.startswith(("git+", "github:"))):
                    out.append(Dep("url", f"{name} from {spec}"[:200]))
                    continue
                d = parse_spec("npm", name)
                if d:
                    out.append(Dep(d.ecosystem, d.name, _exact_from_range(spec)))
    elif kind == "requirements":
        for line in text.splitlines():
            line = line.split(" #")[0].strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith(("-i ", "--index-url", "--extra-index-url")):
                out.append(Dep("url", "index " + line.split(None, 1)[-1].lstrip("=")[:180]))
                continue
            d = parse_spec("pypi", line)
            if d:
                out.append(d)
    elif kind == "pyproject":
        data = _toml(text)
        specs: List[str] = []
        if data is not None:
            project = data.get("project") or {}
            specs += [s for s in project.get("dependencies") or [] if isinstance(s, str)]
            for group in (project.get("optional-dependencies") or {}).values():
                specs += [s for s in group if isinstance(s, str)]
            for group in (data.get("dependency-groups") or {}).values():
                specs += [s for s in group if isinstance(s, str)]
            specs += [s for s in (data.get("build-system") or {}).get("requires") or [] if isinstance(s, str)]
            poetry = ((data.get("tool") or {}).get("poetry") or {})
            for section in [poetry.get("dependencies") or {}] + [
                    g.get("dependencies") or {} for g in (poetry.get("group") or {}).values()]:
                for name, spec in section.items():
                    if name.lower() != "python":
                        specs.append(f"{name}=={spec}" if _exact_from_range(spec) else name)
        else:  # Python < 3.11: quoted requirement strings inside dependency arrays
            for block in re.findall(r"(?ms)^\s*(?:dependencies|requires|[A-Za-z0-9_-]+)\s*=\s*\[(.*?)\]", text):
                specs += re.findall(r"[\"']([A-Za-z0-9][^\"']*)[\"']", block)
        for s in specs:
            d = parse_spec("pypi", s)
            if d:
                out.append(d)
    elif kind == "go.mod":
        in_block = False
        for line in text.splitlines():
            line = line.split("//")[0].strip()
            if line.startswith("require ("):
                in_block = True
                continue
            if in_block and line == ")":
                in_block = False
                continue
            m = re.match(r"^(?:require\s+)?(\S+\.\S+)\s+(v\S+)$", line) if (in_block or line.startswith("require ")) else None
            if m:
                out.append(_dep("go", m.group(1), m.group(2)))
    elif kind == "cargo":
        data = _toml(text)
        sections: List[Dict[str, Any]] = []
        if data is not None:
            def collect(node: Dict[str, Any]) -> None:
                for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                    if isinstance(node.get(key), dict):
                        sections.append(node[key])
            collect(data)
            collect(data.get("workspace") or {})
            for target in (data.get("target") or {}).values():
                if isinstance(target, dict):
                    collect(target)
            for section in sections:
                for name, spec in section.items():
                    if isinstance(spec, dict):
                        if spec.get("path") or spec.get("workspace"):
                            continue
                        if spec.get("git"):
                            out.append(Dep("url", f"{name} from {spec['git']}"[:200]))
                            continue
                        name = spec.get("package", name)
                        spec = spec.get("version")
                    # a bare Cargo version is a caret range; only "=1.2.3" pins exactly
                    exact = str(spec)[1:].strip() if isinstance(spec, str) and spec.startswith("=") else None
                    out.append(_dep("crates", name, exact))
        else:
            block = False
            for line in text.splitlines():
                head = re.match(r"^\s*\[(.+)\]\s*$", line)
                if head:
                    block = head.group(1).split(".")[-1] in ("dependencies", "dev-dependencies", "build-dependencies")
                    continue
                m = re.match(r"^\s*([A-Za-z0-9_-]+)\s*=", line) if block else None
                if m and "path" not in line:
                    out.append(_dep("crates", m.group(1)))
    return _unique(out)


def added_deps(kind: str, old_text: str, new_text: str) -> List[Dep]:
    """Dependencies in the new manifest text that the old text didn't declare."""
    before = {d.key for d in manifest_deps(kind, old_text)}
    return [d for d in manifest_deps(kind, new_text) if d.key not in before]


def repo_manifest_deps(root: str, files: Iterable[str]) -> Dict[str, List[Dep]]:
    """{manifest path: declared deps} for the manifests among ``files`` (repo-relative)."""
    out: Dict[str, List[Dep]] = {}
    for rel in sorted(files):
        if "node_modules/" in rel or rel.startswith(("vendor/", ".venv/", "venv/")):
            continue
        kind = manifest_kind(rel)
        if not kind:
            continue
        try:
            with open(os.path.join(root, rel), encoding="utf-8") as fh:
                deps = manifest_deps(kind, fh.read())
        except (OSError, UnicodeDecodeError):
            continue
        if deps:
            out[rel] = deps
    return out


# ---- policy -----------------------------------------------------------------------------


def _merge_policy(*layers: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    out = {"trusted": [], "allow": [], "thresholds": dict(DEFAULT_THRESHOLDS)}
    for layer in layers:
        if not isinstance(layer, dict):
            continue
        for key in ("trusted", "allow"):
            out[key] += [str(x) for x in layer.get(key) or [] if isinstance(x, str)]
        if isinstance(layer.get("thresholds"), dict):
            for k, v in layer["thresholds"].items():
                if k in DEFAULT_THRESHOLDS and isinstance(v, (int, float)) and not isinstance(v, bool):
                    out["thresholds"][k] = v
    return out


def user_config_path() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, USER_CONFIG)


def load_policy(repo_cfg: Optional[Any] = None) -> Dict[str, Any]:
    """The user's own policy (~/.config/tdd/dependencies.json) plus the repo's `dependencies`."""
    user = None
    try:
        with open(user_config_path(), encoding="utf-8") as fh:
            user = json.load(fh)
    except (OSError, ValueError):
        pass
    repo = (repo_cfg.data.get("dependencies") if repo_cfg is not None else None)
    return _merge_policy(user, repo)


def user_hook_mode() -> str:
    """Outside TDD repos: "hook" in the user's dependencies.json (block | warn | off)."""
    try:
        with open(user_config_path(), encoding="utf-8") as fh:
            mode = str(json.load(fh).get("hook", "block")).lower()
    except (OSError, ValueError, AttributeError):
        return "block"
    return mode if mode in ("block", "warn", "off") else "block"


def _matches(dep: Dep, patterns: Iterable[str]) -> bool:
    for pattern in patterns:
        if ":" not in pattern:
            continue
        eco, name = pattern.split(":", 1)
        if eco == dep.ecosystem and fnmatch.fnmatchcase(dep.name, normalize(eco, name)):
            return True
    return False


def is_trusted(dep: Dep, policy: Dict[str, Any]) -> bool:
    return _matches(dep, policy["trusted"])


def is_allowed(dep: Dep, policy: Dict[str, Any]) -> bool:
    return _matches(dep, policy["allow"]) or _matches(dep, policy["trusted"])


# ---- registry metadata -------------------------------------------------------------------

Fetch = Callable[[str], Any]


class RegistryError(RuntimeError):
    pass


def fetch_json(url: str, timeout: float = 20.0) -> Any:
    if not url.startswith("https://"):
        raise RegistryError("only https registries are queried")
    req = urllib.request.Request(url, headers={"User-Agent": "tdd-dep-check (threat-driven-development)",
                                               "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(64 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        raise RegistryError(f"HTTP {exc.code} from {urllib.parse.urlsplit(url).hostname}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise RegistryError(f"cannot reach {urllib.parse.urlsplit(url).hostname}: {getattr(exc, 'reason', exc)}") from exc
    text = body.decode("utf-8", "replace")
    try:
        return json.loads(text)
    except ValueError:
        return text  # the Go proxy's version list is plain text


def safe(text: Any, limit: int = 80) -> str:
    """Registry-controlled text, reduced so it can't carry instructions or markup to an agent."""
    s = re.sub(r"[^A-Za-z0-9 @._+:/()-]", "", str(text if text is not None else ""))
    return s[:limit].strip()


def _parse_time(value: Any) -> Optional[_dt.datetime]:
    if not isinstance(value, str):
        return None
    try:
        t = _dt.datetime.fromisoformat(value.replace("Z", "+00:00")[:32])
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)


def _try(fetch: Fetch, url: str) -> Any:
    try:
        return fetch(url)
    except RegistryError:
        return None


@dataclass
class Facts:
    """What a registry says about a package version. None means the registry doesn't say."""

    ecosystem: str
    name: str
    version: str
    first_published: Optional[str] = None
    version_published: Optional[str] = None
    maintainers: Optional[int] = None
    maintainer_names: List[str] = field(default_factory=list)
    weekly_downloads: Optional[int] = None
    license: str = ""
    publisher: str = ""
    previous_publisher: str = ""
    install_scripts: List[str] = field(default_factory=list)
    deprecated: str = ""
    yanked: bool = False
    repository: str = ""
    versions: Optional[int] = None


def _semver_key(v: str) -> Tuple:
    return tuple(int(x) if x.isdigit() else -1 for x in re.split(r"[.+-]", v.lstrip("v"))[:4])


def npm_facts(name: str, version: Optional[str], fetch: Fetch) -> Facts:
    doc = fetch("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@"))
    if not isinstance(doc, dict) or "versions" not in doc:
        raise RegistryError(f"npm has no package '{name}'")
    version = version or (doc.get("dist-tags") or {}).get("latest") or ""
    v = (doc.get("versions") or {}).get(version)
    if v is None:
        raise RegistryError(f"npm has no version {version} of '{name}'")
    times = doc.get("time") or {}
    ordered = sorted((k for k in times if k not in ("created", "modified") and _parse_time(times[k])),
                     key=lambda k: _parse_time(times[k]))
    prev = ordered[ordered.index(version) - 1] if version in ordered and ordered.index(version) > 0 else None
    user = lambda ver: safe(((doc["versions"].get(ver) or {}).get("_npmUser") or {}).get("name", ""))  # noqa: E731
    scripts = [s for s in ("preinstall", "install", "postinstall") if (v.get("scripts") or {}).get(s)]
    maintainers = [safe(m.get("name", "")) for m in doc.get("maintainers") or [] if isinstance(m, dict)]
    dl = _try(fetch, "https://api.npmjs.org/downloads/point/last-week/" + urllib.parse.quote(name, safe="@"))
    repo = v.get("repository") or doc.get("repository") or {}
    return Facts(
        "npm", name, version,
        first_published=times.get("created"), version_published=times.get(version),
        maintainers=len(maintainers) if maintainers else None, maintainer_names=maintainers[:5],
        weekly_downloads=dl.get("downloads") if isinstance(dl, dict) and isinstance(dl.get("downloads"), int) else None,
        license=safe(v.get("license") if isinstance(v.get("license"), str) else (v.get("license") or {}).get("type", "")),
        publisher=user(version), previous_publisher=user(prev) if prev else "",
        install_scripts=scripts, deprecated=safe(v.get("deprecated", ""), 120),
        repository=safe(repo.get("url", "") if isinstance(repo, dict) else repo, 120), versions=len(ordered) or None,
    )


def pypi_facts(name: str, version: Optional[str], fetch: Fetch) -> Facts:
    doc = fetch("https://pypi.org/pypi/" + urllib.parse.quote(name) + "/json")
    if not isinstance(doc, dict) or "info" not in doc:
        raise RegistryError(f"PyPI has no project '{name}'")
    info = doc["info"]
    version = version or info.get("version") or ""
    releases = doc.get("releases") or {}
    if version not in releases:
        raise RegistryError(f"PyPI has no version {version} of '{name}'")

    def uploaded(ver: str) -> Optional[str]:
        times = [f.get("upload_time_iso_8601") for f in releases.get(ver) or [] if f.get("upload_time_iso_8601")]
        return min(times) if times else None

    all_times = [t for t in (uploaded(v) for v in releases) if t]
    files = releases.get(version) or []
    dl = _try(fetch, "https://pypistats.org/api/packages/" + urllib.parse.quote(normalize("pypi", name)) + "/recent")
    weekly = ((dl or {}).get("data") or {}).get("last_week") if isinstance(dl, dict) else None
    urls = info.get("project_urls") or {}
    return Facts(
        "pypi", normalize("pypi", name), version,
        first_published=min(all_times) if all_times else None, version_published=uploaded(version),
        maintainers=None,  # PyPI's JSON API doesn't list a project's owners
        weekly_downloads=weekly if isinstance(weekly, int) else None,
        license=safe(info.get("license_expression") or info.get("license") or "", 40),
        publisher=safe(info.get("author") or info.get("author_email") or info.get("maintainer") or ""),
        yanked=bool(files) and all(f.get("yanked") for f in files),
        repository=safe(next((u for k, u in urls.items() if k.lower() in ("source", "repository", "homepage", "source code")), ""), 120),
        versions=len(releases) or None,
    )


def crates_facts(name: str, version: Optional[str], fetch: Fetch) -> Facts:
    doc = fetch("https://crates.io/api/v1/crates/" + urllib.parse.quote(name))
    if not isinstance(doc, dict) or "crate" not in doc:
        raise RegistryError(f"crates.io has no crate '{name}'")
    crate, versions = doc["crate"], doc.get("versions") or []
    version = version or crate.get("max_stable_version") or crate.get("max_version") or ""
    v = next((x for x in versions if x.get("num") == version), None)
    if v is None:
        raise RegistryError(f"crates.io has no version {version} of '{name}'")
    ordered = sorted(versions, key=lambda x: x.get("created_at") or "")
    idx = ordered.index(v)
    owners = _try(fetch, "https://crates.io/api/v1/crates/" + urllib.parse.quote(name) + "/owners")
    users = [safe(u.get("login", "")) for u in (owners or {}).get("users") or []] if isinstance(owners, dict) else []
    recent = crate.get("recent_downloads")  # last 90 days
    who = lambda x: safe((x.get("published_by") or {}).get("login", ""))  # noqa: E731
    return Facts(
        "crates", name, version,
        first_published=crate.get("created_at"), version_published=v.get("created_at"),
        maintainers=len(users) if users else None, maintainer_names=users[:5],
        weekly_downloads=int(recent * 7 / 90) if isinstance(recent, int) else None,
        license=safe(v.get("license") or "", 40), publisher=who(v),
        previous_publisher=who(ordered[idx - 1]) if idx > 0 else "",
        yanked=bool(v.get("yanked")), repository=safe(crate.get("repository") or "", 120), versions=len(versions) or None,
    )


def go_facts(name: str, version: Optional[str], fetch: Fetch) -> Facts:
    escaped = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), name)
    base = "https://proxy.golang.org/" + urllib.parse.quote(escaped) + "/@v/"
    listing = _try(fetch, base + "list")
    tags = sorted([t for t in str(listing or "").split() if t.startswith("v")], key=_semver_key)
    info = fetch(base + urllib.parse.quote(version) + ".info") if version else fetch(
        "https://proxy.golang.org/" + urllib.parse.quote(escaped) + "/@latest")
    if not isinstance(info, dict) or "Version" not in info:
        raise RegistryError(f"the Go proxy has no module '{name}'" + (f" at {version}" if version else ""))
    first = _try(fetch, base + urllib.parse.quote(tags[0]) + ".info") if tags else None
    return Facts(
        "go", name, info["Version"],
        first_published=(first or {}).get("Time") if isinstance(first, dict) else None,
        version_published=info.get("Time"), versions=len(tags) or None,
        repository=safe("https://" + name, 120),
    )


FACT_SOURCES = {"npm": npm_facts, "pypi": pypi_facts, "crates": crates_facts, "go": go_facts}


# ---- assessment ----------------------------------------------------------------------------


@dataclass
class Assessment:
    dep: str  # "<ecosystem>:<name>"
    version: str
    requested_version: Optional[str]
    checked_at: float
    flags: List[str]
    unknown: List[str]
    facts: Dict[str, Any]

    @property
    def risky(self) -> bool:
        return bool(self.flags)

    def as_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()


def _age_days(iso: Optional[str], now: _dt.datetime) -> Optional[int]:
    t = _parse_time(iso)
    return None if t is None else max(0, (now - t).days)


def assess(facts: Facts, thresholds: Dict[str, Any], requested_version: Optional[str] = None,
           now: Optional[_dt.datetime] = None) -> Assessment:
    now = now or _dt.datetime.now(_dt.timezone.utc)
    th = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    flags: List[str] = []
    unknown: List[str] = []

    age = _age_days(facts.first_published, now)
    if age is None:
        unknown.append("first publish date")
    elif age < th["min_age_days"]:
        flags.append(f"first published {age} day(s) ago ({facts.first_published[:10]}); younger than {th['min_age_days']} days")
    v_age = _age_days(facts.version_published, now)
    if v_age is None:
        unknown.append("version publish date")
    elif v_age < th["min_version_age_days"]:
        flags.append(f"version {facts.version} was published {v_age} day(s) ago; newer than {th['min_version_age_days']} days")
    if facts.maintainers is None:
        unknown.append("maintainer count")
    elif facts.maintainers < th["min_maintainers"]:
        who = f" ({', '.join(facts.maintainer_names)})" if facts.maintainer_names else ""
        flags.append(f"{facts.maintainers} maintainer(s){who}; fewer than {th['min_maintainers']}")
    if facts.weekly_downloads is None:
        unknown.append("weekly downloads")
    elif facts.weekly_downloads < th["min_weekly_downloads"]:
        flags.append(f"about {facts.weekly_downloads} downloads a week; fewer than {th['min_weekly_downloads']}")
    if (facts.publisher and facts.previous_publisher and facts.publisher != facts.previous_publisher
            and not {facts.publisher, facts.previous_publisher} & CI_PUBLISHERS):
        flags.append(f"this version was published by {facts.publisher}, the previous one by {facts.previous_publisher}")
    if facts.install_scripts:
        flags.append("runs install scripts: " + ", ".join(facts.install_scripts))
    if facts.deprecated:
        flags.append(f"deprecated: {facts.deprecated}")
    if facts.yanked:
        flags.append("this version was yanked")
    if not facts.license:
        unknown.append("licence")
    fact_dict = {k: v for k, v in facts.__dict__.items() if v not in (None, "", [], False)}
    return Assessment(f"{facts.ecosystem}:{facts.name}", facts.version, requested_version, time.time(), flags, unknown, fact_dict)


def check(ecosystem: str, name: str, version: Optional[str], thresholds: Dict[str, Any],
          fetch: Optional[Fetch] = None) -> Assessment:
    fetch = fetch or fetch_json
    if ecosystem not in FACT_SOURCES:
        raise RegistryError(f"no registry lookup for '{ecosystem}' (supported: {', '.join(ECOSYSTEMS)})")
    name = normalize(ecosystem, name)
    return assess(FACT_SOURCES[ecosystem](name, version, fetch), thresholds, version)


def render(a: Assessment) -> str:
    f = a.facts
    lines = [f"{a.dep}@{a.version}"]
    row = lambda label, value: lines.append(f"  {label:<18}{value}")  # noqa: E731
    # Lead with who is behind it: the maintainers, else whoever published this version.
    who = ", ".join(f.get("maintainer_names", [])) or f.get("publisher") or "unknown"
    row("publisher", who)
    row("maintainers", f.get("maintainers", "unknown"))
    row("first published", str(f.get("first_published", "unknown"))[:10])
    row("this version", str(f.get("version_published", "unknown"))[:10])
    row("weekly downloads", f.get("weekly_downloads", "unknown"))
    row("licence", f.get("license") or "unknown")
    if f.get("repository"):
        row("repository", f["repository"])
    if a.flags:
        lines.append(f"  RISK FLAGS ({len(a.flags)}):")
        lines += [f"    - {x}" for x in a.flags]
    else:
        lines.append("  no risk flags from registry metadata")
    if a.unknown:
        lines.append("  not available from this registry: " + ", ".join(a.unknown))
    return "\n".join(lines)


# ---- cache: what the hook reads ----------------------------------------------------------------


def cache_dir() -> str:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "tdd", "dep-checks")


def _cache_file(dep_key: str) -> str:
    return os.path.join(cache_dir(), re.sub(r"[^A-Za-z0-9._@-]", "_", dep_key) + ".json")


def save_assessment(a: Assessment) -> None:
    os.makedirs(cache_dir(), exist_ok=True)
    path = _cache_file(a.dep)
    try:
        with open(path, encoding="utf-8") as fh:
            entries = json.load(fh)
    except (OSError, ValueError):
        entries = {}
    entries[a.version] = a.as_dict()
    if a.requested_version is None:
        entries["latest"] = a.as_dict()
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(entries, fh)


def cached_assessment(dep: Dep, cache_days: float) -> Optional[Assessment]:
    try:
        with open(_cache_file(dep.key), encoding="utf-8") as fh:
            entries = json.load(fh)
    except (OSError, ValueError):
        return None
    entry = entries.get(dep.version or "latest")
    if not isinstance(entry, dict) or time.time() - float(entry.get("checked_at", 0)) > cache_days * 86400:
        return None
    try:
        return Assessment(**entry)
    except TypeError:
        return None


# ---- decision ------------------------------------------------------------------------------------


@dataclass
class Decision:
    action: str  # allow | ask | deny
    unchecked: List[Dep] = field(default_factory=list)
    flagged: List[Assessment] = field(default_factory=list)
    unverifiable: List[Dep] = field(default_factory=list)
    clean: List[Assessment] = field(default_factory=list)
    trusted: List[Dep] = field(default_factory=list)


def decide(deps: List[Dep], policy: Dict[str, Any]) -> Decision:
    d = Decision("allow")
    for dep in deps:
        if is_allowed(dep, policy):
            d.trusted.append(dep)
        elif dep.ecosystem not in FACT_SOURCES:
            d.unverifiable.append(dep)  # brew, direct URLs, custom indexes: no registry facts
        else:
            a = cached_assessment(dep, policy["thresholds"]["cache_days"])
            if a is None:
                d.unchecked.append(dep)
            elif a.risky:
                d.flagged.append(a)
            else:
                d.clean.append(a)
    if d.unchecked:
        d.action = "deny"
    elif d.flagged or d.unverifiable:
        d.action = "ask"
    return d


# ---- audit ----------------------------------------------------------------------------------------


def audit(manifests: Dict[str, List[Dep]], policy: Dict[str, Any]) -> List[Tuple[str, Dep]]:
    """(manifest, dep) for every declared dependency that isn't allow-listed or trusted."""
    return [(path, dep) for path, deps in manifests.items() for dep in deps if not is_allowed(dep, policy)]
