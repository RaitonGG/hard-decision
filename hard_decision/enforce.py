"""Turning an approved decision into rules that code checks.

"Use pnpm" is a preference an agent can forget. Read as "the other package managers may not run here", it is
a rule the hook refuses every time. This module does that reading with fixed patterns and fixed lists of
tools that do the same job: the same sentence always gives the same rules, and a sentence it does not
understand gives none. No model is asked.
"""
from __future__ import annotations

import os
import re
import shutil

from . import core, guard

# Tools that do the same job. A decision to use one of them rules out the others in its group.
GROUPS = {
    "JavaScript package manager": ("npm", "pnpm", "yarn", "bun"),
    "Python package manager": ("pip", "uv", "poetry", "pipenv", "pdm", "conda"),
    "JavaScript test runner": ("jest", "vitest", "mocha", "ava", "jasmine"),
    "Python test runner": ("pytest", "unittest", "nose2", "nosetests"),
    "JavaScript linter": ("eslint", "biome", "tslint", "oxlint"),
    "JavaScript formatter": ("prettier", "biome", "dprint"),
    "Python linter": ("ruff", "flake8", "pylint"),
    "Python formatter": ("black", "ruff", "yapf", "autopep8"),
    "Python type checker": ("mypy", "pyright", "pyre"),
    "bundler": ("webpack", "vite", "rollup", "esbuild", "parcel", "rspack"),
    "container tool": ("docker", "podman", "nerdctl"),
    "infrastructure tool": ("terraform", "tofu", "pulumi"),
    "task runner": ("make", "just", "task"),
    "monorepo tool": ("turbo", "nx", "lerna"),
    "download tool": ("curl", "wget"),
    "search tool": ("grep", "rg", "ag", "ack"),
    "version control": ("git", "hg", "svn", "jj"),
    "Java build tool": ("gradle", "mvn"),
    "system package manager": ("brew", "apt", "port", "nix"),
}
# programs: what is refused when the tool is ruled out, when that is more than its own name.
# locks: the files only that tool writes, so their presence shows it ran even when no command named it.
TOOLS = {
    "npm": {"programs": ("npm", "npx"), "locks": ("package-lock.json",)},
    "pnpm": {"programs": ("pnpm", "pnpx"), "locks": ("pnpm-lock.yaml",)},
    "yarn": {"locks": ("yarn.lock",)},
    "bun": {"programs": ("bun", "bunx"), "locks": ("bun.lockb", "bun.lock")},
    "pip": {"programs": ("pip", "pip3")},
    "uv": {"programs": ("uv", "uvx"), "locks": ("uv.lock",)},
    "poetry": {"locks": ("poetry.lock",)},
    "pipenv": {"locks": ("Pipfile.lock",)},
    "pdm": {"locks": ("pdm.lock",)},
    "conda": {"programs": ("conda", "mamba")},
    "apt": {"programs": ("apt", "apt-get")},
    "docker": {"programs": ("docker", "docker-compose")},
    "tofu": {"programs": ("tofu", "opentofu")},
    "mvn": {"programs": ("mvn", "mvnw")},
    "gradle": {"programs": ("gradle", "gradlew")},
}
ALIASES = {"npx": "npm", "pip3": "pip", "apt-get": "apt", "ripgrep": "rg", "maven": "mvn", "opentofu": "tofu",
           "mercurial": "hg", "subversion": "svn", "homebrew": "brew", "docker-compose": "docker"}
for _g in GROUPS.values():
    for _name in _g:
        TOOLS.setdefault(_name, {})
for _name in ("sudo", "deno", "node", "kubectl", "helm", "tsc", "cargo", "rsync", "scp"):
    TOOLS.setdefault(_name, {})
# Tool names that are also everyday words. They count only next to a word like "use" or "not", or in `backticks`.
_WORDS = {"make", "just", "task", "black", "ava", "port", "nix", "ack", "ag", "git", "node", "turbo", "parcel"}
# Programs on most computers whose names are everyday words: "write more tests, not less" is not about `less`.
_PLAIN = {"time", "test", "more", "less", "which", "open", "say", "man", "top", "cut", "sort", "find", "file", "kill",
          "yes", "true", "false", "who", "at", "cat", "head", "tail", "touch", "sleep", "wait", "watch", "link", "host",
          "write", "read", "split", "join", "date", "last", "look", "script", "type", "set", "tests", "tabs", "spaces"}

_NAME = re.compile(r"(?<![\w.\-/@])[a-z0-9][\w.+\-]*", re.I)
_NO = re.compile(r"(?:\bnot|\bnever(?:\s+(?:use|run|call|touch))?|\bno(?:\s+more)?|\binstead\s+of|\brather\s+than|\bover"
                 r"|\bavoid(?:\s+using)?|\bdon'?t(?:\s+(?:use|run|call))?|\bdo\s+not(?:\s+(?:use|run|call))?"
                 r"|\bstop\s+using|\bwithout|\bnor|\bban|\bdrop|\breplac(?:e|es|ed|ing)|\bremove)\s+(?:the\s+)?[`'\"]?$", re.I)
_YES = re.compile(r"(?:\b(?:always\s+|only\s+|we\s+|must\s+)?use|\busing|\bprefer|\bswitch(?:ed)?\s+to|\bmov(?:e|ed|ing)\s+to"
                  r"|\bwith|\bvia|\bstandardi[sz]e\s+on)\s+(?:the\s+)?[`'\"]?$", re.I)
_AND = re.compile(r",?\s*(?:or|and|nor)|,|/", re.I)
_NO_AFTER = re.compile(r"^[`'\"]?\s+(?:is|are)\s+(?:not\s+allowed|banned|forbidden|off[\s-]limits|never\s+used)", re.I)


def _on_path(name: str) -> bool:
    return bool(shutil.which(name))


def read_decision(text: str) -> tuple[list[str], list[str]]:
    return _read(text)[:2]


def _read(text: str) -> tuple[list[str], list[str], list[str]]:
    """(tools the sentence rules out, tools it says to use, other tools it names), as written. Both empty when it contradicts itself.

    A name counts as a tool when it is in the lists above, is written in `backticks`, or is ruled out by the
    sentence and is a program installed on this computer."""
    text = " ".join((text or "").split())
    banned, wanted, named, last_end, last = [], [], [], -1, None
    for m in _NAME.finditer(text):
        raw = m.group(0).rstrip(".+-").lower()
        name = ALIASES.get(raw, raw)
        before, after = text[max(0, m.start() - 40):m.start()], text[m.start() + len(raw):m.start() + len(raw) + 40]
        ticked = before.endswith("`") and after.startswith("`")
        if _NO.search(before) or _NO_AFTER.search(after):
            kind = "no"
        elif last and _AND.fullmatch(text[last_end:m.start()].strip(" `'\"")):
            kind = last              # "npm or yarn": the same as the one before
        elif _YES.search(before):
            kind = "yes"
        else:
            kind = None
        known = name in TOOLS and (name not in _WORDS or kind or ticked)
        if not (known or ticked or (kind == "no" and name not in _PLAIN and len(name) > 1 and _on_path(name))):
            if kind is None:
                continue             # an ordinary word; it does not end a list of tools
            kind = None
        if kind == "no" and name not in banned:
            banned.append(name)
        elif kind == "yes" and name not in wanted:
            wanted.append(name)
        elif kind is None and known:
            named.append(name)
        last_end, last = m.start() + len(raw), kind
    if set(banned) & set(wanted):
        return [], [], []
    return banned, wanted, named


def ruled_out(text: str) -> tuple[list[str], list[str]]:
    """(every tool the decision rules out, the tools it says to use): what it names, and the other tools that
    do the same job as one it says to use."""
    banned, wanted, named = _read(text)
    out = list(banned)
    for w in wanted:
        for group in GROUPS.values():
            if w in group:   # a tool the sentence names without ruling it out has some use here, so it stays
                out += [t for t in group if t not in wanted and t not in named and t not in out]
    return out, wanted


def plan(text: str, root: str | None = None) -> list[dict]:
    """The rules that enforce a decision: [{kind, pattern, reason}]. Empty when the decision is not about tools."""
    banned, wanted = ruled_out(text)
    if not banned:
        return []

    def programs(tool):
        return TOOLS.get(tool, {}).get("programs", (tool,))
    kept = {p for w in wanted for p in programs(w)}
    names = list(dict.fromkeys(p for b in banned for p in programs(b) if p not in kept))
    if not names:
        return []
    instead = f"use {' or '.join(wanted)} instead" if wanted else "this project does not use it"
    rules = [{"kind": "no-tool", "pattern": ",".join(names), "reason": instead}]
    locks = [lock for b in banned for lock in TOOLS.get(b, {}).get("locks", ())
             if not (root and os.path.exists(os.path.join(root, lock)))]
    if locks:
        rules.append({"kind": "must-pass", "pattern": " && ".join(f"test ! -e {lock}" for lock in locks),
                      "reason": f"{', '.join(locks)}: lock files of tools this project does not use"
                                + (f" ({instead})" if wanted else "")})
    return rules


def enforce_decision(db, actor: core.Actor, project, decision_id: int, root: str | None = None) -> list[guard.Rule]:
    """Add the rules for one approved decision; the ones it already has are left alone. Returns what was added."""
    d = db.execute("SELECT * FROM decisions WHERE id=? AND project_id=?", (decision_id, project["id"])).fetchone()
    if not d:
        raise core.NotFound(f"Decision {decision_id} is not in this project.")
    if d["status"] != "approved" or d["archived_at"]:
        raise core.Invalid(f"Decision {decision_id} is not approved, so it is not enforced.")
    have = {(r.kind, r.pattern) for r in guard.project_rules(db, project["id"])}
    added = []
    for r in plan(d["text"], root):
        if (r["kind"], r["pattern"]) in have:
            continue
        rid = guard.add_rule(db, actor, project, r["kind"], r["pattern"], reason=r["reason"], decision_id=d["id"])
        added.append(guard.Rule(rid, r["kind"], r["pattern"], r["reason"], d["id"], d["text"]))
    return added


def after_approval(db, actor: core.Actor, decision_id: int, root: str | None = None) -> list[guard.Rule]:
    """Called when a person approves a decision. Never raises: approving must not fail because of this."""
    try:
        d = db.execute("SELECT project_id FROM decisions WHERE id=?", (decision_id,)).fetchone()
        p = db.execute("SELECT * FROM projects WHERE id=?", (d["project_id"],)).fetchone()
        return enforce_decision(db, actor, p, decision_id, root)
    except (core.LedgerError, TypeError):
        return []


def unenforced(db, project_id: int) -> list:
    """Approved decisions that could be checked by code and have no rule yet."""
    linked = {r.decision_id for r in guard.project_rules(db, project_id) if r.decision_id}
    rows = db.execute("SELECT * FROM decisions WHERE project_id=? AND status='approved' AND archived_at IS NULL ORDER BY id",
                      (project_id,)).fetchall()
    return [d for d in rows if d["id"] not in linked and plan(d["text"])]
