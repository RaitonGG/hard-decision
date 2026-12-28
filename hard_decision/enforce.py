"""Turning an approved decision into rules that code checks.

"Use pnpm, not npm" is a preference an agent can forget. Read as "the programs npm and npx may not run here",
it is a rule the hook refuses every time. This module does that reading with fixed patterns and a fixed list
of tools: the same sentence always gives the same rules, and a sentence it does not understand gives none.
No model is asked.
"""
from __future__ import annotations

import os
import re

from . import core, guard

# Tools a decision can name. programs: what is refused when the tool is ruled out. locks: the files only that
# tool writes, so their presence shows it ran even when no command named it.
TOOLS = {
    "npm": {"programs": ("npm", "npx"), "locks": ("package-lock.json",)},
    "npx": {"programs": ("npx",)},
    "pnpm": {"programs": ("pnpm", "pnpx"), "locks": ("pnpm-lock.yaml",)},
    "yarn": {"programs": ("yarn",), "locks": ("yarn.lock",)},
    "bun": {"programs": ("bun", "bunx"), "locks": ("bun.lockb", "bun.lock")},
    "deno": {"programs": ("deno",)},
    "pip": {"programs": ("pip", "pip3")},
    "pip3": {"programs": ("pip", "pip3")},
    "uv": {"programs": ("uv", "uvx"), "locks": ("uv.lock",)},
    "poetry": {"programs": ("poetry",), "locks": ("poetry.lock",)},
    "pipenv": {"programs": ("pipenv",), "locks": ("Pipfile.lock",)},
    "conda": {"programs": ("conda", "mamba")},
    "apt": {"programs": ("apt", "apt-get")},
    "apt-get": {"programs": ("apt", "apt-get")},
}
for _name in ("brew", "sudo", "curl", "wget", "docker", "podman", "docker-compose", "kubectl", "helm", "terraform",
              "jest", "vitest", "mocha", "pytest", "eslint", "prettier", "biome", "ruff", "flake8", "pylint", "mypy",
              "pyright", "webpack", "vite", "rollup", "esbuild", "tsc", "cargo", "gradle", "mvn", "rsync", "scp"):
    TOOLS.setdefault(_name, {"programs": (_name,)})

_NAME = re.compile(r"(?<![\w.\-/@])(" + "|".join(sorted(map(re.escape, TOOLS), key=len, reverse=True)) + r")(?![\w\-/]|\.\w)", re.I)
_NO = re.compile(r"(?:\bnot|\bnever(?:\s+(?:use|run|call|touch))?|\bno(?:\s+more)?|\binstead\s+of|\brather\s+than|\bover"
                 r"|\bavoid(?:\s+using)?|\bdon'?t(?:\s+(?:use|run|call))?|\bdo\s+not(?:\s+(?:use|run|call))?"
                 r"|\bstop\s+using|\bwithout|\bnor|\bban|\bdrop|\breplac(?:e|es|ed|ing)|\bremove)\s+(?:the\s+)?[`'\"]?$", re.I)
_YES = re.compile(r"(?:\buse|\busing|\bprefer|\bwith|\bto|\bvia|\bonly|\bis|\bbe)\s+(?:the\s+)?[`'\"]?$", re.I)
_AND = re.compile(r",?\s*(?:or|and|nor)|,|/", re.I)
_NO_AFTER = re.compile(r"^[`'\"]?\s+(?:is|are)\s+(?:not\s+allowed|banned|forbidden|off[\s-]limits|never\s+used)", re.I)


def read_decision(text: str) -> tuple[list[str], list[str]]:
    """(tools the sentence rules out, tools it says to use). Both empty when it names no tool it rules out."""
    text = " ".join((text or "").split())
    banned, wanted, last_end, last = [], [], -1, None
    for m in _NAME.finditer(text):
        name, before = m.group(1).lower(), text[max(0, m.start() - 40):m.start()]
        if _NO.search(before) or _NO_AFTER.search(text[m.end():m.end() + 40]):
            kind = "no"
        elif last and _AND.fullmatch(text[last_end:m.start()].strip(" `'\"")):
            kind = last              # "npm or yarn": the same as the one before
        elif _YES.search(before):
            kind = "yes"
        else:
            kind = None
        if kind == "no" and name not in banned:
            banned.append(name)
        elif kind == "yes" and name not in wanted:
            wanted.append(name)
        last_end, last = m.end(), kind
    if not banned or set(banned) & set(wanted):
        return [], []
    return banned, wanted


def plan(text: str, root: str | None = None) -> list[dict]:
    """The rules that enforce a decision: [{kind, pattern, reason}]. Empty when the decision is not about tools."""
    banned, wanted = read_decision(text)
    if not banned:
        return []
    kept = {p for w in wanted for p in TOOLS[w]["programs"]}
    programs = [p for b in banned for p in TOOLS[b]["programs"] if p not in kept]
    programs = list(dict.fromkeys(programs))
    instead = f"use {' or '.join(wanted)} instead" if wanted else "this project does not use it"
    rules = [{"kind": "no-tool", "pattern": ",".join(programs), "reason": instead}]
    for b in banned:
        for lock in TOOLS[b].get("locks", ()):
            why = f"{lock} is written by {b}, which this project does not use"
            rules.append({"kind": "no-edit", "pattern": lock, "reason": why})
            if not (root and os.path.exists(os.path.join(root, lock))):
                rules.append({"kind": "must-pass", "pattern": f"test ! -e {lock}", "reason": why})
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
