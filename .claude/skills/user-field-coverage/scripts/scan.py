#!/usr/bin/env python3
"""Find ES|QL and EQL rules whose alerts would not carry user.name, user.id, or user.email.

Reads rule TOML files directly (stdlib only) and reports structural facts about each rule's
grouping. It does not decide whether adding the fields is safe; the skill's judgment steps do.

    scan.py --list-tags
    scan.py --tag "Domain: Identity" --exclude-tag vigilant.disabled
    scan.py --any-tag "Data Source: Okta" --any-tag "Data Source: Azure" --format json
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path

USER_FIELDS = ("user.name", "user.id", "user.email")

# Group keys that already name one user. Adding user.* to a group holding one of these
# should not split it. Substring match against the lowercase key.
PER_USER_PATTERNS = [
    r"(^|\.)user(?!_agent)(\.|_|$)",
    r"user_?identity",
    r"user_?name",
    r"user_?id",
    r"username",
    r"upn",
    r"email",
    r"actor",
    r"principal",
    r"session",
    r"caller",
    r"login",
]
# Fields that identify a person. A COUNT_DISTINCT of one of these counts users, unlike a session or user agent.
DISTINCT_USER_PATTERNS = [
    r"(^|\.)user\.(name|id|email|full_name)$",
    r"user_?principal",
    r"actor\.(id|alternate_id)$",
    r"upn",
    r"user_?name",
    r"user_?id",
    r"email",
    r"principal",
    r"user_identity\.(arn|principal_id|user_name)",
]
# A key that belongs to one process, and so to one user. Adding user.* should not split it.
DEPENDENT_PATTERNS = [r"entity_id$"]

ESQL_COMMANDS = (
    "inline stats",
    "inlinestats",
    "stats",
    "keep",
    "drop",
    "rename",
    "eval",
    "from",
    "ts",
    "row",
    "fork",
)


# --------------------------------------------------------------------------- lexing


def strip_comments(query: str, quotes: str) -> str:
    """Remove // and /* */ comments that sit outside string literals."""

    out: list[str] = []
    i, n = 0, len(query)
    while i < n:
        ch = query[i]
        if query.startswith('"""', i):
            end = query.find('"""', i + 3)
            end = n if end < 0 else end + 3
            out.append(query[i:end])
            i = end
        elif ch in quotes or ch == "`":
            j = i + 1
            while j < n and query[j] != ch:
                j += 2 if query[j] == "\\" and ch != "`" else 1
            out.append(query[i : j + 1])
            i = j + 1
        elif query.startswith("//", i):
            while i < n and query[i] != "\n":
                i += 1
        elif query.startswith("/*", i):
            end = query.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def mask(text: str, quotes: str) -> str:
    """Same length as text, with strings and anything inside brackets blanked to spaces.

    A regex run on the mask finds only top-level tokens; the match offsets index the original.
    """

    out = list(text)
    depth, i, n = 0, 0, len(text)
    while i < n:
        ch = text[i]
        if text.startswith('"""', i):
            end = text.find('"""', i + 3)
            end = n if end < 0 else end + 3
            out[i:end] = " " * (end - i)
            i = end
            continue
        if ch in quotes or ch == "`":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" and ch != "`" else 1
            out[i : j + 1] = " " * (min(j + 1, n) - i)
            i = j + 1
            continue
        if ch in "([{":
            depth += 1
            out[i] = " "
        elif ch in ")]}":
            depth = max(0, depth - 1)
            out[i] = " "
        elif depth:
            out[i] = " "
        i += 1
    return "".join(out)


def split_top(text: str, sep: str, quotes: str) -> list[str]:
    masked = mask(text, quotes)
    parts, start = [], 0
    for m in re.finditer(re.escape(sep), masked):
        parts.append(text[start : m.start()])
        start = m.end()
    parts.append(text[start:])
    return parts


def output_name(item: str, quotes: str) -> str:
    """Column an ES|QL item produces: the left side of `name = expr`, else the item itself."""

    item = item.strip()
    m = re.search(r"(?<![=!<>])=(?!=)", mask(item, quotes))
    if m:
        item = item[: m.start()].strip()
    return item.strip("`")


def covers(pattern: str, field: str) -> bool:
    pattern = pattern.strip().strip("`")
    return pattern == field or ("*" in pattern and fnmatch.fnmatchcase(field, pattern))


def key_hints(keys: list[str]) -> tuple[list[str], list[str]]:
    per_user, dependent = [], []
    for key in keys:
        low = key.lower()
        if any(re.search(p, low) for p in PER_USER_PATTERNS):
            per_user.append(key)
        elif any(re.search(p, low) for p in DEPENDENT_PATTERNS):
            dependent.append(key)
    return per_user, dependent


# --------------------------------------------------------------------------- ES|QL


def source_families(source: str) -> set[str]:
    """Integration package of each FROM pattern, or '(alerts)' for an alerts index.

    More than one family means the rows come from different data, so a user field may be set on
    some rows and not others. Same-package patterns, such as several Elastic Defend datasets, count as one.
    """

    families = set()
    for pattern in re.split(r"\s*,\s*", re.sub(r"(?i)\bmetadata\b.*$", "", source).strip()):
        pattern = pattern.strip().strip('"')
        if not pattern:
            continue
        if pattern.startswith(".") or "alerts" in pattern:
            families.add("(alerts)")
        else:
            families.add(re.sub(r"^[^-]*-", "", pattern).split(".")[0] or pattern)
    return families


def analyze_esql(query: str) -> dict:
    query = strip_comments(query, '"')
    segments = [s.strip() for s in split_top(query, "|", '"') if s.strip()]
    available = {f: True for f in USER_FIELDS}  # assumes the source index carries them
    stages: list[dict] = []
    projection_drops: list[str] = []
    source = ""
    metadata = False
    unsupported: list[str] = []

    for seg in segments:
        low = seg.lower()
        cmd = next((c for c in ESQL_COMMANDS if re.match(rf"{c}\b", low)), None)
        if cmd is None:
            continue
        body = seg[len(cmd) :].strip()
        if cmd in ("from", "ts"):
            source = " ".join(body.split())
            metadata = bool(re.search(r"\bmetadata\b", body, re.IGNORECASE))
        elif cmd == "fork":
            unsupported.append("FORK")
        elif cmd in ("stats", "inline stats", "inlinestats"):
            inline = cmd != "stats"
            by_match = re.search(r"\bby\b", mask(body, '"'), re.IGNORECASE)
            agg_text = body[: by_match.start()] if by_match else body
            by_text = body[by_match.end() :] if by_match else ""
            aggs = [output_name(i, '"') for i in split_top(agg_text, ",", '"') if i.strip()]
            keys = [output_name(i, '"') for i in split_top(by_text, ",", '"') if i.strip()]
            outputs = set(aggs) | set(keys)
            # a rule that counts distinct users per some other key is built around NOT having a user in its group
            counted = [
                m.group(1).strip().strip("`")
                for item in split_top(agg_text, ",", '"')
                for m in re.finditer(r"(?i)\bcount_distinct\s*\(\s*([^),]+)", item)
            ]
            counts_users = [f for f in counted if any(re.search(p, f.lower()) for p in DISTINCT_USER_PATTERNS)]
            # INLINE STATS keeps every input column, so it never loses a user field.
            missing = [] if inline else [f for f in USER_FIELDS if f not in outputs]
            stage = {
                "command": "INLINE STATS" if inline else "STATS",
                "group_keys": keys,
                "aggregates": aggs,
                "user_fields_missing": missing,
                "counts_distinct_users": counts_users,
            }
            stage["per_user_keys"], stage["dependent_keys"] = key_hints(keys)
            stages.append(stage)
            for f in USER_FIELDS:
                if not inline:
                    available[f] = f in outputs
                elif f in outputs:
                    available[f] = True
        elif cmd == "keep":
            patterns = [p for p in split_top(body, ",", '"') if p.strip()]
            for f in USER_FIELDS:
                if not any(covers(p, f) for p in patterns):
                    available[f] = False
                    projection_drops.append((len(stages), f"KEEP removes {f}"))
        elif cmd == "drop":
            patterns = [p for p in split_top(body, ",", '"') if p.strip()]
            for f in USER_FIELDS:
                if any(covers(p, f) for p in patterns):
                    available[f] = False
                    projection_drops.append((len(stages), f"DROP removes {f}"))
        elif cmd == "rename":
            for item in split_top(body, ",", '"'):
                m = re.match(r"\s*(.+?)\s+as\s+(.+?)\s*$", item, re.IGNORECASE | re.DOTALL)
                old, new = (m.group(1), m.group(2)) if m else (None, None)
                if not m and "=" in item:
                    new, old = (s.strip() for s in item.split("=", 1))
                for f in USER_FIELDS:
                    if old and old.strip("`") == f:
                        available[f] = False
                        projection_drops.append((len(stages), f"RENAME moves {f}"))
                    if new and new.strip("`") == f:
                        available[f] = True
        elif cmd == "eval":
            for item in split_top(body, ",", '"'):
                name = output_name(item, '"')
                if name in available:
                    available[name] = True

    aggregating = bool(stages)
    # say where each drop sits: one before an aggregation also has to change, or the aggregation cannot see the field
    projection_drops = [
        f"{text} {'before STATS #' + str(at + 1) if at < len(stages) else 'after the last aggregation' if stages else ''}".strip()
        for at, text in projection_drops
    ]
    final_missing = [f for f in USER_FIELDS if not available[f]]
    return {
        "source": source,
        "metadata_fields": metadata,
        "source_families": sorted(source_families(source)),
        "aggregating": aggregating,
        "stages": stages,
        "final_user_fields_missing": final_missing,
        "projection_drops": projection_drops,
        "unsupported": unsupported,
    }


# --------------------------------------------------------------------------- EQL


def eql_blocks(query: str) -> list[tuple[str, str]]:
    """Split a sequence or sample into ('text', ...) between-segments and ('block', ...) bracket bodies."""

    out: list[tuple[str, str]] = []
    n, text_start = len(query), 0
    depth = 0
    j = 0
    while j < n:
        ch = query[j]
        if query.startswith('"""', j):
            end = query.find('"""', j + 3)
            j = n if end < 0 else end + 3
            continue
        if ch in "\"'`":
            k = j + 1
            while k < n and query[k] != ch:
                k += 2 if query[k] == "\\" and ch != "`" else 1
            j = k + 1
            continue
        if ch == "[" and depth == 0:
            out.append(("text", query[text_start:j]))
            block_start = j + 1
            depth = 1
        elif ch == "[":
            depth += 1
        elif ch == "]" and depth:
            depth -= 1
            if depth == 0:
                out.append(("block", query[block_start:j]))
                text_start = j + 1
        j += 1
    out.append(("text", query[text_start:]))
    return out


def step_source_hints(block: str) -> list[str]:
    """Datasets, or the alert marker, a sequence step reads. Steps that differ cannot share a user key safely."""

    hints = set(re.findall(r"(?:data_stream\.dataset|event\.dataset)\s*(?:==|:)\s*\(?\s*\"([^\"]+)\"", block))
    if re.search(r"\bsignal\.|kibana\.alert\.", block):
        hints.add("(alerts)")
    return sorted(hints)


def parse_keys(text: str) -> list[str]:
    text = re.split(r"\bwith\b", text, maxsplit=1, flags=re.IGNORECASE)[0]
    return [k.strip().strip("`") for k in split_top(text, ",", "\"'") if k.strip()]


def analyze_eql(query: str) -> dict:
    query = strip_comments(query, "\"'")
    m = re.match(r"\s*(sequence|sample)\b", query, re.IGNORECASE)
    if not m:
        return {"shape": "event", "aggregating": False, "stages": [], "final_user_fields_missing": []}
    shape = m.group(1).lower()
    parts = eql_blocks(query)
    header = parts[0][1][m.end() :]
    hm = re.match(r"\s*by\s+(.+)", header, re.IGNORECASE | re.DOTALL)
    top_keys = parse_keys(hm.group(1)) if hm else []
    step_keys: list[list[str]] = []
    # a text segment after a block that starts with `by` holds that step's keys
    for idx, (kind, text) in enumerate(parts):
        if kind == "text" and idx > 0:
            sm = re.match(r"\s*by\s+(.+)", text, re.IGNORECASE | re.DOTALL)
            step_keys.append(parse_keys(sm.group(1)) if sm else [])
    blocks = [text for kind, text in parts if kind == "block"]
    step_sources = [step_source_hints(b) for b in blocks]
    named = set(top_keys)
    for keys in step_keys:
        named.update(keys)
    missing = [f for f in USER_FIELDS if f not in named]
    per_user, dependent = key_hints(sorted(named))
    return {
        "shape": shape,
        "aggregating": True,
        "stages": [
            {
                "command": shape.upper(),
                "group_keys": top_keys,
                "step_keys": step_keys,
                "steps": len(blocks),
                "step_sources": step_sources,
                "mixed_sources": len({tuple(h) for h in step_sources}) > 1,
                "user_fields_missing": missing,
                "per_user_keys": per_user,
                "dependent_keys": dependent,
            }
        ],
        "final_user_fields_missing": missing,
    }


# --------------------------------------------------------------------------- verdicts


def verdict(facts: dict) -> str:
    """Structural verdict. `likely-safe` and `review` still need the skill's judgment steps."""

    if not facts["aggregating"]:
        return "non-aggregating-keep" if facts.get("projection_drops") else "non-aggregating"
    if not facts["final_user_fields_missing"]:
        return "has-user-fields"
    if facts.get("unsupported"):
        return "review"
    edit = [s for s in facts["stages"] if s["user_fields_missing"]]
    if not edit:
        return "projection-drops-user"
    if any(s.get("counts_distinct_users") for s in edit):
        return "counts-distinct-users"
    for stage in edit:
        if not stage["group_keys"] and not stage.get("step_keys"):
            return "no-group-keys"
    if any(s.get("mixed_sources") for s in edit) or len(facts.get("source_families", [])) > 1:
        return "review"
    if all(s["per_user_keys"] or s["dependent_keys"] for s in edit):
        return "likely-safe"
    return "review"


# --------------------------------------------------------------------------- driver


def load_rules(roots: list[Path], langs: set[str]):
    for root in roots:
        for path in sorted(root.rglob("*.toml")):
            try:
                data = tomllib.loads(path.read_text())
            except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
                print(f"skip {path}: {exc}", file=sys.stderr)
                continue
            rule = data.get("rule", {})
            if rule.get("language") in langs and rule.get("query"):
                yield path, rule


def tag_selected(tags: list[str], args) -> bool:
    low = {t.lower() for t in tags}
    if any(t.lower() not in low for t in args.tag):
        return False
    if args.any_tag and not any(t.lower() in low for t in args.any_tag):
        return False
    if any(t.lower() in low for t in args.exclude_tag):
        return False
    if args.tag_prefix and not any(t.lower().startswith(p.lower()) for t in tags for p in args.tag_prefix):
        return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", type=Path, default=Path.cwd(), help="detection-rules checkout (default: cwd)")
    ap.add_argument("--dir", action="append", default=[], help="rule directory under --repo; repeatable (default: rules, rules_building_block)")
    ap.add_argument("--tag", action="append", default=[], help="require this exact tag; repeatable, all must match")
    ap.add_argument("--any-tag", action="append", default=[], help="require at least one of these tags; repeatable")
    ap.add_argument("--exclude-tag", action="append", default=[], help="drop rules carrying this tag; repeatable")
    ap.add_argument("--tag-prefix", action="append", default=[], help='require a tag starting with this, e.g. "Data Source:"; repeatable')
    ap.add_argument("--path", help="glob on the rule path relative to --repo, e.g. 'rules/integrations/okta/*'")
    ap.add_argument("--language", choices=["esql", "eql"], action="append", help="restrict to one language; repeatable")
    ap.add_argument("--all", action="store_true", help="also list rules that need no change")
    ap.add_argument("--format", choices=["table", "json"], default="table")
    ap.add_argument("--list-tags", action="store_true", help="count tags across ES|QL and EQL rules, then exit")
    args = ap.parse_args()

    repo = args.repo.resolve()
    roots = [repo / d for d in (args.dir or ["rules", "rules_building_block"])]
    langs = set(args.language or ["esql", "eql"])
    if args.list_tags:
        counts: Counter[str] = Counter()
        for _, rule in load_rules(roots, langs):
            counts.update(rule.get("tags", []))
        for tag, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"{count:5d}  {tag}")
        return 0

    results = []
    for path, rule in load_rules(roots, langs):
        rel = path.relative_to(repo).as_posix()
        if args.path and not fnmatch.fnmatch(rel, args.path):
            continue
        tags = rule.get("tags", [])
        if not tag_selected(tags, args):
            continue
        facts = analyze_esql(rule["query"]) if rule["language"] == "esql" else analyze_eql(rule["query"])
        facts.update(
            path=rel,
            name=rule.get("name"),
            rule_id=rule.get("rule_id"),
            language=rule["language"],
            building_block=bool(rule.get("building_block_type")),
            tags=tags,
        )
        facts["verdict"] = verdict(facts)
        results.append(facts)

    quiet = {"has-user-fields", "non-aggregating"}
    shown = [r for r in results if args.all or r["verdict"] not in quiet]

    if args.format == "json":
        json.dump({"scanned": len(results), "rules": shown}, sys.stdout, indent=2)
        print()
        return 0

    tally = Counter(r["verdict"] for r in results)
    print(f"scanned {len(results)} rules: " + ", ".join(f"{v}={c}" for v, c in sorted(tally.items())))
    order = ["likely-safe", "review", "counts-distinct-users", "no-group-keys", "projection-drops-user", "non-aggregating-keep", "has-user-fields", "non-aggregating"]
    for v in order:
        group = [r for r in shown if r["verdict"] == v]
        if not group:
            continue
        print(f"\n## {v} ({len(group)})")
        for r in group:
            print(f"- {r['path']}  [{r['language']}{', building block' if r['building_block'] else ''}]  {r['name']}")
            for s in r["stages"]:
                if not s["user_fields_missing"] and v not in ("has-user-fields",):
                    continue
                keys = ", ".join(s["group_keys"]) or "(none)"
                if s.get("counts_distinct_users"):
                    keys += f"  [counts distinct: {', '.join(s['counts_distinct_users'])}]"
                extra = f"; step by: {s['step_keys']}" if s.get("step_keys") and any(s["step_keys"]) else ""
                if s.get("mixed_sources"):
                    extra += f"; steps read different sources: {s['step_sources']}"
                hint = s["per_user_keys"] + s["dependent_keys"]
                print(f"    {s['command']} by {keys}{extra}  missing: {', '.join(s['user_fields_missing']) or '-'}" + (f"  per-user-looking: {', '.join(hint)}" if hint else ""))
            if len(r.get("source_families", [])) > 1:
                print(f"    reads several sources: {', '.join(r['source_families'])}")
            for d in r.get("projection_drops", []):
                print(f"    {d}")
            for u in r.get("unsupported", []):
                print(f"    unsupported command: {u}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
