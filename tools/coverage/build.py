#!/usr/bin/env python3
"""Builds coverage/index.html, the AI security coverage map. Standard library only.

  python3 tools/coverage/build.py refresh [--from-dir DIR] [--date YYYY-MM-DD]
      Reads the framework sources (MITRE ATLAS, OWASP, Google SAIF) and rewrites sources.json.
  python3 tools/coverage/build.py check [--repos-dir DIR] [--overlay FILE]
      Checks matrix.json against sources.json. With --repos-dir, also checks that every
      evidence path exists in a checkout of the repo (DIR/<repo>/<path>).
  python3 tools/coverage/build.py build [--repos-dir DIR] [--overlay FILE]
      Runs check, then writes coverage/index.html.
  python3 tools/coverage/build.py report --overlay FILE --out FILE [--repos-dir DIR]
      Writes an internal Markdown report that also counts the private repos in the overlay.
      The overlay is never committed. With --overlay, check and build also fail if a private
      repo name appears anywhere in matrix.json or the page.

See tools/coverage/README.md.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import html
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SOURCES_PATH = HERE / "sources.json"
MATRIX_PATH = HERE / "matrix.json"
PAGE_PATH = ROOT / "coverage" / "index.html"

GITHUB = "https://github.com/andrewgoldsteinnj-code"
SITE_REPO_URL = GITHUB + "/andrewgoldsteinnj-code.github.io"
ATLAS_RAW = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/"

# Each source the map checks IDs against. "file" is the name refresh --from-dir reads.
SOURCES = {
    "atlas": {"label": "MITRE ATLAS techniques", "file": "atlas.yaml"},
    "atlas_mitigations": {"label": "MITRE ATLAS mitigations", "file": "atlas.yaml"},
    "owasp_llm_2025": {
        "label": "OWASP Top 10 for LLM Applications 2025",
        "url": "https://genai.owasp.org/llm-top-10/",
        "file": "owasp_llm_2025.html",
        "pattern": r"^(LLM\d{2}:2025)\s+(.+)$",
        "edition": "2025",
    },
    "owasp_llm_2026": {
        "label": "OWASP Top 10 for LLM Applications 2026",
        "url": "https://genai.owasp.org/top-10-for-llm-applications-2026/",
        "file": "owasp_llm_2026.html",
        "pattern": r"^(LLM\d{2}:2026)\s+(.+)$",
        "edition": "2026",
    },
    "owasp_agentic_2026": {
        "label": "OWASP Top 10 for Agentic Applications 2026",
        "url": "https://genai.owasp.org/top-10-for-agentic-applications-2026/",
        "file": "owasp_agentic_2026.html",
        "pattern": r"^(ASI\d{2}):\s+(.+)$",
        "edition": "2026",
    },
    "saif": {
        "label": "Google Secure AI Framework (SAIF) risks",
        "url": "https://saif.google/secure-ai-framework/risks",
        "file": "saif.html",
        "edition": "risk list, no numbered IDs",
    },
}
# Order the ID groups are shown in on the page.
ID_ORDER = ("owasp_llm_2025", "owasp_llm_2026", "owasp_agentic_2026", "atlas", "atlas_mitigations", "saif")
# Every entry of these lists must appear in at least one row. ATLAS is too large to require it.
MUST_BE_MAPPED = ("owasp_llm_2025", "owasp_llm_2026", "owasp_agentic_2026", "saif")

KINDS = {
    "attack_defense": "Attack and control tested",
    "defense": "Control built and tested",
    "detection": "Detection rules",
    "measure": "Measured on models",
    "assessment": "Assessment tool",
    "exercise": "Tabletop exercise",
    "review": "Review questionnaire",
}
STATUS_LABEL = {"tested": "Tested", "partly": "Partly", "not_yet": "Not yet"}
STATUS_ORDER = ("tested", "partly", "not_yet")
RESERVED_IDS = {"read", "map", "beyond", "sources", "limits"}

CSP = (
    "default-src 'none'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
    "img-src 'self' data: https://agoldstein.goatcounter.com; script-src 'self' https://gc.zgo.at; "
    "connect-src https://agoldstein.goatcounter.com; media-src 'self'; base-uri 'none'; form-action 'none'"
)
FAVICON = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
    "%3Crect width='32' height='32' rx='6' fill='%231e3a8a'/%3E%3Ctext x='16' y='22' "
    "font-family='sans-serif' font-size='15' font-weight='700' fill='%23ffffff' "
    "text-anchor='middle'%3EAG%3C/text%3E%3C/svg%3E"
)

_PATH_OK = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._/@+-]*$")
_DASHES = ("\u2014", "\u2013")


# ---------------------------------------------------------------------------
# Parsers. Each takes the text of a source and returns {id: name}.
# ---------------------------------------------------------------------------

_TOP_KEY = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):")
_ATLAS_ID = re.compile(r"^  (AML\.[TM]\d{4}(?:\.\d{3})?):\s*$")
_NAME = re.compile(r"^    name:[ \t]*(.*)$")
_ATLAS_VERSION = re.compile(r"^  version:\s*'?([0-9][0-9.]*)'?\s*$", re.M)
_ATLAS_FORMAT = re.compile(r"^format-version:\s*'?([0-9][0-9.]*)'?\s*$", re.M)


def _scalar(parts):
    """Decode a one-line or wrapped YAML scalar the way ATLAS writes them."""
    text = " ".join(p.strip() for p in parts).strip()
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return json.loads(text)
    return text


def parse_atlas(text):
    """Return {"techniques": {id: name}, "mitigations": {id: name}} from an ATLAS v6 data file.

    A line scan, not a YAML parser, so the tool needs no library. refresh checks the format
    version, and the unit tests pin the layout this relies on."""
    fmt = _ATLAS_FORMAT.search(text[:400])
    if not fmt or fmt.group(1).split(".")[0] != "6":
        raise ValueError("ATLAS file is not format 6.x; the line scan in parse_atlas must be checked")
    out = {"techniques": {}, "mitigations": {}}
    section = None
    current = None
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        top = _TOP_KEY.match(line)
        if top:
            section = top.group(1)
            current = None
        elif section in out:
            m = _ATLAS_ID.match(line)
            if m:
                current = m.group(1)
            else:
                n = _NAME.match(line)
                if n and current:
                    parts = [n.group(1)]
                    while i + 1 < len(lines) and lines[i + 1].startswith("      "):
                        i += 1
                        parts.append(lines[i])
                    out[section][current] = _scalar(parts)
                    current = None
        i += 1
    return out


def atlas_release(text):
    m = _ATLAS_VERSION.search(text[:2000])
    if not m:
        raise ValueError("no release version found at the top of the ATLAS file")
    return m.group(1)


def atlas_parent(atlas_id):
    m = re.match(r"^(AML\.T\d{4})\.\d{3}$", atlas_id)
    return m.group(1) if m else None


def _version_key(text):
    return tuple(int(x) for x in text.split("."))


def parse_manifest(text):
    """Return the newest release in ATLAS's dist/manifest.yaml: release, released, path."""
    best = None
    for block in re.split(r"(?m)^- release:", text)[1:]:
        release = block.split("\n", 1)[0].strip().strip("'\"")
        date = re.search(r"release-date:\s*'?([0-9-]+)'?", block)
        paths = re.findall(r"format-version:\s*'?([0-9.]+)'?\s*\n\s*path:\s*(\S+)", block)
        if not (release and date and paths):
            continue
        path = max(paths, key=lambda p: _version_key(p[0]))[1]
        key = _version_key(release)
        if best is None or key > best[0]:
            best = (key, release, date.group(1), path)
    if best is None:
        raise ValueError("no releases found in the ATLAS manifest")
    return {"release": best[1], "released": best[2], "path": best[3]}


_OWASP_TITLE = re.compile(r'class="eael-entry-title"><a [^>]*?title="([^"]+)"')


def parse_owasp(page, id_pattern):
    """Return {id: name} for the list entries on a genai.owasp.org page."""
    pattern = re.compile(id_pattern)
    found = {}
    for raw in _OWASP_TITLE.findall(page):
        m = pattern.match(html.unescape(raw).strip())
        if m:
            found[m.group(1)] = m.group(2).strip()
    return found


_SAIF_RISK = re.compile(r'glue-expansion-panel__header-text">\s*([^<]+?)\s*</span>')


def parse_saif(page):
    """Return {name: name} for the risks on saif.google. SAIF risks have no numbered IDs."""
    names = []
    for raw in _SAIF_RISK.findall(page):
        name = html.unescape(raw).strip()
        if name and name not in names:
            names.append(name)
    return {n: n for n in names}


# ---------------------------------------------------------------------------
# refresh: read the sources and write sources.json
# ---------------------------------------------------------------------------

def _fetch(url):
    if not url.startswith("https://"):
        raise ValueError(f"refusing to fetch a URL that is not https: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "coverage-map-refresh"})
    # nosemgrep: dynamic-urllib-use-detected  (the scheme is checked to be https just above)
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def _digest(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def build_sources(read, retrieved):
    """read(file_name, url) returns bytes. Returns the object saved as sources.json."""
    manifest = parse_manifest(read("manifest.yaml", ATLAS_RAW + "manifest.yaml").decode("utf-8"))
    atlas_url = ATLAS_RAW + manifest["path"]
    atlas_bytes = read(SOURCES["atlas"]["file"], atlas_url)
    atlas_text = atlas_bytes.decode("utf-8")
    found = atlas_release(atlas_text)
    if found != manifest["release"]:
        raise SystemExit(f"ATLAS file is release {found} but the manifest says {manifest['release']} is the latest")
    parsed = parse_atlas(atlas_text)
    atlas_common = {"url": atlas_url, "release": found, "released": manifest["released"], **_digest(atlas_bytes)}

    def atlas_entries(names):
        out = {}
        for atlas_id in sorted(names):
            entry = {"name": names[atlas_id]}
            parent = atlas_parent(atlas_id)
            if parent:
                entry["parent"] = parent
            out[atlas_id] = entry
        return out

    sources = {
        "atlas": {"label": SOURCES["atlas"]["label"], **atlas_common, "entries": atlas_entries(parsed["techniques"])},
        "atlas_mitigations": {
            "label": SOURCES["atlas_mitigations"]["label"],
            **atlas_common,
            "entries": atlas_entries(parsed["mitigations"]),
        },
    }
    for key in ("owasp_llm_2025", "owasp_llm_2026", "owasp_agentic_2026"):
        spec = SOURCES[key]
        data = read(spec["file"], spec["url"])
        names = parse_owasp(data.decode("utf-8", errors="replace"), spec["pattern"])
        sources[key] = {
            "label": spec["label"], "url": spec["url"], "release": spec["edition"], **_digest(data),
            "entries": {i: {"name": names[i]} for i in sorted(names)},
        }
    spec = SOURCES["saif"]
    data = read(spec["file"], spec["url"])
    names = parse_saif(data.decode("utf-8", errors="replace"))
    sources["saif"] = {
        "label": spec["label"], "url": spec["url"], "release": spec["edition"], **_digest(data),
        "entries": {n: {"name": n} for n in names},
    }
    for key, value in sources.items():
        if not value["entries"]:
            raise SystemExit(f"{key}: the parser found no entries. The page layout may have changed.")
    return {"schema": 1, "retrieved": retrieved, "sources": sources}


def refresh(from_dir, retrieved):
    def read(name, url):
        if from_dir:
            return (Path(from_dir) / name).read_bytes()
        return _fetch(url)

    sources = build_sources(read, retrieved)
    SOURCES_PATH.write_text(dump_json(sources), encoding="utf-8")
    for key, value in sources["sources"].items():
        print(f"{key}: {len(value['entries'])} entries, release {value.get('release')}")


# ---------------------------------------------------------------------------
# Loading, status and validation
# ---------------------------------------------------------------------------

def dump_json(obj):
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def row_status(entries):
    kinds = {e["kind"] for e in entries}
    if "attack_defense" in kinds:
        return "tested"
    return "partly" if entries else "not_yet"


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def _check_entry(entry, where, repos, err):
    if not isinstance(entry, dict):
        err(f"{where}: entry must be an object")
        return
    if entry.get("repo") not in repos:
        err(f"{where}: repo {entry.get('repo')!r} is not in repos")
    if entry.get("kind") not in KINDS:
        err(f"{where}: kind {entry.get('kind')!r} is not one of {sorted(KINDS)}")
    what = entry.get("what")
    if not isinstance(what, str) or not what.strip():
        err(f"{where}: what must be a sentence")
    elif len(what) > 320:
        err(f"{where}: what is {len(what)} characters; keep it under 320")
    evidence = entry.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        err(f"{where}: evidence must be a non-empty list of paths")
        return
    for path in evidence:
        if not isinstance(path, str) or not _PATH_OK.match(path) or ".." in path.split("/"):
            err(f"{where}: bad evidence path {path!r}")


def _check_evidence_exists(entry, where, repos_dir, err):
    repo = entry.get("repo")
    base = Path(repos_dir) / str(repo)
    if not base.is_dir():
        err(f"{where}: no checkout of {repo} in {repos_dir}")
        return
    for path in entry.get("evidence", []):
        if isinstance(path, str) and _PATH_OK.match(path) and not (base / path).exists():
            err(f"{where}: {repo}/{path} does not exist")


def validate(matrix, sources, repos_dir=None, site_root=None):
    """Return a list of problems. An empty list means the matrix can be published."""
    errors = []
    err = errors.append
    if matrix.get("schema") != 1:
        err("matrix.json: schema must be 1")
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", str(matrix.get("checked", ""))):
        err("matrix.json: checked must be a date, YYYY-MM-DD")
    if "reviewed" in matrix and not isinstance(matrix["reviewed"], bool):
        err("matrix.json: reviewed must be true or false")
    known = sources.get("sources", {})
    repos = matrix.get("repos", {})
    for name, repo in repos.items():
        if not re.match(r"^[a-z0-9][a-z0-9-]*$", name):
            err(f"repos: bad repo name {name!r}")
        if not isinstance(repo, dict) or not repo.get("name") or repo.get("public") is not True:
            err(f"repos.{name}: needs a name and public: true (private repos belong in the overlay)")
        elif "commit" in repo and not re.match(r"^[0-9a-f]{40}$", str(repo["commit"])):
            err(f"repos.{name}: commit must be the full 40 character SHA the paths were checked at")
        if site_root is not None and not (Path(site_root) / "projects" / name / "index.html").exists():
            err(f"repos.{name}: no project page at projects/{name}/")
    rows = matrix.get("rows", [])
    if not rows:
        err("matrix.json: no rows")
    seen_rows = set()
    mapped = {key: set() for key in MUST_BE_MAPPED}
    for row in rows:
        rid = row.get("id", "?")
        where = f"row {rid}"
        if not re.match(r"^[a-z0-9][a-z0-9-]*$", str(rid)) or rid in RESERVED_IDS or rid in seen_rows:
            err(f"{where}: id must be unique, kebab-case and not one of {sorted(RESERVED_IDS)}")
        seen_rows.add(rid)
        for field in ("title", "short", "summary"):
            if not isinstance(row.get(field), str) or not row[field].strip():
                err(f"{where}: {field} must be text")
        total_ids = 0
        for src, ids in row.get("ids", {}).items():
            if src not in SOURCES:
                err(f"{where}: unknown source {src!r}")
                continue
            if not isinstance(ids, list) or len(set(ids)) != len(ids):
                err(f"{where}: ids.{src} must be a list without repeats")
                continue
            for value in ids:
                total_ids += 1
                if value not in known.get(src, {}).get("entries", {}):
                    err(f"{where}: {src} id {value!r} is not in sources.json")
                elif src in mapped:
                    mapped[src].add(value)
        if total_ids == 0:
            err(f"{where}: needs at least one framework ID")
        entries = row.get("entries", [])
        for n, entry in enumerate(entries, 1):
            _check_entry(entry, f"{where} entry {n}", repos, err)
            if repos_dir:
                _check_evidence_exists(entry, f"{where} entry {n}", repos_dir, err)
        if not entries and not (isinstance(row.get("gap"), str) and row["gap"].strip()):
            err(f"{where}: a row with no projects needs a gap sentence saying what a project would do")
    for src, ids in mapped.items():
        for value in known.get(src, {}).get("entries", {}):
            if value not in ids:
                err(f"{SOURCES[src]['label']}: {value!r} is not in any row")
    beyond_ids = set()
    for item in matrix.get("beyond", []):
        bid = item.get("id", "?")
        where = f"beyond {bid}"
        if bid in beyond_ids or bid in seen_rows:
            err(f"{where}: id repeats")
        beyond_ids.add(bid)
        for field in ("title", "summary"):
            if not isinstance(item.get(field), str) or not item[field].strip():
                err(f"{where}: {field} must be text")
        if not item.get("entries"):
            err(f"{where}: needs entries")
        for n, entry in enumerate(item.get("entries", []), 1):
            _check_entry(entry, f"{where} entry {n}", repos, err)
            if repos_dir:
                _check_evidence_exists(entry, f"{where} entry {n}", repos_dir, err)
    for text in _strings(matrix):
        if any(d in text for d in _DASHES):
            err(f"matrix.json: a dash character in {text[:60]!r}; use a comma, colon or period")
    return errors


def validate_overlay(overlay, matrix, repos_dir=None):
    """The overlay adds private repos and entries. It is never committed."""
    errors = []
    err = errors.append
    private = overlay.get("repos", {})
    for name, repo in private.items():
        if name in matrix.get("repos", {}):
            err(f"overlay repos.{name}: already a public repo")
        if not isinstance(repo, dict) or not repo.get("name") or repo.get("public") is not False:
            err(f"overlay repos.{name}: needs a name and public: false")
    row_ids = {r["id"] for r in matrix.get("rows", [])}
    for rid, entries in overlay.get("entries", {}).items():
        if rid not in row_ids:
            err(f"overlay entries: no row {rid!r}")
        for n, entry in enumerate(entries, 1):
            where = f"overlay {rid} entry {n}"
            _check_entry(entry, where, private, err)
            if repos_dir:
                _check_evidence_exists(entry, where, repos_dir, err)
    return errors


def leak_check(private_names, *texts):
    """Fail if a private repo name appears in anything that will be published."""
    errors = []
    for name in private_names:
        for label, text in texts:
            if name.lower() in text.lower():
                errors.append(f"private repo name {name!r} appears in {label}")
    return errors


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------

def esc(value):
    return html.escape(str(value), quote=True)


def evidence_url(repo, path):
    kind = "tree" if path.endswith("/") else "blob"
    return f"{GITHUB}/{repo}/{kind}/main/{path.rstrip('/')}"


def _join(names):
    names = list(names)
    if len(names) <= 1:
        return "".join(names)
    return ", ".join(names[:-1]) + " and " + names[-1]


def id_label(sources, src, value):
    entry = sources["sources"][src]["entries"][value]
    name = entry["name"]
    parent = entry.get("parent")
    if parent:
        name = f"{sources['sources'][src]['entries'][parent]['name']}: {name}"
    return name


def badge(status):
    return f'<span class="badge {status.replace("_", "-")}">{STATUS_LABEL[status]}</span>'


def _repo_link(repos, repo):
    return f'<a href="../projects/{esc(repo)}/">{esc(repos[repo]["name"])}</a>'


def _entry_html(entry, repos):
    links = ", ".join(
        f'<a href="{esc(evidence_url(entry["repo"], p))}" rel="noopener"><code>{esc(p)}</code></a>'
        for p in entry["evidence"]
    )
    return (
        f'<li><p class="who">{_repo_link(repos, entry["repo"])} '
        f'<span class="kind">{esc(KINDS[entry["kind"]])}</span></p>'
        f'<p>{esc(entry["what"])}</p>'
        f'<p class="ev">Evidence: {links}</p></li>'
    )


def _ids_html(row, sources):
    groups = []
    total = 0
    for src in ID_ORDER:
        values = row.get("ids", {}).get(src, [])
        if not values:
            continue
        total += len(values)
        items = []
        for value in values:
            label = esc(id_label(sources, src, value))
            if src == "saif":
                items.append(f"<li>{label}</li>")
            else:
                items.append(f"<li><code>{esc(value)}</code> {label}</li>")
        groups.append(f"<dt>{esc(sources['sources'][src]['label'])}</dt><dd><ul>{''.join(items)}</ul></dd>")
    return (
        f'<details><summary>Where it sits in the lists ({total} IDs)</summary><dl class="ids">'
        f'{"".join(groups)}</dl></details>'
    )


def _project_names(row, repos):
    order = sorted(
        range(len(row["entries"])),
        key=lambda i: (row["entries"][i]["kind"] != "attack_defense", i),
    )
    seen = []
    for i in order:
        repo = row["entries"][i]["repo"]
        if repo not in seen:
            seen.append(repo)
    return seen


def _row_html(n, row, repos, sources):
    status = row_status(row["entries"])
    rid = esc(row["id"])
    out = [
        f'<section class="risk" id="{rid}" aria-labelledby="h-{rid}">',
        f'<h3 id="h-{rid}">{n}. {esc(row["title"])} {badge(status)}</h3>',
        f'<p>{esc(row["summary"])}</p>',
    ]
    if row["entries"]:
        out.append('<h4>What the portfolio does</h4>')
        out.append('<ul class="entries">' + "".join(_entry_html(e, repos) for e in row["entries"]) + "</ul>")
        if row.get("gap"):
            out.append(f'<p class="gap"><strong>What is missing.</strong> {esc(row["gap"])}</p>')
    else:
        out.append(f'<p class="gap"><strong>No public project yet.</strong> {esc(row["gap"])}</p>')
    if row.get("note"):
        out.append(f'<p class="note">{esc(row["note"])}</p>')
    out.append(_ids_html(row, sources))
    out.append('<p class="top"><a href="#map">Back to the map</a></p>')
    out.append("</section>")
    return "\n".join(out)


def summary_counts(rows):
    return collections.Counter(row_status(r["entries"]) for r in rows)


def tldr_text(rows):
    counts = summary_counts(rows)
    not_yet = [r["short"] for r in rows if row_status(r["entries"]) == "not_yet"]

    def pick(n, one, many):
        return one if n == 1 else many

    text = (
        f"I mapped {len(rows)} AI security {pick(len(rows), 'risk', 'risks')} from the OWASP, MITRE ATLAS and "
        f"Google SAIF lists to my public projects. "
        f"{counts['tested']} {pick(counts['tested'], 'has', 'have')} a project that runs an attack and tests the control. "
        f"{counts['partly']} {pick(counts['partly'], 'is', 'are')} partly covered."
    )
    if not_yet:
        text += f" {counts['not_yet']} {pick(counts['not_yet'], 'has', 'have')} nothing yet: {_join(not_yet)}."
    return text


def render(matrix, sources):
    rows = matrix["rows"]
    repos = matrix["repos"]
    retrieved = sources["retrieved"]
    counts = summary_counts(rows)
    tldr = tldr_text(rows)
    # The footer says Andrew reviewed the page only after he has said he read it (matrix.json "reviewed").
    credit = "Built with Claude Code and reviewed by Andrew Goldstein." if matrix.get("reviewed") is True else "Built with Claude Code."
    description = (
        f"Which AI security risks from the OWASP, MITRE ATLAS and Google SAIF lists have a public project "
        f"that runs an attack and tests the control: {counts['tested']} tested, {counts['partly']} partly, "
        f"{counts['not_yet']} not yet."
    )
    head = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<title>AI security coverage map | Andrew Goldstein</title>
<meta name="description" content="{esc(description)}">
<link rel="icon" href="{FAVICON}">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<link rel="stylesheet" href="../projects/project.css">
<link rel="stylesheet" href="coverage.css">
</head>"""

    table_rows = []
    for n, row in enumerate(rows, 1):
        status = row_status(row["entries"])
        names = _project_names(row, repos)
        projects = ", ".join(_repo_link(repos, r) for r in names) if names else "None yet"
        table_rows.append(
            f'<tr><th scope="row" data-label="Risk area"><a href="#{esc(row["id"])}">{n}. {esc(row["title"])}</a></th>'
            f'<td data-label="Status">{badge(status)}</td>'
            f'<td data-label="Public projects">{projects}</td></tr>'
        )

    source_rows = []
    for src in ID_ORDER:
        s = sources["sources"][src]
        if src == "atlas_mitigations":
            continue
        count = len(s["entries"])
        label = esc(s["label"])
        if src == "atlas":
            label = "MITRE ATLAS"
            count = f"{len(s['entries'])} techniques and {len(sources['sources']['atlas_mitigations']['entries'])} mitigations"
        released = f", released {esc(s['released'])}" if s.get("released") else ""
        source_rows.append(
            f'<tr><th scope="row" data-label="Source"><a href="{esc(s["url"])}" rel="noopener">{label}</a></th>'
            f'<td data-label="Release">{esc(s["release"])}{released}</td>'
            f'<td data-label="Entries">{esc(count)}</td></tr>'
        )

    beyond = []
    for item in matrix.get("beyond", []):
        beyond.append(
            f'<section class="risk" id="{esc(item["id"])}"><h3>{esc(item["title"])}</h3><p>{esc(item["summary"])}</p>'
            f'<ul class="entries">{"".join(_entry_html(e, repos) for e in item["entries"])}</ul></section>'
        )

    body = f"""<body>
<main>
  <p class="back"><a href="../#projects">Back to all projects</a></p>
  <h1>AI security coverage map</h1>
  <p class="tldr"><strong>TL;DR</strong> {esc(tldr)}</p>
  <div class="body">
  <section id="read" aria-labelledby="h-read">
    <h2 id="h-read">How to read this map</h2>
    <p>Each row is one kind of AI security risk. The three public lists name risks in different words, so a row shows the IDs from every list that fit it.</p>
    <dl class="legend">
      <dt>{badge("tested")}</dt><dd>At least one public project runs an attack against a control, and its own tests fail if the control is removed.</dd>
      <dt>{badge("partly")}</dt><dd>Public projects detect, measure, assess or rehearse the risk, but none runs an attack against a control for it.</dd>
      <dt>{badge("not_yet")}</dt><dd>No public project covers it.</dd>
    </dl>
    <p>Tested means one control held against the attacks in that project's test set. It does not mean the risk is solved.</p>
    <p>Everything runs on my own machine with fictional data. Where a project needs a model, it uses a scripted stand-in built to be fooled, except the AI Eval Harness, which runs small local models. Nothing here is a production system.</p>
  </section>
  <section id="map" aria-labelledby="h-map">
    <h2 id="h-map">The map</h2>
    <table class="map">
      <caption class="sr">Risk areas, their status and the public projects behind each</caption>
      <thead><tr><th scope="col">Risk area</th><th scope="col">Status</th><th scope="col">Public projects</th></tr></thead>
      <tbody>
{chr(10).join(table_rows)}
      </tbody>
    </table>
  </section>
  <section id="details" aria-labelledby="h-details">
    <h2 id="h-details">Each risk in detail</h2>
{chr(10).join(_row_html(n, r, repos, sources) for n, r in enumerate(rows, 1))}
  </section>
  <section id="beyond" aria-labelledby="h-beyond">
    <h2 id="h-beyond">Outside the three lists</h2>
    <p>Some projects are about the process around AI risk, not one attack, so no risk list has a row for them.</p>
{chr(10).join(beyond)}
  </section>
  <section id="limits" aria-labelledby="h-limits">
    <h2 id="h-limits">What this map does not claim</h2>
    <ul>
      <li>It counts only public projects. Some projects are not public yet, so the map shows less than I have built.</li>
      <li>The mapping is my judgment. A project can touch a risk without covering all of it, and the lists overlap.</li>
      <li>A passing test shows one attack stopped. It does not show that every variant of it is.</li>
      <li>Evidence links point at the main branch of each repo. Every path was checked to exist on {esc(matrix["checked"])}.</li>
    </ul>
  </section>
  <section id="sources" aria-labelledby="h-sources">
    <h2 id="h-sources">Sources and checks</h2>
    <p>Every ID on this page was looked up in the source below on {esc(retrieved)}. The names come from the sources, not from me.</p>
    <table class="map">
      <caption class="sr">Sources the IDs were checked against</caption>
      <thead><tr><th scope="col">Source</th><th scope="col">Release or edition</th><th scope="col">Entries</th></tr></thead>
      <tbody>
{chr(10).join(source_rows)}
      </tbody>
    </table>
    <p>OWASP published a 2026 edition of the LLM list that renumbers most items, so each row shows both the 2025 and the 2026 IDs.</p>
    <p>MITRE ATLAS moved two IDs in release 2026.10. Extract LLM System Prompt (<code>AML.T0056</code>) is now <code>AML.T0085.003</code>, and LLM Data Leakage (<code>AML.T0057</code>) is now <code>AML.T0085.002</code>. This map uses the new IDs.</p>
    <p>A script, <a href="{SITE_REPO_URL}/tree/main/tools/coverage" rel="noopener"><code>tools/coverage/build.py</code></a>, refuses to build this page when an ID is missing from the saved source data, when a risk on the OWASP or SAIF lists has no row, when an evidence path does not exist, or when a project is not public.</p>
  </section>
  </div>
  <footer>
    <p>{credit} Visits are counted without cookies.</p>
    <p id="views-line" hidden>Views of this page: <span id="views"></span></p>
  </footer>
</main>
<script src="/gc-settings.js"></script>
<script data-goatcounter="https://agoldstein.goatcounter.com/count"
        async src="//gc.zgo.at/count.js"></script>
<noscript><img src="https://agoldstein.goatcounter.com/count?p=/coverage/" alt="" width="1" height="1"></noscript>
<script src="/counter.js"></script>
</body>
</html>
"""
    return head + "\n" + body


# ---------------------------------------------------------------------------
# Internal report: the same matrix with the private repos counted
# ---------------------------------------------------------------------------

def merged_rows(matrix, overlay):
    rows = []
    for row in matrix["rows"]:
        extra = overlay.get("entries", {}).get(row["id"], [])
        rows.append({**row, "entries": row["entries"] + extra})
    return rows


def report(matrix, sources, overlay):
    public = matrix["rows"]
    merged = merged_rows(matrix, overlay)
    repos = {**matrix["repos"], **overlay.get("repos", {})}
    pub_counts = summary_counts(public)
    all_counts = summary_counts(merged)
    lines = [
        "# AI security coverage map: internal view",
        "",
        f"Not for publication. It names private repos. Sources checked {sources['retrieved']}. "
        f"Evidence paths checked {matrix['checked']}.",
        "",
        "## Summary",
        "",
        f"- Public repos only (what the site page shows): {pub_counts['tested']} tested, "
        f"{pub_counts['partly']} partly, {pub_counts['not_yet']} not yet.",
        f"- With the private repos counted: {all_counts['tested']} tested, "
        f"{all_counts['partly']} partly, {all_counts['not_yet']} not yet.",
        "",
        "## Rows",
        "",
        "| # | Risk area | Public only | With private repos | Private repos that add to it |",
        "|---|---|---|---|---|",
    ]
    moves = collections.defaultdict(list)
    for n, (pub, full) in enumerate(zip(public, merged), 1):
        before = row_status(pub["entries"])
        after = row_status(full["entries"])
        extra = overlay.get("entries", {}).get(pub["id"], [])
        names = []
        for e in extra:
            if e["repo"] not in names:
                names.append(e["repo"])
            if STATUS_ORDER.index(after) < STATUS_ORDER.index(before) and e["kind"] == "attack_defense":
                moves[e["repo"]].append(pub["short"])
        lines.append(
            f"| {n} | {pub['title']} | {STATUS_LABEL[before]} | {STATUS_LABEL[after]} | "
            f"{', '.join(names) if names else 'none'} |"
        )
    lines += ["", "## Which private repo moves a row to Tested", ""]
    if moves:
        for repo, shorts in sorted(moves.items()):
            lines.append(f"- {repos[repo]['name']} (`{repo}`): {_join(sorted(set(shorts)))}")
    else:
        lines.append("- None.")
    lines += ["", "## Detail for private entries", ""]
    for row in merged:
        extra = overlay.get("entries", {}).get(row["id"], [])
        if not extra:
            continue
        lines.append(f"### {row['title']}")
        lines.append("")
        for e in extra:
            ev = ", ".join(f"`{p}`" for p in e["evidence"])
            lines.append(f"- **{repos[e['repo']]['name']}** ({KINDS[e['kind']]}): {e['what']} Evidence: {ev}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def _load_all(overlay_path):
    matrix = load_json(MATRIX_PATH)
    sources = load_json(SOURCES_PATH)
    overlay = load_json(overlay_path) if overlay_path else None
    return matrix, sources, overlay


def cmd_check(args):
    matrix, sources, overlay = _load_all(args.overlay)
    errors = validate(matrix, sources, args.repos_dir, ROOT)
    if overlay:
        errors += validate_overlay(overlay, matrix, args.repos_dir)
        page = render(matrix, sources) if not errors else ""
        errors += leak_check(overlay.get("repos", {}), ("matrix.json", MATRIX_PATH.read_text(encoding="utf-8")), ("the page", page))
    for e in errors:
        print("FAIL:", e)
    counts = summary_counts(matrix["rows"])
    print(
        f"{len(matrix['rows'])} rows: {counts['tested']} tested, {counts['partly']} partly, {counts['not_yet']} not yet. "
        + ("OK" if not errors else f"{len(errors)} problems")
    )
    return 1 if errors else 0


def cmd_build(args):
    if cmd_check(args):
        return 1
    matrix, sources, _ = _load_all(None)
    page = render(matrix, sources)
    if any(d in page for d in _DASHES):
        print("FAIL: a dash character got into the page")
        return 1
    PAGE_PATH.parent.mkdir(parents=True, exist_ok=True)
    PAGE_PATH.write_text(page, encoding="utf-8")
    print(f"wrote {PAGE_PATH.relative_to(ROOT)}")
    return 0


def cmd_report(args):
    matrix, sources, overlay = _load_all(args.overlay)
    errors = validate(matrix, sources, args.repos_dir, ROOT) + validate_overlay(overlay, matrix, args.repos_dir)
    for e in errors:
        print("FAIL:", e)
    if errors:
        return 1
    Path(args.out).write_text(report(matrix, sources, overlay), encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("refresh")
    p.add_argument("--from-dir", help="read the saved source files from this folder instead of the network")
    p.add_argument("--date", help="retrieval date to record, YYYY-MM-DD (default: today, UTC)")
    for name in ("check", "build", "report"):
        p = sub.add_parser(name)
        p.add_argument("--repos-dir", help="folder holding a checkout of each repo, named by repo")
        p.add_argument("--overlay", required=(name == "report"), help="private overlay JSON (never committed)")
        if name == "report":
            p.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    if args.command == "refresh":
        refresh(args.from_dir, args.date or datetime.now(timezone.utc).strftime("%Y-%m-%d"))
        return 0
    return {"check": cmd_check, "build": cmd_build, "report": cmd_report}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
