#!/usr/bin/env python3
"""Copy the hosted demos from their source repos and check they have not drifted.

The demos listed in sources.json are built and tested in other repos. The copies here are
never edited by hand. tools/demos/sources.json records where each copy came
from (repo, commit) and a SHA-256 for every file, before and after the small
edits listed in PATCHES below.

  python3 tools/demos/sync.py check
      Verify that every file under demos/<name>/ matches the record. This is
      what the unit tests and scripts/check.sh run. It reads no other repo.

  python3 tools/demos/sync.py sync --repos-dir ~/code
      Recopy each demo at the commit in sources.json, from a clone found at
      <repos-dir>/<repo>.

  python3 tools/demos/sync.py sync --repos-dir ~/code --ref origin/main
      Move every demo to a newer commit, then rewrite sources.json.

  python3 tools/demos/sync.py built NAME FILE --toolchain "rustc 1.100.1 (...)"
      Put a build output into demos/NAME/ and record the commit and the toolchain
      it was built with. This is for a file the source repo does not commit, such
      as scanner.wasm. The person who runs it builds the file first, in the source
      repo at the demo's recorded commit, with the command named in BUILT below.

Standard library only. It reads git objects with `git cat-file` and writes
bytes. It never runs, imports or renders anything it copies, and it never
builds anything: a build output comes in through `built`, from a build somebody
ran.
"""
import argparse
import datetime
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = Path(__file__).with_name("sources.json")

BACK = '<p><a href="{href}">Back to the project page</a></p>'

# Files the site adds beside a copy. They are not part of the source repo and
# are written by sync like everything else, so nothing under demos/ is edited by hand.
ADDED = {
    "spending-limits": {
        "site.css": """/* Added by this site. It is not part of the agent-policy-proxy playground.
   Phones: the proxy's own fix lets the six column results table scroll sideways
   inside its box. That keeps the page still, but the Result column starts off
   screen until a reader swipes. Under 40rem each attempt is a small block
   instead, so the outcome is in view at once. This file loads after
   playground.css, uses its colors, and undoes its white-space:nowrap on cells. */
@media (max-width:40rem){
  #results thead{position:absolute;width:1px;height:1px;margin:-1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
  #results,#results tbody{display:block}
  #results tr{display:grid;grid-template-columns:1.6rem 1fr auto;column-gap:.5rem;row-gap:.1rem;padding:.6rem 0;border-bottom:1px solid var(--line)}
  #results td{display:block;min-width:0;padding:0;border:0;white-space:normal;overflow-wrap:anywhere}
  #results td:nth-child(1){grid-column:1;grid-row:1;color:var(--muted)}
  #results td:nth-child(2){grid-column:2;grid-row:1;font-weight:600}
  #results td:nth-child(4){grid-column:3;grid-row:1}
  #results td:nth-child(3){grid-column:2 / -1;grid-row:2;color:var(--muted)}
  #results td:nth-child(5){grid-column:2 / -1;grid-row:3}
  #results td:nth-child(6){grid-column:2 / -1;grid-row:4;color:var(--muted);text-align:left}
  #results td:nth-child(6)::before{content:"Spent so far "}
}
"""
    },
}

# Build outputs: files a demo needs that are not in the source repo's git, so sync cannot
# copy them. Sync leaves them alone. `built` puts one in place and records the commit and
# the toolchain it was built with, and check() stops a copy whose build is older than the
# page files. The value is the command that makes the file in the source repo.
BUILT = {
    "hidden-content-scanner": {"scanner.wasm": "scripts/build_wasm.sh"},
}

# The only edits made to a copied file. Each "old" string must occur exactly
# once in the source, or the sync stops. They add a back link, a page description
# and, for the playground, a link to site.css. None of them touches a review
# claim: the source pages carry that wording themselves (they dropped "reviewed
# by Andrew Goldstein" until he has read them), and check() stops a copy that
# claims a review while the demo's "reviewed" flag in sources.json is false.
PATCHES = {
    "tabletop": {
        "file": "index.html",
        "always": [
            (
                "<title>Solo tabletop: AI incident practice</title>\n",
                "<title>Solo tabletop: AI incident practice</title>\n"
                '<meta name="description" content="Step through a fictional AI incident on your own, '
                "pick a move at each of five steps, and get an after-action sheet. "
                'Runs in your browser. Nothing is sent or stored.">\n',
            ),
            (
                "<header>\n  <h1>Solo tabletop</h1>",
                "<header>\n  " + BACK.format(href="../../projects/ai-incident-tabletop/") + "\n  <h1>Solo tabletop</h1>",
            ),
        ],
    },
    "spending-limits": {
        "file": "index.html",
        "always": [
            (
                "<title>Agent spending limits: playground</title>\n",
                "<title>Agent spending limits: playground</title>\n"
                '<meta name="description" content="Change a budget, a merchant list or an approval line '
                "and watch a sample AI agent's purchases get stopped. The checks are the Agent Policy "
                'Proxy\'s Go code running in your browser. No real money.">\n',
            ),
            (
                '<header>\n  <p class="kicker">Playground</p>',
                "<header>\n  " + BACK.format(href="../../projects/agent-policy-proxy/") + '\n  <p class="kicker">Playground</p>',
            ),
            (
                '<link rel="stylesheet" href="playground.css">\n',
                '<link rel="stylesheet" href="playground.css">\n<link rel="stylesheet" href="site.css">\n',
            ),
        ],
    },
    "tool-pin-check": {
        "file": "index.html",
        "always": [
            (
                "<main>\n  <h1>Hardened MCP server: try the tool pin check</h1>",
                "<main>\n  " + BACK.format(href="../../projects/agent-mcp-hardened/")
                + "\n  <h1>Hardened MCP server: try the tool pin check</h1>",
            ),
        ],
    },
    "tripwire-tester": {
        "file": "index.html",
        "always": [
            (
                "<main>\n  <h1>Agent Honeypot: try the tripwire</h1>",
                "<main>\n  " + BACK.format(href="../../projects/agent-honeypot/")
                + "\n  <h1>Agent Honeypot: try the tripwire</h1>",
            ),
        ],
    },
    "confused-deputy-lab": {
        "file": "index.html",
        "always": [
            (
                "<main>\n  <h1>AWS confused-deputy lab: take out one control</h1>",
                "<main>\n  " + BACK.format(href="../../projects/aws-confused-deputy-lab/")
                + "\n  <h1>AWS confused-deputy lab: take out one control</h1>",
            ),
        ],
    },
    "appsec-gate-explorer": {
        "file": "index.html",
        "always": [
            (
                "<main>\n  <h1>AppSec Pipeline: try the gates</h1>",
                "<main>\n  " + BACK.format(href="../../projects/appsec-pipeline/")
                + "\n  <h1>AppSec Pipeline: try the gates</h1>",
            ),
        ],
    },
    "priority-score": {
        "file": "index.html",
        "always": [
            (
                "<main>\n  <h1>AI for X backbone: how the priority score works</h1>",
                "<main>\n  " + BACK.format(href="../../projects/ai-for-x-backbone/")
                + "\n  <h1>AI for X backbone: how the priority score works</h1>",
            ),
        ],
    },
    "hidden-content-scanner": {
        "file": "index.html",
        "always": [
            (
                "<title>Hidden content scanner</title>\n",
                "<title>Hidden content scanner</title>\n"
                '<meta name="description" content="Open a resume, web page, SVG or PDF, or pick a fictional sample, '
                "and see the hidden text the scanner finds: invisible characters, white or tiny text, "
                'hidden comments and instruction-like phrases. Runs in your browser. The file is never uploaded.">\n',
            ),
            (
                "<header>\n  <h1>Hidden content scanner</h1>",
                "<header>\n  " + BACK.format(href="../../projects/hidden-content-scanner/")
                + "\n  <h1>Hidden content scanner</h1>",
            ),
        ],
    },
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load():
    return json.loads(SOURCES.read_text(encoding="utf-8"))


def apply_patches(text, patches):
    """Apply (old, new) string edits. Each old string must occur exactly once."""
    for old, new in patches:
        if text.count(old) != 1:
            raise ValueError("edit does not match exactly once in the source: " + repr(old[:70]))
        text = text.replace(old, new)
    return text


def check(root=ROOT, record=None):
    """Return a list of problems. An empty list means every copy matches its record."""
    record = record if record is not None else load()
    problems = []
    for name, d in record["demos"].items():
        folder = root / "demos" / name
        have = {p.name for p in folder.iterdir() if p.is_file()} if folder.is_dir() else set()
        want = set(d["files"])
        for extra in sorted(have - want):
            problems.append("demos/%s/%s is not in the record" % (name, extra))
        for gone in sorted(want - have):
            problems.append("demos/%s/%s is missing" % (name, gone))
        for fname, hashes in d["files"].items():
            path = folder / fname
            if path.is_file() and sha(path.read_bytes()) != hashes["site"]:
                problems.append(
                    "demos/%s/%s differs from the record. Copies are not edited by hand. Run sync." % (name, fname)
                )
        for fname in BUILT.get(name, {}):
            built = d.get("built", {}).get(fname)
            if built is None:
                problems.append("demos/%s/%s has no build record. Run `sync.py built`." % (name, fname))
            elif built["commit"] != d["commit"]:
                problems.append(
                    "demos/%s/%s was built at %s but the page files are at %s. Rebuild it and run `sync.py built`."
                    % (name, fname, built["commit"][:7], d["commit"][:7])
                )
        page = folder / PATCHES[name]["file"]
        if d.get("reviewed") is not True and page.is_file() and "reviewed by" in page.read_text(encoding="utf-8").lower():
            problems.append("demos/%s/%s claims a review, but reviewed is false in sources.json" % (name, page.name))
    return problems


def record_built(name, file, toolchain, root=ROOT, record=None):
    """Put a build output into demos/<name>/ and record the commit and toolchain behind it.

    Returns the record for the caller to write. The file must be one that BUILT names for
    the demo, and a .wasm file must start with the WebAssembly header. The commit recorded
    is the demo's own commit in the record, so build the file at that commit first.
    """
    record = record if record is not None else load()
    if name not in BUILT or name not in record["demos"]:
        raise SystemExit("%s has no build output" % name)
    fname = Path(file).name
    if fname not in BUILT[name]:
        raise SystemExit("%s is not a build output of %s (it has %s)" % (fname, name, ", ".join(BUILT[name])))
    data = Path(file).read_bytes()
    if fname.endswith(".wasm") and data[:4] != b"\0asm":
        raise SystemExit("%s does not start with the WebAssembly header" % file)
    if not toolchain.strip():
        raise SystemExit("say which toolchain built it, for example --toolchain 'rustc 1.100.1 (20ddd0171 2026-11-25)'")
    d = record["demos"][name]
    folder = root / "demos" / name
    folder.mkdir(parents=True, exist_ok=True)
    (folder / fname).write_bytes(data)
    d.setdefault("built", {})[fname] = {
        "commit": d["commit"],
        "command": BUILT[name][fname],
        "toolchain": toolchain.strip(),
        "bytes": len(data),
    }
    d["files"][fname] = {"source": None, "site": sha(data)}
    d["files"] = dict(sorted(d["files"].items()))
    return record


def git_bytes(repo, *args):
    # The arguments are fixed git subcommands plus a commit id and a path read
    # from git itself, and no shell is involved.
    out = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    return out.stdout


def sync(repos_dir, ref=None, root=ROOT, date=None):
    record = load()
    for name, d in record["demos"].items():
        repo = Path(repos_dir) / d["repo"]
        if not (repo / ".git").exists():
            raise SystemExit("no clone of %s at %s" % (d["repo"], repo))
        commit = git_bytes(repo, "rev-parse", "--verify", (ref or d["commit"]) + "^{commit}").decode().strip()
        listing = git_bytes(repo, "ls-tree", "-r", "-z", "--name-only", commit, d["path"] + "/").decode()
        files = {}
        for full in filter(None, listing.split("\0")):
            rel = full[len(d["path"]) + 1:]
            if any(rel == s or (s.endswith("/") and rel.startswith(s)) for s in d.get("skip", [])):
                continue
            if "/" in rel:
                raise SystemExit("%s: %s is in a subfolder, which this tool does not copy" % (name, full))
            files[rel] = git_bytes(repo, "cat-file", "blob", commit + ":" + full)
        folder = root / "demos" / name
        folder.mkdir(parents=True, exist_ok=True)
        for old in folder.iterdir():
            if old.is_file() and old.name not in files and old.name not in ADDED.get(name, {}) and old.name not in BUILT.get(name, {}):
                old.unlink()
        record_files = {}
        for rel in sorted(files):
            source = files[rel]
            site = source
            if rel == PATCHES[name]["file"]:
                site = apply_patches(source.decode("utf-8"), PATCHES[name]["always"]).encode("utf-8")
            (folder / rel).write_bytes(site)
            record_files[rel] = {"source": sha(source), "site": sha(site)}
        for rel, text in sorted(ADDED.get(name, {}).items()):
            (folder / rel).write_bytes(text.encode("utf-8"))
            record_files[rel] = {"source": None, "site": sha(text.encode("utf-8"))}
        for rel in BUILT.get(name, {}):
            # A build output is not in git, so it stays as it is. check() compares the
            # commit it was built at with the commit the page files now come from.
            if (folder / rel).is_file():
                record_files[rel] = {"source": None, "site": sha((folder / rel).read_bytes())}
        record_files = dict(sorted(record_files.items()))
        d["commit"] = commit
        d["files"] = record_files
    record["retrieved"] = date or datetime.date.today().isoformat()
    SOURCES.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    problems = check(root, record)
    if problems:
        raise SystemExit("\n".join(problems))
    print("synced %d demos" % len(record["demos"]))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("check")
    s = sub.add_parser("sync")
    s.add_argument("--repos-dir", required=True)
    s.add_argument("--ref")
    s.add_argument("--date")
    b = sub.add_parser("built")
    b.add_argument("name")
    b.add_argument("file")
    b.add_argument("--toolchain", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "sync":
        sync(args.repos_dir, args.ref, date=args.date)
        return 0
    if args.cmd == "built":
        record = record_built(args.name, args.file, args.toolchain)
        SOURCES.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        entry = record["demos"][args.name]["built"][Path(args.file).name]
        print("recorded %s for %s: built at %s, %d bytes. Run `sync.py check` next." % (Path(args.file).name, args.name, entry["commit"][:7], entry["bytes"]))
        return 0
    problems = check()
    for p in problems:
        print("FAIL " + p)
    print("demos: %s" % ("%d problems" % len(problems) if problems else "all copies match the record"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
