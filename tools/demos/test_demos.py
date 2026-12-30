"""Tests for the hosted demos. Run: python3 -m unittest discover -s tools/demos

Two kinds of test:
  - copy tests: the demos copied from other repos match tools/demos/sources.json
    and are never edited by hand (see sync.py);
  - page tests: every demo page has a content security policy that blocks network
    calls, loads nothing from outside the site, and writes text with textContent
    only. These cover every demo under demos/, not just the copied ones.
"""
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sync  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DEMOS = ROOT / "demos"
# Each copied demo, and the project page that links to it.
PROJECT_OF = {
    "tabletop": "ai-incident-tabletop",
    "spending-limits": "agent-policy-proxy",
    "tool-pin-check": "agent-mcp-hardened",
    "tripwire-tester": "agent-honeypot",
    "confused-deputy-lab": "aws-confused-deputy-lab",
    "appsec-gate-explorer": "appsec-pipeline",
    "priority-score": "ai-for-x-backbone",
    "hidden-content-scanner": "hidden-content-scanner",
}
COPIED = tuple(PROJECT_OF)
# The demos that load a WebAssembly file, and the file.
WASM_OF = {"spending-limits": "playground.wasm", "hidden-content-scanner": "scanner.wasm"}

# Calls a demo page must not make. A demo reads its own data and writes text
# with textContent. It does not open sockets, store anything or run strings as code.
BANNED_JS = re.compile(
    r"\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\s*\(|new\s+Function|"
    r"XMLHttpRequest|WebSocket|EventSource|sendBeacon|localStorage|sessionStorage|indexedDB|"
    r"document\.cookie|importScripts|fetch\s*\()"
)
# The two wasm demos load their own wasm file with fetch. The policy's connect-src 'self'
# means that can only be this site.
FETCH_OK = {"demos/spending-limits/playground.js", "demos/hidden-content-scanner/main.js"}
RUNS_AS_CODE = {"text/javascript", "application/javascript", "module"}
ABSOLUTE_URL = re.compile(r"(?:https?|wss?|ftp):", re.I)
DASHES = ("\u2014", "\u2013")


def strip_js_comments(text):
    """Drop // and /* */ comments. A // inside a string keeps the scheme before it."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//.*", "", text)


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.csp = None
        self.inline_scripts = []
        self.inline_styles = []
        self.handlers = []
        self.style_attrs = 0
        self.urls = []        # every src, href, action and similar value
        self.loads = []       # the ones that make the browser fetch something
        self.has_description = False
        self._open = None     # ("script" | "style", [text chunks])

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "meta":
            if (a.get("http-equiv") or "").lower() == "content-security-policy":
                self.csp = a.get("content")
            if a.get("name") == "description" and a.get("content"):
                self.has_description = True
        # A script block of another type (such as application/json) is data, not code,
        # and the policy does not apply to it.
        if tag == "script" and "src" not in a and (a.get("type") or "text/javascript").lower() in RUNS_AS_CODE:
            self._open = ("script", [])
        if tag == "style":
            self._open = ("style", [])
        for name, value in attrs:
            if name.startswith("on"):
                self.handlers.append(name)
            if name == "style":
                self.style_attrs += 1
            if name in ("src", "href", "action", "formaction", "poster", "srcset", "data") and value:
                self.urls.append(value)
                if name != "href" or tag == "link":
                    self.loads.append(value)

    def handle_data(self, data):
        if self._open:
            self._open[1].append(data)

    def handle_endtag(self, tag):
        if self._open and tag == self._open[0]:
            kind, chunks = self._open
            (self.inline_scripts if kind == "script" else self.inline_styles).append("".join(chunks))
            self._open = None


def csp_hash(text):
    return "'sha256-%s'" % base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def parse_csp(content):
    policy = {}
    for part in (content or "").split(";"):
        bits = part.split()
        if bits:
            policy[bits[0]] = bits[1:]
    return policy


def parsed_page(name):
    parser = PageParser()
    parser.feed((DEMOS / name / "index.html").read_text(encoding="utf-8"))
    return parser


def demo_pages():
    """Every demo page: demos/<name>/index.html and the single-file demos."""
    pages = sorted(DEMOS.glob("*/index.html")) + sorted(DEMOS.glob("*.html"))
    assert pages, "no demo pages found"
    return pages


def page_problems(page, root=ROOT):
    """Return a list of problems with one demo page and the files beside it."""
    problems = []
    name = str(page.relative_to(root))
    parser = PageParser()
    parser.feed(page.read_text(encoding="utf-8"))
    csp = parse_csp(parser.csp)
    if parser.csp is None:
        return [name + ": no Content-Security-Policy meta tag"]
    if csp.get("default-src") != ["'none'"]:
        problems.append(name + ": default-src must be 'none'")
    for directive in ("base-uri", "form-action"):
        if csp.get(directive) != ["'none'"]:
            problems.append("%s: %s must be 'none'" % (name, directive))
    for directive, ok in (
        ("script-src", {"'self'", "'wasm-unsafe-eval'"}),
        ("style-src", {"'self'"}),
        ("img-src", {"'self'", "data:", "'none'"}),
        ("connect-src", {"'self'", "'none'"}),
    ):
        extra = {t for t in csp.get(directive, []) if not t.startswith("'sha256-")} - ok
        if extra:
            problems.append("%s: %s allows %s" % (name, directive, sorted(extra)))
    # An inline block is fine only when the policy names its exact hash.
    for kind, blocks, directive in (("script", parser.inline_scripts, "script-src"), ("style", parser.inline_styles, "style-src")):
        for block in blocks:
            if csp_hash(block) not in csp.get(directive, []):
                problems.append("%s: inline %s that the policy does not hash" % (name, kind))
    if parser.handlers:
        problems.append("%s: event handler attributes %s" % (name, parser.handlers))
    if parser.style_attrs:
        problems.append(name + ": style attributes")
    for url in parser.loads:
        if ABSOLUTE_URL.match(url) or url.startswith("//"):
            problems.append("%s: loads %s" % (name, url))
    for url in parser.urls:
        if url.lower().startswith("javascript:"):
            problems.append("%s: has a javascript: link" % name)
    files = sorted(page.parent.iterdir()) if page.name == "index.html" else [page]
    for text_file in files:
        if text_file.suffix not in (".js", ".css", ".html", ".json") or not text_file.is_file():
            continue
        rel = str(text_file.relative_to(root))
        text = text_file.read_text(encoding="utf-8")
        if any(d in text for d in DASHES):
            problems.append(rel + ": contains an em dash or en dash")
        code = None
        if text_file.suffix == ".js":
            code = strip_js_comments(text)
        elif text_file == page:
            code = "\n".join(strip_js_comments(b) for b in parser.inline_scripts)
        if code is not None:
            for hit in sorted(set(BANNED_JS.findall(code))):
                if hit.startswith("fetch") and rel in FETCH_OK:
                    continue
                problems.append("%s: uses %s" % (rel, re.sub(r"\s+", "", hit)))
        if text_file.suffix == ".css" and re.search(r"@import|url\(\s*['\"]?(?:https?:|//)", text):
            problems.append(rel + ": imports or loads from outside the site")
    return problems


class PageSafetyTests(unittest.TestCase):
    def test_every_demo_page_is_locked_down(self):
        problems = []
        for page in demo_pages():
            problems += page_problems(page)
        self.assertEqual(problems, [])

    def test_the_scan_catches_a_loose_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "demos" / "x").mkdir(parents=True)
            page = root / "demos" / "x" / "index.html"
            page.write_text(
                '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' https://cdn.example">'
                '<script>alert(1)</script><img src="https://t.example/p.png" onerror="x()" style="a:b">',
                encoding="utf-8",
            )
            (page.parent / "app.js").write_text("el.innerHTML = x; fetch('https://t.example'); // fine\n", encoding="utf-8")
            found = " ".join(page_problems(page, root))
        for expected in ("default-src must be 'none'", "base-uri", "inline script", "event handler", "style attributes",
                         "loads https://t.example/p.png", "uses innerHTML", "uses fetch(", "script-src allows"):
            self.assertIn(expected, found)

    def test_the_wasm_pages_allow_wasm_but_no_network(self):
        for name, wasm_file in WASM_OF.items():
            csp = parse_csp(parsed_page(name).csp)
            self.assertEqual(csp["script-src"], ["'self'", "'wasm-unsafe-eval'"], name)
            self.assertEqual(csp["connect-src"], ["'self'"], name)
            wasm = (DEMOS / name / wasm_file).read_bytes()
            self.assertEqual(wasm[:4], b"\0asm", name)

    def test_only_the_wasm_pages_may_fetch(self):
        # fetch is allowed in exactly the files listed in FETCH_OK. Each belongs to a wasm
        # demo, names that demo's own wasm file as a plain relative string, and has no
        # absolute address in its code.
        for rel in FETCH_OK:
            name = rel.split("/")[1]
            self.assertIn(name, WASM_OF)
            text = strip_js_comments((ROOT / rel).read_text(encoding="utf-8"))
            self.assertIn('"%s"' % WASM_OF[name], text, rel)
            self.assertNotRegex(text, r"https?:|wss?:|\"//", rel)

    def test_copied_pages_have_a_working_back_link_and_description(self):
        for name, slug in PROJECT_OF.items():
            parser = parsed_page(name)
            self.assertIn("../../projects/%s/" % slug, parser.urls)
            self.assertTrue((ROOT / "projects" / slug / "index.html").is_file())
            self.assertTrue(parser.has_description, name)


class CopyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for name in COPIED:
            shutil.copytree(DEMOS / name, self.tmp / "demos" / name)

    def test_every_copy_matches_the_record(self):
        self.assertEqual(sync.check(), [])

    def test_an_edited_file_is_caught(self):
        target = self.tmp / "demos" / "tabletop" / "app.js"
        target.write_text(target.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        self.assertIn("demos/tabletop/app.js differs", " ".join(sync.check(self.tmp)))

    def test_an_extra_or_missing_file_is_caught(self):
        (self.tmp / "demos" / "tabletop" / "extra.js").write_text("x", encoding="utf-8")
        (self.tmp / "demos" / "spending-limits" / "site.css").unlink()
        text = " ".join(sync.check(self.tmp))
        self.assertIn("extra.js is not in the record", text)
        self.assertIn("site.css is missing", text)

    def test_a_review_claim_is_caught_while_the_demo_is_unreviewed(self):
        page = self.tmp / "demos" / "tabletop" / "index.html"
        page.write_text(page.read_text(encoding="utf-8").replace("Built with Claude Code.", "Built with Claude Code, reviewed by Andrew Goldstein."), encoding="utf-8")
        self.assertIn("claims a review", " ".join(sync.check(self.tmp)))

    def test_a_review_claim_is_allowed_once_the_flag_is_true(self):
        record = json.loads(json.dumps(sync.load()))
        record["demos"]["tabletop"]["reviewed"] = True
        page = self.tmp / "demos" / "tabletop" / "index.html"
        page.write_text(page.read_text(encoding="utf-8").replace("Built with Claude Code.", "Built with Claude Code, reviewed by Andrew Goldstein."), encoding="utf-8")
        record["demos"]["tabletop"]["files"]["index.html"]["site"] = sync.sha(page.read_bytes())
        self.assertEqual(sync.check(self.tmp, record), [])

    def test_a_changed_build_output_is_caught(self):
        wasm = self.tmp / "demos" / "hidden-content-scanner" / "scanner.wasm"
        wasm.write_bytes(wasm.read_bytes() + b"\0")
        self.assertIn("demos/hidden-content-scanner/scanner.wasm differs", " ".join(sync.check(self.tmp)))

    def test_a_build_older_than_the_page_files_is_caught(self):
        record = json.loads(json.dumps(sync.load()))
        d = record["demos"]["hidden-content-scanner"]
        built_at = d["built"]["scanner.wasm"]["commit"]
        d["commit"] = "0" * 40
        text = " ".join(sync.check(self.tmp, record))
        self.assertIn("scanner.wasm was built at %s but the page files are at 0000000" % built_at[:7], text)

    def test_a_missing_build_record_is_caught(self):
        record = json.loads(json.dumps(sync.load()))
        del record["demos"]["hidden-content-scanner"]["built"]
        self.assertIn("scanner.wasm has no build record", " ".join(sync.check(self.tmp, record)))

    def test_built_puts_the_file_in_place_and_records_it(self):
        record = json.loads(json.dumps(sync.load()))
        record["demos"]["hidden-content-scanner"]["commit"] = "a" * 40  # the demo moved to a newer commit
        new = self.tmp / "scanner.wasm"
        new.write_bytes(b"\0asm\x01\0\0\0new build")
        out = self.tmp / "site"
        record = sync.record_built("hidden-content-scanner", new, " rustc 9.9.9 ", root=out, record=record)
        d = record["demos"]["hidden-content-scanner"]
        self.assertEqual((out / "demos" / "hidden-content-scanner" / "scanner.wasm").read_bytes(), new.read_bytes())
        self.assertEqual(d["built"]["scanner.wasm"], {"commit": "a" * 40, "command": "scripts/build_wasm.sh", "toolchain": "rustc 9.9.9", "bytes": new.stat().st_size})
        self.assertEqual(d["files"]["scanner.wasm"], {"source": None, "site": sync.sha(new.read_bytes())})

    def test_built_refuses_the_wrong_file_or_demo(self):
        good = self.tmp / "scanner.wasm"
        good.write_bytes(b"\0asm\x01\0\0\0")
        not_wasm = self.tmp / "not" / "scanner.wasm"
        not_wasm.parent.mkdir()
        not_wasm.write_bytes(b"MZ this is not WebAssembly")
        other_name = self.tmp / "other.wasm"
        other_name.write_bytes(b"\0asm\x01\0\0\0")
        out = self.tmp / "site"

        def attempt(name, file, toolchain="rustc 9.9.9"):
            return sync.record_built(name, file, toolchain, root=out, record=json.loads(json.dumps(sync.load())))

        for args in (("hidden-content-scanner", not_wasm), ("hidden-content-scanner", other_name),
                     ("tabletop", good), ("hidden-content-scanner", good, "  ")):
            with self.assertRaises(SystemExit, msg=str(args)):
                attempt(*args)
        self.assertFalse((out / "demos").exists())  # nothing was written by a refused call

    def test_sync_leaves_a_build_output_alone(self):
        src = self.tmp / "repos" / "src-repo"
        (src / "web").mkdir(parents=True)
        (src / "web" / "index.html").write_text("<main>\n  <h1>T</h1></main>", encoding="utf-8")
        for args in (("init", "-q"), ("add", "-A"), ("commit", "-q", "-m", "sample")):
            run = ["git", "-C", str(src), "-c", "user.name=test", "-c", "user.email=test@example.test", *args]
            subprocess.run(run, check=True, capture_output=True)
        commit = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        out = self.tmp / "site"
        (out / "demos" / "x").mkdir(parents=True)
        (out / "demos" / "x" / "b.wasm").write_bytes(b"\0asm\x01\0\0\0")
        built = {"b.wasm": {"commit": commit, "command": "build.sh", "toolchain": "t", "bytes": 8}}
        record = {"retrieved": "2026-01-01", "demos": {"x": {"repo": "src-repo", "path": "web", "commit": commit, "skip": [], "reviewed": False, "files": {}, "built": built}}}
        with mock.patch.object(sync, "load", lambda: json.loads(json.dumps(record))), \
                mock.patch.object(sync, "SOURCES", self.tmp / "sources.json"), \
                mock.patch.dict(sync.PATCHES, {"x": {"file": "index.html", "always": []}}), \
                mock.patch.dict(sync.BUILT, {"x": {"b.wasm": "build.sh"}}):
            sync.sync(self.tmp / "repos", root=out, date="2026-01-01")
        self.assertEqual(sorted(p.name for p in (out / "demos" / "x").iterdir()), ["b.wasm", "index.html"])
        saved = json.loads((self.tmp / "sources.json").read_text(encoding="utf-8"))["demos"]["x"]
        self.assertEqual(saved["files"]["b.wasm"], {"source": None, "site": sync.sha(b"\0asm\x01\0\0\0")})
        self.assertEqual(saved["built"], built)

    def test_a_patch_that_does_not_match_stops_the_sync(self):
        with self.assertRaises(ValueError):
            sync.apply_patches("<p>one</p>", [("<p>two</p>", "<p>2</p>")])
        with self.assertRaises(ValueError):
            sync.apply_patches("<p>a</p><p>a</p>", [("<p>a</p>", "<p>b</p>")])
        self.assertEqual(sync.apply_patches("<p>a</p>", [("a", "b")]), "<p>b</p>")

    def test_a_skip_entry_ending_in_a_slash_leaves_out_a_whole_subfolder(self):
        # appsec-pipeline's web/ has a samples/ folder that only builds samples.js and is never loaded
        # by the page. The tool copies no subfolders, so it must be named in skip, and only that way.
        src = self.tmp / "repos" / "src-repo"
        (src / "web" / "samples").mkdir(parents=True)
        (src / "web" / "index.html").write_text("<main>\n  <h1>T</h1></main>", encoding="utf-8")
        (src / "web" / "samples" / "a.json").write_text("{}", encoding="utf-8")

        def git(*args):
            run = ["git", "-C", str(src), "-c", "user.name=test", "-c", "user.email=test@example.test", *args]
            return subprocess.run(run, check=True, capture_output=True, text=True).stdout.strip()

        git("init", "-q")
        git("add", "-A")
        git("commit", "-q", "-m", "sample")
        commit = git("rev-parse", "HEAD")

        def run_sync(skip):
            record = {"retrieved": "2026-01-01", "demos": {"x": {"repo": "src-repo", "path": "web", "commit": commit, "skip": skip, "reviewed": False, "files": {}}}}
            out = self.tmp / "site"
            (out / "demos").mkdir(parents=True, exist_ok=True)
            with mock.patch.object(sync, "load", lambda: json.loads(json.dumps(record))), \
                    mock.patch.object(sync, "SOURCES", self.tmp / "sources.json"), \
                    mock.patch.dict(sync.PATCHES, {"x": {"file": "index.html", "always": []}}):
                sync.sync(self.tmp / "repos", root=out, date="2026-01-01")
            return sorted(p.name for p in (out / "demos" / "x").iterdir())

        with self.assertRaises(SystemExit) as stop:
            run_sync([])
        self.assertIn("subfolder", str(stop.exception))
        with self.assertRaises(SystemExit):
            run_sync(["samples"])  # without the slash it names a file, not the folder
        self.assertEqual(run_sync(["samples/"]), ["index.html"])

    def test_the_record_is_well_formed(self):
        record = sync.load()
        self.assertEqual(set(record["demos"]), set(COPIED))
        for name, d in record["demos"].items():
            self.assertRegex(d["commit"], r"^[0-9a-f]{40}$")
            self.assertIsInstance(d["reviewed"], bool)
            for fname, h in d["files"].items():
                self.assertRegex(h["site"], r"^[0-9a-f]{64}$")
                changed = fname == sync.PATCHES[name]["file"]
                added = fname in sync.ADDED.get(name, {}) or fname in sync.BUILT.get(name, {})
                if added:
                    self.assertIsNone(h["source"], fname)
                else:
                    self.assertRegex(h["source"], r"^[0-9a-f]{64}$")
                    self.assertEqual(h["source"] != h["site"], changed, "%s/%s" % (name, fname))
            # A build output carries the commit and toolchain it was built with, and the size.
            self.assertEqual(set(d.get("built", {})), set(sync.BUILT.get(name, {})), name)
            for fname, command in sync.BUILT.get(name, {}).items():
                built = d["built"][fname]
                self.assertEqual(built["commit"], d["commit"], fname)
                self.assertEqual(built["command"], command, fname)
                self.assertTrue(built["toolchain"].strip(), fname)
                self.assertEqual(built["bytes"], (DEMOS / name / fname).stat().st_size, fname)

    def test_no_edit_adds_or_removes_a_review_claim(self):
        # The source pages carry the right wording themselves now (ai-incident-tabletop
        # PR 6 and agent-policy-proxy PR 10). This tool only adds a back link, a
        # description and a stylesheet link, so a claim can only come from the source,
        # and check() stops it while the demo's flag is false.
        for name in COPIED:
            self.assertNotIn("unreviewed", sync.PATCHES[name])
            for old, new in sync.PATCHES[name]["always"]:
                self.assertNotIn("reviewed", old.lower())
                self.assertNotIn("reviewed", new.lower())

    def test_the_added_stylesheet_only_does_the_phone_table(self):
        css = sync.ADDED["spending-limits"]["site.css"]
        # The proxy fixed the Run button's dark-mode contrast at source with the same
        # color, so the site does not repeat it.
        self.assertNotIn("prefers-color-scheme", css)
        self.assertIn("@media (max-width:40rem)", css)
        # The proxy's phone rule sets white-space:nowrap on cells. The blocks must wrap.
        self.assertIn("white-space:normal", css)
        self.assertNotIn("\u2014", css)
        self.assertNotIn("\u2013", css)


class LinkTests(unittest.TestCase):
    def test_the_home_page_and_project_pages_link_to_each_copied_demo(self):
        home = (ROOT / "index.html").read_text(encoding="utf-8")
        for name, slug in PROJECT_OF.items():
            self.assertTrue('href="demos/%s/"' % name in home, "the home page has no link to demos/%s/" % name)
            project = (ROOT / "projects" / slug / "index.html").read_text(encoding="utf-8")
            self.assertTrue('href="../../demos/%s/"' % name in project, "projects/%s has no link to demos/%s/" % (slug, name))

    def test_every_demo_link_on_the_home_page_points_at_a_real_page(self):
        home = (ROOT / "index.html").read_text(encoding="utf-8")
        for href in re.findall(r'href="(demos/[^"#?]*)"', home):
            target = ROOT / href
            self.assertTrue((target / "index.html").is_file() if href.endswith("/") else target.is_file(), href)


if __name__ == "__main__":
    unittest.main()
