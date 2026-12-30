"""Tests for the pages this site owns. Run: python3 -m unittest discover -s tools/site

These read the HTML as text. They check what a visitor needs to find and click:
every page has a description, the home page's quick links match its cards, every
card footer uses the same words, every local link on the home page exists, and
the wide picture scrolls inside a box on a phone. They do not lay anything out;
the layout is checked by opening the pages in a browser at phone widths.
"""
import base64
import hashlib
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOME = ROOT / "index.html"
SKIP_DIRS = {".git", "node_modules", "tools", "scripts"}

# Projects whose page and card have no video yet. A project leaves this set when it gets a
# captioned video (its card then gets a play button). A page with no video that is not listed
# here fails the tests below, so a page never goes without a video by accident.
NO_VIDEO_YET = {
    "agent-identity-inventory",
    "agent-reliability-kit",
    "ai-red-team-report",
    "ai-security-lab",
    "ai-soc-detection-lab",
    "ai-supply-chain-scanner",
    "citizen-agent-review-kit",
    "federated-learning-lab",
    "hidden-content-scanner",
    "llm-validation-report-sample",
    "prompt-attack-atlas",
    "secure-rag-reference-app",
    "secure-repo-template",
}


def pages():
    found = []
    for path in sorted(ROOT.rglob("*.html")):
        rel = path.relative_to(ROOT)
        if rel.parts[0] in SKIP_DIRS:
            continue
        found.append(path)
    return found


class Home(HTMLParser):
    """Collects what the tests need from the home page."""

    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = []  # every href and src
        self.quick = []  # hrefs inside nav.quick
        self.cards = []  # one list of (href, text) per card footer
        self._in_quick = False
        self._in_foot = False
        self._foot = None
        self._text = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        classes = (a.get("class") or "").split()
        if tag == "nav" and "quick" in classes:
            self._in_quick = True
        if tag == "p" and "foot" in classes:
            self._in_foot = True
            self._foot = []
        for key in ("href", "src"):
            if key in a:
                self.links.append(a[key])
        if tag == "a" and "href" in a:
            if self._in_quick:
                self.quick.append(a["href"])
            if self._in_foot:
                self._text = [a["href"], ""]

    def handle_data(self, data):
        if self._text is not None:
            self._text[1] += data

    def handle_endtag(self, tag):
        if tag == "a" and self._text is not None:
            self._foot.append((self._text[0], " ".join(self._text[1].split())))
            self._text = None
        if tag == "p" and self._in_foot:
            self.cards.append(self._foot)
            self._in_foot = False
        if tag == "nav":
            self._in_quick = False


def parse_home():
    p = Home()
    p.feed(HOME.read_text())
    return p


class EveryPage(unittest.TestCase):
    def test_every_page_has_a_description(self):
        missing = []
        for path in pages():
            if 'http-equiv="refresh"' in path.read_text():
                continue  # a redirect stub, such as videos/index.html
            m = re.search(r'<meta\s+name="description"\s+content="([^"]*)"', path.read_text())
            if not m or len(m.group(1).strip()) < 40:
                missing.append(str(path.relative_to(ROOT)))
        self.assertEqual(missing, [], "pages with no description, or a very short one")


class HomePage(unittest.TestCase):
    def test_quick_links_cover_every_demo_on_a_card(self):
        home = parse_home()
        on_cards = {href for foot in home.cards for href, text in foot if href.startswith("demos/")}
        in_strip = {href for href in home.quick if href.startswith("demos/")}
        self.assertTrue(on_cards, "no demo links found on the cards")
        self.assertEqual(in_strip, on_cards, "the quick links and the card footers list different demos")

    def test_quick_links_also_reach_the_coverage_map_about_and_selected_work(self):
        home = parse_home()
        for target in ("coverage/", "#about", "#work"):
            self.assertIn(target, home.quick)

    def test_every_card_footer_uses_the_same_words(self):
        home = parse_home()
        self.assertEqual(len(home.cards), 26, "expected one footer per project card")
        for foot in home.cards:
            texts = [t for _, t in foot]
            self.assertEqual(texts[0], "Read the project page", foot)
            self.assertEqual(texts[-1], "View the code", foot)
            middle = texts[1:-1]
            self.assertIn(middle, ([], ["Try it"]), foot)

    def test_a_card_has_a_play_button_only_when_its_video_exists(self):
        html = HOME.read_text()
        cards = [c for grid in re.findall(r'<ul class="grid">(.*?)</ul>', html, re.S)
                 for c in re.findall(r'<li class="card">(.*?)</li>', grid, re.S)]
        self.assertEqual(len(cards), 26, "expected one card for each of the twenty-six projects")
        for card in cards:
            slug = re.search(r'<h3><a href="projects/([^/]+)/">', card).group(1)
            has_video = 'class="thumb"' in card
            self.assertEqual(has_video, slug not in NO_VIDEO_YET,
                             f"{slug}: the card and NO_VIDEO_YET disagree about whether it has a video")
            if has_video:
                for name in ("walkthrough.mp4", "walkthrough.vtt"):
                    self.assertTrue((ROOT / "projects" / slug / name).is_file(),
                                    f"{slug}: the play button needs {name}")

    def test_every_local_link_exists(self):
        home = parse_home()
        for link in home.links:
            if re.match(r"(?:[a-z][a-z0-9+.-]*:|//)", link, re.I):
                continue  # absolute URLs are not checked here
            path, _, fragment = link.partition("#")
            if not path:
                self.assertIn(fragment, home.ids, f"#{fragment} has no matching id")
                continue
            target = ROOT / path.lstrip("/")
            ok = target.is_file() or (target.is_dir() and (target / "index.html").is_file())
            self.assertTrue(ok, f"{link} does not exist")

    def test_the_project_map_scrolls_inside_a_box_on_a_phone(self):
        html = HOME.read_text()
        box = r'<div class="arch-scroll" tabindex="0" role="region" aria-label="[^"]+">\s*<svg'
        self.assertTrue(re.search(box, html), "the project map is not inside a labelled scroll box")
        rule = r"@media \(max-width: 40rem\)\s*{[^}]*\.arch svg\s*{[^}]*min-width:\s*\d+px"
        self.assertTrue(re.search(rule, html), "no phone rule gives the project map a readable width")


def sha256_source(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def home_policy(html):
    m = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"', html)
    if not m:
        return None
    policy = {}
    for directive in m.group(1).split(";"):
        parts = directive.split()
        if parts:
            policy[parts[0]] = parts[1:]
    return policy


class ProjectPages(unittest.TestCase):
    """Every project page puts its actions (the demo, if there is one, and the code)
    in one row under the summary, above the video (or the text, on a page with no
    video yet), so nobody scrolls for them."""

    def pages(self):
        found = sorted((ROOT / "projects").glob("*/index.html"))
        self.assertEqual(len(found), 26, "expected one page for each of the twenty-six projects")
        self.assertTrue(NO_VIDEO_YET <= {p.parent.name for p in found}, "NO_VIDEO_YET names a project with no page")
        return found

    def test_the_action_row_sits_between_the_summary_and_the_video(self):
        for page in self.pages():
            html = page.read_text()
            self.assertEqual(html.count('<ul class="links">'), 1, f"{page.parent.name}: expected one links row")
            tldr = html.index('class="tldr"')
            row = html.index('<ul class="links">')
            below = html.find('<figure class="video">')
            if below == -1:
                below = html.index('<div class="body">')
            self.assertTrue(tldr < row < below, f"{page.parent.name}: the links row is not under the summary")

    def test_every_video_has_a_caption_track_and_all_its_files(self):
        for page in self.pages():
            html = page.read_text()
            videos = re.findall(r"<video\b.*?</video>", html, re.S)
            if page.parent.name in NO_VIDEO_YET:
                self.assertEqual(videos, [], f"{page.parent.name} has a video: take it out of NO_VIDEO_YET")
                continue
            self.assertTrue(videos, f"{page.parent.name}: no video (list it in NO_VIDEO_YET only on purpose)")
            for video in videos:
                self.assertIn('<track kind="captions"', video, f"{page.parent.name}: a video has no caption track")
                for name in re.findall(r'\b(?:poster|src)="([^"]+)"', video):
                    self.assertTrue((page.parent / name).is_file(), f"{page.parent.name}: {name} does not exist")

    def test_every_page_links_its_own_code(self):
        for page in self.pages():
            row = re.search(r'<ul class="links">(.*?)</ul>', page.read_text(), re.S).group(1)
            hrefs = re.findall(r'href="([^"]+)"', row)
            self.assertIn(f"https://github.com/andrewgoldsteinnj-code/{page.parent.name}", hrefs, page.parent.name)

    def test_the_demo_link_matches_the_card_on_the_home_page(self):
        cards = {}
        for foot in parse_home().cards:
            slug = foot[0][0].split("/")[1]  # "projects/<slug>/"
            cards[slug] = {href for href, text in foot if text == "Try it"}
        for page in self.pages():
            slug = page.parent.name
            row = re.search(r'<ul class="links">(.*?)</ul>', page.read_text(), re.S).group(1)
            on_page = {
                href.replace("../../", "", 1)
                for href, text in re.findall(r'<a href="([^"]+)"[^>]*>([^<]+)</a>', row)
                if text == "Try it in your browser"
            }
            self.assertEqual(on_page, cards[slug], f"{slug}: the page and its card link different demos")


class HomeSecurity(unittest.TestCase):
    """The home page has a policy like the other pages. Its one inline style and
    one inline script are allowed by hash, so editing either one means updating
    the policy (the failure message prints the new hash)."""

    def setUp(self):
        self.html = HOME.read_text()
        self.policy = home_policy(self.html)
        self.assertIsNotNone(self.policy, "the home page has no Content-Security-Policy")

    def test_the_policy_allows_no_unsafe_code_and_starts_from_nothing(self):
        self.assertEqual(self.policy.get("default-src"), ["'none'"])
        for name, sources in self.policy.items():
            for bad in ("'unsafe-inline'", "'unsafe-eval'", "*", "https:", "http:"):
                self.assertNotIn(bad, sources, f"{name} allows {bad}")
        self.assertEqual(self.policy.get("base-uri"), ["'none'"])
        self.assertEqual(self.policy.get("form-action"), ["'none'"])

    def test_the_inline_style_is_allowed_by_its_hash(self):
        blocks = re.findall(r"<style>(.*?)</style>", self.html, re.S)
        self.assertEqual(len(blocks), 1, "expected one inline style block")
        want = sha256_source(blocks[0])
        self.assertIn(want, self.policy.get("style-src", []), f"style-src needs {want}")

    def test_the_inline_script_is_allowed_by_its_hash_and_nothing_else_is_inline(self):
        blocks = re.findall(r"<script>(.*?)</script>", self.html, re.S)
        self.assertEqual(len(blocks), 1, "expected one inline script block")
        want = sha256_source(blocks[0])
        self.assertIn(want, self.policy.get("script-src", []), f"script-src needs {want}")
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", self.html), "an inline event handler needs unsafe-inline")
        self.assertIsNone(re.search(r"<[a-z][^>]*\sstyle\s*=", self.html), "a style attribute needs unsafe-inline")

    def test_every_outside_host_the_page_loads_from_is_in_the_policy(self):
        allowed = {h for sources in self.policy.values() for h in sources if h.startswith("https://")}
        # preconnect hints load nothing, so only scripts, styles, images and media count
        urls = re.findall(r'<(?:script|img|link|source|track|video)\b[^>]*?\b(?:src|href)="((?:https?:)?//[^"]+)"', self.html)
        urls = [u for u in urls if "rel=\"preconnect\"" not in u]
        for url in urls:
            full = url if url.startswith("http") else "https:" + url
            origin = "https://" + full.split("/")[2]
            self.assertIn(origin, allowed, f"{url} is not allowed by the policy")


if __name__ == "__main__":
    unittest.main()
