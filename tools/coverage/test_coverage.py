"""Tests for tools/coverage/build.py. Standard library only. No network and no repo checkouts.

Run from the site root:

    python3 -m unittest discover -s tools/coverage -v

Most tests use a tiny made-up matrix and tiny made-up source data. The last group checks the
committed files: matrix.json against sources.json, and coverage/index.html against what the
script would write today.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

import build

ROOT = build.ROOT
EM_DASH = "\u2014"
EN_DASH = "\u2013"
STANDARD_SCRIPTS = {"/gc-settings.js", "//gc.zgo.at/count.js", "/counter.js"}


def entry(**changes):
    out = {
        "repo": "sample-lab",
        "kind": "attack_defense",
        "what": "Ten attacks run against a gate and each one is denied.",
        "evidence": ["tests/test_gate.py", "attacks/"],
    }
    out.update(changes)
    return out


def tiny_sources():
    def source(label, entries, release="2025", **extra):
        slug = label.lower().replace(" ", "-")
        return {"label": label, "url": f"https://example.test/{slug}", "release": release, "entries": entries, **extra}

    return {
        "schema": 1,
        "retrieved": "2026-12-29",
        "sources": {
            "owasp_llm_2025": source("OWASP 2025", {"LLM01:2025": {"name": "Prompt Injection"}}),
            "owasp_llm_2026": source("OWASP 2026", {"LLM01:2026": {"name": "Prompt Injection"}}, release="2026"),
            "owasp_agentic_2026": source("OWASP agentic 2026", {"ASI01": {"name": "Agent Goal Hijack"}}, release="2026"),
            "atlas": source(
                "ATLAS techniques",
                {
                    "AML.T0051": {"name": "LLM Prompt Injection"},
                    "AML.T0051.000": {"name": "Direct", "parent": "AML.T0051"},
                    "AML.T0044": {"name": "Full AI Model Access"},
                },
                release="2026.12",
                released="2026-12-23",
            ),
            "atlas_mitigations": source("ATLAS mitigations", {"AML.M0000": {"name": "Limit Release"}}, release="2026.12"),
            "saif": source("SAIF risks", {"Prompt Injection": {"name": "Prompt Injection"}}, release="risk list"),
        },
    }


def tiny_matrix():
    return {
        "schema": 1,
        "checked": "2026-12-29",
        "repos": {"sample-lab": {"name": "Sample Lab", "public": True, "commit": "a" * 40}},
        "rows": [
            {
                "id": "injection",
                "title": "Prompt injection",
                "short": "prompt injection",
                "summary": "Text the model reads tells it to do something its owner did not ask for.",
                "ids": {
                    "owasp_llm_2025": ["LLM01:2025"],
                    "owasp_llm_2026": ["LLM01:2026"],
                    "owasp_agentic_2026": ["ASI01"],
                    "atlas": ["AML.T0051.000"],
                    "saif": ["Prompt Injection"],
                },
                "entries": [entry()],
            },
            {
                "id": "theft",
                "title": "Model theft",
                "short": "model theft",
                "summary": "Someone copies a model by querying it many times.",
                "ids": {"atlas": ["AML.T0044"]},
                "entries": [],
                "gap": "A project would run a copying attack against a rate limit and show it stop.",
            },
        ],
        "beyond": [
            {
                "id": "process",
                "title": "Reviewing tools",
                "summary": "Someone reviews an AI tool before it is used.",
                "entries": [entry(kind="review", what="A questionnaire with a scorer.", evidence=["questions.csv"])],
            }
        ],
    }


ATLAS_FIXTURE = """format-version: 6.2.0
collection:
  version: '2026.12'
tactics:
  AML.TA0000:
    name: Ignored Tactic
techniques:
  AML.T0051:
    name: LLM Prompt Injection
    description: 'Text with a colon: and a quote ''inside''.'
  AML.T0051.000:
    name: Direct
  AML.T0085.003:
    name: 'Data from AI Services: System Instructions'
  AML.T0099:
    name: A long technique name that the file wraps onto
      a second line
  AML.T0100:
    name: 'It''s quoted'
mitigations:
  AML.M0000:
    name: Limit Public Release of Information
case-studies:
  AML.CS0020:
    name: 'Indirect Prompt Injection Threats: Bing Chat Data Pirate'
relationships:
  - source: AML.T0051
    name: not an entry
"""

MANIFEST_FIXTURE = """- release: '2026.12'
  release-date: '2026-12-23'
  versions:
  - format-version: 6.2.0
    path: v6/ATLAS-2026.12.yaml
- release: '2026.11'
  release-date: '2026-11-27'
  versions:
  - format-version: 5.6.0
    path: v5/ATLAS-2026.11.yaml
  - format-version: 6.2.0
    path: v6/ATLAS-2026.11.yaml
- release: '2026.9'
  release-date: '2026-09-15'
  versions:
  - format-version: 6.0.0
    path: v6/ATLAS-2026.9.yaml
"""


def owasp_page(*titles):
    return "".join(
        f'<h2 class="eael-entry-title"><a class="eael-grid-post-link" href="https://example.test/{i}" '
        f'title="{t}">{t}</a></h2>'
        for i, t in enumerate(titles)
    )


SAIF_FIXTURE = (
    '<button> <span class="glue-expansion-panel__header-text">Data Poisoning</span> <svg></svg></button>'
    '<div>Data Poisoning</div>'
    '<button> <span class="glue-expansion-panel__header-text">\n  Prompt Injection  </span></button>'
    '<button> <span class="glue-expansion-panel__header-text">Data Poisoning</span></button>'
    '<button> <span class="glue-expansion-panel__header-text">Rogue &amp; Misused Actions</span></button>'
)


class ParserTests(unittest.TestCase):
    def test_atlas_line_scan_reads_techniques_and_mitigations(self):
        parsed = build.parse_atlas(ATLAS_FIXTURE)
        self.assertEqual(
            parsed["techniques"],
            {
                "AML.T0051": "LLM Prompt Injection",
                "AML.T0051.000": "Direct",
                "AML.T0085.003": "Data from AI Services: System Instructions",
                "AML.T0099": "A long technique name that the file wraps onto a second line",
                "AML.T0100": "It's quoted",
            },
        )
        self.assertEqual(parsed["mitigations"], {"AML.M0000": "Limit Public Release of Information"})

    def test_atlas_ignores_other_sections(self):
        parsed = build.parse_atlas(ATLAS_FIXTURE)
        every_id = set(parsed["techniques"]) | set(parsed["mitigations"])
        self.assertNotIn("AML.TA0000", every_id)
        self.assertNotIn("AML.CS0020", every_id)

    def test_atlas_refuses_a_file_that_is_not_format_6(self):
        with self.assertRaises(ValueError):
            build.parse_atlas(ATLAS_FIXTURE.replace("format-version: 6.2.0", "format-version: 5.6.0"))
        with self.assertRaises(ValueError):
            build.parse_atlas("techniques:\n  AML.T0051:\n    name: x\n")

    def test_atlas_release_and_parent(self):
        self.assertEqual(build.atlas_release(ATLAS_FIXTURE), "2026.12")
        with self.assertRaises(ValueError):
            build.atlas_release("format-version: 6.2.0\n")
        self.assertEqual(build.atlas_parent("AML.T0051.000"), "AML.T0051")
        self.assertIsNone(build.atlas_parent("AML.T0051"))
        self.assertIsNone(build.atlas_parent("AML.M0000"))

    def test_manifest_picks_the_newest_release_by_number_not_by_text(self):
        newest = build.parse_manifest(MANIFEST_FIXTURE)
        self.assertEqual(newest, {"release": "2026.12", "released": "2026-12-23", "path": "v6/ATLAS-2026.12.yaml"})

    def test_manifest_prefers_the_newest_format_of_a_release(self):
        only_2026_11 = (
            "- release: '2026.11'\n"
            "  release-date: '2026-11-27'\n"
            "  versions:\n"
            "  - format-version: 5.6.0\n"
            "    path: v5/ATLAS-2026.11.yaml\n"
            "  - format-version: 6.2.0\n"
            "    path: v6/ATLAS-2026.11.yaml\n"
        )
        picked = build.parse_manifest(only_2026_11)
        self.assertEqual(picked["release"], "2026.11")
        self.assertEqual(picked["path"], "v6/ATLAS-2026.11.yaml")

    def test_manifest_with_no_releases_is_an_error(self):
        with self.assertRaises(ValueError):
            build.parse_manifest("nothing here\n")

    def test_owasp_keeps_the_matching_year_and_unescapes(self):
        page = owasp_page(
            "LLM01:2025 Prompt Injection",
            "LLM07:2025 System Prompt Leakage &amp; Friends",
            "LLM01:2026 Prompt Injection Again",
            "About the project",
        )
        found = build.parse_owasp(page, r"^(LLM\d{2}:2025)\s+(.+)$")
        self.assertEqual(found, {"LLM01:2025": "Prompt Injection", "LLM07:2025": "System Prompt Leakage & Friends"})

    def test_owasp_agentic_ids_have_a_colon_after_the_id(self):
        page = owasp_page("ASI01: Agent Goal Hijack", "ASI10: Rogue Agents", "LLM01:2025 Prompt Injection")
        found = build.parse_owasp(page, r"^(ASI\d{2}):\s+(.+)$")
        self.assertEqual(found, {"ASI01": "Agent Goal Hijack", "ASI10": "Rogue Agents"})

    def test_saif_names_are_unique_and_unescaped(self):
        found = build.parse_saif(SAIF_FIXTURE)
        self.assertEqual(list(found), ["Data Poisoning", "Prompt Injection", "Rogue & Misused Actions"])


class FetchTests(unittest.TestCase):
    def test_only_https_urls_are_fetched(self):
        for url in ("file:///etc/passwd", "http://example.test/x", "ftp://example.test/x", "//example.test/x", ""):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    build._fetch(url)


class BuildSourcesTests(unittest.TestCase):
    def reader(self, **overrides):
        files = {
            "manifest.yaml": MANIFEST_FIXTURE.encode(),
            "atlas.yaml": ATLAS_FIXTURE.encode(),
            "owasp_llm_2025.html": owasp_page("LLM01:2025 Prompt Injection").encode(),
            "owasp_llm_2026.html": owasp_page("LLM01:2026 Prompt Injection").encode(),
            "owasp_agentic_2026.html": owasp_page("ASI01: Agent Goal Hijack").encode(),
            "saif.html": SAIF_FIXTURE.encode(),
        }
        files.update({k: v for k, v in overrides.items()})
        return lambda name, url: files[name]

    def test_saved_data_has_names_parents_and_digests(self):
        result = build.build_sources(self.reader(), "2026-12-29")
        self.assertEqual(result["schema"], 1)
        self.assertEqual(result["retrieved"], "2026-12-29")
        atlas = result["sources"]["atlas"]
        self.assertEqual(atlas["release"], "2026.12")
        self.assertEqual(atlas["released"], "2026-12-23")
        self.assertEqual(atlas["entries"]["AML.T0051.000"], {"name": "Direct", "parent": "AML.T0051"})
        self.assertEqual(atlas["entries"]["AML.T0051"], {"name": "LLM Prompt Injection"})
        self.assertEqual(atlas["sha256"], hashlib.sha256(ATLAS_FIXTURE.encode()).hexdigest())
        self.assertEqual(result["sources"]["atlas_mitigations"]["entries"], {"AML.M0000": {"name": "Limit Public Release of Information"}})
        self.assertEqual(result["sources"]["owasp_agentic_2026"]["entries"], {"ASI01": {"name": "Agent Goal Hijack"}})
        self.assertEqual(len(result["sources"]["saif"]["entries"]), 3)

    def test_a_release_the_manifest_does_not_name_stops_the_refresh(self):
        stale = ATLAS_FIXTURE.replace("'2026.12'", "'2026.10'").encode()
        with self.assertRaises(SystemExit):
            build.build_sources(self.reader(**{"atlas.yaml": stale}), "2026-12-29")

    def test_a_page_the_parser_cannot_read_stops_the_refresh(self):
        with self.assertRaises(SystemExit):
            build.build_sources(self.reader(**{"owasp_llm_2025.html": b"<html>a new layout</html>"}), "2026-12-29")


class ValidateTests(unittest.TestCase):
    def problems(self, change=None, **kwargs):
        matrix = tiny_matrix()
        sources = tiny_sources()
        if change:
            change(matrix, sources)
        return build.validate(matrix, sources, **kwargs)

    def assertProblem(self, text, change, **kwargs):
        found = self.problems(change, **kwargs)
        self.assertTrue(any(text in p for p in found), f"expected {text!r} in {found}")

    def test_the_tiny_fixture_is_valid(self):
        self.assertEqual(self.problems(), [])

    def test_schema_and_date(self):
        self.assertProblem("schema must be 1", lambda m, s: m.update(schema=2))
        self.assertProblem("checked must be a date", lambda m, s: m.update(checked="29 December"))

    def test_the_reviewed_flag_must_be_true_or_false(self):
        self.assertEqual(self.problems(lambda m, s: m.update(reviewed=True)), [])
        self.assertEqual(self.problems(lambda m, s: m.update(reviewed=False)), [])
        for bad in ("yes", 1, None, "false"):
            with self.subTest(value=bad):
                self.assertProblem("reviewed must be true or false", lambda m, s, v=bad: m.update(reviewed=v))

    def test_an_id_that_is_not_in_the_saved_sources(self):
        self.assertProblem("is not in sources.json", lambda m, s: m["rows"][0]["ids"]["atlas"].append("AML.T9999"))

    def test_an_unknown_source_name(self):
        self.assertProblem("unknown source", lambda m, s: m["rows"][0]["ids"].update(nist=["x"]))

    def test_repeated_ids(self):
        self.assertProblem("without repeats", lambda m, s: m["rows"][0]["ids"].update(saif=["Prompt Injection"] * 2))

    def test_a_row_needs_a_framework_id(self):
        self.assertProblem("needs at least one framework ID", lambda m, s: m["rows"][1].update(ids={}))

    def test_an_owasp_entry_that_no_row_covers(self):
        def add(m, s):
            s["sources"]["owasp_llm_2025"]["entries"]["LLM02:2025"] = {"name": "Sensitive Information Disclosure"}

        self.assertProblem("'LLM02:2025' is not in any row", add)

    def test_a_saif_risk_that_no_row_covers(self):
        def add(m, s):
            s["sources"]["saif"]["entries"]["Model Reverse Engineering"] = {"name": "Model Reverse Engineering"}

        self.assertProblem("Model Reverse Engineering", add)

    def test_atlas_entries_do_not_all_need_a_row(self):
        def add(m, s):
            s["sources"]["atlas"]["entries"]["AML.T0000"] = {"name": "Search Open Technical Databases"}

        self.assertEqual(self.problems(add), [])

    def test_a_private_or_unmarked_repo(self):
        self.assertProblem("public: true", lambda m, s: m["repos"]["sample-lab"].update(public=False))
        self.assertProblem("public: true", lambda m, s: m["repos"]["sample-lab"].pop("public"))
        self.assertProblem("needs a name", lambda m, s: m["repos"]["sample-lab"].pop("name"))

    def test_a_repo_name_and_commit(self):
        self.assertProblem("bad repo name", lambda m, s: m["repos"].update({"Bad Name": {"name": "x", "public": True}}))
        self.assertProblem("40 character", lambda m, s: m["repos"]["sample-lab"].update(commit="abc123"))

    def test_an_entry_for_a_repo_that_is_not_listed(self):
        self.assertProblem("is not in repos", lambda m, s: m["rows"][0]["entries"].append(entry(repo="other-lab")))

    def test_an_unknown_kind(self):
        self.assertProblem("kind 'magic'", lambda m, s: m["rows"][0]["entries"].append(entry(kind="magic")))

    def test_what_must_be_short_and_present(self):
        self.assertProblem("keep it under 320", lambda m, s: m["rows"][0]["entries"].append(entry(what="x" * 321)))
        self.assertProblem("what must be a sentence", lambda m, s: m["rows"][0]["entries"].append(entry(what=" ")))

    def test_evidence_paths_must_be_plain_relative_paths(self):
        for bad in ("../secret.txt", "/etc/passwd", "a/../../b", "with space.md", "", "https://example.test/x"):
            with self.subTest(path=bad):
                self.assertProblem("bad evidence path", lambda m, s, p=bad: m["rows"][0]["entries"].append(entry(evidence=[p])))
        self.assertProblem("non-empty list", lambda m, s: m["rows"][0]["entries"].append(entry(evidence=[])))

    def test_row_ids(self):
        self.assertProblem("unique, kebab-case", lambda m, s: m["rows"][1].update(id="injection"))
        self.assertProblem("unique, kebab-case", lambda m, s: m["rows"][1].update(id="map"))
        self.assertProblem("unique, kebab-case", lambda m, s: m["rows"][1].update(id="Not Kebab"))

    def test_row_text_fields(self):
        for field in ("title", "short", "summary"):
            with self.subTest(field=field):
                self.assertProblem(f"{field} must be text", lambda m, s, f=field: m["rows"][0].update({f: ""}))

    def test_a_row_without_projects_needs_a_gap_sentence(self):
        self.assertProblem("needs a gap sentence", lambda m, s: m["rows"][1].pop("gap"))
        self.assertProblem("needs a gap sentence", lambda m, s: m["rows"][1].update(gap="  "))

    def test_no_rows(self):
        self.assertProblem("no rows", lambda m, s: m.update(rows=[]))

    def test_beyond_items_need_entries_and_unique_ids(self):
        self.assertProblem("needs entries", lambda m, s: m["beyond"][0].update(entries=[]))
        self.assertProblem("id repeats", lambda m, s: m["beyond"][0].update(id="injection"))

    def test_dash_characters_are_refused_anywhere_in_the_matrix(self):
        self.assertProblem("dash character", lambda m, s: m["rows"][0].update(summary=f"A summary {EM_DASH} with a dash."))
        self.assertProblem("dash character", lambda m, s: m["beyond"][0]["entries"][0].update(what=f"One{EN_DASH}two"))

    def test_evidence_must_exist_in_a_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "sample-lab"
            (repo / "tests").mkdir(parents=True)
            (repo / "attacks").mkdir()
            (repo / "tests" / "test_gate.py").write_text("", encoding="utf-8")
            (repo / "questions.csv").write_text("", encoding="utf-8")
            self.assertEqual(self.problems(repos_dir=tmp), [])
            (repo / "attacks").rmdir()
            found = self.problems(repos_dir=tmp)
            self.assertTrue(any("sample-lab/attacks/ does not exist" in p for p in found), found)

    def test_a_missing_checkout_is_reported_once_per_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            found = self.problems(repos_dir=tmp)
            self.assertTrue(found)
            self.assertTrue(all("no checkout of sample-lab" in p for p in found), found)

    def test_a_listed_repo_needs_a_project_page_on_the_site(self):
        with tempfile.TemporaryDirectory() as tmp:
            found = self.problems(site_root=tmp)
            self.assertTrue(any("no project page at projects/sample-lab/" in p for p in found), found)
            page = Path(tmp) / "projects" / "sample-lab"
            page.mkdir(parents=True)
            (page / "index.html").write_text("<html></html>", encoding="utf-8")
            self.assertEqual(self.problems(site_root=tmp), [])


class StatusTests(unittest.TestCase):
    def test_status_rule(self):
        self.assertEqual(build.row_status([]), "not_yet")
        self.assertEqual(build.row_status([entry(kind="detection")]), "partly")
        self.assertEqual(build.row_status([entry(kind="defense"), entry(kind="measure")]), "partly")
        self.assertEqual(build.row_status([entry(kind="detection"), entry(kind="attack_defense")]), "tested")

    def test_counts_and_summary_text(self):
        rows = tiny_matrix()["rows"]
        self.assertEqual(dict(build.summary_counts(rows)), {"tested": 1, "not_yet": 1})
        text = build.tldr_text(rows)
        self.assertIn("I mapped 2 AI security risks", text)
        self.assertIn("1 has a project that runs an attack and tests the control.", text)
        self.assertIn("0 are partly covered.", text)
        self.assertIn("1 has nothing yet: model theft.", text)

    def test_summary_text_lists_every_empty_row(self):
        rows = [dict(tiny_matrix()["rows"][1], short=name) for name in ("one", "two", "three")]
        self.assertIn("3 have nothing yet: one, two and three.", build.tldr_text(rows))

    def test_summary_text_without_empty_rows(self):
        self.assertNotIn("nothing yet", build.tldr_text(tiny_matrix()["rows"][:1]))


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.page = build.render(tiny_matrix(), tiny_sources())

    def test_head_has_the_site_policy_and_a_language(self):
        self.assertIn('<html lang="en">', self.page)
        self.assertIn(f'<meta http-equiv="Content-Security-Policy" content="{build.CSP}">', self.page)
        self.assertIn('<meta name="viewport" content="width=device-width, initial-scale=1">', self.page)
        self.assertIn("<title>AI security coverage map | Andrew Goldstein</title>", self.page)

    def test_the_page_runs_no_inline_code_and_only_the_standard_scripts(self):
        tags = re.findall(r"<script\b([^>]*)>", self.page)
        sources = set()
        for attrs in tags:
            src = re.search(r'\bsrc="([^"]+)"', attrs)
            self.assertIsNotNone(src, f"inline script: {attrs}")
            sources.add(src.group(1))
        self.assertEqual(sources, STANDARD_SCRIPTS)
        for body in re.findall(r"<script\b[^>]*>(.*?)</script>", self.page, re.S):
            self.assertEqual(body.strip(), "", "a script tag has code inside it")

    def test_no_inline_styles_and_no_event_handlers(self):
        self.assertNotRegex(self.page, r"\sstyle\s*=")
        self.assertNotRegex(self.page, r"\son[a-z]+\s*=")
        self.assertNotIn("<style", self.page)
        self.assertNotIn("javascript:", self.page)

    def test_text_from_the_matrix_is_escaped(self):
        matrix = tiny_matrix()
        attack = '<script>alert(1)</script>"><img src=x onerror=alert(1)>'
        matrix["rows"][0]["title"] = attack
        matrix["rows"][0]["summary"] = attack
        matrix["rows"][0]["note"] = attack
        matrix["rows"][0]["entries"][0]["what"] = attack
        matrix["rows"][1]["gap"] = attack
        matrix["beyond"][0]["title"] = attack
        matrix["repos"]["sample-lab"]["name"] = attack
        page = build.render(matrix, tiny_sources())
        self.assertNotIn("<script>alert", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertEqual(sorted(re.findall(r'src="([^"]+)"', page)), sorted(STANDARD_SCRIPTS | {"https://agoldstein.goatcounter.com/count?p=/coverage/"}))

    def test_no_dash_characters(self):
        self.assertNotIn(EM_DASH, self.page)
        self.assertNotIn(EN_DASH, self.page)

    def test_every_map_row_links_to_a_section(self):
        links = re.findall(r'<th scope="row" data-label="Risk area"><a href="#([^"]+)">', self.page)
        self.assertEqual(links, ["injection", "theft"])
        for anchor in links:
            self.assertEqual(self.page.count(f'id="{anchor}"'), 1)

    def test_status_badges_and_none_yet(self):
        self.assertIn('<span class="badge tested">Tested</span>', self.page)
        self.assertIn('<span class="badge not-yet">Not yet</span>', self.page)
        self.assertIn('data-label="Public projects">None yet</td>', self.page)
        self.assertIn("<strong>No public project yet.</strong>", self.page)

    def test_evidence_links_point_at_main_and_use_tree_for_folders(self):
        self.assertIn("https://github.com/andrewgoldsteinnj-code/sample-lab/blob/main/tests/test_gate.py", self.page)
        self.assertIn("https://github.com/andrewgoldsteinnj-code/sample-lab/tree/main/attacks", self.page)
        self.assertNotIn("/tree/main/attacks/", self.page)

    def test_ids_are_shown_with_the_names_from_the_sources(self):
        self.assertIn("<code>LLM01:2025</code> Prompt Injection", self.page)
        self.assertIn("<code>ASI01</code> Agent Goal Hijack", self.page)
        self.assertIn("<code>AML.T0051.000</code> LLM Prompt Injection: Direct", self.page)
        self.assertIn("Where it sits in the lists (5 IDs)", self.page)

    def test_sources_table_counts_techniques_and_mitigations(self):
        self.assertIn("3 techniques and 1 mitigations", self.page)
        self.assertIn("2026.12, released 2026-12-23", self.page)

    def test_the_footer_does_not_claim_a_review_until_the_flag_is_true(self):
        self.assertIn("<p>Built with Claude Code. Visits are counted without cookies.</p>", self.page)
        self.assertNotIn("reviewed by", self.page)
        matrix = tiny_matrix()
        matrix["reviewed"] = False
        self.assertEqual(self.page, build.render(matrix, tiny_sources()))

    def test_the_footer_names_the_reviewer_once_the_flag_is_true(self):
        matrix = tiny_matrix()
        matrix["reviewed"] = True
        page = build.render(matrix, tiny_sources())
        self.assertIn("<p>Built with Claude Code and reviewed by Andrew Goldstein. Visits are counted without cookies.</p>", page)

    def test_the_page_says_it_counts_only_public_projects(self):
        self.assertIn("It counts only public projects.", self.page)

    def test_the_output_is_stable(self):
        self.assertEqual(self.page, build.render(copy.deepcopy(tiny_matrix()), tiny_sources()))


class OverlayTests(unittest.TestCase):
    def overlay(self):
        return {
            "repos": {"sample-private-lab": {"name": "Sample Private Lab", "public": False}},
            "entries": {"theft": [entry(repo="sample-private-lab", what="Query-copying attacks run against a rate limit.", evidence=["tests/test_rate.py"])]},
        }

    def test_a_valid_overlay(self):
        self.assertEqual(build.validate_overlay(self.overlay(), tiny_matrix()), [])

    def test_an_overlay_repo_must_be_marked_private(self):
        overlay = self.overlay()
        overlay["repos"]["sample-private-lab"]["public"] = True
        self.assertTrue(any("public: false" in p for p in build.validate_overlay(overlay, tiny_matrix())))

    def test_an_overlay_cannot_reuse_a_public_repo(self):
        overlay = self.overlay()
        overlay["repos"]["sample-lab"] = {"name": "Sample Lab", "public": False}
        self.assertTrue(any("already a public repo" in p for p in build.validate_overlay(overlay, tiny_matrix())))

    def test_an_overlay_entry_needs_a_row_and_a_listed_repo(self):
        overlay = self.overlay()
        overlay["entries"]["no-such-row"] = overlay["entries"]["theft"]
        overlay["entries"]["theft"].append(entry(repo="sample-lab"))
        found = build.validate_overlay(overlay, tiny_matrix())
        self.assertTrue(any("no row 'no-such-row'" in p for p in found), found)
        self.assertTrue(any("is not in repos" in p for p in found), found)

    def test_the_leak_check_finds_a_private_name_in_published_text(self):
        names = {"sample-private-lab": {}}
        self.assertEqual(build.leak_check(names, ("page", "nothing to see")), [])
        found = build.leak_check(names, ("page", "see Sample-Private-Lab"), ("matrix.json", "clean"))
        self.assertEqual(len(found), 1)
        self.assertIn("appears in page", found[0])

    def test_merged_rows_leave_the_matrix_alone(self):
        matrix = tiny_matrix()
        merged = build.merged_rows(matrix, self.overlay())
        self.assertEqual(matrix["rows"][1]["entries"], [])
        self.assertEqual(len(merged[1]["entries"]), 1)
        self.assertEqual(build.row_status(merged[1]["entries"]), "tested")

    def test_the_internal_report_names_the_private_repo_and_the_row_it_moves(self):
        text = build.report(tiny_matrix(), tiny_sources(), self.overlay())
        self.assertIn("Not for publication", text)
        self.assertIn("Public repos only (what the site page shows): 1 tested, 0 partly, 1 not yet.", text)
        self.assertIn("With the private repos counted: 2 tested, 0 partly, 0 not yet.", text)
        self.assertIn("| 2 | Model theft | Not yet | Tested | sample-private-lab |", text)
        self.assertIn("- Sample Private Lab (`sample-private-lab`): model theft", text)

    def test_the_public_page_does_not_change_with_an_overlay(self):
        matrix = tiny_matrix()
        before = build.render(matrix, tiny_sources())
        build.merged_rows(matrix, self.overlay())
        self.assertEqual(before, build.render(matrix, tiny_sources()))


class CommittedFileTests(unittest.TestCase):
    """These check the files in the repo, so they fail when the map, the sources and the page drift apart."""

    @classmethod
    def setUpClass(cls):
        cls.matrix = build.load_json(build.MATRIX_PATH)
        cls.sources = build.load_json(build.SOURCES_PATH)

    def test_matrix_checks_out_against_the_saved_sources(self):
        self.assertEqual(build.validate(self.matrix, self.sources, site_root=ROOT), [])

    def test_the_committed_page_is_what_the_script_writes_today(self):
        committed = build.PAGE_PATH.read_text(encoding="utf-8")
        self.assertEqual(
            committed,
            build.render(self.matrix, self.sources),
            "coverage/index.html is out of date. Run: python3 tools/coverage/build.py build",
        )

    def test_saved_sources_have_the_expected_shape(self):
        self.assertEqual(self.sources["schema"], 1)
        self.assertRegex(self.sources["retrieved"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(set(self.sources["sources"]), set(build.ID_ORDER))
        for key, source in self.sources["sources"].items():
            with self.subTest(source=key):
                self.assertTrue(source["entries"])
                self.assertTrue(source["url"].startswith("https://"))
                self.assertRegex(source["sha256"], r"^[0-9a-f]{64}$")
                self.assertGreater(source["bytes"], 0)
                for entry_id, item in source["entries"].items():
                    self.assertTrue(item["name"].strip(), entry_id)
                    if "parent" in item:
                        self.assertIn(item["parent"], source["entries"])

    def test_the_owasp_lists_are_top_tens(self):
        for key in ("owasp_llm_2025", "owasp_llm_2026", "owasp_agentic_2026"):
            self.assertEqual(len(self.sources["sources"][key]["entries"]), 10, key)

    def test_the_atlas_id_move_that_the_page_explains_is_in_the_saved_data(self):
        atlas = self.sources["sources"]["atlas"]["entries"]
        self.assertIn("AML.T0085.003", atlas)
        self.assertIn("AML.T0085.002", atlas)
        self.assertNotIn("AML.T0056", atlas)
        self.assertNotIn("AML.T0057", atlas)
        page = build.PAGE_PATH.read_text(encoding="utf-8")
        for atlas_id in ("AML.T0056", "AML.T0057", "AML.T0085.003", "AML.T0085.002"):
            self.assertIn(f"<code>{atlas_id}</code>", page)

    def test_every_project_page_uses_the_policy_the_map_page_uses(self):
        pages = sorted((ROOT / "projects").glob("*/index.html"))
        self.assertTrue(pages)
        for path in pages:
            text = path.read_text(encoding="utf-8")
            found = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)"', text)
            self.assertIsNotNone(found, path)
            self.assertEqual(found.group(1), build.CSP, f"{path.relative_to(ROOT)} has a different policy")

    def test_the_footer_matches_the_reviewed_flag_in_the_matrix(self):
        page = build.PAGE_PATH.read_text(encoding="utf-8")
        if self.matrix.get("reviewed") is True:
            self.assertIn("Built with Claude Code and reviewed by Andrew Goldstein.", page)
        else:
            self.assertIn("Built with Claude Code. Visits are counted without cookies.", page)
            self.assertNotIn("reviewed by", page, "the footer claims a review that matrix.json says has not happened")

    def test_the_committed_page_has_the_same_safety_properties(self):
        page = build.PAGE_PATH.read_text(encoding="utf-8")
        sources = {re.search(r'\bsrc="([^"]+)"', a).group(1) for a in re.findall(r"<script\b([^>]*)>", page)}
        self.assertEqual(sources, STANDARD_SCRIPTS)
        self.assertNotRegex(page, r"\sstyle\s*=")
        self.assertNotRegex(page, r"\son[a-z]+\s*=")

    def test_the_stylesheet_loads_nothing_from_other_sites(self):
        css = (ROOT / "coverage" / "coverage.css").read_text(encoding="utf-8")
        self.assertNotIn("@import", css)
        self.assertNotRegex(css, r"url\(\s*['\"]?(https?:)?//")

    def test_the_home_page_and_readme_point_to_the_map(self):
        home = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="coverage/"', home)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("coverage/", readme)
        self.assertIn("tools/coverage", readme)

    def test_no_dash_characters_in_what_this_change_wrote(self):
        files = [
            ROOT / "coverage" / "index.html",
            ROOT / "coverage" / "coverage.css",
            ROOT / "tools" / "coverage" / "matrix.json",
            ROOT / "tools" / "coverage" / "sources.json",
            ROOT / "tools" / "coverage" / "build.py",
            ROOT / "tools" / "coverage" / "test_coverage.py",
            ROOT / "tools" / "coverage" / "README.md",
        ]
        for path in files:
            with self.subTest(file=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn(EM_DASH, text)
                self.assertNotIn(EN_DASH, text)


class CommandLineTests(unittest.TestCase):
    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = build.main(list(argv))
        return code, out.getvalue()

    def test_check_passes_on_the_committed_files(self):
        code, output = self.run_main("check")
        self.assertEqual(code, 0, output)
        self.assertIn("OK", output)

    def test_check_with_an_overlay_fails_when_a_private_name_would_leak(self):
        matrix = build.load_json(build.MATRIX_PATH)
        # A private repo whose name is also ordinary page text: the guard must catch it.
        leaky = matrix["rows"][0]["id"]
        overlay = {"repos": {leaky: {"name": "Leaky", "public": False}}, "entries": {}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            path.write_text(json.dumps(overlay), encoding="utf-8")
            code, output = self.run_main("check", "--overlay", str(path))
        self.assertEqual(code, 1)
        self.assertIn(f"private repo name '{leaky}' appears in", output)

    def test_report_writes_an_internal_summary(self):
        matrix = build.load_json(build.MATRIX_PATH)
        open_rows = [r for r in matrix["rows"] if build.row_status(r["entries"]) == "not_yet"]
        self.assertTrue(open_rows, "the committed map has no open row to test with")
        row = open_rows[0]
        overlay = {
            "repos": {"sample-private-lab": {"name": "Sample Private Lab", "public": False}},
            "entries": {row["id"]: [entry(repo="sample-private-lab", evidence=["tests/test_it.py"])]},
        }
        with tempfile.TemporaryDirectory() as tmp:
            overlay_path = Path(tmp) / "overlay.json"
            out_path = Path(tmp) / "internal.md"
            overlay_path.write_text(json.dumps(overlay), encoding="utf-8")
            code, output = self.run_main("report", "--overlay", str(overlay_path), "--out", str(out_path))
            self.assertEqual(code, 0, output)
            text = out_path.read_text(encoding="utf-8")
        before = build.summary_counts(matrix["rows"])
        self.assertIn("Not for publication", text)
        self.assertIn(f"{before['tested']} tested, {before['partly']} partly, {before['not_yet']} not yet.", text)
        self.assertIn(f"With the private repos counted: {before['tested'] + 1} tested", text)
        self.assertIn("Sample Private Lab", text)


if __name__ == "__main__":
    unittest.main()
