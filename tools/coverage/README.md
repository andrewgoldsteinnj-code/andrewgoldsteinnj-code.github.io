# AI security coverage map: the tool behind `coverage/`

`build.py` writes `coverage/index.html`. That page lines up the AI security risks I track against the OWASP, MITRE ATLAS and Google SAIF risk lists and shows which of my public projects test each one. This folder holds the data the page is built from and the script that checks it. The page itself is committed, so the site still has no build step when GitHub Pages serves it.

## Files

| File | What it is |
|---|---|
| `matrix.json` | My judgment, written by hand. The risk rows, the framework IDs on each row, and for each public project what it does about that risk, with the paths that show it. |
| `sources.json` | A saved copy of the names and IDs on the public lists, with the date they were read. Written by `build.py refresh`, never by hand. |
| `build.py` | Checks the matrix against the sources and writes the page. Standard library only. |
| `test_coverage.py` | Tests. They need no network and no checkouts of the other repos. |

## Commands

Run these from the site root.

```
python3 tools/coverage/build.py check   [--repos-dir DIR]
python3 tools/coverage/build.py build   [--repos-dir DIR]
python3 tools/coverage/build.py refresh [--from-dir DIR] [--date YYYY-MM-DD]
python3 -m unittest discover -s tools/coverage -v
```

`--repos-dir DIR` is a folder with one checkout of each repo, named by repo (`DIR/agent-identity-lab/...`). With it, the checker also confirms that every evidence path exists. Without it that part is skipped, which is how the tests run.

## What the checker refuses

- A framework ID that is not in `sources.json`.
- A risk on the OWASP LLM 2025, OWASP LLM 2026, OWASP Agentic 2026 or SAIF lists that no row covers. ATLAS is too large to require, so its IDs are only checked when a row uses them.
- A repo that is not marked public or has no project page under `projects/`, and an entry that names a repo the matrix does not list.
- An evidence path that is absolute, goes up a folder, or (with `--repos-dir`) does not exist.
- A row with no projects and no sentence saying what a project would have to do.
- An entry description over 320 characters, or any em dash or en dash in the matrix.

## How a row gets its status

- **Tested**: at least one entry is of kind `attack_defense`, meaning a public project runs an attack against a control and its own tests fail if the control is removed.
- **Partly**: there are entries, but none is `attack_defense`. They detect, measure, assess or rehearse the risk.
- **Not yet**: no entries.

The status is computed, never typed in, so it cannot drift from the entries.

## Changing the map

1. Edit `matrix.json`. Keep each `what` to one or two sentences about what a test shows, and list the paths that show it.
2. Set the repo's `commit` to the full SHA you checked the paths at.
3. Run `python3 tools/coverage/build.py build --repos-dir DIR`.
4. Run the tests, then commit `matrix.json` and `coverage/index.html` together. A test fails if the committed page is not what the script writes today.

`reviewed` in `matrix.json` stays `false` until Andrew has said he read the page. While it is `false`, the page footer says only that the page was built with Claude Code. Set it to `true` after he says he has read it, rebuild, and add "and reviewed by Andrew Goldstein" to the last line of this README in the same commit.

## Refreshing the sources

`python3 tools/coverage/build.py refresh` reads the newest ATLAS data file listed in the MITRE ATLAS repo's `dist/manifest.yaml`, the three OWASP list pages and the SAIF risks page, then rewrites `sources.json`. It stops without writing when a page's layout has changed so the parser finds nothing, or when the ATLAS file is not the release the manifest names. After a refresh, run `build`. A new OWASP or SAIF entry makes `check` fail until a row covers it, and an ATLAS ID that was removed fails the same way.

## Private repos

The page counts public repos only. `--overlay FILE` points at a private JSON file, kept outside this repo, that adds private repos and entries. With it, `check` and `build` fail if a private repo name appears in `matrix.json` or in the page. `report --overlay FILE --out FILE` writes an internal Markdown summary that counts the private repos and says which rows they would move. The overlay and the summary are never committed.

## Known limits

- The mapping is judgment. The checker proves that IDs and paths exist, not that a repo does what a sentence says. Each sentence was read against that repo's README and tests when it was written. Each time `checked` moves, every path is confirmed on each repo's main, `commit` moves to the commit checked, and any cited file that changed since its sentence was last read is read again. A repo that no entry cites is left as it was.
- ATLAS is read with a line scan instead of a YAML parser, so the tool needs no library. It accepts only format 6 and fails on anything else. The tests pin the layout it relies on.
- The OWASP and SAIF pages are read with regular expressions. A redesign of those pages makes `refresh` fail instead of writing a partial file.
- SAIF has no numbered IDs, so rows use its risk names.
- Evidence links point at the `main` branch of each repo, so they drift if a file moves after the checked date.
- Tested means one control held against that project's own attacks. It does not mean the risk is solved.
- Nothing here runs a model or calls a cloud service. The projects behind the map use scripted stand-ins, fictional data and local runs, and the page says so.

Built with Claude Code.
