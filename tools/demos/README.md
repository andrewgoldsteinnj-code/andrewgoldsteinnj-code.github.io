# Hosted demos: the tool behind `demos/tabletop/` and `demos/spending-limits/`

Two demos on this site are built and tested in other repos. The copies under `demos/` come from those repos at a recorded commit. Nobody edits them by hand, and a test fails if a copy drifts from its record.

| Demo | Copied from |
|---|---|
| `demos/tabletop/` | the `demo/` folder of ai-incident-tabletop: a solo version of scenarios 4 and 6 |
| `demos/spending-limits/` | the `playground/` folder of agent-policy-proxy: the proxy's purchase limits, compiled from Go to WebAssembly |

## Files

| File | What it is |
|---|---|
| `sources.json` | For each demo: the source repo, folder and commit, files left out, a `reviewed` flag, and a SHA-256 for every file as it is in the source and as it is on this site. Written by `sync.py`, never by hand. |
| `sync.py` | `check` compares the copies with the record. `sync` recopies them. Standard library only. It reads git objects and writes bytes. It never runs or imports what it copies. |
| `test_demos.py` | Tests. They need no network and no checkout of the other repos. |

## Commands

Run these from the site root.

```
python3 tools/demos/sync.py check
python3 tools/demos/sync.py sync --repos-dir DIR [--ref origin/main]
python3 -m unittest discover -s tools/demos -v
```

`--repos-dir DIR` is a folder holding a clone of each source repo, named by repo (`DIR/agent-policy-proxy`). Without `--ref`, `sync` recopies at the recorded commit. With it, `sync` moves every demo to that ref and rewrites `sources.json`. Then run the tests and commit `demos/` and `sources.json` together.

## What differs from the source

Every file is byte for byte the source file except these:

- Both `index.html` files get a back link to the project page, a page description for link previews and, while `reviewed` is `false`, one sentence edited to drop "reviewed by Andrew Goldstein".
- `demos/spending-limits/index.html` also loads `site.css`, which the site adds. It makes the results table readable on a phone (the table could not get narrower than 581px, so the whole page scrolled sideways) and fixes the Run button's text in dark mode (white on light blue, a 2.1 to 1 contrast). `playground.css` is untouched.
- `options.json` is left out of the tabletop copy. It is input for the source repo's data script and the page never loads it.

The edits are listed in `PATCHES` and `ADDED` in `sync.py`. A sync stops if an edit does not match the source exactly once.

## The review line

The source pages say "reviewed by Andrew Goldstein". The copies drop that until he has said he has read them. After he does, set `reviewed` to `true` for the demo in `sources.json`, run `sync`, and the source's own wording comes back. A test fails if a page claims a review while its flag is `false`.

## The WebAssembly file

`playground.wasm` is about 5 MB and is a build output, not something to read. On Dec 29, 2026, `scripts/build-playground.sh --check` ran in agent-policy-proxy at the recorded commit with Go 1.27.5. It rebuilt the file, and the bytes matched the committed copy, which is the copy here. A new version adds another 5 MB to this repo's history, so refresh it only when the proxy's purchase limits change.

## What the page tests cover

`test_demos.py` also checks every page in `demos/`, not only the copies: a Content-Security-Policy with `default-src 'none'`, no script or style source beyond the site itself, no inline code unless the policy names its exact hash, no event handler or `style` attributes, no external loads, no `innerHTML`, `eval`, sockets or storage, and no em dash or en dash. The one `fetch` allowed is the playground loading its own `.wasm` file.

## Known limits

- First load of the spending limits page downloads about 5 MB. The page says "Loading the checks" until it is ready.
- On a narrow screen the results table is shown as blocks. Some screen readers then read it as plain text instead of a table.
- Both demos were tested in desktop Chromium, including at phone widths. Neither was tested on a real phone, with a screen reader, in Safari or in Firefox.
