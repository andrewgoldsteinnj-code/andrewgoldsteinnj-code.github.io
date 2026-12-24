# andrewgoldsteinnj-code.github.io

Source for my personal page: https://andrewgoldsteinnj-code.github.io

## About this site
- `projects/` has one page for each of thirteen projects, with the walkthrough video (closed captions; synthetic voice) embedded on the page.
- `how-the-videos-are-made/` explains how the videos are made with AI. Project footers link to it instead of repeating an AI note on every page. Every page is static and has its own Content-Security-Policy.
- Static HTML served by GitHub Pages: `index.html` plus self-contained demo pages in `demos/`. No build step, no framework.
- Each project card has a still frame from its video (`projects/*/thumb.jpg`, taken from `walkthrough.mp4`) that links to the project page, and the card title links there too. Cards line up row by row with CSS subgrid.
- Project cards show a result only where it comes from that project's own tests or reports. A repo is linked only when it is public.
- `demos/blast-radius/` is the Agent Blast Radius Analyzer's own browser build (compiled from that project's `src/` with `npm run build`, copied as is plus a back link). It runs only in your browser and has its own Content-Security-Policy that blocks network calls.
- `demos/workbench-lab/`, `demos/shadow-ai-rules/` and `demos/eval-lab/` are the `web/` folders of ai-governance-workbench, shadow-ai-discovery and ai-eval-harness, copied as is plus a back link (`parity-check.js` and the readme are left out). Each is a JavaScript copy of that project's rules, tested against its Python in that repo, with fictional data. They run only in your browser, no model is called, and each has its own Content-Security-Policy that blocks network calls. Re-copy them when those folders change.
- `demos/policy-gate.html` is a small in-browser copy of the Agent Identity Lab's tool rules, not the running lab. It sends nothing anywhere.
- No cookies. Visits are counted with GoatCounter (one script from gc.zgo.at, page counts only, no cookies, no cross-site tracking), set up in the home page and project pages with site code `agoldstein`. `gc-settings.js` turns counting off on any address except this site, so test copies and local previews do not count. The other outside request is the IBM Plex font from Google Fonts.
- Light and dark mode follow your device setting. The tool-call log in the header is a
  sample that shows the kinds of controls I build; it plays once on load and respects
  reduced-motion settings.
