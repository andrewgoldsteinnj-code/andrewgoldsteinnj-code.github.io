# andrewgoldsteinnj-code.github.io

Source for my personal page: https://andrewgoldsteinnj-code.github.io

## About this site
- `videos/` holds a recorded walkthrough of six projects: an index page and one folder per project with a video (synthetic voice, closed captions) and a click-through version. Every page is static and has its own Content-Security-Policy. The sources and the scripts that record them are in each project's `demo/` folder.
- Static HTML served by GitHub Pages: `index.html` plus two self-contained demo pages in `demos/`. No build step, no framework.
- Project cards show a result only where it comes from that project's own tests or reports. A repo is linked only when it is public.
- `demos/policy-gate.html` is a small in-browser copy of the Agent Identity Lab's tool rules, not the running lab. It sends nothing anywhere.
- No analytics, cookies or tracking scripts. The only outside request is the IBM Plex
  font from Google Fonts.
- Light and dark mode follow your device setting. The tool-call log in the header is a
  sample that shows the kinds of controls I build; it plays once on load and respects
  reduced-motion settings.
