/* Count visits only on the real site. Test copies, forks and local previews are skipped.
   Loaded before the GoatCounter script (see https://agoldstein.goatcounter.com/help/skip-dev). */
window.goatcounter = { no_onload: location.hostname !== 'andrewgoldsteinnj-code.github.io' };
