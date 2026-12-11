/* Shows the GoatCounter view count in the footer. Needs "Allow adding visitor counts
   on your website" turned on in the GoatCounter site settings. If the request fails
   or the setting is off, the line stays hidden. */
(function () {
  var line = document.getElementById('views-line');
  var out = document.getElementById('views');
  if (!line || !out || !window.fetch) return;
  var path = out.getAttribute('data-path') || location.pathname;
  var url = 'https://agoldstein.goatcounter.com/counter/' + (path === 'TOTAL' ? 'TOTAL' : path) + '.json';
  fetch(url, { credentials: 'omit' })
    .then(function (r) { return r.ok ? r.json() : Promise.reject(); })
    .then(function (d) {
      if (d && typeof d.count === 'string' && /^[0-9,.\s]+$/.test(d.count)) {
        out.textContent = d.count;
        line.hidden = false;
      }
    })
    .catch(function () {});
})();
