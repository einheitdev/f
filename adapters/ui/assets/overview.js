// overview.js: Overview. What the plot is of (the box, one zone, one
// port) is a query parameter like the range, so that a link keeps it;
// choosing it here puts it in the address and loads the page with it.
(function () {
  'use strict';
  var doc = document;

  function init() {
    var pick = doc.querySelector('select[data-query]');
    if (!pick) return;
    pick.addEventListener('change', function () {
      var q = new URLSearchParams(location.search);
      if (pick.value) {
        q.set(pick.dataset.query, pick.value);
      } else {
        q.delete(pick.dataset.query);
      }
      location.search = q.toString();
    });
    doc.documentElement.dataset.overviewReady = 'true';
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
