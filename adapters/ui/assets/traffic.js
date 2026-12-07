// traffic.js: Traffic, Drops. The zone picker in the toolbar: choosing
// a zone makes it the page's zone filter, which is a chip like any
// other and is taken away by its own button.
(function () {
  'use strict';
  var doc = document;
  function init() {
    var picker = doc.querySelector('#drops-zone');
    if (!picker) return;
    var input = picker.querySelector('input[name="zone"]');
    input.addEventListener('change', function () {
      if (!input.value) return;
      var q = new URLSearchParams(location.search);
      q.delete('zone');
      q.append('zone', input.value);
      location.search = q.toString();
    });
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
