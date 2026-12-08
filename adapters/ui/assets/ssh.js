// ssh.js: Settings, My account, SSH keys (templates/fw/settings_account).
//
// A key file chosen or dropped on the form is read here and put in the
// field, where the typed field `ssh-pubkey` judges it as it judges a
// pasted one; the form posts it like any other. A private key chosen
// by mistake is never put in the field and never sent: the page says
// what it is and forgets it.
(function () {
  'use strict';
  var input = document.getElementById('ssh-key-file');
  var text = document.getElementById('ssh-key-text');
  var said = document.getElementById('ssh-key-said');
  if (!input || !text) return;

  var PRIVATE = /PRIVATE KEY-----|PuTTY-User-Key-File/;

  function say(words) {
    if (!said) return;
    said.textContent = words;
    said.hidden = !words;
  }

  input.addEventListener('change', function () {
    var file = input.files && input.files[0];
    say('');
    if (!file) return;
    // A public key is one line; a file this large is something else.
    if (file.size > 64 * 1024) {
      say('That file is too large to be a public key.');
      input.value = '';
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      var body = String(reader.result || '');
      input.value = '';
      if (PRIVATE.test(body)) {
        body = '';
        say('This is a private key: choose the .pub file beside it. ' +
            'It was not read into the page, and nothing was sent.');
        return;
      }
      text.value = text.value.trim() === '' ? body.trim()
                                            : text.value.trim() + '\n' +
                                              body.trim();
      text.dispatchEvent(new Event('input', { bubbles: true }));
      text.dispatchEvent(new Event('blur'));
      text.focus();
    };
    reader.readAsText(file);
  });
})();
