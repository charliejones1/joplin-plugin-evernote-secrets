/* joplin-evernote-secrets: decryptor.js
 * Runs in Joplin's Chromium renderer. Handles all widget interactions. */
(function () {
  'use strict';

  const ITERATIONS = 50000;
  const KEY_LENGTH = 16;

  function base64ToBytes(b64) {
    const clean = b64.replace(/\s/g, '');
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function timingSafeEqual(a, b) {
    if (a.length !== b.length) return false;
    let r = 0;
    for (let i = 0; i < a.length; i++) r |= a[i] ^ b[i];
    return r === 0;
  }

  async function decrypt(b64, password) {
    const data = base64ToBytes(b64);

    if (data.length < 52 + 32) throw new Error('Blob too short \u2014 not a valid encrypted secret.');

    const salt     = data.slice(4, 20);
    const salthmac = data.slice(20, 36);
    const iv       = data.slice(36, 52);
    const cipher   = data.slice(52, -32);
    const body     = data.slice(0, -32);
    const bodyHmac = data.slice(-32);

    const pwKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(password),
      'PBKDF2',
      false,
      ['deriveBits', 'deriveKey'],
    );

    const rawHmac = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: salthmac, iterations: ITERATIONS, hash: 'SHA-256' },
      pwKey,
      KEY_LENGTH * 8,
    );
    const hmacKey = await crypto.subtle.importKey(
      'raw',
      rawHmac,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const testHmac = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, body));

    if (!timingSafeEqual(testHmac, bodyHmac)) {
      throw new Error('Wrong password or corrupted data (HMAC mismatch).');
    }

    const aesKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
      pwKey,
      { name: 'AES-CBC', length: 128 },
      false,
      ['decrypt'],
    );

    const plain = new Uint8Array(
      await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, aesKey, cipher),
    );

    return new TextDecoder().decode(plain);
  }

  /* Use CSS class rather than inline style so Joplin's HTML sanitiser can't strip it. */
  function show(el) { if (el) el.classList.remove('enc-hidden'); }
  function hide(el) { if (el) el.classList.add('enc-hidden'); }

  function getWidget(id) {
    return document.getElementById(id);
  }

  function resetWidget(widget) {
    show(widget.querySelector('.enc-lock-btn'));
    hide(widget.querySelector('.enc-prompt'));
    hide(widget.querySelector('.enc-output'));
    hide(widget.querySelector('.enc-error'));
    widget.querySelector('.enc-password').value = '';
    const plaintextEl = widget.querySelector('.enc-plaintext');
    if (plaintextEl) { plaintextEl.textContent = ''; hide(plaintextEl); }
    const htmlEl = widget.querySelector('.enc-html');
    if (htmlEl) { htmlEl.innerHTML = ''; hide(htmlEl); }
    const sourceBtn = widget.querySelector('.enc-source-btn');
    if (sourceBtn) { hide(sourceBtn); delete sourceBtn.dataset.mode; }
  }

  async function doDecrypt(widget) {
    const pwInput  = widget.querySelector('.enc-password');
    const goBtn    = widget.querySelector('.enc-go-btn');
    const errorEl  = widget.querySelector('.enc-error');
    const password = pwInput.value;

    hide(errorEl);
    goBtn.disabled = true;
    goBtn.textContent = '\u2026';

    try {
      const plaintext = await decrypt(widget.dataset.enc, password);
      hide(widget.querySelector('.enc-prompt'));

      const plaintextEl = widget.querySelector('.enc-plaintext');
      const htmlEl      = widget.querySelector('.enc-html');
      const sourceBtn   = widget.querySelector('.enc-source-btn');

      if (plaintextEl) plaintextEl.textContent = plaintext;

      const looksLikeHtml = !!htmlEl && /<[a-zA-Z][^>]*>/.test(plaintext);
      if (looksLikeHtml) {
        htmlEl.innerHTML = plaintext;
        show(htmlEl);
        hide(plaintextEl);
        if (sourceBtn) {
          sourceBtn.textContent = 'Source';
          sourceBtn.dataset.mode = 'html';
          show(sourceBtn);
        }
      } else {
        show(plaintextEl);
        hide(htmlEl);
        hide(sourceBtn);
      }

      show(widget.querySelector('.enc-output'));
    } catch (err) {
      errorEl.textContent = err.message;
      show(errorEl);
      pwInput.value = '';
      pwInput.focus();
    } finally {
      goBtn.disabled = false;
      goBtn.textContent = 'Unlock';
    }
  }

  document.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-target]');
    if (!btn) return;

    const widget = getWidget(btn.dataset.target);
    if (!widget) return;

    if (btn.classList.contains('enc-lock-btn')) {
      hide(btn);
      show(widget.querySelector('.enc-prompt'));
      widget.querySelector('.enc-password').focus();
      return;
    }
    if (btn.classList.contains('enc-cancel-btn')) { resetWidget(widget); return; }
    if (btn.classList.contains('enc-go-btn'))     { await doDecrypt(widget); return; }
    if (btn.classList.contains('enc-hide-btn'))   { resetWidget(widget); return; }

    if (btn.classList.contains('enc-source-btn')) {
      const plaintextEl = widget.querySelector('.enc-plaintext');
      const htmlEl      = widget.querySelector('.enc-html');
      if (btn.dataset.mode === 'html') {
        hide(htmlEl);
        show(plaintextEl);
        btn.textContent = 'Rendered';
        btn.dataset.mode = 'source';
      } else {
        hide(plaintextEl);
        show(htmlEl);
        btn.textContent = 'Source';
        btn.dataset.mode = 'html';
      }
      return;
    }

    if (btn.classList.contains('enc-copy-btn')) {
      const plaintextEl = widget.querySelector('.enc-plaintext');
      const text = plaintextEl ? plaintextEl.textContent : '';
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = 'Copied!';
        setTimeout(() => (btn.textContent = 'Copy'), 1500);
      } catch {
        btn.textContent = 'Error';
        setTimeout(() => (btn.textContent = 'Copy'), 1500);
      }
    }
  });

  document.addEventListener('keydown', async (e) => {
    if (e.key !== 'Enter') return;
    const input = e.target.closest('.enc-password');
    if (!input) return;
    const widget = getWidget(input.dataset.target);
    if (widget) await doDecrypt(widget);
  });
})();
