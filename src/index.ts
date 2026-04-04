import joplin from 'api';
import { ContentScriptType, ToolbarButtonLocation } from 'api/types';
import { promisify } from 'util';

// Node.js crypto — safe to use since webpack target is 'node'
// eslint-disable-next-line @typescript-eslint/no-require-imports
const nodeCrypto = require('crypto');
const pbkdf2Async = promisify(nodeCrypto.pbkdf2);

// ── Crypto constants (must match the content-script decryptor) ────────────────
const ITERATIONS = 50000;
const KEY_LENGTH  = 16; // bytes (AES-128 key + HMAC key material)
const HEADER      = Buffer.from([0x45, 0x4e, 0x43, 0x33]); // "ENC3"
const ENC_PATTERN = /^RU5DM[A-Za-z0-9+/=]{20,}$/;

// ── Encrypt plaintext → base64 blob ──────────────────────────────────────────
async function encryptText(plaintext: string, password: string): Promise<string> {
	const salt     = nodeCrypto.randomBytes(16);
	const salthmac = nodeCrypto.randomBytes(16);
	const iv       = nodeCrypto.randomBytes(16);

	const aesKey  = await pbkdf2Async(password, salt,     ITERATIONS, KEY_LENGTH, 'sha256');
	const hmacRaw = await pbkdf2Async(password, salthmac, ITERATIONS, KEY_LENGTH, 'sha256');

	const cipher     = nodeCrypto.createCipheriv('aes-128-cbc', aesKey, iv);
	const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf-8')), cipher.final()]);

	const body     = Buffer.concat([HEADER, salt, salthmac, iv, ciphertext]);
	const bodyHmac = nodeCrypto.createHmac('sha256', hmacRaw).update(body).digest();

	return Buffer.concat([body, bodyHmac]).toString('base64');
}

// ── Decrypt base64 blob → plaintext ──────────────────────────────────────────
async function decryptText(b64: string, password: string): Promise<string> {
	const data = Buffer.from(b64, 'base64');
	if (data.length < 52 + 32) throw new Error('Blob too short — not a valid encrypted secret.');

	const salt       = data.subarray(4,   20);
	const salthmac   = data.subarray(20,  36);
	const iv         = data.subarray(36,  52);
	const ciphertext = data.subarray(52,  data.length - 32);
	const body       = data.subarray(0,   data.length - 32);
	const bodyHmac   = data.subarray(data.length - 32);

	const hmacRaw  = await pbkdf2Async(password, salthmac, ITERATIONS, KEY_LENGTH, 'sha256');
	const testHmac = nodeCrypto.createHmac('sha256', hmacRaw).update(body).digest();
	if (!nodeCrypto.timingSafeEqual(testHmac, bodyHmac)) {
		throw new Error('Wrong password or corrupted data.');
	}

	const aesKey   = await pbkdf2Async(password, salt, ITERATIONS, KEY_LENGTH, 'sha256');
	const decipher = nodeCrypto.createDecipheriv('aes-128-cbc', aesKey, iv);
	// Strip any null bytes that were inadvertently encrypted (e.g. from a
	// null-terminated string returned by Joplin's getSelection command).
	return Buffer.concat([decipher.update(ciphertext), decipher.final()])
		.toString('utf-8')
		.replace(/\x00*$/g, '');
}

// ── Dialog HTML — just a password field ──────────────────────────────────────
function buildDialog(mode: 'encrypt' | 'decrypt', errorMsg?: string): string {
	const isEncrypt = mode === 'encrypt';
	const icon      = isEncrypt ? '🔐' : '🔓';
	const title     = isEncrypt ? 'Encrypt selection' : 'Remove encryption';
	const errorHtml = errorMsg
		? `<p class="error">⚠ ${errorMsg.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</p>`
		: '';

	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: system-ui, -apple-system, sans-serif;
    font-size: 13px;
    color: #1a1a1a;
    background: #fff;
  }
  /* Joplin injects body content into #joplin-plugin-content and measures it
     via getBoundingClientRect() — body padding is stripped and ignored.
     Padding must live on a real child element to be included in the measurement. */
  .wrapper {
    padding: 16px;
  }
  .header {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 12px;
  }
  .header .icon { font-size: 18px; line-height: 1; }
  .header h2 { font-size: 14px; font-weight: 600; color: #111; }
  label {
    display: block;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #666;
    margin-bottom: 5px;
  }
  input[type="password"] {
    width: 100%;
    padding: 8px 10px;
    border: 1.5px solid #d1d5db;
    border-radius: 6px;
    font-family: inherit;
    font-size: 13px;
    color: #111;
    background: #fff;
    transition: border-color 0.15s;
  }
  input[type="password"]:focus {
    outline: none;
    border-color: #2563eb;
    box-shadow: 0 0 0 3px rgba(37,99,235,0.12);
  }
  .error {
    display: flex;
    align-items: flex-start;
    gap: 4px;
    margin-top: 12px;
    padding: 8px 10px;
    background: #fef2f2;
    border: 1px solid #fecaca;
    border-radius: 6px;
    color: #b91c1c;
    font-size: 12px;
    line-height: 1.4;
  }
</style>
</head>
<body>
<div class="wrapper">
<form name="main">
  <div class="header">
    <span class="icon">${icon}</span>
    <h2>${title}</h2>
  </div>
  <label>Password</label>
  <input type="password" name="password" placeholder="Enter password…"
         autocomplete="${isEncrypt ? 'new-password' : 'current-password'}"
         autofocus />
  ${errorHtml}
</form>
</div>
</body>
</html>`;
}

// ── Plugin entry point ────────────────────────────────────────────────────────
joplin.plugins.register({
	onStart: async function () {

		await joplin.contentScripts.register(
			ContentScriptType.MarkdownItPlugin,
			'evernoteSecrets',
			'./contentScript/markdownDecryptor.js',
		);

		const dialog = await joplin.views.dialogs.create('secretDialog');

		await joplin.commands.register({
			name:     'encryptSecret',
			label:    'Encrypt/Decrypt Secret',
			iconName: 'fas fa-lock',
			execute: async () => {
				// ── Get selection ──────────────────────────────────────────
				let selectedText = '';
				try {
					selectedText = ((await joplin.commands.execute(
						'editor.execCommand', { name: 'getSelection' },
					)) as string) || '';
				} catch (_e) { /* editor may not be focused */ }

				selectedText = selectedText.trim();
				if (!selectedText) return;

				const isEncrypted = ENC_PATTERN.test(selectedText);

				// ── Encrypt or decrypt with retry on error ─────────────────
				let errorMsg: string | undefined;

				while (true) {
					await joplin.views.dialogs.setHtml(dialog, buildDialog(
						isEncrypted ? 'decrypt' : 'encrypt', errorMsg,
					));
					await joplin.views.dialogs.setButtons(dialog, [
						{ id: 'ok',     title: isEncrypted ? '🔓 Replace with plaintext' : '🔐 Replace with encrypted' },
						{ id: 'cancel', title: 'Cancel' },
					]);

					const result = await joplin.views.dialogs.open(dialog);
					if (result.id !== 'ok') break;

					const password = (result.formData?.main?.password || '').trim();
					if (!password) { errorMsg = 'Password is required.'; continue; }

					try {
						const replacement = isEncrypted
							? await decryptText(selectedText, password)
							: await encryptText(selectedText, password);
						await joplin.commands.execute('insertText', replacement);
						break;
					} catch (e: any) {
						errorMsg = e.message;
					}
				}
			},
		});

		await joplin.views.toolbarButtons.create(
			'encryptSecretBtn',
			'encryptSecret',
			ToolbarButtonLocation.EditorToolbar,
		);
	},
});
