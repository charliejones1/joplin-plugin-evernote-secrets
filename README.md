# Evernote Secrets — Joplin Plugin

Encrypt and decrypt inline secrets in your Joplin notes, fully compatible with Evernote's legacy secret/encrypted-text format.

## Features

- **Encrypt any selected text** — select text in the editor, click the toolbar button, enter a password. The plaintext is replaced with an encrypted blob inline in the note.
- **Decrypt in the editor** — select an encrypted blob, click the toolbar button, enter the password. The ciphertext is replaced with the original plaintext.
- **Read-only preview decryption** — encrypted blobs in the rendered note view show a 🔐 button. Click it, enter the password, and the secret is revealed in place without modifying the note. Copy-to-clipboard and hide buttons are provided.
- **Evernote compatible** — uses the same `ENC3` format (AES-128-CBC + PBKDF2-SHA256 + HMAC-SHA256) as Evernote's encrypted text blocks, so blobs created in Evernote can be decrypted here and vice versa.
- **Wrong password retry** — if you enter the wrong password when decrypting in the editor, the dialog re-opens with an error so you can try again without losing your place.

## Usage

### Encrypting text

1. Select the text you want to encrypt in the Markdown editor.
2. Click the 🔐 toolbar button (or run **Encrypt/Decrypt Secret** from the command palette).
3. Enter a password and click **Replace with encrypted**.

The selected text is replaced with an encrypted blob that looks like `RU5DM...`.

### Decrypting / removing encryption

1. Select the encrypted blob in the Markdown editor.
2. Click the 🔐 toolbar button.
3. Enter the password and click **Replace with plaintext**.

The blob is replaced with the original text.

### Viewing a secret without modifying the note

In the rendered note view, each encrypted blob appears as a **🔐 Encrypted Secret** button.

1. Click the button to reveal the password prompt.
2. Enter the password and press **Enter** or click **Unlock**.
3. The decrypted content is shown inline. Use **Copy** to copy it to the clipboard, or **Hide** to lock it again.

## Encryption details

| Property | Value |
|---|---|
| Cipher | AES-128-CBC |
| Key derivation | PBKDF2-HMAC-SHA256, 50 000 iterations |
| Integrity | HMAC-SHA256 |
| Header | `ENC3` |

Encryption and decryption run entirely locally — no network requests are made.

## Installation

Install from the Joplin plugin store, or manually:

1. Download the `.jpl` file from the [releases page](../../releases).
2. In Joplin, go to **Tools → Options → Plugins**.
3. Click the gear icon and choose **Install from file**, then select the `.jpl`.

## Building from source

Requires Node.js (via [fnm](https://github.com/Schniz/fnm) or nvm).

```bash
npm install
npm run dist
```

The built plugin is written to `publish/com.ilp.joplin-evernote-secrets.jpl`.

## Releasing

Push a version tag and GitHub Actions will build the plugin and publish a release automatically:

```bash
# Bump the version in package.json and manifest.json first, then:
git tag v1.2.3
git push origin v1.2.3
```

The release will include the `.jpl` plugin archive and the `.json` metadata file as downloadable assets.

## License

MIT © Charlie Jones
