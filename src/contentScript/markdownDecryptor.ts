const ENC_PATTERN = /RU5DM[A-Za-z0-9+/=]{20,}/g;

let _widgetCounter = 0;

function buildWidget(id: string, encData: string): string {
  const safe = encData
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;');

  return `<span class="enc-widget" id="${id}" data-enc="${safe}">` +
    `<button class="enc-btn enc-lock-btn" data-target="${id}">\uD83D\uDD10 Encrypted Secret</button>` +
    `<span class="enc-prompt enc-hidden">` +
    `<input class="enc-password" type="password" placeholder="Password\u2026" data-target="${id}" />` +
    `<button class="enc-btn enc-go-btn" data-target="${id}">Unlock</button>` +
    `<button class="enc-btn enc-cancel-btn" data-target="${id}">\u2715</button>` +
    `</span>` +
    `<span class="enc-output enc-hidden">` +
    `<code class="enc-plaintext enc-hidden"></code>` +
    `<span class="enc-html enc-hidden"></span>` +
    `<span class="enc-actions">` +
    `<button class="enc-btn enc-copy-btn" data-target="${id}">Copy</button>` +
    `<button class="enc-btn enc-source-btn enc-hidden" data-target="${id}">Source</button>` +
    `<button class="enc-btn enc-hide-btn" data-target="${id}">Hide</button>` +
    `</span>` +
    `</span>` +
    `<span class="enc-error enc-hidden"></span>` +
    `</span>`;
}

export default function (_context: { contentScriptId: string }) {
  return {
    plugin: function (markdownIt: any) {
      markdownIt.core.ruler.push('evernote_secrets', (state: any) => {
        for (const blockToken of state.tokens) {
          if (blockToken.type !== 'inline' || !blockToken.children) continue;

          const newChildren: any[] = [];
          let changed = false;

          for (const token of blockToken.children) {
            if (token.type !== 'text') {
              newChildren.push(token);
              continue;
            }

            const text: string = token.content;
            ENC_PATTERN.lastIndex = 0;
            let lastIndex = 0;
            let match: RegExpExecArray | null;
            let tokenChanged = false;

            while ((match = ENC_PATTERN.exec(text)) !== null) {
              tokenChanged = true;
              changed = true;

              if (match.index > lastIndex) {
                const t = new state.Token('text', '', 0);
                t.content = text.slice(lastIndex, match.index);
                newChildren.push(t);
              }

              const id = `enc-${++_widgetCounter}`;
              const htmlToken = new state.Token('html_inline', '', 0);
              htmlToken.content = buildWidget(id, match[0]);
              newChildren.push(htmlToken);

              lastIndex = ENC_PATTERN.lastIndex;
            }

            if (tokenChanged) {
              if (lastIndex < text.length) {
                const t = new state.Token('text', '', 0);
                t.content = text.slice(lastIndex);
                newChildren.push(t);
              }
            } else {
              newChildren.push(token);
            }
          }

          if (changed) {
            blockToken.children = newChildren;
          }
        }
      });
    },

    assets: function () {
      return [
        { name: 'decryptor.css' },
        { name: 'decryptor.js' },
      ];
    },
  };
}
