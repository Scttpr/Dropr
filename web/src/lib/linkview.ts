/**
 * Show a freshly created link: read-only text field, Copy button (Clipboard
 * API, falling back to selecting the text) and expiry line.
 *
 * @module
 */

import { byId, copyText, focusTo, maybeId } from "./dom.ts";
import { t } from "./i18n.ts";

export interface LinkViewIds {
  /** Container, rendered `hidden`. */
  readonly container: string;
  readonly input: string;
  readonly copy: string;
  readonly expiry?: string;
}

/** Fill and reveal the link container; focus moves to the link field. */
export function showLink(ids: LinkViewIds, url: string, expiryText: string): void {
  const container = byId(ids.container);
  const input = byId(ids.input, HTMLInputElement);
  const copy = byId(ids.copy, HTMLButtonElement);
  input.value = url;
  input.readOnly = true;
  input.addEventListener("focus", () => input.select());
  const label = copy.textContent ?? "";
  copy.onclick = async () => {
    const ok = await copyText(url, input);
    copy.textContent = ok ? t.copied : t.pressToCopy;
    setTimeout(() => (copy.textContent = label), 2500);
  };
  const exp = ids.expiry !== undefined ? maybeId(ids.expiry) : null;
  if (exp !== null) exp.textContent = expiryText;
  container.hidden = false;
  focusTo(input);
}

export interface SplitLinkViewIds {
  /** Container, rendered `hidden`. */
  readonly container: string;
  readonly linkInput: string;
  readonly linkCopy: string;
  readonly keyInput: string;
  readonly keyCopy: string;
  readonly expiry?: string;
}

/**
 * Show a freshly created share as two separate parts — the link without its
 * key, and the key on its own — so the owner can send them over two channels
 * and a leaked link alone stays useless. The full URL is never assembled
 * here. Copy buttons use the Clipboard API, falling back to selecting the
 * text; focus moves to the link field.
 */
export function showSplitLink(ids: SplitLinkViewIds, baseUrl: string, key: string, expiryText: string): void {
  const container = byId(ids.container);
  const linkInput = byId(ids.linkInput, HTMLInputElement);
  const keyInput = byId(ids.keyInput, HTMLInputElement);
  linkInput.value = baseUrl;
  keyInput.value = key;
  for (const input of [linkInput, keyInput]) {
    input.readOnly = true;
    input.addEventListener("focus", () => input.select());
  }
  const wire = (btnId: string, input: HTMLInputElement, value: string): void => {
    const btn = byId(btnId, HTMLButtonElement);
    const label = btn.textContent ?? "";
    btn.onclick = async () => {
      const ok = await copyText(value, input);
      btn.textContent = ok ? t.copied : t.pressToCopy;
      setTimeout(() => (btn.textContent = label), 2500);
    };
  };
  wire(ids.linkCopy, linkInput, baseUrl);
  wire(ids.keyCopy, keyInput, key);
  const exp = ids.expiry !== undefined ? maybeId(ids.expiry) : null;
  if (exp !== null) exp.textContent = expiryText;
  container.hidden = false;
  focusTo(linkInput);
}
