/**
 * `storage.local` fermé aux scripts de contenu (audit de sécurité, 2026-11-27) : réglages,
 * clé d'API et liste blanche ne doivent pas être lisibles depuis le processus de Gmail.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { restrictStorageToExtension } from "../src/storage";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("restrictStorageToExtension", () => {
  it("réserve storage.local aux contextes de confiance", async () => {
    const setAccessLevel = vi.fn(async () => undefined);
    vi.stubGlobal("chrome", { storage: { local: { setAccessLevel } } });
    await expect(restrictStorageToExtension()).resolves.toBe(true);
    expect(setAccessLevel).toHaveBeenCalledWith({ accessLevel: "TRUSTED_CONTEXTS" });
  });

  it("n'échoue pas sans l'API (Firefox)", async () => {
    vi.stubGlobal("chrome", { storage: { local: {} } });
    await expect(restrictStorageToExtension()).resolves.toBe(false);
  });

  it("n'échoue pas si le navigateur refuse", async () => {
    const setAccessLevel = vi.fn(async () => {
      throw new Error("refusé");
    });
    vi.stubGlobal("chrome", { storage: { local: { setAccessLevel } } });
    await expect(restrictStorageToExtension()).resolves.toBe(false);
  });
});

describe("script de contenu Gmail", () => {
  it("n'utilise jamais chrome.storage (sinon la restriction le casserait)", async () => {
    const { readFileSync } = await import("node:fs");
    const { fileURLToPath } = await import("node:url");
    for (const file of ["gmail/gmail.ts", "gmail/banner.ts", "gmail/selectors.ts", "i18n.ts", "limits.ts"]) {
      const source = readFileSync(fileURLToPath(new URL(`../src/${file}`, import.meta.url)), "utf-8");
      expect(source, file).not.toMatch(/chrome\.storage/);
    }
  });
});
