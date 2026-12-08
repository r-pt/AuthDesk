import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_APP_SETTINGS,
  DEFAULT_WINDOW_SETTINGS,
  normalizeAppSettings,
  normalizeWindowMode,
  parseStoredWindowSettings,
} from "../types/index.ts";

describe("normalizeWindowMode", () => {
  it("maps legacy aliases and defaults unknown values to popup", () => {
    assert.equal(normalizeWindowMode("normal"), "normal");
    assert.equal(normalizeWindowMode(" TASKBAR "), "normal");
    assert.equal(normalizeWindowMode("floating"), "popup");
    assert.equal(normalizeWindowMode("tray-popup"), "popup");
    assert.equal(normalizeWindowMode(null), "popup");
    assert.equal(normalizeWindowMode("unexpected"), "popup");
  });
});

describe("parseStoredWindowSettings", () => {
  it("returns null for invalid JSON or non-object values", () => {
    assert.equal(parseStoredWindowSettings(null), null);
    assert.equal(parseStoredWindowSettings("not-json"), null);
    assert.equal(parseStoredWindowSettings("[1, 2]"), null);
  });

  it("fills missing v0.3.0 fields and clamps normal dimensions", () => {
    const parsed = parseStoredWindowSettings(
      JSON.stringify({
        mode: "taskbar",
        popup_position: "center",
        normal_width: 9999,
        normal_height: 100,
        always_on_top: false,
      })
    );
    assert.deepEqual(parsed, {
      ...DEFAULT_WINDOW_SETTINGS,
      mode: "normal",
      popup_position: "center",
      normal_width: 1600,
      normal_height: 520,
      always_on_top: false,
    });
  });
});

describe("normalizeAppSettings", () => {
  it("produces defaults for empty or partial payloads", () => {
    assert.deepEqual(normalizeAppSettings(undefined), DEFAULT_APP_SETTINGS);
    const partial = normalizeAppSettings({
      appearance: { theme: "coffee", lang: "en", mask_codes: true },
      window: {
        ...DEFAULT_WINDOW_SETTINGS,
        popup_size: "LARGE",
        normal_width: 300,
        normal_height: 900,
      },
    });
    assert.equal(partial.appearance.theme, "coffee");
    assert.equal(partial.appearance.lang, "en");
    assert.equal(partial.appearance.mask_codes, true);
    assert.equal(partial.window.popup_size, "large");
    assert.equal(partial.window.normal_width, 420);
    assert.equal(partial.window.normal_height, 900);
    assert.equal(partial.security.auto_lock_ms, 300_000);
  });
});
