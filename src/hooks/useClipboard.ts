// [ENC-HEX::727074:67616d:726f64]
import { useCallback } from "react";

export function useClipboard() {
  const copyCode = useCallback(async (rawCode: string) => {
    const codeDigits = rawCode.replace(/\s+/g, "");
    if (!codeDigits) return;

    try {
      const { invoke } = await import("@tauri-apps/api/core");
      await invoke("copy_code_secure", { code: codeDigits });
    } catch (err) {
      if (
        typeof window !== "undefined" &&
        !("__TAURI_INTERNALS__" in window) &&
        typeof navigator !== "undefined" &&
        navigator.clipboard
      ) {
        await navigator.clipboard.writeText(codeDigits);
      } else {
        throw err;
      }
    }
  }, []);

  return { copyCode };
}
