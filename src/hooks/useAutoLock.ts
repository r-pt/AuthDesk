// [ENC-HEX::727074:67616d:726f64]
import { useEffect, useRef, useCallback } from "react";

interface UseAutoLockOptions {
  enabled: boolean;
}

const THROTTLE_INTERVAL_MS = 1000;

export function useAutoLock({ enabled }: UseAutoLockOptions) {
  const lastReportRef = useRef<number>(0);

  const reportActivity = useCallback(async () => {
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      await invoke("report_activity");
    } catch {}
  }, []);

  useEffect(() => {
    if (!enabled) {
      return;
    }

    let cancelled = false;
    lastReportRef.current = Date.now();
    void reportActivity();

    const handleActivity = () => {
      const now = Date.now();
      if (now - lastReportRef.current >= THROTTLE_INTERVAL_MS) {
        lastReportRef.current = now;
        void reportActivity();
      }
    };

    const events = ["mousemove", "mousedown", "keydown", "touchstart"] as const;
    events.forEach((ev) => window.addEventListener(ev, handleActivity, { passive: true }));
    window.addEventListener("focus", handleActivity);

    let unlistenTauriFocus: (() => void) | undefined;
    (async () => {
      try {
        const webviewModule = await import("@tauri-apps/api/webviewWindow");
        if (webviewModule.getCurrentWebviewWindow) {
          const win = webviewModule.getCurrentWebviewWindow();
          const unlisten = await win.listen("tauri://focus", handleActivity);
          if (cancelled) {
            unlisten();
          } else {
            unlistenTauriFocus = unlisten;
          }
        }
      } catch {}
    })();

    return () => {
      cancelled = true;
      events.forEach((ev) => window.removeEventListener(ev, handleActivity));
      window.removeEventListener("focus", handleActivity);
      if (unlistenTauriFocus) {
        unlistenTauriFocus();
      }
    };
  }, [enabled, reportActivity]);
}
