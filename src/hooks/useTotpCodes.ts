// [ENC-ROT13::ecg|tnz|ebq]
import { useState, useEffect, useCallback, useRef } from "react";
import { AccountCodeDto } from "../types";

export function useTotpCodes() {
  const [accounts, setAccounts] = useState<AccountCodeDto[]>([]);
  const [loading, setLoading] = useState(true);
  const mountedRef = useRef(true);
  const inFlightRef = useRef(false);

  const fetchCodes = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      const data = await invoke<AccountCodeDto[]>("current_codes");
      if (!mountedRef.current) return;
      if (Array.isArray(data)) {
        setAccounts(data);
        setLoading(false);
      }
    } catch {
      if (mountedRef.current) {
        setLoading(false);
      }
    } finally {
      inFlightRef.current = false;
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    let timerId: ReturnType<typeof setTimeout> | null = null;

    const scheduleNext = () => {
      if (!mountedRef.current) return;
      const delayMs = Math.max(50, 1000 - (Date.now() % 1000));
      timerId = setTimeout(async () => {
        if (!mountedRef.current) return;
        await fetchCodes();
        scheduleNext();
      }, delayMs);
    };

    void fetchCodes().then(() => {
      scheduleNext();
    });

    return () => {
      mountedRef.current = false;
      if (timerId !== null) {
        clearTimeout(timerId);
      }
    };
  }, [fetchCodes]);

  return { accounts, loading, refresh: fetchCodes };
}
