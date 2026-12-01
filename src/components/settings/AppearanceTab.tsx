// [ENC-B64::cnB0|Z2Ft|cm9k]
import React, { useState } from "react";
import { getTranslation, Language } from "../../i18n";
import { AppSettingsDto, ThemeMode } from "../../types";
import { SettingsFeedback, SettingsFeedbackBanner } from "./SettingsFeedbackBanner";

interface AppearanceTabProps {
  lang: Language;
  appSettings: AppSettingsDto;
  onUpdateSettings: (next: AppSettingsDto) => Promise<AppSettingsDto>;
}

export const AppearanceTab: React.FC<AppearanceTabProps> = ({
  lang,
  appSettings,
  onUpdateSettings,
}) => {
  const t = getTranslation(lang);
  const [feedback, setFeedback] = useState<SettingsFeedback | null>(null);

  const updateAppearanceField = async (patch: Partial<AppSettingsDto["appearance"]>) => {
    setFeedback(null);
    try {
      await onUpdateSettings({
        ...appSettings,
        appearance: {
          ...appSettings.appearance,
          ...patch,
        },
      });
    } catch (err) {
      setFeedback({ message: String(err), type: "error" });
    }
  };

  return (
    <div className="settings-section">
      <SettingsFeedbackBanner
        feedback={feedback}
        onDismiss={() => setFeedback(null)}
        dismissLabel={t.dismissButton}
      />

      <div className="settings-card">
        <div className="setting-block">
          <div className="card-title">{t.themeTitle}</div>
          <div className="segmented-control">
            {(["dark", "light", "coffee"] as ThemeMode[]).map((m) => (
              <button
                key={m}
                type="button"
                className={`segment-btn ${
                  appSettings.appearance.theme === m ? "active" : ""
                }`}
                onClick={() => updateAppearanceField({ theme: m })}
              >
                {m === "dark" ? t.themeDark : m === "light" ? t.themeLight : t.themeCoffee}
              </button>
            ))}
          </div>
        </div>

        <div className="setting-block" style={{ marginTop: "6px" }}>
          <div className="card-title">{t.langTitle}</div>
          <div className="segmented-control">
            {(["es", "en"] as Language[]).map((l) => (
              <button
                key={l}
                type="button"
                className={`segment-btn ${
                  appSettings.appearance.lang === l ? "active" : ""
                }`}
                onClick={() => updateAppearanceField({ lang: l })}
              >
                {l === "es" ? t.langEs : t.langEn}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="settings-card">
        <div className="setting-row">
          <div>
            <div className="card-title">{t.maskCodesDefaultTitle}</div>
            <div className="card-desc">{t.maskCodesDefaultDesc}</div>
          </div>
          <label className="toggle-switch">
            <input
              type="checkbox"
              checked={appSettings.appearance.mask_codes}
              onChange={(e) => updateAppearanceField({ mask_codes: e.target.checked })}
            />
            <span className="toggle-slider" />
          </label>
        </div>
      </div>
    </div>
  );
};
