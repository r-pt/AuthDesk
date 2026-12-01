// [ENC-B64::cnB0|Z2Ft|cm9k]
import React, { useEffect } from "react";
import { IconAlertTriangle, IconCheck, IconClose } from "../Icons";

export interface SettingsFeedback {
  message: string;
  type: "error" | "success";
}

interface SettingsFeedbackBannerProps {
  feedback: SettingsFeedback | null;
  onDismiss: () => void;
  dismissLabel?: string;
  autoClearMs?: number;
}

export const SettingsFeedbackBanner: React.FC<SettingsFeedbackBannerProps> = ({
  feedback,
  onDismiss,
  dismissLabel = "Dismiss",
  autoClearMs = 5000,
}) => {
  useEffect(() => {
    if (!feedback || feedback.type !== "success" || autoClearMs <= 0) {
      return;
    }
    const timer = setTimeout(() => {
      onDismiss();
    }, autoClearMs);
    return () => clearTimeout(timer);
  }, [feedback, autoClearMs, onDismiss]);

  if (!feedback) return null;

  return (
    <div
      className={`settings-feedback-banner ${
        feedback.type === "error" ? "is-error" : "is-success"
      }`}
      role="alert"
    >
      <span className="settings-feedback-icon">
        {feedback.type === "error" ? (
          <IconAlertTriangle size={14} />
        ) : (
          <IconCheck size={14} />
        )}
      </span>
      <span className="settings-feedback-text">{feedback.message}</span>
      <button
        type="button"
        className="settings-feedback-close"
        onClick={onDismiss}
        aria-label={dismissLabel}
        title={dismissLabel}
      >
        <IconClose size={13} />
      </button>
    </div>
  );
};
