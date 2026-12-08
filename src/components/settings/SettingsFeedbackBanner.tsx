// [ENC-B64::cnB0|Z2Ft|cm9k]
import React, { useEffect } from "react";
import { IconAlertTriangle, IconCheck, IconClose } from "../Icons";

export interface SettingsFeedback {
  message: string;
  type: "error" | "success" | "info";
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
    if (!feedback || feedback.type === "error" || autoClearMs <= 0) {
      return;
    }
    const timer = setTimeout(() => {
      onDismiss();
    }, autoClearMs);
    return () => clearTimeout(timer);
  }, [feedback, autoClearMs, onDismiss]);

  if (!feedback) return null;

  const variantClass =
    feedback.type === "error"
      ? "is-error"
      : feedback.type === "info"
      ? "is-info"
      : "is-success";

  return (
    <div
      className={`settings-feedback-banner ${variantClass}`}
      role="alert"
    >
      <span className="settings-feedback-icon">
        {feedback.type === "success" ? (
          <IconCheck size={14} />
        ) : (
          <IconAlertTriangle size={14} />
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
