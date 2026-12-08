// [ENC-XOR2A::585a5e:4d4b47:58454e]
import React from "react";
import { AccountCodeDto } from "../types";
import { CountdownRing } from "./CountdownRing";
import { IconArrowUp, IconArrowDown, IconEdit, IconTrash, IconStar } from "./Icons";
import { ServiceIcon } from "./ServiceIcon";

interface AccountItemProps {
  account: AccountCodeDto;
  isSelected: boolean;
  maskCodes?: boolean;
  isFirst?: boolean;
  isLast?: boolean;
  canReorder?: boolean;
  favoriteTitle?: string;
  moveUpTitle?: string;
  moveDownTitle?: string;
  editTitle?: string;
  deleteTitle?: string;
  onSelect: () => void;
  onCopy: () => void;
  onToggleFavorite?: () => void;
  onEdit?: () => void;
  onDelete?: () => void;
  onMoveUp?: () => void;
  onMoveDown?: () => void;
}

export const AccountItem: React.FC<AccountItemProps> = ({
  account,
  isSelected,
  maskCodes = false,
  isFirst = false,
  isLast = false,
  canReorder = true,
  favoriteTitle = "Favorite",
  moveUpTitle = "Move up",
  moveDownTitle = "Move down",
  editTitle = "Edit account",
  deleteTitle = "Delete account",
  onSelect,
  onCopy,
  onToggleFavorite,
  onEdit,
  onDelete,
  onMoveUp,
  onMoveDown,
}) => {
  const formatCode = (code: string) => {
    return code.replace(/\s+/g, "");
  };

  const maskedDisplay = account.digits === 8 ? "••••••••" : "••••••";
  const isFavorite = Boolean(account.favorite);
  const categoryLabel = account.category?.trim() ? account.category.trim() : null;

  return (
    <div
      className={`account-item ${isSelected ? "selected" : ""} ${isFavorite ? "is-favorite" : ""}`}
      onClick={() => {
        onSelect();
        onCopy();
      }}
      role="button"
      tabIndex={0}
      onKeyDown={(e: React.KeyboardEvent<HTMLDivElement>) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          e.stopPropagation();
          onSelect();
          onCopy();
        }
      }}
    >
      <div className="account-left">
        <div className="account-avatar" aria-hidden="true">
          <ServiceIcon issuer={account.issuer} size={18} />
        </div>
        <div className="account-meta">
          <div className="account-issuer-row">
            <span className="account-issuer">{account.issuer}</span>
            {categoryLabel && (
              <span className="account-category-pill">{categoryLabel}</span>
            )}
          </div>
          <span className="account-label">{account.account}</span>
        </div>
      </div>

      <div className="account-right">
        <div className="account-actions" onClick={(e) => e.stopPropagation()}>
          {onToggleFavorite && (
            <button
              type="button"
              className={`action-icon-btn action-star-btn ${isFavorite ? "is-favorite" : ""}`}
              onClick={(e) => {
                e.stopPropagation();
                onToggleFavorite();
              }}
              title={favoriteTitle}
              aria-label={favoriteTitle}
            >
              <IconStar size={14} filled={isFavorite} />
            </button>
          )}
          {onMoveUp && (
            <button
              type="button"
              className="action-icon-btn"
              disabled={isFirst || !canReorder}
              onClick={(e) => {
                e.stopPropagation();
                onMoveUp();
              }}
              title={moveUpTitle}
              aria-label={moveUpTitle}
            >
              <IconArrowUp size={14} />
            </button>
          )}
          {onMoveDown && (
            <button
              type="button"
              className="action-icon-btn"
              disabled={isLast || !canReorder}
              onClick={(e) => {
                e.stopPropagation();
                onMoveDown();
              }}
              title={moveDownTitle}
              aria-label={moveDownTitle}
            >
              <IconArrowDown size={14} />
            </button>
          )}
          {onEdit && (
            <button
              type="button"
              className="action-icon-btn"
              onClick={(e) => {
                e.stopPropagation();
                onEdit();
              }}
              title={editTitle}
              aria-label={editTitle}
            >
              <IconEdit size={14} />
            </button>
          )}
          {onDelete && (
            <button
              type="button"
              className="action-icon-btn action-danger"
              onClick={(e) => {
                e.stopPropagation();
                onDelete();
              }}
              title={deleteTitle}
              aria-label={deleteTitle}
            >
              <IconTrash size={14} />
            </button>
          )}
        </div>

        <div className={`account-code ${maskCodes ? "masked" : ""}`}>
          {maskCodes ? maskedDisplay : formatCode(account.code)}
        </div>

        <CountdownRing
          remaining={account.seconds_remaining}
          period={account.period}
          size={28}
        />
      </div>
    </div>
  );
};
