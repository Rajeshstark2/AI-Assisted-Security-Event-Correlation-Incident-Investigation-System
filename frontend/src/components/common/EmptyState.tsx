import React from "react";
import { Link } from "react-router-dom";

interface EmptyStateProps {
  title: string;
  description: string;
  actionLabel?: string;
  actionTo?: string;
  onAction?: () => void;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  title,
  description,
  actionLabel,
  actionTo,
  onAction,
}) => (
  <div className="panel p-8 text-center">
    <h3 className="text-sm font-semibold text-[#0F1E36]">{title}</h3>
    <p className="mt-1.5 text-xs text-slate-600 max-w-lg mx-auto leading-relaxed">{description}</p>
    {actionLabel && actionTo && (
      <Link
        to={actionTo}
        className="mt-4 inline-block px-3.5 py-1.5 text-xs font-medium bg-[#25578A] text-white rounded hover:bg-[#1E4771]"
      >
        {actionLabel}
      </Link>
    )}
    {actionLabel && onAction && (
      <button
        type="button"
        onClick={onAction}
        className="mt-4 inline-block px-3.5 py-1.5 text-xs font-medium bg-[#25578A] text-white rounded hover:bg-[#1E4771]"
      >
        {actionLabel}
      </button>
    )}
  </div>
);
