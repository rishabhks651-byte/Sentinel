import React from 'react';

type AlertVariant = 'info' | 'success' | 'warning' | 'error';

interface AlertProps {
  variant?: AlertVariant;
  title?: string;
  children: React.ReactNode;
  dismissible?: boolean;
  onDismiss?: () => void;
  className?: string;
}

const variantStyles: Record<AlertVariant, string> = {
  info: 'bg-sentinel-500/10 border-sentinel-500/30 text-sentinel-300',
  success: 'bg-green-500/10 border-green-500/30 text-green-300',
  warning: 'bg-yellow-500/10 border-yellow-500/30 text-yellow-300',
  error: 'bg-red-500/10 border-red-500/30 text-red-300',
};

const variantIcons: Record<AlertVariant, string> = {
  info: 'i',
  success: '✓',
  warning: '!',
  error: '✕',
};

export function Alert({ variant = 'info', title, children, dismissible, onDismiss, className = '' }: AlertProps) {
  return (
    <div className={`flex items-start gap-3 rounded-lg border p-4 ${variantStyles[variant]} ${className}`} role="alert">
      <span className="flex-shrink-0 mt-0.5 font-bold text-sm w-5 h-5 flex items-center justify-center rounded-full bg-current/20">
        {variantIcons[variant]}
      </span>
      <div className="flex-1 min-w-0">
        {title && <p className="font-medium text-sm mb-1">{title}</p>}
        <div className="text-sm opacity-90">{children}</div>
      </div>
      {dismissible && onDismiss && (
        <button onClick={onDismiss} className="flex-shrink-0 opacity-60 hover:opacity-100 transition-opacity" aria-label="Dismiss">
          ✕
        </button>
      )}
    </div>
  );
}
