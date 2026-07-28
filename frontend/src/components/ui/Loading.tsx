import { clsx } from 'clsx';
import { Loader2, Shield } from 'lucide-react';

interface LoadingProps {
  size?: 'sm' | 'md' | 'lg';
  text?: string;
  fullPage?: boolean;
  className?: string;
}

const sizeStyles = {
  sm: 'w-4 h-4',
  md: 'w-8 h-8',
  lg: 'w-12 h-12',
};

export function Loading({ size = 'md', text, fullPage, className }: LoadingProps) {
  const content = (
    <div className={clsx('flex flex-col items-center justify-center gap-3', className)}>
      <Loader2 className={clsx('animate-spin text-brand-400', sizeStyles[size])} />
      {text && (
        <p className="text-sm text-surface-400">{text}</p>
      )}
    </div>
  );

  if (fullPage) {
    return (
      <div className="fixed inset-0 flex items-center justify-center bg-surface-950">
        {content}
      </div>
    );
  }

  return content;
}

export function LoadingSkeleton({ className }: { className?: string }) {
  return (
    <div className={clsx('animate-shimmer rounded-lg', className)} />
  );
}

export function PageLoading() {
  return (
    <div className="flex items-center justify-center min-h-[60vh]">
      <div className="flex flex-col items-center gap-4">
        <Shield className="w-10 h-10 text-brand-500 animate-pulse" />
        <p className="text-sm text-surface-400">Loading Sentinel...</p>
      </div>
    </div>
  );
}
