import { type ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, Info, XCircle } from 'lucide-react'
import { cn } from '@/lib/cn'

interface AlertProps {
  variant?: 'info' | 'success' | 'warning' | 'error'
  title?: string
  children: ReactNode
  className?: string
}

const icons = {
  info: Info,
  success: CheckCircle2,
  warning: AlertTriangle,
  error: XCircle,
}

const styles = {
  info: 'bg-brand-500/10 border-brand-500/20 text-brand-300',
  success: 'bg-success-500/10 border-success-500/20 text-success-300',
  warning: 'bg-warning-500/10 border-warning-500/20 text-warning-300',
  error: 'bg-danger-500/10 border-danger-500/20 text-danger-300',
  danger: 'bg-danger-500/10 border-danger-500/20 text-danger-300',
}

export function Alert({
  variant = 'info',
  title,
  children,
  className,
}: AlertProps) {
  const Icon = icons[variant]

  return (
    <div
      className={cn(
        'flex items-start gap-3 rounded-lg border p-4',
        styles[variant],
        className
      )}
      role="alert"
    >
      <Icon className="h-5 w-5 flex-shrink-0 mt-0.5" />
      <div className="flex-1">
        {title && (
          <p className="font-medium text-sm mb-1">{title}</p>
        )}
        <div className="text-sm opacity-90">{children}</div>
      </div>
    </div>
  )
}
