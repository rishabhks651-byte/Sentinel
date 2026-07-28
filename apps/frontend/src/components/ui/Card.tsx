import React from 'react';

interface CardProps {
  children: React.ReactNode;
  className?: string;
  gradient?: boolean;
  hover?: boolean;
}

export function Card({ children, className = '', gradient = false, hover = false }: CardProps) {
  return (
    <div
      className={`
        rounded-xl border border-slate-800 bg-slate-900/80
        ${gradient ? 'gradient-border' : ''}
        ${hover ? 'transition-all duration-200 hover:border-slate-700 hover:bg-slate-900 cursor-pointer' : ''}
        ${className}
      `}
    >
      {children}
    </div>
  );
}

export function CardHeader({ children, className = '' }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={`flex items-center justify-between px-6 py-4 border-b border-slate-800 ${className}`}>
      {children}
    </div>
  );
}

export function CardContent({ children, className = '' }: { children: React.ReactNode; className?: string }) {
  return <div className={`px-6 py-4 ${className}`}>{children}</div>;
}
