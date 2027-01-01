import { useEffect, useState } from 'react';
import { Moon, Sun } from 'lucide-react';

export type ThemeMode = 'dark' | 'light';

const STORAGE_KEY = 'nids-theme';

export function readInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // Ignore storage access errors
  }
  if (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'light') {
    return 'light';
  }
  return 'dark';
}

export function applyTheme(theme: ThemeMode): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.dataset.theme = theme;
  root.classList.toggle('dark', theme === 'dark');
  root.style.colorScheme = theme;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', theme === 'dark' ? '#000000' : '#ffffff');
  try {
    localStorage.setItem(STORAGE_KEY, theme);
  } catch {
    // Ignore storage errors
  }
}

interface ThemeToggleProps {
  className?: string;
  onChange?: (theme: ThemeMode) => void;
}

export function ThemeToggle({ className = '', onChange }: ThemeToggleProps) {
  const [isDark, setIsDark] = useState<boolean>(() => readInitialTheme() === 'dark');

  useEffect(() => {
    const mode: ThemeMode = isDark ? 'dark' : 'light';
    applyTheme(mode);
    onChange?.(mode);
  }, [isDark, onChange]);

  const toggle = () => setIsDark((prev) => !prev);

  return (
    <button
      type="button"
      className={`ns-theme-toggle ${isDark ? 'is-dark' : 'is-light'} ${className}`.trim()}
      onClick={toggle}
      role="switch"
      aria-checked={!isDark}
      aria-label={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
      title={isDark ? 'Light mode' : 'Dark mode'}
    >
      <span className="ns-theme-track" aria-hidden="true">
        <span className="ns-theme-knob">
          {isDark ? <Moon size={14} strokeWidth={1.6} /> : <Sun size={14} strokeWidth={1.6} />}
        </span>
        <span className="ns-theme-ghost">
          {isDark ? <Sun size={14} strokeWidth={1.6} /> : <Moon size={14} strokeWidth={1.6} />}
        </span>
      </span>
    </button>
  );
}
