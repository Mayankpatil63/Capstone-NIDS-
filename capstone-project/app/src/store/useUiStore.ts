import { create } from "zustand";

export type ToastTone = "cyan" | "emerald" | "amber" | "crimson";
export type SocThemeMode = "dark" | "light";

const THEME_STORAGE_KEY = "nids-soc-theme";

function readInitialSocTheme(): SocThemeMode {
  if (typeof window !== "undefined") {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch {
      // Ignore storage access errors
    }
  }
  return "dark";
}

export function applySocTheme(mode: SocThemeMode): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.dataset.theme = mode;
  root.classList.toggle("dark", mode === "dark");
  root.style.colorScheme = mode;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", mode === "dark" ? "#050505" : "#fafafa");
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, mode);
  } catch {
    // Ignore storage access errors
  }
}

export interface UiToastState {
  id: number;
  message: string;
  tone: ToastTone;
}

interface UiStore {
  toast: UiToastState | null;
  commandPaletteOpen: boolean;
  helpModalOpen: boolean;
  themeMode: SocThemeMode;
  showToast: (message: string, tone?: ToastTone, durationMs?: number) => void;
  dismissToast: () => void;
  setCommandPaletteOpen: (open: boolean) => void;
  toggleCommandPalette: () => void;
  setHelpModalOpen: (open: boolean) => void;
  setThemeMode: (mode: SocThemeMode) => void;
  toggleTheme: () => void;
}

let toastTimer: ReturnType<typeof setTimeout> | null = null;
let toastSeq = 0;

export const useUiStore = create<UiStore>((set) => ({
  toast: null,
  commandPaletteOpen: false,
  helpModalOpen: false,
  themeMode: readInitialSocTheme(),

  showToast: (message, tone = "cyan", durationMs = 2400) => {
    if (toastTimer !== null) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    toastSeq += 1;
    const id = toastSeq;
    set({ toast: { id, message, tone } });
    toastTimer = setTimeout(() => {
      toastTimer = null;
      set((s) => (s.toast?.id === id ? { toast: null } : s));
    }, durationMs);
  },

  dismissToast: () => {
    if (toastTimer !== null) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    set({ toast: null });
  },

  setCommandPaletteOpen: (open) => set({ commandPaletteOpen: open }),
  toggleCommandPalette: () =>
    set((s) => ({ commandPaletteOpen: !s.commandPaletteOpen })),
  setHelpModalOpen: (open) => set({ helpModalOpen: open }),

  setThemeMode: (mode) => {
    applySocTheme(mode);
    set({ themeMode: mode });
  },

  toggleTheme: () =>
    set((s) => {
      const next: SocThemeMode = s.themeMode === "dark" ? "light" : "dark";
      applySocTheme(next);
      return { themeMode: next };
    }),
}));
