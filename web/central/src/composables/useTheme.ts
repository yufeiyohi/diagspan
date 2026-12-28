import { ref } from 'vue';

export function detectInitialDark(): boolean {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches;
  }
  return false;
}

export function createTheme(initial: boolean = detectInitialDark()) {
  const isDark = ref<boolean>(initial);

  function applyTheme(dark: boolean) {
    if (typeof document !== 'undefined') {
      document.documentElement.classList.toggle('dark', dark);
    }
  }

  applyTheme(isDark.value);

  function toggleTheme() {
    isDark.value = !isDark.value;
    applyTheme(isDark.value);
  }

  function setDark(dark: boolean) {
    isDark.value = dark;
    applyTheme(dark);
  }

  return {
    isDark,
    toggleTheme,
    setDark
  };
}

export type ThemeInstance = ReturnType<typeof createTheme>;
