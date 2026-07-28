import { create } from 'zustand';
import { setTokens, clearTokens, setOnTokenExpired } from '../lib/api';
import { authService, mfaService } from '../services/authService';
import type { User } from '../types/auth';

interface AuthState {
  user: User | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  requiresMfa: boolean;
  mfaSessionId: string | null;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string, displayName?: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<void>;
  verifyMfa: (code: string) => Promise<boolean>;
  setUser: (user: User) => void;
}

export const useAuthStore = create<AuthState>((set, get) => ({
  user: null,
  isAuthenticated: false,
  isLoading: true,
  requiresMfa: false,
  mfaSessionId: null,

  login: async (email: string, password: string) => {
    const result = await authService.login(email, password);

    if (result.requires_mfa) {
      set({
        requiresMfa: true,
        mfaSessionId: result.mfa_session_id || null,
        isLoading: false,
      });
      return;
    }

    setTokens(result.access_token, result.refresh_token);
    set({ isLoading: false });

    const user = await authService.getProfile();
    set({ user, isAuthenticated: true, requiresMfa: false, mfaSessionId: null });
  },

  register: async (email: string, password: string, displayName?: string) => {
    await authService.register(email, password, displayName);
    set({ isLoading: false });
  },

  logout: async () => {
    try {
      await authService.getProfile().catch(() => {});
    } catch {
      // Silently handle logout errors
    }
    clearTokens();
    set({ user: null, isAuthenticated: false, isLoading: false, requiresMfa: false, mfaSessionId: null });
  },

  refreshProfile: async () => {
    try {
      const profile = await authService.getProfile();
      set({ user: profile, isAuthenticated: true, isLoading: false });
    } catch {
      clearTokens();
      set({ user: null, isAuthenticated: false, isLoading: false });
    }
  },

  verifyMfa: async (code: string) => {
    const { mfaSessionId } = get();
    if (!mfaSessionId) return false;

    try {
      const tokens = await mfaService.verifySession(mfaSessionId, code);
      setTokens(tokens.access_token, tokens.refresh_token);

      const profile = await authService.getProfile();
      set({ user: profile, isAuthenticated: true, isLoading: false, requiresMfa: false, mfaSessionId: null });
      return true;
    } catch {
      return false;
    }
  },

  setUser: (user: User) => {
    set({ user, isAuthenticated: true });
  },
}));

setOnTokenExpired(async () => {
  useAuthStore.getState().logout();
});

export function useAuth() {
  return useAuthStore();
}
