import { create } from 'zustand'
import type { User } from '@/types/auth'
import * as authService from '@/services/auth'

interface AuthState {
  user: User | null
  isLoading: boolean
  isAuthenticated: boolean
  mfaRequired: boolean
  mfaSessionId: string | null
  error: string | null

  login: (email: string, password: string) => Promise<void>
  register: (email: string, password: string, displayName: string) => Promise<void>
  verifyMFA: (code: string) => Promise<void>
  logout: () => Promise<void>
  loadUser: () => Promise<void>
  clearError: () => void
}

export const useAuthStore = create<AuthState>((set, get) => ({
  user: null,
  isLoading: true,
  isAuthenticated: false,
  mfaRequired: false,
  mfaSessionId: null,
  error: null,

  login: async (email: string, password: string) => {
    set({ isLoading: true, error: null })
    try {
      const response = await authService.login({ email, password })

      if (response.requires_mfa) {
        set({
          isLoading: false,
          mfaRequired: true,
          mfaSessionId: response.mfa_session_id || null,
        })
        return
      }

      localStorage.setItem('access_token', response.access_token)
      localStorage.setItem('refresh_token', response.refresh_token)
      set({
        isLoading: false,
        isAuthenticated: true,
        mfaRequired: false,
        mfaSessionId: null,
      })

      const user = await authService.getMe()
      set({ user })
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Login failed'
      set({ isLoading: false, error: message })
      throw err
    }
  },

  register: async (email: string, password: string, displayName: string) => {
    set({ isLoading: true, error: null })
    try {
      await authService.register({ email, password, display_name: displayName })
      set({ isLoading: false })
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Registration failed'
      set({ isLoading: false, error: message })
      throw err
    }
  },

  verifyMFA: async (code: string) => {
    const { mfaSessionId } = get()
    if (!mfaSessionId) return

    set({ isLoading: true, error: null })
    try {
      const tokens = await authService.verifyMFASession(mfaSessionId, code)
      localStorage.setItem('access_token', tokens.access_token)
      localStorage.setItem('refresh_token', tokens.refresh_token)

      set({
        isLoading: false,
        isAuthenticated: true,
        mfaRequired: false,
        mfaSessionId: null,
      })

      const user = await authService.getMe()
      set({ user })
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'MFA verification failed'
      set({ isLoading: false, error: message })
      throw err
    }
  },

  logout: async () => {
    try {
      await authService.logout()
    } catch {
      // Logout even if API call fails
    }
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
    set({ user: null, isAuthenticated: false, mfaRequired: false, mfaSessionId: null })
  },

  loadUser: async () => {
    const token = localStorage.getItem('access_token')
    if (!token) {
      set({ isLoading: false, isAuthenticated: false })
      return
    }

    try {
      const user = await authService.getMe()
      set({ user, isLoading: false, isAuthenticated: true })
    } catch {
      localStorage.removeItem('access_token')
      localStorage.removeItem('refresh_token')
      set({ isLoading: false, isAuthenticated: false })
    }
  },

  clearError: () => set({ error: null }),
}))
