import axios, { type AxiosInstance, type AxiosError } from 'axios';
import type { ApiResponse } from '@sentinel/shared';

const API_BASE = '/api';

class ApiClient {
  private client: AxiosInstance;
  private refreshPromise: Promise<void> | null = null;

  constructor() {
    this.client = axios.create({
      baseURL: API_BASE,
      headers: { 'Content-Type': 'application/json' },
      withCredentials: true,
    });

    this.client.interceptors.request.use((config) => {
      const token = localStorage.getItem('accessToken');
      if (token) {
        config.headers.Authorization = `Bearer ${token}`;
      }
      const requestId = crypto.randomUUID?.() ?? Math.random().toString(36).slice(2);
      config.headers['X-Request-ID'] = requestId;
      return config;
    });

    this.client.interceptors.response.use(
      (response) => response,
      async (error: AxiosError<ApiResponse>) => {
        const originalRequest = error.config as { _retry?: boolean; url?: string } | undefined;

        if (error.response?.status === 401 && originalRequest && !originalRequest._retry && !originalRequest.url?.includes('/auth/')) {
          originalRequest._retry = true;

          try {
            await this.refreshToken();
            if (originalRequest.url) {
              const token = localStorage.getItem('accessToken');
              if (token) {
                error.config!.headers.Authorization = `Bearer ${token}`;
              }
              return this.client(originalRequest as typeof error.config & { url: string });
            }
          } catch {
            this.clearAuth();
            window.location.href = '/login';
          }
        }

        return Promise.reject(error);
      },
    );
  }

  async refreshToken(): Promise<void> {
    if (this.refreshPromise) return this.refreshPromise;

    this.refreshPromise = (async () => {
      const refreshToken = localStorage.getItem('refreshToken');
      if (!refreshToken) throw new Error('No refresh token');

      const response = await this.client.post('/auth/refresh', { refreshToken });
      const { accessToken, expiresAt } = response.data.data.tokens;

      localStorage.setItem('accessToken', accessToken);
      if (expiresAt) {
        localStorage.setItem('tokenExpiresAt', String(expiresAt));
      }
    })();

    try {
      await this.refreshPromise;
    } finally {
      this.refreshPromise = null;
    }
  }

  setTokens(accessToken: string, refreshToken: string, expiresAt?: number): void {
    localStorage.setItem('accessToken', accessToken);
    localStorage.setItem('refreshToken', refreshToken);
    if (expiresAt) {
      localStorage.setItem('tokenExpiresAt', String(expiresAt));
    }
  }

  clearAuth(): void {
    localStorage.removeItem('accessToken');
    localStorage.removeItem('refreshToken');
    localStorage.removeItem('tokenExpiresAt');
  }

  get isAuthenticated(): boolean {
    return !!localStorage.getItem('accessToken');
  }

  async get<T>(url: string): Promise<T> {
    const response = await this.client.get<ApiResponse<T>>(url);
    return response.data.data as T;
  }

  async post<T>(url: string, data?: unknown): Promise<T> {
    const response = await this.client.post<ApiResponse<T>>(url, data);
    return response.data.data as T;
  }

  async put<T>(url: string, data?: unknown): Promise<T> {
    const response = await this.client.put<ApiResponse<T>>(url, data);
    return response.data.data as T;
  }

  async delete<T>(url: string): Promise<T> {
    const response = await this.client.delete<ApiResponse<T>>(url);
    return response.data.data as T;
  }
}

export const api = new ApiClient();
