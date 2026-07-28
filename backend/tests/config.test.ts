import { describe, it, expect, beforeEach, vi } from 'vitest';

describe('Configuration Validation', () => {
  beforeEach(async () => {
    vi.unstubAllEnvs();
    const env = await import('../src/config/env');
    env.resetEnv();
  });

  it('should reject missing DATABASE_URL', async () => {
    vi.stubEnv('DATABASE_URL', '');
    vi.stubEnv('JWT_SECRET', 'a'.repeat(32));
    vi.stubEnv('JWT_REFRESH_SECRET', 'b'.repeat(32));
    vi.stubEnv('SESSION_SECRET', 'c'.repeat(32));
    vi.stubEnv('ENCRYPTION_KEY', 'd'.repeat(32));

    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => undefined as never);
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const { loadEnv } = await import('../src/config/env');
    loadEnv();

    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(consoleSpy).toHaveBeenCalled();

    exitSpy.mockRestore();
    consoleSpy.mockRestore();
  });

  it('should reject short JWT_SECRET', async () => {
    vi.stubEnv('DATABASE_URL', 'postgresql://localhost/test');
    vi.stubEnv('JWT_SECRET', 'short');
    vi.stubEnv('JWT_REFRESH_SECRET', 'b'.repeat(32));
    vi.stubEnv('SESSION_SECRET', 'c'.repeat(32));
    vi.stubEnv('ENCRYPTION_KEY', 'd'.repeat(32));

    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => undefined as never);
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const { loadEnv } = await import('../src/config/env');
    loadEnv();

    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(consoleSpy).toHaveBeenCalled();

    exitSpy.mockRestore();
    consoleSpy.mockRestore();
  });

  it('should accept valid configuration', async () => {
    vi.stubEnv('DATABASE_URL', 'postgresql://localhost/test');
    vi.stubEnv('JWT_SECRET', 'a'.repeat(32));
    vi.stubEnv('JWT_REFRESH_SECRET', 'b'.repeat(32));
    vi.stubEnv('SESSION_SECRET', 'c'.repeat(32));
    vi.stubEnv('ENCRYPTION_KEY', 'd'.repeat(32));

    const config = await import('../src/config/env');
    const loaded = config.loadEnv();

    expect(loaded.DATABASE_URL).toBe('postgresql://localhost/test');
    expect(loaded.JWT_SECRET).toBe('a'.repeat(32));
  });

  it('should apply default values when env vars are not set', async () => {
    delete process.env.NODE_ENV;
    delete process.env.PORT;
    vi.stubEnv('DATABASE_URL', 'postgresql://localhost/test');
    vi.stubEnv('JWT_SECRET', 'a'.repeat(32));
    vi.stubEnv('JWT_REFRESH_SECRET', 'b'.repeat(32));
    vi.stubEnv('SESSION_SECRET', 'c'.repeat(32));
    vi.stubEnv('ENCRYPTION_KEY', 'd'.repeat(32));

    const config = await import('../src/config/env');
    const loaded = config.loadEnv();

    expect(loaded.PORT).toBe(3001);
    expect(loaded.NODE_ENV).toBe('development');
    expect(loaded.JWT_EXPIRES_IN).toBe('15m');
    expect(loaded.LOG_LEVEL).toBe('info');
  });
});
