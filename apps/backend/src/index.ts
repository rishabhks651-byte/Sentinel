import { loadConfig, getConfig } from '@sentinel/config';
import { createApp } from './app.js';
import { createModuleLogger } from './utils/logger.js';

const log = createModuleLogger('main');

async function main(): Promise<void> {
  try {
    // Load and validate configuration
    log.info('Loading configuration...');
    loadConfig();
    log.info('Configuration validated successfully');
  } catch (error) {
    log.error('Configuration validation failed', { error: (error as Error).message });
    process.exit(1);
  }

  const config = getConfig();
  const app = createApp();

  app.listen(config.port, config.host, () => {
    log.info('Server started', {
      port: config.port,
      host: config.host,
      environment: config.nodeEnv,
      frontendUrl: config.frontend.url,
    });
  });
}

main().catch((error) => {
  log.error('Fatal startup error', { error: (error as Error).message });
  process.exit(1);
});
