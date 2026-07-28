import { defineWorkspace } from 'vitest/config';

export default defineWorkspace([
  {
    test: {
      name: 'shared',
      include: ['tests/*.test.ts'],
      environment: 'node',
    },
  },
]);
