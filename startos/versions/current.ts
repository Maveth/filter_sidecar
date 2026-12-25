import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.3:0',
  releaseNotes: {
    en_US:
      'Sift refreshes its RPC cookie after a node restart. Connection also supports a standalone Plumb or Knots RPC endpoint.',
  },
  migrations: {
    up: async () => {},
    down: async () => {},
    other: {
      ['*']: {
        up: async () => {},
        down: async () => {},
      },
    },
  },
})
