import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.2:0',
  releaseNotes: {
    en_US:
      'Choose the Knots node at setup or switch it later. Peer exchanges require the same chain. Dry run skips package submission.',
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
