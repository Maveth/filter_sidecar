import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.11:0',
  releaseNotes: {
    en_US:
      'NODE FILTER runs on its own about every 15 seconds, even when listen is empty. It does not open the peer directory port. The chain check and the same peer exemptions stay.',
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
