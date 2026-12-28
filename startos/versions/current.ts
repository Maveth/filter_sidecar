import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.13:0',
  releaseNotes: {
    en_US:
      'Sift remembers a whitelist priority it added and removes that amount when the transaction leaves the whitelist or the mempool. The list is kept beside the peer file, including across a restart.',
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
