import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.9:0',
  releaseNotes: {
    en_US:
      'The mempool count opens the next block. Squares are sized by weight and colored by fee. Spam kept out is a second block. A whitelist has a gold ring. Click a square for the txid.',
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
