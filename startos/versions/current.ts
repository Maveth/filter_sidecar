import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.12:0',
  releaseNotes: {
    en_US:
      'Package-paid no longer adds a flat 1000 sats to a clean low-fee parent. It only removes a spam mark. Fan-out can require each kept output to be under a sat line. The dust-spray output count slider goes to 200.',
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
