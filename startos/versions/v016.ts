import { VersionInfo } from '@start9labs/start-sdk'

export const v016 = VersionInfo.of({
  version: '#sift:0.1.6:0',
  releaseNotes: {
    en_US:
      'POST /api/explain traces one transaction: the shapes, why they matched, any whitelist, and the decision. A dry run prints each would-mark once. Example transactions sit beside their shapes and are not downloaded.',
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
