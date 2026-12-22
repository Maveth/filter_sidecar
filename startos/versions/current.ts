import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.1:5',
  releaseNotes: {
    en_US:
      'Accept whitelist and Import shapes save when the name and published address are still blank. The page warns that other sidecars cannot dial this box until a published address is set.',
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
