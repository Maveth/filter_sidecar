import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.4:0',
  releaseNotes: {
    en_US:
      'The node ban list is applied to the sidecar. A banned address is not dialed, saved, or offered to other sidecars.',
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
