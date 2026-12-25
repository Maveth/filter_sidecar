import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.3:1',
  releaseNotes: {
    en_US:
      'Imported private shapes appear on the dashboard. Public downloads and private imports persist across restarts and upgrades. Private definitions stay on this node.',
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
