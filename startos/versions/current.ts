import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.1:2',
  releaseNotes: {
    en_US:
      'Same 0.1.1 package, next build. An update fills rule names the saved file does not have yet. Those switches stay off, and the switches already set stay as they are. Turning on dust spray saves. Still one package for Intel/AMD and ARM. Sift does not change Knots settings.',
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
