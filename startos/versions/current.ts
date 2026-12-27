import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.10:0',
  releaseNotes: {
    en_US:
      'The next block legend shows that block height. NODE FILTER reads the chain first. A BLAKE2b node keeps the old peer rule. A SHA-256 node keeps its own peers and only two BLAKE2B peers. A missing Knots switch is not treated as on, so that card can be tested.',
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
