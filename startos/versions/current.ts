import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.7:0',
  releaseNotes: {
    en_US:
      'NODE FILTER (FlyTheElephant) can disconnect peers that do not advertise BLAKE2B. Up to 2 inbound peers at Satoshi 32.1.0 or newer stay. The checkbox is off until the box turns it on.',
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
