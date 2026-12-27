import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.8:0',
  releaseNotes: {
    en_US:
      'Show current bitcoin.conf reads that node\'s file. On StartOS it is /mnt/knots/bitcoin.conf. Umbrel mounts the Bitcoin data directory. A manual addnode peer stays. NODE FILTER (FlyTheElephant) starts on. Settings keep the opening guide.',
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
