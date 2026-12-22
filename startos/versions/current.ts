import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.1:4',
  releaseNotes: {
    en_US:
      'Cesspool links open the matching field-guide section. The page reads sidecar.log, and the peer list stays in sidecar.peers.json. Ordinary P2PKH payments are not marked for bytespersigop.',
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
