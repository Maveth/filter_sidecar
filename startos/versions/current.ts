import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.1:1',
  releaseNotes: {
    en_US:
      'Same 0.1.1 package, next build. Signature checks are counted from the transaction when the node does not report them. The fake-multisig slider stops at 10. A Liquid federation script and a P2SH timelock key can be whitelisted. Still one package for Intel/AMD and ARM. Sift does not change Knots settings.',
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
