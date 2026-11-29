import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.2:0',
  releaseNotes: {
    en_US:
      'One package for both Intel/AMD and ARM. Sift marks the Knots mempool from the rules on its own page. It does not change Knots settings. Signature checks are counted from the transaction when the node does not report them. The fake-multisig slider stops at 10. A Liquid federation script and a P2SH timelock key can be whitelisted.',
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
