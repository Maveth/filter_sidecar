import { VersionInfo } from '@start9labs/start-sdk'

export const current = VersionInfo.of({
  version: '#sift:0.1.14:0',
  releaseNotes: {
    en_US:
      'Shape settings that were behind Options are on the card. Bytes allowed, data carrier cost, bytes per sigop, and the legacy sigop cap are sliders. Allow data carriers, count the whole data script, and the dust anchor skip are checkboxes beside them. Turning OP_RETURN text or data on while Bytes allowed is 0 saves 42. The dust card notes that permitephemeral is a node setting.',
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
