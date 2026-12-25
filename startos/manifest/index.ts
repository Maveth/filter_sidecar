import { setupManifest } from '@start9labs/start-sdk'
import { bitcoinDescription, long, short } from './i18n'

export const manifest = setupManifest({
  id: 'sift',
  title: 'Sift',
  license: 'mit',
  packageRepo: 'https://github.com/Maveth/filter_sidecar',
  upstreamRepo: 'https://github.com/Maveth/filter_sidecar',
  marketingUrl: 'https://github.com/Maveth/filter_sidecar',
  donationUrl: null,
  description: { short, long },
  volumes: ['main'],
  images: {
    sift: {
      source: {
        dockerBuild: {
          dockerfile: 'Dockerfile',
          workdir: '.',
        },
      },
      arch: ['x86_64', 'aarch64'],
    },
  },
  dependencies: {
    bitcoind: {
      description: bitcoinDescription,
      optional: true,
      metadata: {
        title: 'Bitcoin',
        icon: 'https://raw.githubusercontent.com/Start9Labs/bitcoin-knots-startos/master/dep-icon.svg',
      },
    },
    'knots-blake2b': { optional: true, description: bitcoinDescription, metadata: { title: 'Bitcoin Knots BLAKE2b Companion', icon: 'https://raw.githubusercontent.com/paulscode/knots-blake2b-startos/main/dep-icon.png' } },
    'knots-prerdts': { optional: true, description: bitcoinDescription, metadata: { title: 'Bitcoin Knots SHA256 Companion', icon: 'https://raw.githubusercontent.com/paulscode/knots-prerdts-startos/main/dep-icon.png' } },
  },
})
