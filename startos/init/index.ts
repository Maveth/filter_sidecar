import { connection } from '../actions/config'
import { actions } from '../actions'
import { restoreInit } from '../backups'
import { setDependencies } from '../dependencies'
import { setInterfaces } from '../interfaces'
import { sdk } from '../sdk'
import { versionGraph } from '../versions'
import { settingsJson } from '../fileModels/settings.json'

const seedFiles = sdk.setupOnInit(async (effects) => {
  const settings = await settingsJson.read().once()
  if (settings?.backend) return
  if (settings && await sdk.getServiceManifest(effects, 'bitcoind').once()) {
    await settingsJson.merge(effects, { backend: 'bitcoind' })
  } else {
    await sdk.action.createOwnTask(effects, connection, 'critical', {
      replayId: 'sift:select-node', reason: 'Select the Knots node whose mempool Sift should manage.',
    })
  }
})

export const init = sdk.setupInit(
  restoreInit,
  versionGraph,
  setInterfaces,
  setDependencies,
  actions,
  seedFiles,
)

export const uninit = sdk.setupUninit(versionGraph)
