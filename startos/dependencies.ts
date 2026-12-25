import { sdk } from './sdk'
import { settingsJson } from './fileModels/settings.json'
import { nodes } from './nodes'

export const setDependencies = sdk.setupDependencies(async ({ effects }) => {
  const id = (await settingsJson.read().const(effects))?.backend
  if (!id || id === 'external') return {}
  const node = nodes[id]
  return { [id]: { kind: 'running' as const, versionRange: node.range, healthChecks: [node.health] } }
})
