import { nodes, nodeIds } from '../nodes'
import { settingsJson } from '../fileModels/settings.json'
import { i18n } from '../i18n'
import { sdk } from '../sdk'
import { nodePortDefault } from '../utils'

const { InputSpec, Value } = sdk

const inputSpec = InputSpec.of({
  backend: Value.dynamicSelect(async ({ effects }) => {
    const values: Record<string, string> = { '': 'Choose an installed Knots node' }
    for (const id of nodeIds) {
      const manifest = await sdk.getServiceManifest(effects, id).once()
      if (manifest && (id !== 'bitcoind' || manifest.version.startsWith('#knots:'))) {
        values[id] = nodes[id].title
      }
    }
    return { name: 'Bitcoin node', values, default: '' }
  }),
  nodeHost: Value.text({
    name: 'Bitcoin service host override (optional)',
    required: false,
    default: '',
    placeholder: '',
    description: 'Only used for the standard Bitcoin service. Leave blank for automatic discovery.',
  }),
  nodePort: Value.number({
    name: i18n('Node port'),
    description: i18n(
      'Bitcoin RPC port. The StartOS package default is 8332, not a LAN port such as 65495.',
    ),
    required: true,
    default: nodePortDefault,
    min: 1,
    max: 65535,
    integer: true,
  }),
  dryRun: Value.toggle({
    name: i18n('Dry run'),
    default: false,
    description: i18n('On logs matches and does not mark the mempool.'),
  }),
})

export const connection = sdk.Action.withInput(
  'connection',
  async () => ({
    name: i18n('Connection'),
    description: i18n('Which Bitcoin node to read'),
    warning: null,
    allowedStatuses: 'any',
    group: null,
    visibility: 'enabled',
  }),
  inputSpec,
  async ({ effects }) => settingsJson.read().const(effects),
  async ({ effects, input }) => {
    const backend = nodeIds.find(id => id === input.backend)
    if (!backend) throw new Error('Choose an installed Knots node.')
    await settingsJson.merge(effects, {
      backend, dryRun: input.dryRun,
      nodeHost: backend === 'bitcoind' ? input.nodeHost || '' : '',
      nodePort: backend === 'bitcoind' ? input.nodePort : nodePortDefault,
    })
    await sdk.action.clearTask(effects, 'sift:select-node')
  },
)
