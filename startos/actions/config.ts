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
    values.external = 'External Plumb / Knots node (RPC)'
    return { name: 'Bitcoin node', values, default: '' }
  }),
  nodeHost: Value.text({
    name: 'Bitcoin RPC host',
    required: false,
    default: '',
    placeholder: '',
    description: 'For an external node enter its hostname or IP. For the standard Bitcoin service leave blank for discovery.',
  }),
  nodePort: Value.number({
    name: i18n('Node port'),
    description: 'Used for an external RPC connection or the standard Bitcoin host override. Installed companion services supply their own port.',
    required: true,
    default: nodePortDefault,
    min: 1,
    max: 65535,
    integer: true,
  }),
  rpcUser: Value.text({
    name: 'External RPC user', required: false, default: '',
  }),
  rpcPassword: Value.text({
    name: 'External RPC password', required: false, default: '', masked: true,
    description: 'Leave blank to retain the password for the same external connection.',
  }),
  rpcTls: Value.toggle({
    name: 'Use HTTPS for external RPC', default: false,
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
  async ({ effects }) => {
    const saved = await settingsJson.read().const(effects)
    return saved ? { ...saved, rpcPassword: '' } : null
  },
  async ({ effects, input }) => {
    const external = input.backend === 'external'
    const backend = external ? 'external' : nodeIds.find(id => id === input.backend)
    if (!backend) throw new Error('Choose an installed Knots node.')
    const host = (input.nodeHost || '').trim()
    const user = (input.rpcUser || '').trim()
    let password = input.rpcPassword || ''
    if (external) {
      if (!/^(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:]+\])$/.test(host)) {
        throw new Error('Enter a hostname or IP address. Enter the RPC port separately.')
      }
      if (!user) throw new Error('Enter the external RPC username.')
      if (!password) {
        const saved = await settingsJson.read().once()
        if (saved?.backend === 'external' && saved.nodeHost === host &&
            saved.nodePort === input.nodePort && saved.rpcUser === user &&
            Boolean(saved.rpcTls) === input.rpcTls) password = saved.rpcPassword || ''
      }
      if (!password) throw new Error('Enter the password for this external RPC connection.')
    }
    await settingsJson.merge(effects, {
      backend, dryRun: input.dryRun,
      nodeHost: external || backend === 'bitcoind' ? host : '',
      nodePort: external || backend === 'bitcoind' ? input.nodePort : nodePortDefault,
      rpcUser: external ? user : '', rpcPassword: external ? password : '',
      rpcTls: external && input.rpcTls,
    })
    await sdk.action.clearTask(effects, 'sift:select-node')
  },
)
