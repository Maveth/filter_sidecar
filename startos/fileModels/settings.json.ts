import { FileHelper, z } from '@start9labs/start-sdk'
import { sdk } from '../sdk'
import { nodePortDefault } from '../utils'

export const settingsShape = z.object({
  backend: z.enum(['bitcoind', 'knots-blake2b', 'knots-prerdts', 'external']).optional(),
  nodeHost: z.string().catch(''),
  nodePort: z.number().int().catch(nodePortDefault),
  rpcUser: z.string().optional(),
  rpcPassword: z.string().optional(),
  rpcTls: z.boolean().optional(),
  dryRun: z.boolean().catch(false),
})

export type Settings = z.infer<typeof settingsShape>

export const settingsJson = FileHelper.json(
  {
    base: sdk.volumes.main,
    subpath: 'settings.json',
  },
  settingsShape,
)

export const runtimeConfig = FileHelper.json(
  {
    base: sdk.volumes.main,
    subpath: 'config.json',
  },
  z.object({
    rpc_url: z.string(),
    cookie_file: z.string(),
    bitcoin_conf: z.string().optional(),
    rpc_user: z.string().optional(),
    rpc_password: z.string().optional(),
    rules_file: z.string(),
    shapes_file: z.string(),
    listen: z.string(),
    poll_seconds: z.number(),
    dry_run: z.boolean(),
  }),
)
