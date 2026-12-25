export const nodes = {
  bitcoind: { title: 'Bitcoin Knots (Bitcoin service)', port: 8332, health: 'bitcoind', range: '>=#knots:29.4.2:4' },
  'knots-blake2b': { title: 'Bitcoin Knots BLAKE2b Companion (XBT)', port: 18443, health: 'node', range: '>=29.5.1:2' },
  'knots-prerdts': { title: 'Bitcoin Knots SHA256 Companion (SPM)', port: 8332, health: 'bitcoind', range: '>=#knotsprerdts:32.1:6' },
} as const

export type NodeId = keyof typeof nodes
export const nodeIds = Object.keys(nodes) as NodeId[]
