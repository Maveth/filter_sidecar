import { VersionGraph } from '@start9labs/start-sdk'
import { v5 } from './v5'
import { current } from './current'

export const versionGraph = VersionGraph.of({
  current,
  other: [v5],
})
