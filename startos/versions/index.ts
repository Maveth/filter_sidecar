import { VersionGraph } from '@start9labs/start-sdk'
import { v5 } from './v5'
import { v012 } from './v012'
import { v013 } from './v013'
import { v0131 } from './v0131'
import { v014 } from './v014'
import { v016 } from './v016'
import { v017 } from './v017'
import { v018 } from './v018'
import { v019 } from './v019'
import { v0110 } from './v0110'
import { v0111 } from './v0111'
import { v0112 } from './v0112'
import { v0113 } from './v0113'
import { current } from './current'

export const versionGraph = VersionGraph.of({
  current,
  other: [v5, v012, v013, v0131, v014, v016, v017, v018, v019, v0110, v0111, v0112, v0113],
})
