import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-rspamd')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.rspamd_data_post, 'function')
    assert.equal(typeof plugin.handle_rspamd, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-rspamd')
    const esm = await import('haraka-plugin-rspamd')
    assert.equal(plugin.handle_rspamd, esm.handle_rspamd)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-rspamd/config/rspamd.ini'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
