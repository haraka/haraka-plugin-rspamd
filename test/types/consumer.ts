import * as rspamd from 'haraka-plugin-rspamd'

const body: Promise<string> = rspamd.scan.call({ cfg: {} }, {})

const hooks: Array<(...args: any[]) => unknown> = [
  rspamd.register,
  rspamd.rspamd_data_post,
  rspamd.handle_rspamd,
  rspamd.parse_response,
]

// @ts-expect-error needs a connection
rspamd.scan()

export { body, hooks }
