import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import { Writable } from 'node:stream'

import DSN from '@haraka/dsn'

export function register() {
  this.load_rspamd_ini()
  // explicit hook (not magic hook_data_post) so the plugin can be inherited;
  // don't rename. guarded so inheritors don't re-register. haraka/Haraka#3604
  if (this.name === 'rspamd')
    this.register_hook('data_post', 'rspamd_data_post')
}

const INI_BOOLEANS = [
  '-check.authenticated',
  '+dkim.enabled',
  '-check.private_ip',
  '-check.local_ip',
  '-check.relay',
  '+reject.spam',
  '-reject.authenticated',
  '+rewrite_subject.enabled',
  '+rmilter_headers.enabled',
  '+soft_reject.enabled',
  '+smtp_message.enabled',
  '-defer.error',
  '-defer.timeout',
  '-request.pass_all',
  '-request.body_block',
  '-request.groups',
  '-request.milter',
  '-request.no_log',
  '-request.profile',
  '-request.skip',
  '-request.skip_process',
  '-request.zstd',
  '-request.ext_urls',
  '-request.raw',
  '+tls.reject_unauthorized',
]

export function load_rspamd_ini() {
  this.cfg = this.config.get('rspamd.ini', { booleans: INI_BOOLEANS }, () =>
    this.load_rspamd_ini(),
  )

  this.cfg.reject.message ??= 'Detected as spam'
  this.cfg.soft_reject.message ??= 'Deferred by policy'
  this.cfg.spambar ??= { positive: '+', negative: '-', neutral: '/' }
  this.cfg.main.host ??= 'localhost'
  this.cfg.main.port ??= 11333
  this.cfg.main.path ??= '/checkv2'
  this.cfg.main.scheme ??= 'http'
  this.cfg.subject ??= '[SPAM] %s'
  this.cfg.main.add_headers ??=
    this.cfg.main.always_add_headers === true ? 'always' : 'sometimes'
  this.cfg.tls ??= {}
  this.cfg.tls.reject_unauthorized ??= true
  this.cfg.request ??= {}
}

export function get_options(connection) {
  // https://docs.rspamd.com/developers/protocol
  // https://github.com/rspamd/rspamd/blob/master/rules/headers_checks.lua
  const options = { headers: {}, path: this.cfg.main.path, method: 'POST' }
  set_transport(options, this.cfg)

  if (wants_checkv3(this.cfg)) {
    // rspamd ignores per-message HTTP request headers on /checkv3: the
    // metadata travels as a JSON part of the multipart body instead (see
    // get_v3_metadata). Accept selects the flat JSON reply, the same shape
    // /checkv2 returns.
    set_upstream_auth(options, this.cfg)
    options.headers.Accept = 'application/json'
    return options
  }

  set_protocol(options, this.cfg)
  set_auth(options, connection)
  set_remote(options, connection)
  set_spf(options, connection)
  set_envelope(options, connection)
  set_tls(options, connection)
  set_upstream_auth(options, this.cfg)
  set_custom_headers(options, this.cfg)
  for (const [name, value] of Object.entries(options.headers)) {
    options.headers[name] = to_utf8_bytes(value)
  }
  return options
}

// rspamd reads header values as UTF-8. Node refuses header strings with chars
// above U+00FF and writes the rest one byte per char (as the message body is
// piped in Buffers), so pass each UTF-8 byte as one char.
function to_utf8_bytes(value) {
  if (Array.isArray(value)) return value.map(to_utf8_bytes)
  if (typeof value !== 'string') return value
  return Buffer.from(value, 'utf8').toString('latin1')
}

function set_transport(options, cfg) {
  if (cfg.main.unix_socket) {
    options.socketPath = cfg.main.unix_socket
    return
  }

  options.host = cfg.main.host
  options.port = cfg.main.port
  if (get_scheme(cfg) === 'https') {
    options.protocol = 'https:'
    set_https_transport(options, cfg)
  } else {
    options.protocol = 'http:'
  }
}

function get_scheme(cfg) {
  const scheme = cfg.main.scheme?.toLowerCase()
  return scheme === 'https' ? 'https' : 'http'
}

function set_https_transport(options, cfg) {
  const tls = cfg.tls ?? {}
  options.rejectUnauthorized = tls.reject_unauthorized !== false
  if (tls.servername) options.servername = tls.servername
  if (tls.ca_file) options.ca = fs.readFileSync(tls.ca_file)
  if (tls.cert_file) options.cert = fs.readFileSync(tls.cert_file)
  if (tls.key_file) options.key = fs.readFileSync(tls.key_file)
}

function set_protocol(options, cfg) {
  const req = cfg.request ?? {}
  if (req.settings_id) options.headers['Settings-ID'] = req.settings_id
  if (req.settings) options.headers.Settings = req.settings
  if (req.pass_all) options.headers.Pass = 'all'
  if (req.raw) options.headers.Raw = 'yes'

  const flags = get_flags(req)
  if (flags.length) options.headers.Flags = flags.join(',')
  if (req.url_format) options.headers['URL-Format'] = req.url_format
}

function get_flags(req) {
  const flags = new Set(parse_flags(req.flags))
  const bool_flags = {
    body_block: req.body_block,
    ext_urls: req.ext_urls,
    groups: req.groups,
    milter: req.milter,
    no_log: req.no_log,
    profile: req.profile,
    skip: req.skip,
    skip_process: req.skip_process,
    zstd: req.zstd,
  }
  for (const [flag, enabled] of Object.entries(bool_flags)) {
    if (enabled) flags.add(flag)
  }
  return [...flags]
}

function parse_flags(raw) {
  if (Array.isArray(raw)) return raw.map((v) => `${v}`.trim()).filter((v) => v)
  if (typeof raw !== 'string') return []
  return raw
    .split(',')
    .map((v) => v.trim())
    .filter((v) => v)
}

function set_upstream_auth(options, cfg) {
  const auth = cfg.auth ?? {}
  if (auth.basic_user) {
    const auth_pass = auth.basic_pass ?? ''
    const token = Buffer.from(`${auth.basic_user}:${auth_pass}`).toString(
      'base64',
    )
    options.headers.Authorization = `Basic ${token}`
  }

  if (!auth.header) return
  const env_value = auth.value_env ? process.env[auth.value_env] : undefined
  const header_value = env_value ?? auth.value
  if (header_value) options.headers[auth.header] = header_value
}

function set_custom_headers(options, cfg) {
  const headers = cfg.request_headers
  if (!headers || typeof headers !== 'object') return

  for (const [key, value] of Object.entries(headers)) {
    if (!value) continue
    options.headers[key] = `${value}`
  }
}

function set_auth(options, connection) {
  if (connection.notes.auth_user)
    options.headers.User = connection.notes.auth_user
}

function set_remote(options, connection) {
  if (connection.remote.ip) options.headers.IP = connection.remote.ip
  const fcrdns = connection.results.get('fcrdns')
  const host = fcrdns?.fcrdns?.[0] ?? connection.remote.host
  if (host) options.headers.Hostname = host
  if (connection.hello.host) options.headers.Helo = connection.hello.host
}

// rspamd's http_headers plugin parses the SPF header as UCL and, when it
// parses, skips its own SPF check. TempError has no rspamd equivalent, so
// it is left out and rspamd checks SPF itself.
const rspamd_spf_result = {
  pass: 'pass',
  fail: 'fail',
  softfail: 'softfail',
  neutral: 'neutral',
  none: 'na',
  permerror: 'permfail',
}

function set_spf(options, connection) {
  const result = rspamd_spf_result[get_spf_result(connection)?.toLowerCase()]
  if (result) options.headers.SPF = JSON.stringify({ result })
}

// The connection-scope result is the HELO check. rspamd uses HELO for SPF only
// when the sender is null; otherwise a HELO pass stands in for an unchecked
// MAIL FROM and counts toward DMARC alignment.
function get_spf_result(connection) {
  const txn = connection.transaction
  const mfrom = txn.results.get('spf')
  if (mfrom) return mfrom.result
  if (txn.mail_from?.isNull()) return connection.results.get('spf')?.result
}

function set_envelope(options, connection) {
  const txn = connection.transaction
  const from = txn.mail_from?.address?.toString()
  if (from) options.headers.From = from

  const rcpts = txn.rcpt_to
  if (rcpts?.length) {
    options.headers.Rcpt = rcpts.map((r) => r.address)
    // for per-user options
    if (rcpts.length === 1)
      options.headers['Deliver-To'] = options.headers.Rcpt[0]
  }

  if (txn.uuid) options.headers['Queue-Id'] = txn.uuid
}

function set_tls(options, connection) {
  if (!connection.tls.enabled) return
  options.headers['TLS-Cipher'] = connection.tls.cipher.name
  options.headers['TLS-Version'] = connection.tls.cipher.version
}

function wants_checkv3(cfg) {
  return cfg.main.path === '/checkv3'
}

// Per-message metadata for /checkv3. Everything the set_* helpers above put
// into HTTP request headers for /checkv2 rides in a JSON body part instead,
// so envelope values never pass through HTTP header validation.
export function get_v3_metadata(connection) {
  const md = {}
  set_v3_remote(md, connection)
  set_v3_envelope(md, connection)
  set_v3_tls(md, connection)
  set_v3_controls(md, this.cfg, connection, this)
  return md
}

function set_v3_remote(md, connection) {
  if (connection.remote.ip) md.ip = connection.remote.ip
  const fcrdns = connection.results.get('fcrdns')
  const host = fcrdns?.fcrdns?.[0] ?? connection.remote.host
  if (host) md.hostname = host
  if (connection.hello.host) md.helo = connection.hello.host
  if (connection.notes.auth_user) md.user = connection.notes.auth_user
}

function set_v3_envelope(md, connection) {
  const txn = connection.transaction
  const from = txn.mail_from?.address?.toString()
  if (from) md.from = from

  const rcpts = txn.rcpt_to
  if (rcpts?.length) {
    md.rcpt = rcpts.map((r) => r.address)
    // for per-user options
    if (rcpts.length === 1) md.deliver_to = md.rcpt[0]
  }

  if (txn.uuid) md.queue_id = txn.uuid
}

function set_v3_tls(md, connection) {
  if (!connection.tls.enabled) return
  md.tls = {
    cipher: connection.tls.cipher.name,
    version: connection.tls.cipher.version,
  }
}

function set_v3_controls(md, cfg, connection, plugin) {
  const req = cfg.request ?? {}
  if (req.settings_id) md.settings_id = req.settings_id
  if (req.settings) set_v3_settings(md, req.settings, connection, plugin)
  if (req.raw) md.raw = true

  // pass_all is a protocol flag in the metadata, not a Pass header
  const flags = new Set(get_flags(req))
  if (req.pass_all) flags.add('pass_all')
  if (flags.size) md.flags = [...flags]

  // custom request headers surface as task request headers via metadata
  const headers = cfg.request_headers
  if (!headers || typeof headers !== 'object') return
  for (const [key, value] of Object.entries(headers)) {
    if (!value) continue
    ;(md.headers ??= {})[key] = `${value}`
  }
}

function set_v3_settings(md, settings, connection, plugin) {
  // the metadata settings key must be a JSON object; rspamd.ini has a string
  try {
    const parsed = JSON.parse(settings)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('not an object')
    }
    md.settings = parsed
  } catch (err) {
    connection.logerror(plugin, `ignoring request.settings: ${err.message}`)
  }
}

export function get_smtp_message(r) {
  if (!this.cfg.smtp_message.enabled) return
  const messages = r?.data?.messages
  if (!messages || typeof messages !== 'object') return
  return messages.smtp_message
}

export function do_rewrite(connection, data) {
  if (!this.cfg.rewrite_subject.enabled) return false
  if (data.action !== 'rewrite subject') return false

  const rspamd_subject = data.subject || this.cfg.subject
  const old_subject = connection.transaction.header.get('Subject') || ''
  // a function, so $& and the like in the old subject are kept as written
  const new_subject = rspamd_subject.replace('%s', () => old_subject)

  connection.transaction.remove_header('Subject')
  connection.transaction.add_header('Subject', new_subject)
}

export function add_dkim_header(connection, data) {
  if (!this.cfg.dkim.enabled) return
  if (!data['dkim-signature']) return

  connection.transaction.add_header('DKIM-Signature', data['dkim-signature'])
}

export function do_milter_headers(connection, data) {
  if (!this.cfg.rmilter_headers.enabled) return
  if (!data?.milter) return

  const { remove_headers, add_headers } = data.milter
  const txn = connection.transaction

  if (remove_headers) {
    for (const key of Object.keys(remove_headers)) txn.remove_header(key)
  }

  if (!add_headers) return

  try {
    connection.logdebug(
      this,
      `milter.add_headers: ${JSON.stringify(add_headers)}`,
    )
    for (const [key, value] of Object.entries(add_headers)) {
      if (value == null) continue
      if (Array.isArray(value)) {
        for (const v of value) add_milter_value(txn, key, v)
      } else {
        add_milter_value(txn, key, value)
      }
    }
  } catch (err) {
    connection.logerror(this, `milter.add_headers error: ${err}`)
  }
}

// rspamd's order is a position: 0 the top, 1 below the first header, -1 the end.
// Haraka inserts at either end only, so any position from 0 up is the top. One
// header goes above the one before, as in a milter: rspamd lists an ARC set
// bottom up.
function add_milter_value(txn, key, header) {
  const { value, order } =
    header && typeof header === 'object' ? header : { value: header }
  if (typeof order === 'number' && order >= 0) {
    txn.add_leading_header(key, value)
  } else {
    txn.add_header(key, value)
  }
}

export function get_request_client(options) {
  if (options.socketPath) return http
  return options.protocol === 'https:' ? https : http
}

export async function rspamd_data_post(next, connection) {
  if (!connection.transaction) return next()
  if (!this.should_check(connection)) return next()

  const start = Date.now()
  let rawData
  try {
    rawData = await this.scan(connection)
  } catch (err) {
    if (!connection.transaction) return next() // client gone
    if (err.code === 'RSPAMD_TIMEOUT') {
      connection.transaction.results.add(this, { err: 'timeout' })
      if (this.cfg.defer.timeout) return next(DENYSOFT, 'Rspamd scan timeout')
      return next()
    }
    connection.transaction.results.add(this, { err: err.message })
    if (this.cfg.defer.error) return next(DENYSOFT, 'Rspamd scan error')
    return next()
  }

  if (!connection.transaction) return next() // client gone
  const r = this.parse_response(rawData, connection)
  if (!r?.data || !r.log) {
    if (this.cfg.defer.error) return next(DENYSOFT, 'Rspamd scan error')
    return next()
  }
  next(...this.handle_rspamd(connection, r, start))
}

/**
 * Sends the transaction's message to rspamd.
 * @param {object} connection
 * @returns {Promise<string>} the response body. Rejects when the request fails,
 *   or with code RSPAMD_TIMEOUT once main.timeout passes.
 */
export function scan(connection) {
  const txn = connection.transaction
  const timeout = this.cfg.main.timeout || this.timeout - 1
  return new Promise((resolve, reject) => {
    const options = this.get_options(connection)
    let req
    let settled = false
    let piping = false

    const finish = (err, body) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      // unpipe() before destroy(): haraka/message-stream#22. Only our own
      // pipe: if pipe() threw, the stream belongs to someone else.
      if (piping) txn.message_stream.unpipe()
      req?.destroy()
      if (err) reject(err)
      else resolve(body)
    }

    const timer = setTimeout(() => {
      const err = new Error(`rspamd timed out after ${timeout}s`)
      err.code = 'RSPAMD_TIMEOUT'
      finish(err)
    }, timeout * 1000)

    const request = () => {
      req = this.get_request_client(options).request(options, (res) => {
        res.setEncoding('utf8')
        let body = ''
        res.on('data', (chunk) => {
          body += chunk
        })
        res.on('end', () => finish(null, body))
        res.on('error', finish)
      })
      req.on('error', finish)
      return req
    }

    // throws if the stream is already being piped
    const pipe = (dest) => {
      txn.message_stream.pipe(dest)
      piping = true
    }

    if (!wants_checkv3(this.cfg)) {
      try {
        // http.request() validates header values synchronously (ERR_INVALID_CHAR)
        pipe(request())
      } catch (err) {
        finish(err)
      }
      return
    }

    // /checkv3 takes multipart/form-data: a JSON metadata part, then the
    // message. The body is buffered so it has a Content-Length.
    const boundary = `haraka-rspamd-${crypto.randomBytes(16).toString('hex')}`
    options.headers['Content-Type'] =
      `multipart/form-data; boundary=${boundary}`
    const metadata = JSON.stringify(this.get_v3_metadata(connection))
    const chunks = [
      Buffer.from(
        `--${boundary}\r\n` +
          'Content-Disposition: form-data; name="metadata"\r\n' +
          'Content-Type: application/json\r\n\r\n' +
          `${metadata}\r\n` +
          `--${boundary}\r\n` +
          'Content-Disposition: form-data; name="message"\r\n' +
          'Content-Type: message/rfc822\r\n\r\n',
      ),
    ]
    const collector = new Writable({
      write(chunk, encoding, cb) {
        chunks.push(
          Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding),
        )
        cb()
      },
    })
    collector.on('finish', () => {
      if (settled) return // timed out while collecting
      chunks.push(Buffer.from(`\r\n--${boundary}--\r\n`))
      const body = Buffer.concat(chunks)
      options.headers['Content-Length'] = body.length
      try {
        request().end(body)
      } catch (err) {
        finish(err)
      }
    })
    collector.on('error', finish)
    try {
      pipe(collector)
    } catch (err) {
      finish(err)
    }
  })
}

// handle a parsed response (annotate + decide action). I/O-free so inheriting
// plugins can reuse it; returns next() args ([] = CONT). haraka/Haraka#3604
export function handle_rspamd(connection, r, start) {
  if (!connection.transaction) return []

  r.log.emit = true // spit out a log entry
  if (start !== undefined) r.log.time = (Date.now() - start) / 1000
  connection.transaction.results.add(this, r.log)
  if (r.data.symbols)
    connection.transaction.results.add(this, { symbols: r.data.symbols })

  this.do_rewrite(connection, r.data)

  const action = this.decide_action(connection, r)
  if (action) return action

  this.add_dkim_header(connection, r.data)
  this.do_milter_headers(connection, r.data)
  this.add_headers(connection, r.data)
  return []
}

export function decide_action(connection, r) {
  const smtp_message = this.get_smtp_message(r)
  if (this.cfg.soft_reject.enabled && r.data.action === 'soft reject') {
    return [
      DENYSOFT,
      DSN.sec_unauthorized(smtp_message || this.cfg.soft_reject.message, 451),
    ]
  }
  if (this.wants_reject(connection, r.data)) {
    return [DENY, smtp_message || this.cfg.reject.message]
  }
  return null
}

export function should_check(connection) {
  const check = this.cfg.check
  const remote = connection.remote
  const skip_rules = [
    ['authed', !check.authenticated && connection.notes.auth_user],
    ['relay', !check.relay && connection.relaying],
    ['local_ip', !check.local_ip && remote.is_local],
    // local IPs are a subset of private IPs — don't double-skip
    [
      'private_ip',
      !check.private_ip &&
        remote.is_private &&
        !(check.local_ip && remote.is_local),
    ],
  ]

  let result = true
  for (const [name, should_skip] of skip_rules) {
    if (!should_skip) continue
    connection.transaction.results.add(this, { skip: name })
    result = false
  }
  return result
}

export function wants_reject(connection, data) {
  if (data.action !== 'reject') return false
  const flag = connection.notes.auth_user
    ? this.cfg.reject.authenticated
    : this.cfg.reject.spam
  return flag !== false
}

export function wants_headers_added(rspamd_data) {
  if (this.cfg.main.add_headers === 'never') return false
  if (this.cfg.main.add_headers === 'always') return true

  // implicit add_headers=sometimes, based on rspamd response
  if (rspamd_data.action === 'add header') return true
  return false
}

const SCALAR_TYPES = new Set(['boolean', 'number', 'string'])
const SCALAR_KEYS = ['action', 'is_skipped', 'required_score', 'score']
const COLLECTION_KEYS = ['urls', 'emails', 'messages']

export function get_clean(data, connection) {
  const clean = { symbols: {} }

  for (const [key, sym] of Object.entries(data.symbols ?? {})) {
    // transform { name: KEY, score: VAL } -> { KEY: VAL }
    if (sym?.name && sym.score !== undefined) {
      clean.symbols[sym.name] = sym.score
    } else {
      connection.logerror(this, sym ?? key)
    }
  }

  for (const key of SCALAR_KEYS) {
    if (data[key] === undefined) continue
    if (SCALAR_TYPES.has(typeof data[key])) {
      clean[key] = data[key]
    } else {
      connection.loginfo(this, `skipping unhandled: ${typeof data[key]}`)
    }
  }

  // collapse to comma-separated strings so values get logged
  for (const key of COLLECTION_KEYS) {
    const val = data[key]
    if (!val) continue
    if (Array.isArray(val)) {
      clean[key] = val.join(',')
    } else if (typeof val === 'object') {
      // dictionary form, e.g. messages: { smtp_message: '…' }
      clean[key] = Object.entries(val)
        .map(([k, v]) => `${k} : ${v}`)
        .join(',')
    }
  }

  return clean
}

export function parse_response(rawData, connection) {
  if (!rawData) return

  let data
  try {
    data = JSON.parse(rawData)
  } catch (err) {
    connection.transaction.results.add(this, {
      err: `parse failure: ${err.message}`,
    })
    return
  }

  const keys = Object.keys(data)
  if (keys.length === 0) return
  if (keys.length === 1 && data.error) {
    connection.transaction.results.add(this, { err: data.error })
    return
  }

  return {
    data,
    log: this.get_clean(data, connection),
  }
}

export function add_headers(connection, data) {
  if (!this.wants_headers_added(data)) return

  const { header, spambar } = this.cfg
  if (!header) return

  const txn = connection.transaction
  const values = {
    bar: make_spam_bar(data.score, spambar),
    report: format_symbols(data.symbols),
    score: `${data.score}`,
  }
  for (const [key, name] of Object.entries(header)) {
    if (!name || values[key] === undefined) continue
    replace_header(txn, name, values[key])
  }
}

function replace_header(txn, name, value) {
  txn.remove_header(name)
  txn.add_header(name, value)
}

function make_spam_bar(score, spambar) {
  if (score >= 1) return (spambar.positive || '+').repeat(Math.floor(score))
  if (score <= -1) return (spambar.negative || '-').repeat(Math.floor(-score))
  return spambar.neutral || '/'
}

function format_symbols(symbols) {
  const pretty = []
  for (const sym of Object.values(symbols ?? {})) {
    if (sym?.score) pretty.push(`${sym.name}(${sym.score})`)
  }
  return pretty.join(' ')
}
