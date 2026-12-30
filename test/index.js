import assert from 'node:assert'
import fs from 'node:fs'
import http from 'node:http'
import https from 'node:https'
import os from 'node:os'
import path from 'node:path'
import { PassThrough } from 'node:stream'
import { afterEach, beforeEach, describe, it } from 'node:test'

import { Address } from '@haraka/email-address'
import { makeConnection, makePlugin } from '@haraka/test-fixtures'

const fx = {}

const _set_up = (t, done) => {
  fx.plugin = makePlugin('rspamd')
  fx.connection = makeConnection({ withTxn: true })
  done()
}

describe('register', () => {
  beforeEach(_set_up)

  it('loads the rspamd plugin', () => {
    assert.equal('rspamd', fx.plugin.name)
  })

  it('register loads rspamd.ini', () => {
    fx.plugin.register()
    assert.ok(fx.plugin.cfg)
    assert.equal(true, fx.plugin.cfg.reject.spam)
    assert.ok(fx.plugin.cfg.header.bar)
  })
})

describe('add_headers', () => {
  beforeEach(_set_up)

  it('add_headers exists as function', () => {
    assert.equal('function', typeof fx.plugin.add_headers)
  })

  it('adds a header to a message with positive score', () => {
    const test_data = {
      score: 1.1,
      symbols: {
        FOO: {
          name: 'FOO',
          score: 0.1,
          description: 'foo',
          options: ['foo', 'bar'],
        },
        BAR: {
          name: 'BAR',
          score: 1.0,
          description: 'bar',
        },
      },
    }
    fx.plugin.cfg.main.add_headers = 'always'
    fx.plugin.add_headers(fx.connection, test_data)
    assert.deepEqual(
      fx.connection.transaction.header.headers['x-rspamd-score'],
      ['1.1'],
    )
    assert.deepEqual(fx.connection.transaction.header.headers['x-rspamd-bar'], [
      '+',
    ])
    assert.deepEqual(
      fx.connection.transaction.header.headers['x-rspamd-report'],
      ['FOO(0.1) BAR(1)'],
    )
  })

  it('adds a header to a message with negative score', () => {
    const test_data = { score: -1 }
    fx.plugin.cfg.main.add_headers = 'always'
    fx.plugin.add_headers(fx.connection, test_data)
    assert.deepEqual(
      fx.connection.transaction.header.headers['x-rspamd-score'],
      ['-1'],
    )
    assert.deepEqual(fx.connection.transaction.header.headers['x-rspamd-bar'], [
      '-',
    ])
  })
})

describe('wants_headers_added', () => {
  beforeEach(_set_up)

  it('wants no headers when add_headers=never', () => {
    fx.plugin.cfg.main.add_headers = 'never'
    assert.equal(fx.plugin.wants_headers_added({ action: 'add header' }), false)
  })

  it('always wants no headers when add_headers=always', () => {
    fx.plugin.cfg.main.add_headers = 'always'
    assert.equal(fx.plugin.wants_headers_added({ action: 'beat it' }), true)
  })

  it('wants headers when rspamd response indicates, add_headers=sometimes', () => {
    fx.plugin.cfg.main.add_headers = 'sometimes'
    assert.equal(fx.plugin.wants_headers_added({ action: 'add header' }), true)
    assert.equal(fx.plugin.wants_headers_added({ action: 'brownlist' }), false)
  })
})

describe('parse_response', () => {
  beforeEach(_set_up)

  it('returns undef on empty string', () => {
    assert.equal(fx.plugin.parse_response('', fx.connection), undefined)
  })

  it('returns undef on empty object', () => {
    assert.equal(fx.plugin.parse_response('{}', fx.connection), undefined)
  })
})

describe('should_check', () => {
  beforeEach(() => {
    fx.plugin = makePlugin('rspamd', { register: false })
    fx.plugin.register()
    fx.connection = makeConnection()
    fx.connection.init_transaction()

    // init defaults
    fx.plugin.cfg.check.local_ip = false
    fx.plugin.cfg.check.private_ip = false
    fx.plugin.cfg.check.authenticated = false

    fx.connection.remote.is_local = false
    fx.connection.remote.is_private = false
    fx.connection.notes.auth_user = undefined
  })

  it('checks authenticated', () => {
    fx.connection.notes.auth_user = 'username'
    fx.plugin.cfg.check.authenticated = true
    assert.equal(fx.plugin.should_check(fx.connection), true)
  })

  it('skips authenticated', () => {
    fx.connection.notes.auth_user = 'username'
    fx.plugin.cfg.check.authenticated = false
    assert.equal(fx.plugin.should_check(fx.connection), false)
  })

  it('skips relaying', () => {
    fx.connection.relaying = true
    fx.plugin.cfg.check.relay = false
    assert.equal(fx.plugin.should_check(fx.connection), false)
  })

  it('checks not relaying', () => {
    fx.connection.relaying = false
    fx.plugin.cfg.check.relay = false
    assert.equal(fx.plugin.should_check(fx.connection), true)
  })

  it('checks relaying when enabled', () => {
    fx.connection.relaying = true
    fx.plugin.cfg.check.relay = true
    assert.equal(fx.plugin.should_check(fx.connection), true)
  })

  it('checks local IP', () => {
    fx.connection.remote.is_local = true
    fx.plugin.cfg.check.local_ip = true
    assert.equal(fx.plugin.should_check(fx.connection), true)
  })

  it('skips local IP', () => {
    fx.connection.remote.is_local = true
    fx.plugin.cfg.check.local_ip = false
    assert.equal(fx.plugin.should_check(fx.connection), false)
  })

  it('checks private IP', () => {
    fx.connection.remote.is_private = true
    fx.plugin.cfg.check.private_ip = true
    assert.equal(fx.plugin.should_check(fx.connection), true)
  })

  it('skips private IP', () => {
    fx.connection.remote.is_private = true
    fx.plugin.cfg.check.private_ip = false
    assert.equal(fx.plugin.should_check(fx.connection), false)
  })

  it('checks public ip', () => {
    assert.equal(fx.plugin.should_check(fx.connection), true)
  })

  it('skip localhost if check.local_ip = false and check.private_ip = true', () => {
    fx.connection.remote.is_local = true
    fx.connection.remote.is_private = true
    fx.plugin.cfg.check.local_ip = false
    fx.plugin.cfg.check.private_ip = true
    assert.equal(fx.plugin.should_check(fx.connection), false)
  })

  it('checks localhost if check.local_ip = true and check.private_ip = false', () => {
    fx.connection.remote.is_local = true
    fx.connection.remote.is_private = true
    fx.plugin.cfg.check.local_ip = true
    fx.plugin.cfg.check.private_ip = false
    assert.equal(fx.plugin.should_check(fx.connection), true)
  })
})

describe.skip('data_post', () => {
  beforeEach(_set_up)

  it('streams a message to rspamd and gets response', (t, done) => {
    fx.plugin.cfg.main.host = 'mail.example.com'
    fx.plugin.cfg.main.timeout = 29000
    fx.plugin.cfg.check.local_ip = true
    fx.plugin.cfg.check.private_ip = true
    fx.plugin.cfg.check.relay = true

    fx.connection.remote.ip = '209.85.208.48'
    fx.connection.hello.host = 'mail-ed1-f48.google.com'

    const specimen = fs.readFileSync('./test/fixtures/spam.eml', 'utf8')

    for (const line of specimen.split(/\r?\n/g)) {
      fx.connection.transaction.add_data(`${line}\r\n`)
    }

    fx.connection.transaction.end_data()
    fx.connection.transaction.ensure_body()

    fx.plugin.rspamd_data_post(() => {
      done()
    }, fx.connection)
  })
})

// Regression for haraka/message-stream#22.
describe('rspamd request cleanup', () => {
  let server

  beforeEach(async () => {
    fx.plugin = makePlugin('rspamd')
    fx.connection = makeConnection({
      mailFrom: 'm@example.com',
      rcptTo: ['r@example.com'],
    })
    const txn = fx.connection.transaction
    txn.uuid = 'TEST-UUID'
    txn.message_stream.add_line('Header: 1\r\n')
    txn.message_stream.add_line('\r\n')
    txn.message_stream.add_line('Body\r\n')
    await txn.message_stream.add_line_end()
  })

  afterEach((t, done) => {
    if (server) server.close(done)
    else done()
  })

  it('unpipes message_stream when rspamd drops the request', (t, done) => {
    // Fake rspamd that accepts then immediately destroys the socket.
    server = http.createServer(() => {})
    server.on('connection', (s) => setImmediate(() => s.destroy()))
    server.listen(0, '127.0.0.1', () => {
      fx.plugin.cfg.main.host = '127.0.0.1'
      fx.plugin.cfg.main.port = server.address().port

      fx.plugin.rspamd_data_post(() => {
        const dest = new PassThrough()
        dest.resume()
        assert.doesNotThrow(
          () => fx.connection.transaction.message_stream.pipe(dest),
          'message_stream must be free for re-pipe after req error',
        )
        done()
      }, fx.connection)
    })
  })

  it('unpipes message_stream on timeout', (t, done) => {
    // Server that accepts then hangs — forces the plugin timeout path.
    server = http.createServer(() => {
      /* never respond */
    })
    server.listen(0, '127.0.0.1', () => {
      fx.plugin.cfg.main.host = '127.0.0.1'
      fx.plugin.cfg.main.port = server.address().port
      fx.plugin.cfg.main.timeout = 1 // 1s

      fx.plugin.rspamd_data_post(() => {
        const dest = new PassThrough()
        dest.resume()
        assert.doesNotThrow(
          () => fx.connection.transaction.message_stream.pipe(dest),
          'message_stream must be free for re-pipe after timeout',
        )
        done()
      }, fx.connection)
    })
  })
})

// ─── Characterization tests ──────────────────────────────────────────────────
// These lock in current behavior of the uncovered exports prior to refactor.
// If any assertion changes, the refactor changed observable behavior — that
// should be intentional and reflected in the CHANGELOG.

describe('get_options', () => {
  beforeEach(_set_up)

  it('uses unix_socket when configured', () => {
    fx.plugin.cfg.main.unix_socket = '/var/run/rspamd.sock'
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.socketPath, '/var/run/rspamd.sock')
    assert.equal(opts.port, undefined)
    assert.equal(opts.host, undefined)
  })

  it('uses host/port when no unix_socket', () => {
    fx.plugin.cfg.main.host = 'rspamd.example.com'
    fx.plugin.cfg.main.port = 11334
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.host, 'rspamd.example.com')
    assert.equal(opts.port, 11334)
    assert.equal(opts.socketPath, undefined)
  })

  it('sets request method and path', () => {
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.method, 'POST')
    assert.equal(opts.path, '/checkv2')
  })

  it('supports custom request path', () => {
    fx.plugin.cfg.main.path = '/checkv3'
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.path, '/checkv3')
  })

  it('sets User header from auth_user', () => {
    fx.connection.notes.auth_user = 'bob@example.com'
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.User, 'bob@example.com')
  })

  it('sets IP header from remote.ip', () => {
    fx.connection.remote.ip = '203.0.113.5'
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.IP, '203.0.113.5')
  })

  it('prefers fcrdns Hostname over remote.host', () => {
    fx.connection.remote.host = 'fallback.example.com'
    fx.connection.results.add(
      { name: 'fcrdns' },
      { fcrdns: ['real.example.com'] },
    )
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.Hostname, 'real.example.com')
  })

  it('falls back to remote.host when no fcrdns result', () => {
    fx.connection.remote.host = 'fallback.example.com'
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.Hostname, 'fallback.example.com')
  })

  it('sets Helo from hello.host', () => {
    fx.connection.hello.host = 'helo.example.com'
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.Helo, 'helo.example.com')
  })

  it('SPF from transaction results wins over connection results', () => {
    fx.connection.results.add({ name: 'spf' }, { result: 'Neutral' })
    fx.connection.transaction.results.add({ name: 'spf' }, { result: 'Pass' })
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.SPF, '{"result":"pass"}')
  })

  it('uses the HELO SPF result for a null sender', () => {
    fx.connection.transaction.mail_from = new Address('<>')
    fx.connection.results.add({ name: 'spf' }, { result: 'Fail' })
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.SPF, '{"result":"fail"}')
  })

  it('ignores the HELO SPF result when MAIL FROM went unchecked', () => {
    fx.connection.transaction.mail_from = new Address('<a@example.com>')
    fx.connection.results.add({ name: 'spf' }, { result: 'Pass' })
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.SPF, undefined)
  })

  it('omits SPF when the transaction result is only a skip', () => {
    fx.connection.results.add({ name: 'spf' }, { result: 'Pass' })
    fx.connection.transaction.results.add(
      { name: 'spf' },
      { skip: 'host(relaying)' },
    )
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.SPF, undefined)
  })

  for (const [haraka, rspamd] of [
    ['SoftFail', 'softfail'],
    ['None', 'na'],
    ['PermError', 'permfail'],
  ]) {
    it(`maps SPF ${haraka} to rspamd's ${rspamd}`, () => {
      fx.connection.transaction.results.add({ name: 'spf' }, { result: haraka })
      const opts = fx.plugin.get_options(fx.connection)
      assert.equal(opts.headers.SPF, `{"result":"${rspamd}"}`)
    })
  }

  it('omits SPF on TempError so rspamd checks it', () => {
    fx.connection.transaction.results.add(
      { name: 'spf' },
      { result: 'TempError' },
    )
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.SPF, undefined)
  })

  it('sets From from mail_from', () => {
    fx.connection.transaction.mail_from = new Address('<sender@example.com>')
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.From, 'sender@example.com')
  })

  it('single rcpt gets Rcpt and Deliver-To', () => {
    fx.connection.transaction.rcpt_to = [new Address('<one@example.com>')]
    const opts = fx.plugin.get_options(fx.connection)
    assert.deepEqual(opts.headers.Rcpt, ['one@example.com'])
    assert.equal(opts.headers['Deliver-To'], 'one@example.com')
  })

  it('multi rcpt gets Rcpt array only (no Deliver-To)', () => {
    fx.connection.transaction.rcpt_to = [
      new Address('<one@example.com>'),
      new Address('<two@example.com>'),
    ]
    const opts = fx.plugin.get_options(fx.connection)
    assert.deepEqual(opts.headers.Rcpt, ['one@example.com', 'two@example.com'])
    assert.equal(opts.headers['Deliver-To'], undefined)
  })

  it('sets Queue-Id from transaction uuid', () => {
    fx.connection.transaction.uuid = 'ABC-123'
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers['Queue-Id'], 'ABC-123')
  })

  it('sets TLS headers when tls.enabled', () => {
    fx.connection.tls.enabled = true
    fx.connection.tls.cipher = {
      name: 'TLS_AES_256_GCM_SHA384',
      version: 'TLSv1.3',
    }
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers['TLS-Cipher'], 'TLS_AES_256_GCM_SHA384')
    assert.equal(opts.headers['TLS-Version'], 'TLSv1.3')
  })

  it('sets https transport options when scheme=https', () => {
    fx.plugin.cfg.main.scheme = 'https'
    fx.plugin.cfg.main.host = 'rspamd.example.com'
    fx.plugin.cfg.main.port = 443
    fx.plugin.cfg.tls.servername = 'scan.example.com'
    fx.plugin.cfg.tls.reject_unauthorized = false
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.protocol, 'https:')
    assert.equal(opts.host, 'rspamd.example.com')
    assert.equal(opts.port, 443)
    assert.equal(opts.servername, 'scan.example.com')
    assert.equal(opts.rejectUnauthorized, false)
  })

  it('loads https cert options from files', () => {
    fx.plugin.cfg.main.scheme = 'https'
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rspamd-test-'))
    const caFile = path.join(dir, 'ca.pem')
    const certFile = path.join(dir, 'cert.pem')
    const keyFile = path.join(dir, 'key.pem')
    try {
      fs.writeFileSync(caFile, 'ca')
      fs.writeFileSync(certFile, 'cert')
      fs.writeFileSync(keyFile, 'key')
      fx.plugin.cfg.tls.ca_file = caFile
      fx.plugin.cfg.tls.cert_file = certFile
      fx.plugin.cfg.tls.key_file = keyFile

      const opts = fx.plugin.get_options(fx.connection)
      assert.equal(opts.ca.toString(), 'ca')
      assert.equal(opts.cert.toString(), 'cert')
      assert.equal(opts.key.toString(), 'key')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it('sets rspamd settings controls', () => {
    fx.plugin.cfg.request.settings_id = 'uribl'
    fx.plugin.cfg.request.settings = '{"groups_enabled":["surbl"]}'
    fx.plugin.cfg.request.flags = 'groups,milter'
    fx.plugin.cfg.request.ext_urls = true
    fx.plugin.cfg.request.pass_all = true

    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers['Settings-ID'], 'uribl')
    assert.equal(opts.headers.Settings, '{"groups_enabled":["surbl"]}')
    assert.equal(opts.headers.Pass, 'all')
    assert.equal(opts.headers.Flags, 'groups,milter,ext_urls')
  })

  it('sets basic auth header', () => {
    fx.plugin.cfg.auth = {
      basic_user: 'u',
      basic_pass: 'p',
    }
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.Authorization, 'Basic dTpw')
  })

  it('sets header auth from env var', () => {
    process.env.RSPAMD_AUTH = 'Bearer abc123'
    try {
      fx.plugin.cfg.auth = {
        header: 'Authorization',
        value_env: 'RSPAMD_AUTH',
      }
      const opts = fx.plugin.get_options(fx.connection)
      assert.equal(opts.headers.Authorization, 'Bearer abc123')
    } finally {
      delete process.env.RSPAMD_AUTH
    }
  })

  it('sets request_headers from config', () => {
    fx.plugin.cfg.request_headers = {
      'MTA-Tag': 'outbound',
      'X-API-Key': 'sekret',
    }
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers['MTA-Tag'], 'outbound')
    assert.equal(opts.headers['X-API-Key'], 'sekret')
  })
})

describe('get_request_client', () => {
  beforeEach(_set_up)

  it('returns http client for http options', () => {
    assert.equal(fx.plugin.get_request_client({ protocol: 'http:' }), http)
  })

  it('returns https client for https options', () => {
    assert.equal(fx.plugin.get_request_client({ protocol: 'https:' }), https)
  })

  it('returns http client for socketPath', () => {
    assert.equal(
      fx.plugin.get_request_client({ socketPath: '/tmp/rspamd.sock' }),
      http,
    )
  })
})

describe('get_smtp_message', () => {
  beforeEach(_set_up)

  it('returns undefined when smtp_message disabled', () => {
    fx.plugin.cfg.smtp_message.enabled = false
    assert.equal(
      fx.plugin.get_smtp_message({
        data: { messages: { smtp_message: 'x' } },
      }),
      undefined,
    )
  })

  it('returns undefined when data.messages missing', () => {
    assert.equal(fx.plugin.get_smtp_message({ data: {} }), undefined)
  })

  it('returns undefined when messages is not an object', () => {
    assert.equal(
      fx.plugin.get_smtp_message({ data: { messages: 'string' } }),
      undefined,
    )
  })

  it('returns smtp_message when present', () => {
    assert.equal(
      fx.plugin.get_smtp_message({
        data: { messages: { smtp_message: 'rejected by policy' } },
      }),
      'rejected by policy',
    )
  })
})

describe('do_rewrite', () => {
  beforeEach(_set_up)

  it('returns false when rewrite_subject disabled', () => {
    fx.plugin.cfg.rewrite_subject.enabled = false
    assert.equal(
      fx.plugin.do_rewrite(fx.connection, { action: 'rewrite subject' }),
      false,
    )
  })

  it('returns false when action is not rewrite subject', () => {
    assert.equal(
      fx.plugin.do_rewrite(fx.connection, { action: 'add header' }),
      false,
    )
  })

  it('keeps $ patterns in the old Subject as written', () => {
    fx.connection.transaction.add_header('Subject', 'Save $& 50% off $` now')
    fx.plugin.do_rewrite(fx.connection, { action: 'rewrite subject' })
    assert.equal(
      fx.connection.transaction.header.get('Subject').trim(),
      '[SPAM] Save $& 50% off $` now',
    )
  })

  it('substitutes %s with old Subject', () => {
    fx.connection.transaction.header.add('Subject', 'Hello there')
    fx.plugin.do_rewrite(fx.connection, {
      action: 'rewrite subject',
      subject: 'TAG: %s',
    })
    assert.equal(
      fx.connection.transaction.header.get('Subject'),
      'TAG: Hello there',
    )
  })

  it('uses cfg.subject when data.subject absent', () => {
    fx.connection.transaction.header.add('Subject', 'Hi')
    fx.plugin.cfg.subject = '[X] %s'
    fx.plugin.do_rewrite(fx.connection, { action: 'rewrite subject' })
    assert.equal(fx.connection.transaction.header.get('Subject'), '[X] Hi')
  })

  it('substitutes with empty string when no old Subject', () => {
    fx.plugin.do_rewrite(fx.connection, {
      action: 'rewrite subject',
      subject: 'TAG: %s',
    })
    assert.equal(fx.connection.transaction.header.get('Subject'), 'TAG: ')
  })
})

describe('add_dkim_header', () => {
  beforeEach(_set_up)

  it('no-op when dkim disabled', () => {
    fx.plugin.cfg.dkim.enabled = false
    fx.plugin.add_dkim_header(fx.connection, {
      'dkim-signature': 'v=1; a=rsa-sha256;...',
    })
    assert.equal(fx.connection.transaction.header.get('DKIM-Signature'), '')
  })

  it('no-op when no signature in data', () => {
    fx.plugin.cfg.dkim.enabled = true
    fx.plugin.add_dkim_header(fx.connection, {})
    assert.equal(fx.connection.transaction.header.get('DKIM-Signature'), '')
  })

  it('adds header when enabled and signature present', () => {
    fx.plugin.cfg.dkim.enabled = true
    fx.plugin.add_dkim_header(fx.connection, {
      'dkim-signature': 'v=1; a=rsa-sha256; d=example.com',
    })
    assert.equal(
      fx.connection.transaction.header.get('DKIM-Signature'),
      'v=1; a=rsa-sha256; d=example.com',
    )
  })
})

describe('do_milter_headers', () => {
  beforeEach(_set_up)

  it('no-op when rmilter_headers disabled', () => {
    fx.plugin.cfg.rmilter_headers.enabled = false
    fx.plugin.do_milter_headers(fx.connection, {
      milter: { add_headers: { 'X-Foo': 'bar' } },
    })
    assert.equal(fx.connection.transaction.header.get('X-Foo'), '')
  })

  it('no-op when data.milter absent', () => {
    fx.plugin.do_milter_headers(fx.connection, {})
    // nothing to assert beyond no throw
    assert.ok(true)
  })

  it('removes headers listed in remove_headers', () => {
    fx.connection.transaction.header.add('X-Drop', 'kill me')
    fx.plugin.do_milter_headers(fx.connection, {
      milter: { remove_headers: { 'X-Drop': 1 } },
    })
    assert.equal(fx.connection.transaction.header.get('X-Drop'), '')
  })

  it('adds string header value', () => {
    fx.plugin.do_milter_headers(fx.connection, {
      milter: { add_headers: { 'X-Str': 'plain' } },
    })
    assert.equal(fx.connection.transaction.header.get('X-Str'), 'plain')
  })

  it('adds {value: ...} object value', () => {
    fx.plugin.do_milter_headers(fx.connection, {
      milter: { add_headers: { 'X-Obj': { value: 'wrapped' } } },
    })
    assert.equal(fx.connection.transaction.header.get('X-Obj'), 'wrapped')
  })

  it('adds each entry in an array of strings', () => {
    fx.plugin.do_milter_headers(fx.connection, {
      milter: { add_headers: { 'X-Arr': ['a', 'b'] } },
    })
    assert.deepEqual(fx.connection.transaction.header.get_all('X-Arr'), [
      'a',
      'b',
    ])
  })

  it('adds each entry in an array of objects', () => {
    fx.plugin.do_milter_headers(fx.connection, {
      milter: {
        add_headers: { 'X-Arr': [{ value: 'a' }, { value: 'b' }] },
      },
    })
    assert.deepEqual(fx.connection.transaction.header.get_all('X-Arr'), [
      'a',
      'b',
    ])
  })

  it('adds mixed array of strings and objects', () => {
    fx.plugin.do_milter_headers(fx.connection, {
      milter: { add_headers: { 'X-Arr': ['s', { value: 'o' }] } },
    })
    assert.deepEqual(fx.connection.transaction.header.get_all('X-Arr'), [
      's',
      'o',
    ])
  })

  const header_lines = (add_headers) => {
    const { header } = fx.connection.transaction
    header.add_end('Received', 'by mx')
    header.add_end('Subject', 'hi')
    fx.plugin.do_milter_headers(fx.connection, { milter: { add_headers } })
    return header.lines().map((line) => line.trimEnd())
  }

  it('puts order >= 0 on top, each above the one before', () => {
    assert.deepEqual(
      header_lines({
        'X-Zero': { value: 'a', order: 0 },
        'X-Many': [
          { value: 'b', order: 1 },
          { value: 'c', order: 0 },
        ],
        'X-Five': { value: 'd', order: 5 },
      }),
      [
        'X-Five: d',
        'X-Many: c',
        'X-Many: b',
        'X-Zero: a',
        'Received: by mx',
        'Subject: hi',
      ],
    )
  })

  it('keeps the layout of an ARC set, which rspamd lists bottom up', () => {
    assert.deepEqual(
      header_lines({
        'ARC-Authentication-Results': { value: 'i=1', order: 1 },
        'ARC-Message-Signature': { value: 'i=1', order: 1 },
        'ARC-Seal': { value: 'i=1', order: 1 },
      }).slice(0, 3),
      [
        'ARC-Seal: i=1',
        'ARC-Message-Signature: i=1',
        'ARC-Authentication-Results: i=1',
      ],
    )
  })

  it('appends without a number, or with a negative one', () => {
    assert.deepEqual(
      header_lines({
        'X-Last': { value: 'a', order: -1 },
        'X-None': { value: 'b' },
        'X-Str': 'c',
        'X-Arr': ['d', { value: 'e', order: -2 }],
        'X-Odd': [null, '', false, '0'].map((order) => ({ value: 'f', order })),
      }),
      [
        'Received: by mx',
        'Subject: hi',
        'X-Last: a',
        'X-None: b',
        'X-Str: c',
        'X-Arr: d',
        'X-Arr: e',
        'X-Odd: f',
        'X-Odd: f',
        'X-Odd: f',
        'X-Odd: f',
      ],
    )
  })

  it('splits one reply between the top and the end', () => {
    assert.deepEqual(
      header_lines({
        'X-End': { value: 'a', order: -1 },
        'X-Both': [
          { value: 'b', order: 0 },
          { value: 'c', order: -1 },
        ],
        'X-Top': { value: 'd', order: 1 },
      }),
      [
        'X-Top: d',
        'X-Both: b',
        'Received: by mx',
        'Subject: hi',
        'X-End: a',
        'X-Both: c',
      ],
    )
  })

  it('does not throw on circular-ref add_headers payload', () => {
    const add_headers = { 'X-OK': 'kept' }
    add_headers.self = add_headers // cycle in JSON.stringify
    assert.doesNotThrow(() => {
      fx.plugin.do_milter_headers(fx.connection, {
        milter: { add_headers },
      })
    })
  })
})

describe('wants_reject', () => {
  beforeEach(_set_up)

  it('returns false when action is not reject', () => {
    assert.equal(
      fx.plugin.wants_reject(fx.connection, { action: 'add header' }),
      false,
    )
  })

  it('authed + reject.authenticated=false → false', () => {
    fx.connection.notes.auth_user = 'u'
    fx.plugin.cfg.reject.authenticated = false
    assert.equal(
      fx.plugin.wants_reject(fx.connection, { action: 'reject' }),
      false,
    )
  })

  it('authed + reject.authenticated=true → true', () => {
    fx.connection.notes.auth_user = 'u'
    fx.plugin.cfg.reject.authenticated = true
    assert.equal(
      fx.plugin.wants_reject(fx.connection, { action: 'reject' }),
      true,
    )
  })

  it('anon + reject.spam=false → false', () => {
    fx.plugin.cfg.reject.spam = false
    assert.equal(
      fx.plugin.wants_reject(fx.connection, { action: 'reject' }),
      false,
    )
  })

  it('anon + reject.spam=true → true', () => {
    fx.plugin.cfg.reject.spam = true
    assert.equal(
      fx.plugin.wants_reject(fx.connection, { action: 'reject' }),
      true,
    )
  })
})

describe('get_clean', () => {
  beforeEach(_set_up)

  it('maps symbols name+score to clean.symbols dict', () => {
    const clean = fx.plugin.get_clean(
      { symbols: { FOO: { name: 'FOO', score: 1.5 } } },
      fx.connection,
    )
    assert.deepEqual(clean.symbols, { FOO: 1.5 })
  })

  it('copies scalar action/is_skipped/required_score/score keys', () => {
    const clean = fx.plugin.get_clean(
      {
        action: 'no action',
        is_skipped: false,
        required_score: 5,
        score: 1.1,
      },
      fx.connection,
    )
    assert.equal(clean.action, 'no action')
    assert.equal(clean.is_skipped, false)
    assert.equal(clean.required_score, 5)
    assert.equal(clean.score, 1.1)
  })

  it('collapses urls array to comma-separated string', () => {
    const clean = fx.plugin.get_clean(
      { urls: ['http://a/', 'http://b/'] },
      fx.connection,
    )
    assert.equal(clean.urls, 'http://a/,http://b/')
  })

  it('collapses emails array to comma-separated string', () => {
    const clean = fx.plugin.get_clean({ emails: ['a@x', 'b@x'] }, fx.connection)
    assert.equal(clean.emails, 'a@x,b@x')
  })

  it('collapses messages dict to "k : v" CSV', () => {
    // Fix for the dead-code bug where the join() result was discarded.
    const clean = fx.plugin.get_clean(
      { messages: { smtp_message: 'rejected', other: 'note' } },
      fx.connection,
    )
    assert.equal(clean.messages, 'smtp_message : rejected,other : note')
  })
})

describe('rspamd_data_post success paths', () => {
  let server

  beforeEach(async () => {
    fx.plugin = makePlugin('rspamd')
    fx.connection = makeConnection({
      mailFrom: 'm@example.com',
      rcptTo: ['r@example.com'],
    })
    const txn = fx.connection.transaction
    txn.uuid = 'TEST-UUID'
    txn.message_stream.add_line('Header: 1\r\n')
    txn.message_stream.add_line('\r\n')
    txn.message_stream.add_line('Body\r\n')
    await txn.message_stream.add_line_end()
  })

  afterEach((t, done) => {
    if (server) server.close(done)
    else done()
  })

  const startStub = (jsonOrRaw, cb) => {
    server = http.createServer((req, res) => {
      req.resume() // drain the request body
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(
          typeof jsonOrRaw === 'string' ? jsonOrRaw : JSON.stringify(jsonOrRaw),
        )
      })
    })
    server.listen(0, '127.0.0.1', () => {
      fx.plugin.cfg.main.host = '127.0.0.1'
      fx.plugin.cfg.main.port = server.address().port
      cb()
    })
  }

  it('action=soft reject → DENYSOFT', (t, done) => {
    startStub({ action: 'soft reject', score: 5, required_score: 10 }, () => {
      fx.plugin.rspamd_data_post((code) => {
        assert.equal(code, DENYSOFT)
        done()
      }, fx.connection)
    })
  })

  it('action=reject → DENY (anon, reject.spam=true)', (t, done) => {
    startStub({ action: 'reject', score: 99, required_score: 10 }, () => {
      fx.plugin.rspamd_data_post((code) => {
        assert.equal(code, DENY)
        done()
      }, fx.connection)
    })
  })

  it('action=add header → CONT with headers added', (t, done) => {
    startStub(
      { action: 'add header', score: 5, required_score: 10, symbols: {} },
      () => {
        fx.plugin.cfg.main.add_headers = 'sometimes'
        fx.plugin.rspamd_data_post((code) => {
          assert.equal(code, undefined)
          assert.deepEqual(
            fx.connection.transaction.header.headers['x-rspamd-score'],
            ['5'],
          )
          done()
        }, fx.connection)
      },
    )
  })

  it('empty {} response → CONT', (t, done) => {
    startStub({}, () => {
      fx.plugin.rspamd_data_post((code) => {
        assert.equal(code, undefined)
        done()
      }, fx.connection)
    })
  })

  it('bad JSON + defer.error=true → DENYSOFT', (t, done) => {
    startStub('not json at all', () => {
      fx.plugin.cfg.defer.error = true
      fx.plugin.rspamd_data_post((code) => {
        assert.equal(code, DENYSOFT)
        done()
      }, fx.connection)
    })
  })

  it('bad JSON + defer.error=false → CONT', (t, done) => {
    startStub('not json at all', () => {
      fx.plugin.cfg.defer.error = false
      fx.plugin.rspamd_data_post((code) => {
        assert.equal(code, undefined)
        done()
      }, fx.connection)
    })
  })
})

describe('rspamd_data_post checkv2 header values', () => {
  let server

  beforeEach(async () => {
    fx.plugin = makePlugin('rspamd')
    fx.connection = makeConnection({
      mailFrom: 'm@example.com',
      rcptTo: ['r@example.com'],
    })
    const txn = fx.connection.transaction
    txn.uuid = 'TEST-UUID'
    txn.message_stream.add_line('Header: 1\r\n')
    txn.message_stream.add_line('\r\n')
    txn.message_stream.add_line('Body\r\n')
    await txn.message_stream.add_line_end()
  })

  afterEach((t, done) => {
    if (!server) return done()
    server.close(done)
    server = undefined
  })

  const startStub = (onRequest, cb) => {
    server = http.createServer((req, res) => {
      onRequest(req)
      req.resume()
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ action: 'no action', score: 0 }))
      })
    })
    server.listen(0, '127.0.0.1', () => {
      fx.plugin.cfg.main.host = '127.0.0.1'
      fx.plugin.cfg.main.port = server.address().port
      cb()
    })
  }

  // node's HTTP parser maps each header byte to one latin1 char
  const utf8_values = (req, name) =>
    req.headersDistinct[name].map((v) =>
      Buffer.from(v, 'latin1').toString('utf8'),
    )

  it('sends a non-Latin-1 envelope as UTF-8 bytes', (t, done) => {
    const txn = fx.connection.transaction
    txn.mail_from = new Address('<пример@example.com>')
    txn.rcpt_to = [new Address('<łukasz@example.pl>')]
    let seen
    startStub(
      (req) => {
        seen = req
      },
      () => {
        fx.plugin.rspamd_data_post((code) => {
          assert.equal(code, undefined)
          assert.deepEqual(utf8_values(seen, 'from'), ['пример@example.com'])
          assert.deepEqual(utf8_values(seen, 'rcpt'), ['łukasz@example.pl'])
          assert.deepEqual(utf8_values(seen, 'deliver-to'), [
            'łukasz@example.pl',
          ])
          done()
        }, fx.connection)
      },
    )
  })

  it('sends a Latin-1 recipient as UTF-8, not as latin1 bytes', (t, done) => {
    fx.connection.transaction.rcpt_to = [new Address('<josé@example.fr>')]
    let seen
    startStub(
      (req) => {
        seen = req
      },
      () => {
        fx.plugin.rspamd_data_post((code) => {
          assert.equal(code, undefined)
          assert.deepEqual(utf8_values(seen, 'rcpt'), ['josé@example.fr'])
          done()
        }, fx.connection)
      },
    )
  })

  it('a header value node refuses takes the request error path', (t, done) => {
    fx.connection.hello.host = 'bad\u0001helo'
    fx.plugin.cfg.defer.error = true
    fx.plugin.rspamd_data_post((code) => {
      assert.equal(code, DENYSOFT)
      assert.match(
        String(fx.connection.transaction.results.get('rspamd').err),
        /Invalid character in header content \["Helo"\]/,
      )
      done()
    }, fx.connection)
  })
})

describe('checkv3 options and metadata', () => {
  beforeEach(_set_up)

  it('omits per-message headers from request options', () => {
    fx.plugin.cfg.main.path = '/checkv3'
    fx.connection.remote.ip = '203.0.113.5'
    fx.connection.hello.host = 'helo.example.com'
    fx.connection.notes.auth_user = 'bob@example.com'
    fx.connection.transaction.mail_from = new Address('<sender@example.com>')
    fx.plugin.cfg.request.settings_id = 'uribl'

    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.path, '/checkv3')
    assert.equal(opts.headers.Accept, 'application/json')
    const banned = ['From', 'Rcpt', 'IP', 'Hostname', 'Helo', 'User']
    for (const name of [...banned, 'Settings-ID', 'Queue-Id']) {
      assert.equal(opts.headers[name], undefined, `${name} must not be sent`)
    }
  })

  it('keeps upstream auth headers', () => {
    fx.plugin.cfg.main.path = '/checkv3'
    fx.plugin.cfg.auth = { basic_user: 'u', basic_pass: 'p' }
    const opts = fx.plugin.get_options(fx.connection)
    assert.equal(opts.headers.Authorization, 'Basic dTpw')
  })

  it('maps the v2 request headers into metadata', () => {
    fx.connection.remote.ip = '203.0.113.5'
    fx.connection.remote.host = 'fallback.example.com'
    fx.connection.hello.host = 'helo.example.com'
    fx.connection.notes.auth_user = 'bob@example.com'
    fx.connection.tls.enabled = true
    fx.connection.tls.cipher = {
      name: 'TLS_AES_256_GCM_SHA384',
      version: 'TLSv1.3',
    }
    const txn = fx.connection.transaction
    txn.mail_from = new Address('<sender@example.com>')
    txn.rcpt_to = [new Address('<one@example.com>')]
    txn.uuid = 'ABC-123'
    fx.plugin.cfg.request.settings_id = 'uribl'
    fx.plugin.cfg.request.settings = '{"groups_enabled":["surbl"]}'
    fx.plugin.cfg.request.flags = 'groups,milter'
    fx.plugin.cfg.request.pass_all = true
    fx.plugin.cfg.request.raw = true
    fx.plugin.cfg.request_headers = { 'MTA-Tag': 'outbound' }

    assert.deepEqual(fx.plugin.get_v3_metadata(fx.connection), {
      ip: '203.0.113.5',
      hostname: 'fallback.example.com',
      helo: 'helo.example.com',
      user: 'bob@example.com',
      from: 'sender@example.com',
      rcpt: ['one@example.com'],
      deliver_to: 'one@example.com',
      queue_id: 'ABC-123',
      tls: { cipher: 'TLS_AES_256_GCM_SHA384', version: 'TLSv1.3' },
      settings_id: 'uribl',
      settings: { groups_enabled: ['surbl'] },
      raw: true,
      flags: ['groups', 'milter', 'pass_all'],
      headers: { 'MTA-Tag': 'outbound' },
    })
  })

  it('drops request.settings that is not a JSON object', () => {
    fx.plugin.cfg.request.settings = 'symbols_enabled = ["FOO"]'
    const md = fx.plugin.get_v3_metadata(fx.connection)
    assert.equal(md.settings, undefined)
  })
})

describe('rspamd_data_post checkv3', () => {
  let server

  beforeEach(async () => {
    fx.plugin = makePlugin('rspamd')
    fx.connection = makeConnection({
      mailFrom: 'm@example.com',
      rcptTo: ['r@example.com'],
    })
    const txn = fx.connection.transaction
    txn.uuid = 'TEST-UUID'
    txn.message_stream.add_line('Header: 1\r\n')
    txn.message_stream.add_line('\r\n')
    txn.message_stream.add_line('Body\r\n')
    await txn.message_stream.add_line_end()
  })

  afterEach((t, done) => {
    if (server) server.close(done)
    else done()
  })

  const startV3Stub = (reply, onRequest, cb) => {
    server = http.createServer((req, res) => {
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      req.on('end', () => {
        onRequest(req, Buffer.concat(chunks))
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(reply))
      })
    })
    server.listen(0, '127.0.0.1', () => {
      fx.plugin.cfg.main.host = '127.0.0.1'
      fx.plugin.cfg.main.port = server.address().port
      fx.plugin.cfg.main.path = '/checkv3'
      cb()
    })
  }

  const get_parts = (req, body) => {
    const boundary = req.headers['content-type'].match(/boundary=([^\s;]+)/)[1]
    const parts = {}
    for (const seg of body
      .toString('utf8')
      .split(`--${boundary}`)
      .slice(1, -1)) {
      const body_at = seg.indexOf('\r\n\r\n')
      const head = seg.slice(0, body_at)
      const data = seg.slice(body_at + 4)
      parts[head.match(/name="([^"]+)"/)[1]] = data.slice(0, -2) // framing CRLF
    }
    return parts
  }

  it('posts multipart metadata + message and honors the verdict', (t, done) => {
    let seen
    startV3Stub(
      { action: 'reject', score: 99, required_score: 10 },
      (req, body) => {
        seen = { req, body }
      },
      () => {
        fx.plugin.rspamd_data_post((code) => {
          assert.equal(code, DENY)
          assert.equal(seen.req.url, '/checkv3')
          assert.equal(seen.req.headers.accept, 'application/json')
          assert.ok(
            seen.req.headers['content-type'].startsWith(
              'multipart/form-data; boundary=',
            ),
          )
          assert.equal(
            Number(seen.req.headers['content-length']),
            seen.body.length,
          )
          assert.equal(seen.req.headers.from, undefined)
          assert.equal(seen.req.headers.rcpt, undefined)

          const parts = get_parts(seen.req, seen.body)
          const md = JSON.parse(parts.metadata)
          assert.equal(md.from, 'm@example.com')
          assert.deepEqual(md.rcpt, ['r@example.com'])
          assert.equal(md.queue_id, 'TEST-UUID')
          assert.equal(parts.message, 'Header: 1\r\n\r\nBody\r\n')
          done()
        }, fx.connection)
      },
    )
  })

  it('carries a non-ASCII envelope in the metadata part', (t, done) => {
    fx.connection.transaction.mail_from = new Address('<пример@example.com>')
    let seen
    startV3Stub(
      { action: 'no action', score: 0, required_score: 10 },
      (req, body) => {
        seen = { req, body }
      },
      () => {
        fx.plugin.rspamd_data_post((code) => {
          assert.equal(code, undefined)
          const md = JSON.parse(get_parts(seen.req, seen.body).metadata)
          assert.equal(md.from, 'пример@example.com')
          done()
        }, fx.connection)
      },
    )
  })
})

describe('rspamd_data_post failures', () => {
  let server

  beforeEach(async () => {
    fx.plugin = makePlugin('rspamd')
    fx.connection = makeConnection({
      mailFrom: 'm@example.com',
      rcptTo: ['r@example.com'],
    })
    const txn = fx.connection.transaction
    txn.message_stream.add_line('Header: 1\r\n')
    txn.message_stream.add_line('\r\n')
    txn.message_stream.add_line('Body\r\n')
    await txn.message_stream.add_line_end()
  })

  afterEach((t, done) => {
    const s = server
    server = null
    if (s) s.close(done)
    else done()
  })

  const listen = (handler) =>
    new Promise((resolve) => {
      server = http.createServer(handler)
      server.listen(0, '127.0.0.1', () => {
        fx.plugin.cfg.main.host = '127.0.0.1'
        fx.plugin.cfg.main.port = server.address().port
        resolve()
      })
    })

  const run = () =>
    new Promise((resolve) =>
      fx.plugin.rspamd_data_post((...a) => resolve(a), fx.connection),
    )

  it('decodes a UTF-8 character split across reads', async () => {
    const reply = Buffer.from(
      JSON.stringify({
        action: 'no action',
        score: 1,
        required_score: 10,
        messages: { smtp_message: 'café' },
      }),
    )
    const cut = reply.indexOf(0xc3) + 1
    await listen((req, res) => {
      req.resume()
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.write(reply.subarray(0, cut))
        setTimeout(() => res.end(reply.subarray(cut)), 20)
      })
    })
    await run()
    const r = fx.connection.transaction.results.get('rspamd')
    assert.equal(r.messages, 'smtp_message : café')
  })

  it('continues when the /checkv3 request cannot be built', async () => {
    await listen((req, res) => res.end('{}'))
    fx.plugin.cfg.main.path = '/checkv3'
    fx.plugin.cfg.auth = { header: 'X-Key', value: 'bad\nvalue' }
    const args = await run()
    assert.deepEqual(args, [])
    const r = fx.connection.transaction.results.get('rspamd')
    assert.match(r.err.join(), /Invalid character/)
  })

  it('continues when tls.ca_file is unreadable', async () => {
    fx.plugin.cfg.main.scheme = 'https'
    fx.plugin.cfg.tls.ca_file = path.join(os.tmpdir(), 'no-such-rspamd-ca.pem')
    const args = await run()
    assert.deepEqual(args, [])
    const r = fx.connection.transaction.results.get('rspamd')
    assert.match(r.err.join(), /ENOENT/)
  })

  for (const path of ['/checkv2', '/checkv3']) {
    it(`${path}: a stream that is already piping is left alone`, async () => {
      await listen((req, res) => res.end('{}'))
      fx.plugin.cfg.main.path = path
      fx.plugin.cfg.main.timeout = 1
      const stream = fx.connection.transaction.message_stream
      let unpipes = 0
      stream.pipe = () => {
        throw new Error('Cannot pipe while currently piping')
      }
      stream.unpipe = () => unpipes++
      const args = await run()
      assert.deepEqual(args, [])
      await new Promise((resolve) => setTimeout(resolve, 1100))
      assert.equal(unpipes, 0)
      const r = fx.connection.transaction.results.get('rspamd')
      assert.match(r.err.join(), /currently piping/)
    })
  }
})
