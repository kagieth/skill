import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const cli = fileURLToPath(new URL('../scripts/kagi.mjs', import.meta.url))
const sha = text => crypto.createHash('sha256').update(text).digest('hex')
const hex = (digit, n) => '0x' + digit.repeat(n)
const address = hex('a', 40), owner = hex('c', 40), recipient = hex('d', 40)
const safe = 'eip155:1:' + address, other = 'eip155:100:' + address
const id = hex('1', 64), seed = hex('2', 32)
const calls = [{ to: recipient, value: '0x10', data: '0x' }]
const json = JSON.stringify
const windows = process.platform === 'win32'

function verify(key, message, proof) {
  assert.match(key, /^0x04[0-9a-f]{128}$/)
  assert.match(proof, /^0x[0-9a-f]{128}$/)
  const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
  const s = BigInt('0x' + proof.slice(66))
  assert.ok(s > 0 && s <= order / 2n)
  const pub = Buffer.from(key.slice(4), 'hex')
  const x = pub.subarray(0, 32).toString('base64url'), y = pub.subarray(32).toString('base64url')
  const point = crypto.createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256', x, y } })
  assert.ok(crypto.verify('sha256', Buffer.from(message), { key: point, dsaEncoding: 'ieee-p1363' },
    Buffer.from(proof.slice(2), 'hex')))
}

function verifyPair(origin, { safe_id, key, pair, proof }) {
  assert.match(pair, /^0x[0-9a-f]{32}$/)
  assert.ok(BigInt(pair))
  verify(key, `Kagi agent pairing v1\nService: ${origin}\nSafe: ${safe_id}\nPair: ${pair}\nAgent: ${key}`, proof)
}

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kagi-'))
  const state = path.join(dir, 'agents')
  const file = name => path.join(state, name)
  const secrets = new Set()
  const logs = []
  const env = { ...process.env, KAGI_ALLOW_LOCALHOST: '1', KAGI_STATE_DIR: state }
  function collect() {
    if (!fs.existsSync(state)) return
    for (const name of fs.readdirSync(state)) {
      if (!fs.lstatSync(file(name)).isFile()) continue
      if (name.endsWith('.key')) secrets.add(fs.readFileSync(file(name), 'hex'))
      if (name.startsWith('.connect-')) {
        const session = JSON.parse(fs.readFileSync(file(name)))
        if (session.temp_d) secrets.add(session.temp_d.slice(2))
        secrets.add(session.client_token.slice(2))
      }
    }
  }
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true })
    const all = logs.join('\n').toLowerCase()
    for (const secret of secrets) {
      assert.ok(!all.includes(secret), 'private material in output')
      assert.ok(!all.includes(Buffer.from(secret, 'hex').toString('base64url').toLowerCase()), 'JWK secret in output')
    }
  })
  async function run(args, input = '', options = []) {
    collect()
    const child = spawn(process.execPath, [...options, cli, ...args], { env, timeout: 15000 })
    let out = '', err = ''
    child.stdout.on('data', chunk => { out += chunk })
    child.stderr.on('data', chunk => { err += chunk })
    child.stdin.on('error', e => assert.equal(e.code, 'EPIPE'))
    child.stdin.end(input)
    const code = await new Promise((resolve, reject) => child.on('error', reject).on('close', resolve))
    logs.push(out, err)
    collect()
    assert.ok(err === '' && /^[^\n]+\n$/.test(out), 'expected a single JSON line and empty stderr')
    const result = JSON.parse(out)
    assert.equal(code, result.ok ? 0 : 1)
    if (!result.ok) assert.ok(result.error && result.hint)
    return result
  }
  return { dir, file, state, env, run, secrets }
}

async function mock(t) {
  const f = fixture(t)
  const grants = new Map(), events = [], proposals = []
  const api = { ids: [safe], ready: true, approve: true, grants, events, proposals, owner }
  const grant = ({ safe_id, key, pair }, expires_at = 0) => grants.set(safe_id, { key, pair, owner, expires_at })
  let token, temp, failure
  const server = http.createServer(async (req, res) => {
    if (!req.url.startsWith('/console/') && req.url !== '/drafts/list') return res.writeHead(404).end()
    try {
      let raw = ''
      for await (const chunk of req) raw += chunk
      const body = raw && JSON.parse(raw)
      const send = (result, status = 200) => res.writeHead(status, { 'Content-Type': 'application/json' }).end(json(result))
      assert.equal(req.method, req.url.startsWith('/console/safe?') ? 'GET' : 'POST', req.url)
      if (raw) assert.equal(req.headers['content-type'], 'application/json')
      events.push(body.action || req.url)
      if (api.intercept?.(req, res, body)) return
      if (req.url === '/console/agents/connect') {
        assert.equal(body.id, id)
        if (body.action === 'claim') {
          token = body.client_token
          temp = body.key
          assert.match(token, /^0x[0-9a-f]{64}$/)
          f.secrets.add(token.slice(2))
          assert.deepEqual(Object.keys(body), ['action', 'id', 'client_token', 'key'])
          api.code = sha(`Kagi connect v1\n${origin}\n${id}\n${temp}`).slice(0, 12).toUpperCase().match(/..../g).join('-')
          return send({ state: 'waiting' })
        }
        assert.ok(token && body.client_token === token)
        if (body.action === 'respond') {
          assert.deepEqual(Object.keys(body), ['action', 'id', 'client_token', 'response', 'signature'])
          const { response, signature } = body
          verify(temp, `Kagi connect response v1\n${origin}\n${id}\n${response}`, signature)
          const payload = JSON.parse(response)
          assert.equal(payload.agent?.origin ?? payload.origin, origin)
          const single = api.ids.length === 1
          const targets = single ? [{ ...payload.agent, proof: payload.proof }] : payload.targets
          assert.equal(new Set([temp, ...targets.map(a => a.key)]).size, api.ids.length + 1)
          assert.equal(targets.length, api.ids.length)
          for (const [i, target] of targets.entries()) {
            assert.equal(target.safe_id, api.ids[i])
            const pair = '0x' + sha(`Kagi agent setup v2\n${origin}\n${seed}\n${api.ids.join('\n')}\n${i}`).slice(0, 32)
            assert.equal(target.pair, single ? seed : pair)
            verifyPair(origin, target)
            if (api.approve) grant(target)
          }
          const rows = targets.map(({ safe_id, key, pair, proof }) => ({ safe_id, key, pair, proof }))
          const { safe_id, key, pair, proof } = rows[0]
          assert.equal(response, json(single ? { agent: { origin, safe_id, pair, key }, proof } : { origin, targets: rows }))
          api.targets = targets
          return send({ state: 'received' })
        }
        assert.deepEqual(Object.keys(body), ['action', 'id', 'client_token'])
        if (body.action === 'poll') return send(api.ready ? { state: 'ready', safe_ids: api.ids, pair: seed } : { state: 'waiting' })
        assert.equal(body.action, 'confirm')
        assert.ok(api.ids.every(s => grants.has(s)))
        return send({ state: 'confirmed' })
      }
      if (req.url === '/console/agents/scopes') {
        assert.ok(body.safe_ids.length > 0 && body.safe_ids.length <= 32)
        return send({ scopes: body.safe_ids.map(safe_id => ({
          safe_id, agents: grants.has(safe_id) ? [grants.get(safe_id)] : [],
        })) })
      }
      if (req.url === '/console/safe?address=' + address) {
        return send({ address, chains: ['1', '100'].map(chainId => ({ chainId, owners: [api.owner], balance: '123' })) })
      }
      if (req.url === '/console/queue') {
        assert.deepEqual(body, { chainId: '1', address })
        return send({ transactions: [{ nonce: 4 }] })
      }
      if (req.url === '/drafts/list') {
        assert.deepEqual(body, { safe_id: safe })
        return send({ drafts: [{ id: 'example' }] })
      }
      assert.equal(req.url, '/console/agents/propose')
      const { proposal, proof } = body
      const { key, pair } = grants.get(safe)
      const { issued_at, id: uuid } = proposal
      assert.match(uuid, /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/)
      assert.ok(Number.isInteger(issued_at) && Math.abs(Date.now() / 1000 - issued_at) < 10)
      const expected = { agent: { origin, safe_id: safe, pair, key }, issued_at, id: uuid, calls }
      assert.equal(raw, json({ proposal: expected, proof }))
      verify(key, 'Kagi agent proposal v1\n' + json(expected), proof)
      proposals.push(uuid)
      if (api.drop) return res.destroy()
      return send({ accepted: true, id: api.wrongId ? id : uuid }, api.status ?? 201)
    } catch (e) {
      failure = e
      res.writeHead(500).end()
    }
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.close()
    if (failure) throw failure
  })
  const origin = 'http://127.0.0.1:' + server.address().port
  const run = (args, input) => f.run([...args, '--origin', origin], input)
  const forSafe = (cmd, args = [], input) => run([cmd, '--safe', safe, ...args], input)
  async function pair() {
    const result = await forSafe('request')
    const { targets } = JSON.parse(Buffer.from(result.url.split('/').at(-1), 'base64url'))
    grant(targets[0])
    return targets[0]
  }
  return Object.assign(api, f, { origin, grant, local: f.run, run, forSafe, pair })
}

test('request signs 64 low-S P-256 proofs, encodes exact targets and reuses independent keys', async t => {
  const { run } = fixture(t)
  const origin = 'https://app.kagi.sh'
  const ids = Array.from({ length: 8 }, (_, i) => 'eip155:1:0x' + String(i + 1).repeat(40))
  const keys = new Set(), pairs = new Set()
  for (let round = 0; round < 8; round++) {
    const result = await run(['request', ...ids.flatMap(s => ['--safe', s])])
    assert.ok(result.ok)
    const prefix = origin + '/#/agents/request/'
    assert.ok(result.url.startsWith(prefix))
    const payload = result.url.slice(prefix.length)
    assert.match(payload, /^[A-Za-z0-9_-]+$/)
    const raw = Buffer.from(payload, 'base64url').toString()
    const { targets } = JSON.parse(raw)
    assert.equal(raw, json({ v: 1, origin, targets }))
    assert.equal(targets.length, 8)
    targets.forEach((target, i) => {
      const { safe_id, key, pair, proof } = target
      assert.equal(safe_id, ids[i])
      assert.equal(json(target), json({ safe_id, key, pair, proof }))
      verifyPair(origin, target)
      const target_digest = '0x' + sha(`Kagi agent target v3\n${key}\n${pair}`)
      assert.deepEqual(result.targets[i], { safe_id, target_digest })
      keys.add(key)
      pairs.add(pair)
    })
  }
  assert.equal(keys.size, 8)
  assert.equal(pairs.size, 64)
})

test('CLI stem, raw scalar, private modes, symlink rejection and scopes without keys', async t => {
  const m = await mock(t)
  const { origin, file, state, run, forSafe } = m
  const { key, pair } = await m.pair()
  const stem = sha(`kagi-agent-identity-v1\n${origin}\n${safe}`)
  const pub = file(stem + '.json'), priv = file(stem + '.key')
  assert.equal(fs.readFileSync(pub, 'utf8'), json({ origin, safe_id: safe, pair, key }))
  const d = fs.readFileSync(priv)
  assert.equal(d.length, 32)
  const ec = crypto.createECDH('prime256v1')
  ec.setPrivateKey(d)
  assert.equal('0x' + ec.getPublicKey('hex'), key)
  if (windows) return
  for (const name of [state, pub, priv]) {
    const mode = name === state ? 0o700 : 0o600
    assert.equal(fs.statSync(name).mode & 0o777, mode)
    fs.chmodSync(name, mode | 0o044)
    assert.equal((await forSafe('request')).error, 'invalid_input')
    fs.chmodSync(name, mode)
    fs.renameSync(name, name + '.original')
    fs.symlinkSync(name + '.original', name)
    assert.equal((await forSafe('request')).error, 'invalid_input')
    const result = await run(['scopes'])
    if (name === priv) assert.equal(result.safes[0].status, 'active')
    else assert.equal(result.error, 'invalid_input')
    fs.unlinkSync(name)
    fs.renameSync(name + '.original', name)
  }
})

test('connect-start returns immediately, finish waits for code then confirms single Safe', async t => {
  const m = await mock(t)
  const { origin, local, file } = m
  const start = await local(['connect-start', origin + '/#/connect/' + id])
  assert.deepEqual(start, { ok: true, id, origin, code: m.code, expires_in: 300 })
  assert.deepEqual(m.events, ['claim'])
  const session = file('.connect-' + id + '.json')
  if (!windows) assert.equal(fs.statSync(session).mode & 0o777, 0o600)
  m.ready = false
  const finish = ['connect-finish', id, '--timeout', '0']
  assert.deepEqual(await local(finish), { ok: true, status: 'waiting_code_match', id })
  m.ready = true
  const result = await local(finish)
  assert.equal(result.status, 'confirmed')
  assert.equal(result.safes[0].pair, seed)
  assert.equal(fs.existsSync(session), false)
  assert.deepEqual(m.events, ['claim', 'poll', 'poll', 'respond', '/console/agents/scopes', '/console/safe?address=' + address, 'confirm'])
})

test('multiple Safes derive ordered pairs and resume approval without another poll or respond', async t => {
  const m = await mock(t)
  m.ids = [other, safe].sort()
  m.approve = false
  assert.ok((await m.run(['connect-start', id])).ok)
  const finish = ['connect-finish', id, '--timeout', '1']
  const result = await m.local(finish)
  assert.equal(result.status, 'waiting_approval')
  assert.deepEqual(result.safes.map(s => s.status), ['pending', 'pending'])
  const session = m.file('.connect-' + id + '.json')
  assert.equal(JSON.parse(fs.readFileSync(session)).state, 'responded')
  m.targets.forEach(a => m.grant(a))
  const confirmed = await m.local(finish)
  assert.equal(confirmed.status, 'confirmed')
  assert.deepEqual(confirmed.safes.map(s => s.safe_id), m.ids)
  assert.equal(fs.existsSync(session), false)
  assert.deepEqual(m.events.filter(v => !v.startsWith('/')), ['claim', 'poll', 'respond', 'confirm'])
})

test('closed and abandoned connections remove their private sessions', async t => {
  const m = await mock(t)
  const session = m.file('.connect-' + id + '.json')
  await m.run(['connect-start', id])
  m.intercept = (_req, res, body) => res.writeHead(409).end(json(body))
  assert.equal((await m.local(['connect-finish', id])).error, 'connection_closed')
  assert.equal(fs.existsSync(session), false)
  m.intercept = undefined
  await m.run(['connect-start', id])
  fs.utimesSync(session, 0, 0)
  await m.run(['scopes'])
  assert.equal(fs.existsSync(session), false)
  assert.equal((await m.local(['connect-finish', id])).error, 'connection_closed')
})

test('a waiting connection polls again after three seconds within its deadline', async t => {
  const m = await mock(t)
  const polls = []
  m.intercept = (_req, _res, body) => {
    if (body.action !== 'poll') return
    polls.push(performance.now())
    m.ready = polls.length === 2
  }
  await m.run(['connect-start', id])
  const result = await m.local(['connect-finish', id, '--timeout', '6'])
  assert.equal(result.status, 'confirmed')
  assert.equal(polls.length, 2)
  assert.ok(polls[1] - polls[0] >= 2950)
})

test('connect accepts an unchanged preexisting grant for the same Safe key', async t => {
  const m = await mock(t)
  const { key, pair } = await m.pair()
  m.approve = false
  await m.run(['connect-start', id])
  const result = await m.local(['connect-finish', id, '--timeout', '0'])
  assert.equal(result.status, 'confirmed')
  assert.equal(m.targets[0].key, key)
  assert.equal(m.targets[0].pair, seed)
  assert.equal(result.safes[0].pair, pair)
  assert.equal((await m.run(['scopes'])).safes[0].status, 'active')
})

test('a failed reconnect preserves the active binding and never prints an echoed token', async t => {
  const m = await mock(t)
  const { pair } = await m.pair()
  await m.run(['connect-start', id])
  m.intercept = (_req, res, body) => body.action === 'respond' && res.writeHead(500).end(json(body))
  assert.equal((await m.local(['connect-finish', id])).error, 'network_error')
  assert.equal(fs.existsSync(m.file('.connect-' + id + '.json')), false)
  const [row] = (await m.run(['scopes'])).safes
  assert.equal(row.status, 'active')
  assert.equal(row.pair, pair)
})

test('finish refuses a missing private key after owner approval', async t => {
  const m = await mock(t)
  m.approve = false
  await m.run(['connect-start', id])
  const finish = ['connect-finish', id, '--timeout', '0']
  assert.equal((await m.local(finish)).status, 'waiting_approval')
  m.grant(m.targets[0])
  fs.unlinkSync(m.file(sha(`kagi-agent-identity-v1\n${m.origin}\n${safe}`) + '.key'))
  assert.equal((await m.local(finish)).error, 'not_paired')
  assert.equal(m.events.includes('confirm'), false)
  assert.equal(fs.existsSync(m.file('.connect-' + id + '.json')), false)
})

test('read fetches Safe, queue and drafts, and checks access when paired', async t => {
  const m = await mock(t)
  const read = () => m.forSafe('read')
  assert.equal((await read()).access, null)
  assert.equal(m.events.includes('/console/agents/scopes'), false)
  const target = await m.pair()
  const result = await read()
  assert.ok(result.ok)
  assert.equal(result.safe.chains[0].balance, '123')
  assert.deepEqual(result.queue, { transactions: [{ nonce: 4 }] })
  assert.deepEqual(result.drafts, { drafts: [{ id: 'example' }] })
  assert.equal(result.access.key, target.key)
  assert.equal(result.access.status, 'active')
  assert.equal(result.queue_url, m.origin + '/#/safe/' + address + '/queue/1')
  assert.equal(m.events.filter(s => s.startsWith('/console/safe?')).length, 2)
})

test('scopes checks chain, key, pair, expiry and owner again before publishing', async t => {
  const m = await mock(t)
  const submit = () => m.forSafe('propose', ['--confirm', 'deadbeef'], json(calls))
  const status = async () => (await m.run(['scopes'])).safes[0].status
  assert.equal((await submit()).error, 'not_paired')
  const target = await m.pair()
  m.grants.delete(safe)
  assert.equal(await status(), 'pending')
  assert.equal((await submit()).error, 'waiting_approval')
  m.grant(target, Math.floor(Date.now() / 1000) + 3600)
  assert.equal(await status(), 'active')
  m.owner = recipient
  assert.equal(await status(), 'owner_changed')
  assert.equal((await submit()).error, 'owner_changed')
  m.owner = owner
  m.grant(target, 1)
  assert.equal(await status(), 'expired')
  assert.equal((await submit()).error, 'grant_expired')
  m.grants.delete(safe)
  assert.equal(await status(), 'expired')
  m.grant(target)
  assert.equal(await status(), 'active')
  m.grants.delete(safe)
  assert.equal(await status(), 'revoked')
  assert.equal((await submit()).error, 'not_paired')
  m.grant({ ...target, pair: seed })
  assert.equal(await status(), 'revoked')
  assert.equal((await submit()).error, 'not_paired')
  assert.equal(m.events.includes('/console/agents/propose'), false)
})

test('preview binds canonical calls, origin, Safe and pair before a signed draft', async t => {
  const m = await mock(t)
  const { pair } = await m.pair()
  const run = (args, input) => m.forSafe('propose', args, input)
  const digest = sha(`Kagi propose preview v1\n${m.origin}\n${safe}\n${pair}\n${json(calls)}`).slice(0, 16)
  const preview = await run(['--preview'], json([{ data: '0x', value: '0x10', to: recipient }]))
  assert.deepEqual(preview, { ok: true, preview: true, safe_id: safe, calls, confirm_digest: digest,
    queue_url: m.origin + '/#/safe/' + address + '/queue/1' })
  assert.deepEqual(await run(['--transfer', 'native', recipient, '16']), preview)
  const token = await run(['--transfer', owner, recipient, '255'])
  assert.deepEqual(token.calls, [{ to: owner, value: '0x0',
    data: '0xa9059cbb' + '0'.repeat(24) + recipient.slice(2) + '0'.repeat(62) + 'ff' }])
  assert.equal((await run(['--confirm', 'wrong'], json(calls))).error, 'digest_mismatch')
  assert.equal((await run(['--confirm', digest, '--transfer', 'native', recipient, '15'])).error, 'digest_mismatch')
  assert.equal(m.proposals.length, 0)
  const uuid = crypto.randomUUID()
  const result = await run(['--calls', json(calls), '--confirm', digest, '--id', uuid])
  assert.deepEqual(result, { ok: true, accepted: true, id: uuid, safe_id: safe, queue_url: preview.queue_url })
  assert.deepEqual(m.proposals, [uuid])
  m.grants.delete(safe)
  assert.equal((await run(['--confirm', digest], json(calls))).error, 'not_paired')
  assert.deepEqual(m.proposals, [uuid])
})

test('wrong receipt, HTTP 500 and lost response are uncertain writes without retries', async t => {
  const m = await mock(t)
  await m.pair()
  const { confirm_digest } = await m.forSafe('propose', [], json(calls))
  for (const options of [{ wrongId: true }, { status: 500 }, { drop: true }]) {
    Object.assign(m, { wrongId: false, status: 201 }, options)
    const result = await m.forSafe('propose', ['--confirm', confirm_digest], json(calls))
    assert.equal(result.error, 'uncertain_write')
    assert.ok(result.hint.includes(m.proposals.at(-1)))
  }
  assert.equal(m.proposals.length, 3)
  assert.equal(new Set(m.proposals).size, 3)
})

test('invalid calls, flags, Safe IDs and noncanonical origins fail before network access', async t => {
  const m = await mock(t)
  await m.pair()
  for (const [args, input] of [
    [[], '[]'], [[], 'null'], [[], json(Array(501).fill(calls[0]))],
    [[], json([{ ...calls[0], value: '0x01' }])],
    [[], json([{ ...calls[0], to: hex('A', 40) }])], [[], '[null]'],
    [[], json([{ ...calls[0], data: '0xabc' }])],
    [[], json([{ ...calls[0], extra: true }])],
    [['--calls', json(calls), '--preview', '--confirm', 'a']],
    [['--transfer', 'native', recipient, (2n ** 256n).toString()]],
    [['--transfer', 'native', recipient, '-1']],
    [['--id', id], json(calls)], [['--confirm']], [['--safe', other]],
  ]) assert.equal((await m.forSafe('propose', args, input)).error, 'invalid_input')
  for (const bad of ['http://app.kagi.sh', 'https://a.b/', 'https://user@a.b', 'https://A.B',
    'https://a.b:443', 'http://localhost:4141', 'http://127.0.0.1:1/path']) {
    assert.equal((await m.local(['scopes', '--origin', bad])).error, 'invalid_input')
  }
  delete m.env.KAGI_ALLOW_LOCALHOST
  assert.equal((await m.run(['scopes'])).error, 'invalid_input')
  for (const value of [safe.replace(':1:', ':0:'), safe.toUpperCase(), 'eip155:1:' + hex('0', 40)]) {
    assert.equal((await m.local(['request', '--safe', value])).error, 'invalid_input')
  }
  assert.equal((await m.local(['request', '--safe', safe, '--safe', safe])).error, 'invalid_input')
  assert.deepEqual(m.events, [])
})

test('checksummed addresses are verified and normalised before anything is signed or shown', async t => {
  const { run } = fixture(t)
  const checksums = ['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
    '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB', '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb']
  const result = await run(['request', ...checksums.flatMap(a => ['--safe', 'eip155:1:' + a])])
  assert.ok(result.ok)
  const expected = checksums.map(a => 'eip155:1:' + a.toLowerCase()).sort()
  assert.deepEqual(result.targets.map(target => target.safe_id), expected)
  const both = [checksums[0], checksums[0].toLowerCase()].flatMap(a => ['--safe', 'eip155:1:' + a])
  assert.equal((await run(['request', ...both])).hint, 'Check --safe. Give each Safe once.')
  const typo = await run(['request', '--safe', 'eip155:1:' + checksums[0].replace('aA', 'Aa')])
  assert.deepEqual([typo.error, typo.field], ['invalid_input', '--safe'])
  assert.match(typo.hint, /checksum does not match/)

  const m = await mock(t)
  await m.pair()
  const lower = checksums[0].toLowerCase()
  const preview = await m.forSafe('propose', ['--preview'], json([{ ...calls[0], to: checksums[0] }]))
  assert.equal(preview.calls[0].to, lower)
  assert.deepEqual(await m.forSafe('propose', ['--preview', '--transfer', 'native', lower, '16']), preview)
})

test('input errors name the field and never echo its value', async t => {
  const m = await mock(t)
  await m.pair()
  const call = change => json([calls[0], { ...calls[0], ...change }])
  for (const [args, input, field] of [
    [[], call({ to: '0x12' }), 'calls[1].to'], [[], call({ value: '16' }), 'calls[1].value'],
    [[], call({ data: '0xabc' }), 'calls[1].data'], [[], call({ extra: true }), 'calls[1]'],
    [[], '{', 'calls'], [[], '[]', 'calls'],
    [['--transfer', 'usdc', recipient, '1'], '', '--transfer token'],
    [['--transfer', 'native', 'alice.eth', '1'], '', '--transfer to'],
    [['--transfer', 'native', recipient, '1.5'], '', '--transfer amount'],
    [['--id', 'draft'], json(calls), '--id'], [['--confirm'], json(calls), '--confirm'],
    [['--owner-key', 'secret'], '', 'flags'],
  ]) {
    const result = await m.forSafe('propose', args, input)
    assert.deepEqual([result.error, result.field], ['invalid_input', field])
    assert.ok(result.hint.startsWith(`Check ${field}. `), result.hint)
    assert.doesNotMatch(result.hint, /alice|usdc|secret|1\.5/)
  }
  for (const [args, field] of [
    [['read', '--safe', address], '--safe'], [['read'], '--safe'], [['connect-start', 'abc'], 'connection'],
    [['connect-finish', id, '--timeout', '301'], '--timeout'], [['scopes', '--origin', 'app.kagi.sh'], 'origin'],
    [['balance'], 'command'],
  ]) assert.equal((await m.local(args)).field, field)
  assert.deepEqual(m.events, [])
})

test('redirects, malformed scopes and oversized responses fail closed', async t => {
  const m = await mock(t)
  await m.pair()
  for (const handler of [
    res => res.writeHead(307, { Location: m.origin + '/console/redirect' }).end(),
    res => res.end(json({ scopes: [{ safe_id: other, agents: [] }] })),
    res => res.end(json({ scopes: [{ safe_id: safe, agents: [] }], padding: 'x'.repeat(512 * 1024) })),
  ]) {
    m.intercept = (_req, res) => handler(res)
    assert.equal((await m.run(['scopes'])).error, 'network_error')
  }
  assert.deepEqual(m.events, Array(3).fill('/console/agents/scopes'))
})

test('unsupported runtime versions exit before creating state', async t => {
  const { run, state } = fixture(t)
  for (const value of ['21.9.0', '26.15.0']) {
    const setup = `Object.defineProperty(process.versions, "node", { value: "${value}" })`
    const result = await run(['scopes'], '', ['--import', 'data:text/javascript,' + encodeURIComponent(setup)])
    assert.equal(result.error, 'node_unsupported')
  }
  assert.equal(fs.existsSync(state), false)
})
