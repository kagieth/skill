import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'

const hints = {
  node_unsupported: 'Use Node.js >=22, excluding 26.15.0 (CVE-2026-143945).',
  invalid_input: 'Check arguments, calls and private state directory permissions.',
  not_paired: 'Request access from a current Safe owner.',
  grant_expired: 'Ask a current owner for a new grant.',
  owner_changed: 'Check current Safe owners and pair again.',
  waiting_approval: 'Check the code and approve access in Kagi, then verify again.',
  connection_closed: 'Check scopes before starting a fresh connection in Kagi.',
  digest_mismatch: 'Preview again and ask for fresh confirmation.',
  uncertain_write: 'Never automatically retry. Check Kagi for draft',
  network_error: 'Check the origin, connection and Kagi service status.',
}
function check(condition, code = 'invalid_input') {
  if (!condition) throw new Error(code)
}
function need(condition, field, reason) {
  if (!condition) throw Object.assign(new Error('invalid_input'), { field, reason })
}
const json = JSON.stringify
const sha = text => crypto.createHash('sha256').update(text).digest('hex')
const hex = bytes => '0x' + bytes.toString('hex')
const now = () => Math.floor(Date.now() / 1000)
const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
const maxBody = 256 * 1024
const addr = value => typeof value === 'string' && /^0x[0-9a-f]{40}$/.test(value)
function keccak256(text) {
  const block = Buffer.alloc(200)
  const size = block.write(text, 'latin1')
  check(size === text.length && size < 136)
  block[size] ^= 1
  block[135] ^= 0x80
  const mask = (1n << 64n) - 1n
  const rotate = (v, n) => ((v << n) | (v >> (64n - n))) & mask
  const a = Array.from({ length: 25 }, (_, i) => block.readBigUInt64LE(i * 8))
  let lfsr = 1
  for (let round = 0; round < 24; round++) {
    const c = [0, 1, 2, 3, 4].map(x => a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20])
    for (let i = 0; i < 25; i++) a[i] ^= c[(i + 4) % 5] ^ rotate(c[(i + 1) % 5], 1n)
    let x = 1, y = 0, lane = a[1]
    for (let t = 1; t <= 24; t++) {
      [x, y] = [y, (2 * x + 3 * y) % 5]
      const next = a[x + 5 * y]
      a[x + 5 * y] = rotate(lane, BigInt((t * (t + 1) / 2) % 64))
      lane = next
    }
    for (let row = 0; row < 25; row += 5) {
      const r = a.slice(row, row + 5)
      for (let i = 0; i < 5; i++) a[row + i] = r[i] ^ (~r[(i + 1) % 5] & mask & r[(i + 2) % 5])
    }
    for (let j = 0; j < 7; j++) {
      lfsr = ((lfsr << 1) ^ ((lfsr >> 7) * 0x71)) & 0xff
      if (lfsr & 2) a[0] ^= 1n << BigInt((1 << j) - 1)
    }
  }
  a.slice(0, 4).forEach((v, i) => block.writeBigUInt64LE(v, i * 8))
  return block.toString('hex', 0, 32)
}
function inputAddress(value, field) {
  need(typeof value === 'string' && /^0x[0-9a-fA-F]{40}$/.test(value), field, 'Use 0x and 40 hex digits.')
  const lower = value.toLowerCase()
  if (value === lower) return lower
  const hash = keccak256(lower.slice(2))
  const checksum = '0x' + [...lower.slice(2)].map((c, i) => parseInt(hash[i], 16) > 7 ? c.toUpperCase() : c).join('')
  need(value === checksum, field, 'The address checksum does not match. Copy the address again.')
  return lower
}
const challenge = p => typeof p === 'string' && /^0x[0-9a-f]{32}$/.test(p) && BigInt(p) !== 0n
const publicKey = k => typeof k === 'string' && /^0x04[0-9a-f]{128}$/.test(k)
const connectId = /^0x[0-9a-f]{64}$/
const env = process.env
const windows = process.platform === 'win32'
const home = windows ? env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local')
  : env.XDG_STATE_HOME || path.join(os.homedir(), '.local', 'state')
const directory = env.KAGI_STATE_DIR || path.join(home, 'kagi', 'agents')
const file = name => path.join(directory, name)
const stem = (origin, id) => sha(`kagi-agent-identity-v1\n${origin}\n${id}`)
const sessionName = id => `.connect-${id}.json`

function originOf(value) {
  const local = env.KAGI_ALLOW_LOCALHOST === '1' && /^http:\/\/127\.0\.0\.1:\d+$/.test(value)
  need((local || /^https:\/\/[a-z0-9.-]+(?::\d+)?$/.test(value)) && URL.canParse(value)
    && new URL(value).origin === value,
    'origin', 'Use an HTTPS origin without a path.')
  return value
}

function scope(safe_id) {
  check(typeof safe_id === 'string' && /^eip155:[1-9]\d{0,77}:0x[0-9a-f]{40}$/.test(safe_id))
  const [, chainId, address] = safe_id.split(':')
  check(BigInt(chainId) < 1n << 256n && BigInt(address))
  return { chainId, address }
}

function inputSafe(value) {
  const parts = value.split(':')
  need(parts.length === 3 && parts[0] === 'eip155' && /^[1-9]\d{0,77}$/.test(parts[1]) && BigInt(parts[1]) < 1n << 256n,
    '--safe', 'Use eip155:<chain ID>:<address>.')
  const address = inputAddress(parts[2], '--safe')
  need(BigInt(address), '--safe', 'The zero address is not a Safe.')
  return `eip155:${parts[1]}:${address}`
}

function signer(d) {
  const ec = crypto.createECDH('prime256v1')
  if (d) {
    check(d.length === 32)
    ec.setPrivateKey(d)
  } else {
    ec.generateKeys()
    d = Buffer.from(ec.getPrivateKey('hex').padStart(64, '0'), 'hex')
  }
  const pub = ec.getPublicKey()
  const x = pub.subarray(1, 33).toString('base64url')
  const y = pub.subarray(33).toString('base64url')
  const jwk = { kty: 'EC', crv: 'P-256', x, y, d: d.toString('base64url') }
  const key = crypto.createPrivateKey({ key: jwk, format: 'jwk' })
  function sign(message) {
    const sig = crypto.sign('sha256', Buffer.from(message, 'utf8'), { key, dsaEncoding: 'ieee-p1363' })
    const s = BigInt(hex(sig.subarray(32)))
    if (s > order / 2n) sig.write((order - s).toString(16).padStart(64, '0'), 32, 'hex')
    return hex(sig)
  }
  return { d, key: hex(pub), sign }
}

const stat = name => fs.lstatSync(file(name), { throwIfNoEntry: false })
const privateMode = info => windows || (info.mode & 0o077) === 0
function prepare() {
  check(path.isAbsolute(directory))
  check(!stat('..')?.isSymbolicLink())
  const created = fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  const dir = stat('.')
  check(stat('..').isDirectory() && dir.isDirectory() && !dir.isSymbolicLink() && privateMode(dir))
  if (windows && created) {
    try {
      check(env.USERNAME)
      execFileSync('icacls', [directory, '/inheritance:r', '/grant:r', env.USERNAME + ':(OI)(CI)F'],
        { stdio: 'ignore', timeout: 10000 })
    } catch {
      fs.rmdirSync(directory)
      check(false)
    }
  }
  const names = []
  const entries = fs.opendirSync(directory)
  try {
    for (let entry; (entry = entries.readSync());) {
      check(names.length < 256)
      names.push(entry.name)
    }
  } finally { entries.closeSync() }
  for (const name of names) {
    if (!/^\.connect-0x[0-9a-f]{64}\.json$/.test(name)) continue
    const info = stat(name)
    check(info.isFile() && !info.isSymbolicLink() && privateMode(info))
    if (info.mtimeMs <= Date.now() - 300000) fs.unlinkSync(file(name))
  }
  return names
}

function readFile(name, limit = 4096) {
  const info = stat(name)
  if (!info) return
  check(info.isFile() && !info.isSymbolicLink() && privateMode(info))
  const fd = fs.openSync(file(name), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)
  try {
    const actual = fs.fstatSync(fd)
    check(actual.isFile() && privateMode(actual) && actual.size <= limit)
    const bytes = Buffer.alloc(limit + 1)
    const size = fs.readSync(fd, bytes)
    check(size === actual.size)
    return bytes.subarray(0, size)
  } finally { fs.closeSync(fd) }
}

function save(name, data, replace = true) {
  const old = stat(name)
  check(!old || (replace && old.isFile() && !old.isSymbolicLink() && privateMode(old)))
  const temp = file('.' + crypto.randomUUID() + '.tmp')
  const fd = fs.openSync(temp, 'wx', 0o600)
  try {
    try {
      fs.writeFileSync(fd, data)
      fs.fsyncSync(fd)
    } finally { fs.closeSync(fd) }
    if (replace) fs.renameSync(temp, file(name))
    else fs.linkSync(temp, file(name))
  } finally { fs.rmSync(temp, { force: true }) }
}

function binding(name) {
  const data = readFile(name + '.json')
  if (!data) return
  const { origin, safe_id, pair, key } = JSON.parse(data)
  scope(safe_id)
  check(stem(originOf(origin), safe_id) === name && challenge(pair) && publicKey(key))
  return { origin, safe_id, pair, key }
}

function pairing(origin, safe_id, pair, active) {
  const name = stem(origin, safe_id)
  const prior = binding(name)
  const secret = readFile(name + '.key', 32)
  const { d, key, sign } = signer(secret)
  check(challenge(pair) && (!prior || prior.key === key) && (!active || active.pair === prior?.pair))
  if (!secret) save(name + '.key', d, false)
  if (!active) save(name + '.json', json({ origin, safe_id, pair, key }))
  const proof = sign(`Kagi agent pairing v1\nService: ${origin}\nSafe: ${safe_id}\nPair: ${pair}\nAgent: ${key}`)
  return { safe_id, key, pair, proof }
}

async function bounded(stream, limit) {
  const chunks = []
  let size = 0
  for await (const chunk of stream) {
    size += chunk.length
    check(size <= limit)
    chunks.push(chunk)
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'))
}

async function http(origin, route, body) {
  const write = route === '/console/agents/propose'
  const data = json(body)
  check(!data || Buffer.byteLength(data) <= maxBody)
  let reply
  try {
    reply = await fetch(origin + route, {
      method: body ? 'POST' : 'GET', body: data, headers: { 'Content-Type': 'application/json' },
      redirect: 'error', signal: AbortSignal.timeout(10000),
    })
    check(reply.status === (write ? 201 : 200))
    const result = await bounded(reply.body, 512 * 1024)
    check(result && typeof result === 'object' && !Array.isArray(result))
    if (write) check(result.accepted === true && result.id === body.proposal.id)
    return result
  } catch {
    const status = reply?.status
    if (route === '/console/agents/connect' && status === 409) check(false, 'connection_closed')
    if (write) {
      if (status === 403) check(false, 'not_paired')
      if (status >= 400 && status < 500 && status !== 408) check(false, status === 429 ? 'network_error' : 'invalid_input')
      throw Object.assign(new Error('uncertain_write'), { id: body.proposal.id })
    }
    check(false, 'network_error')
  }
}

async function overview(origin, address) {
  const safe = await http(origin, '/console/safe?address=' + address)
  check(Array.isArray(safe.chains) && (safe.address ?? address).toLowerCase() === address, 'network_error')
  return safe
}
function queueUrl(origin, safe_id) {
  const { chainId, address } = scope(safe_id)
  return `${origin}/#/safe/${address}/queue/${chainId}`
}

async function live(origin, bindings, safe) {
  const results = []
  const cache = new Map()
  for (let start = 0; start < bindings.length; start += 32) {
    const batch = bindings.slice(start, start + 32)
    const safe_ids = batch.map(b => b.safe_id)
    const { scopes } = await http(origin, '/console/agents/scopes', { safe_ids })
    check(Array.isArray(scopes) && scopes.length === batch.length, 'network_error')
    for (const [i, { safe_id, key, pair }] of batch.entries()) {
      const row = scopes[i]
      check(row?.safe_id === safe_id && Array.isArray(row.agents) && row.agents.length <= 16, 'network_error')
      const matches = row.agents.filter(a => a?.key === key || a?.pair === pair)
      check(matches.length <= 1, 'network_error')
      const grant = matches[0]
      const record = stem(origin, safe_id) + '.grant'
      const seen = JSON.parse(readFile(record) ?? 'null')
      let status = seen?.pair === pair || grant ? 'revoked' : 'pending'
      let owner = null, expires_at = null
      if (seen?.pair === pair && seen.expires_at && seen.expires_at <= now()) status = 'expired'
      if (grant?.key === key && grant.pair === pair) {
        owner = grant.owner
        expires_at = grant.expires_at
        check(addr(owner) && BigInt(owner) && Number.isSafeInteger(expires_at) && expires_at >= 0, 'network_error')
        const { chainId, address } = scope(safe_id)
        if (!cache.has(address)) cache.set(address, safe ?? await overview(origin, address))
        const rows = cache.get(address).chains.filter(c => c?.chainId === chainId)
        check(rows.length === 1 && !rows[0].unavailable && Array.isArray(rows[0].owners), 'network_error')
        const current = rows[0].owners.some(o => typeof o === 'string' && o.toLowerCase() === owner)
        status = expires_at && expires_at <= now() ? 'expired' : current ? 'active' : 'owner_changed'
        if (seen?.pair !== pair || seen.expires_at !== expires_at) save(record, json({ pair, expires_at }))
      }
      results.push({ safe_id, key, pair, status, owner, expires_at, queue_url: queueUrl(origin, safe_id) })
    }
  }
  return results
}

function request(origin, ids) {
  const targets = ids.map(id => pairing(origin, id, hex(crypto.randomBytes(16))))
  check(new Set(targets.map(t => t.key)).size === ids.length)
  const payload = Buffer.from(json({ v: 1, origin, targets })).toString('base64url')
  return {
    url: origin + '/#/agents/request/' + payload,
    targets: targets.map(({ safe_id, key, pair }) => ({
      safe_id, target_digest: '0x' + sha(`Kagi agent target v3\n${key}\n${pair}`),
    })),
  }
}

function exchange({ origin, id, client_token, expires_at }, action, fields) {
  check(now() < expires_at, 'connection_closed')
  return http(origin, '/console/agents/connect', { action, id, client_token, ...fields })
}

async function start(origin, id) {
  const { d, key } = signer()
  const session = { origin, id, client_token: hex(crypto.randomBytes(32)), temp_d: hex(d),
    temp_key: key, expires_at: now() + 300 }
  const name = sessionName(id)
  check(!stat(name), 'connection_closed')
  const claim = await exchange(session, 'claim', { key })
  check(claim.state === 'waiting', 'connection_closed')
  save(name, json(session), false)
  const digest = sha(`Kagi connect v1\n${origin}\n${id}\n${key}`)
  const code = digest.slice(0, 12).toUpperCase().match(/..../g).join('-')
  return { id, origin, code, expires_in: 300 }
}

async function respond(session, { state, safe_ids, pair }) {
  const { origin, id, temp_key, temp_d } = session
  check(state === 'ready' && challenge(pair) && Array.isArray(safe_ids), 'connection_closed')
  check(safe_ids.length >= 1 && safe_ids.length <= 32)
  safe_ids.forEach((s, i) => check(scope(s) && (!i || safe_ids[i - 1] < s)))
  const temp = signer(Buffer.from(temp_d.slice(2), 'hex'))
  check(temp.key === temp_key)
  const existing = safe_ids.map(s => binding(stem(origin, s))).filter(Boolean)
  const prior = (await live(origin, existing)).filter(r => r.status === 'active')
  const single = safe_ids.length === 1
  const targets = safe_ids.map((safe_id, i) => {
    const digest = sha(['Kagi agent setup v2', origin, pair, ...safe_ids, i].join('\n'))
    const active = prior.find(r => r.safe_id === safe_id)
    return pairing(origin, safe_id, single ? pair : '0x' + digest.slice(0, 32), active)
  })
  check(new Set([temp_key, ...targets.map(t => t.key)]).size === targets.length + 1)
  const first = targets[0]
  const agent = { origin, safe_id: first.safe_id, pair: first.pair, key: first.key }
  const response = json(single ? { agent, proof: first.proof } : { origin, targets })
  const signature = temp.sign(`Kagi connect response v1\n${origin}\n${id}\n${response}`)
  const reply = await exchange(session, 'respond', { response, signature })
  check(reply.state === 'received', 'connection_closed')
  session.state = 'responded'
  session.prior = prior.map(({ pair, owner, expires_at }) => ({ pair, owner, expires_at }))
  session.bindings = targets.map(({ safe_id, key, pair }) => ({
    origin, safe_id, pair: prior.find(r => r.safe_id === safe_id)?.pair ?? pair, key,
  }))
  delete session.temp_d
  save(sessionName(id), json(session))
  fs.utimesSync(file(sessionName(id)), now(), session.expires_at - 300)
}

async function finish(id, timeout) {
  const name = sessionName(id)
  const deadline = Date.now() + timeout * 1000
  let keep = false
  try {
    const session = JSON.parse(readFile(name, 32768) ?? 'null')
    check(session?.id === id && connectId.test(session.client_token) && session.expires_at > now(), 'connection_closed')
    const origin = originOf(session.origin)
    for (let i = 0; i <= 100; i++) {
      check(session.expires_at > now(), 'connection_closed')
      if (session.state !== 'responded') {
        const result = await exchange(session, 'poll')
        if (result.state !== 'waiting') await respond(session, result)
      }
      let safes
      if (session.state === 'responded') {
        const bindings = session.bindings
        check(bindings.length >= 1 && bindings.length <= 32)
        for (const b of bindings) check(json(binding(stem(origin, b.safe_id))) === json(b), 'connection_closed')
        safes = await live(origin, bindings)
        for (const old of session.prior) {
          const row = safes.find(r => r.pair === old.pair)
          check(row?.owner === old.owner && row.expires_at === old.expires_at, 'connection_closed')
        }
        if (safes.every(r => r.status === 'active' && (!r.expires_at || r.expires_at > now()))) {
          for (const b of bindings) {
            const secret = readFile(stem(origin, b.safe_id) + '.key', 32)
            check(secret && signer(secret).key === b.key, 'not_paired')
          }
          const reply = await exchange(session, 'confirm')
          check(reply.state === 'confirmed', 'connection_closed')
          return { status: 'confirmed', safes }
        }
      }
      check(session.expires_at > now(), 'connection_closed')
      if (Date.now() + 3000 > deadline) {
        keep = true
        return { status: safes ? 'waiting_approval' : 'waiting_code_match', id, safes }
      }
      await new Promise(resolve => setTimeout(resolve, 3000))
    }
    check(false, 'connection_closed')
  } finally {
    if (!keep) fs.rmSync(file(name), { force: true })
  }
}

async function callsFrom({ calls, transfer }) {
  need(!(calls && transfer), '--transfer', 'Use either --calls or --transfer.')
  let list
  if (transfer) {
    const token = transfer[0] === 'native' ? 'native' : inputAddress(transfer[0], '--transfer token')
    const to = inputAddress(transfer[1], '--transfer to')
    const amount = transfer[2]
    need(/^(0|[1-9]\d{0,77})$/.test(amount) && BigInt(amount) < 1n << 256n,
      '--transfer amount', 'Use a whole number of base units below 2^256.')
    const digits = BigInt(amount).toString(16)
    list = [token === 'native' ? { to, value: '0x' + digits, data: '0x' }
      : { to: token, value: '0x0', data: '0xa9059cbb' + to.slice(2).padStart(64, '0') + digits.padStart(64, '0') }]
  } else {
    need(calls !== undefined || !process.stdin.isTTY, 'calls', 'Pipe a JSON array of calls or use --calls or --transfer.')
    try {
      list = calls === undefined ? await bounded(process.stdin, maxBody) : JSON.parse(calls)
    } catch {
      need(false, 'calls', 'Use valid JSON of at most 256 KiB.')
    }
  }
  need(Array.isArray(list) && list.length >= 1 && list.length <= 500, 'calls', 'Use a JSON array of 1 to 500 calls.')
  return list.map((call, i) => {
    const field = `calls[${i}]`
    need(call && typeof call === 'object' && Object.keys(call).sort().join() === 'data,to,value',
      field, 'Use exactly to, value and data.')
    const { value, data } = call
    const to = inputAddress(call.to, field + '.to')
    need(typeof value === 'string' && /^0x(0|[1-9a-f][0-9a-f]{0,63})$/.test(value),
      field + '.value', 'Use lowercase hex without leading zeros.')
    need(typeof data === 'string' && /^0x(?:[a-fA-F0-9]{2})*$/.test(data), field + '.data', 'Use 0x and an even number of hex digits.')
    return { to, value, data: data.toLowerCase() }
  })
}

async function propose(origin, safe_id, agent, opts) {
  check(agent, 'not_paired')
  const calls = await callsFrom(opts)
  const id = opts.id ?? crypto.randomUUID()
  need(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id), '--id', 'Use a lowercase version 4 UUID.')
  need(!(opts.preview && opts.confirm), '--confirm', 'Use either --preview or --confirm.')
  const [{ status, queue_url }] = await live(origin, [agent])
  check(status === 'active', { expired: 'grant_expired', owner_changed: 'owner_changed', pending: 'waiting_approval' }[status] ?? 'not_paired')
  const confirm_digest = sha(['Kagi propose preview v1', origin, safe_id, agent.pair, json(calls)].join('\n')).slice(0, 16)
  if (opts.confirm === undefined) return { preview: true, safe_id, calls, confirm_digest, queue_url }
  check(opts.confirm === confirm_digest, 'digest_mismatch')
  const secret = readFile(stem(origin, safe_id) + '.key', 32)
  check(secret, 'not_paired')
  const { sign, key } = signer(secret)
  check(key === agent.key, 'not_paired')
  const proposal = { agent, issued_at: now(), id, calls }
  const proof = sign('Kagi agent proposal v1\n' + json(proposal))
  await http(origin, '/console/agents/propose', { proposal, proof })
  return { accepted: true, id, safe_id, queue_url }
}

async function main(command, ...args) {
  const version = process.versions.node
  check(parseInt(version, 10) >= 22 && version !== '26.15.0', 'node_unsupported')
  const flags = new Map([
    ['scopes', 'origin'], ['connect-start', 'origin'], ['connect-finish', 'timeout'],
    ['read', 'origin safe'], ['request', 'origin safe'],
    ['propose', 'origin safe calls transfer preview confirm id'],
  ])
  need(flags.has(command), 'command', `Use ${[...flags.keys()].join(', ')}.`)
  const allowed = flags.get(command).split(' ')
  const opts = Object.create(null)
  const ids = []
  let input
  while (args.length) {
    const arg = args.shift()
    if (!arg.startsWith('--')) {
      need(command.startsWith('connect-') && !input, 'arguments', 'Remove the extra value or put its flag before it.')
      input = arg
      continue
    }
    const name = arg.slice(2)
    need(allowed.includes(name), 'flags', `Use ${allowed.map(f => '--' + f).join(', ')}.`)
    need(opts[name] === undefined, arg, 'Use this flag once.')
    const count = name === 'preview' ? 0 : name === 'transfer' ? 3 : 1
    const values = args.splice(0, count)
    need(values.length === count && values.every(v => v && !v.startsWith('--')), arg, `Add ${count} value${count === 1 ? '' : 's'}.`)
    if (name === 'safe') ids.push(inputSafe(values[0]))
    else opts[name] = count === 3 ? values : values[0] ?? true
  }
  const link = command === 'connect-start' && input?.match(/^(.+)\/#\/connect\/(0x[0-9a-f]{64})$/)
  const origin = originOf(opts.origin ?? (link ? link[1] : 'https://app.kagi.sh'))
  const names = prepare()
  if (command === 'connect-start') {
    need(!link || link[1] === origin, '--origin', 'It differs from the connection link.')
    const id = link ? link[2] : input
    need(connectId.test(id), 'connection', 'Use the connection link or ID from Kagi.')
    return start(origin, id)
  }
  if (command === 'connect-finish') {
    const timeout = opts.timeout ?? '45'
    need(connectId.test(input), 'connection', 'Use the connection ID from connect-start.')
    need(/^\d{1,3}$/.test(timeout) && Number(timeout) <= 300, '--timeout', 'Use 0 to 300 seconds.')
    return finish(input, Number(timeout))
  }
  if (command === 'scopes') {
    const bindings = names.filter(n => /^[0-9a-f]{64}\.json$/.test(n))
      .map(n => binding(n.slice(0, 64))).filter(b => b.origin === origin)
    bindings.sort((a, b) => a.safe_id < b.safe_id ? -1 : 1)
    return { origin, safes: await live(origin, bindings) }
  }
  const most = command === 'request' ? 8 : 1
  need(ids.length >= 1 && ids.length <= most, '--safe', most === 1 ? 'Give one Safe.' : `Give 1 to ${most} Safes.`)
  need(new Set(ids).size === ids.length, '--safe', 'Give each Safe once.')
  if (command === 'request') return request(origin, ids.sort())
  const safe_id = ids[0]
  const agent = binding(stem(origin, safe_id))
  if (command === 'propose') return propose(origin, safe_id, agent, opts)
  const target = scope(safe_id)
  const safe = await overview(origin, target.address)
  const queue = await http(origin, '/console/queue', target)
  const drafts = await http(origin, '/drafts/list', { safe_id })
  const access = agent ? (await live(origin, [agent], safe))[0] : null
  return { safe, queue, drafts, access, queue_url: queueUrl(origin, safe_id) }
}

try {
  console.log(json({ ok: true, ...await main(...process.argv.slice(2)) }))
} catch (e) {
  const error = Object.hasOwn(hints, e.message) ? e.message : 'invalid_input'
  const { field } = e
  const hint = error === 'uncertain_write' ? hints[error] + ' ' + e.id + '.'
    : field ? `Check ${field}. ${e.reason}` : hints[error]
  console.log(json({ ok: false, error, field, hint }))
  process.exitCode = 1
}
