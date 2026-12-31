#!/usr/bin/env node
'use strict'

/*
 * ChainThread offline verifier for Node.js (decision V7).
 *
 *     node verify.js BUNDLE.json --key server-keys.json [--checkpoint head.json]
 *
 * A port of the Python verifier (chainthread/attest and chainthread/verify.py)
 * that must give the same answers: the same "ok", the same error code at the
 * same record, the same exit code. Only the wording of error messages may
 * differ. tests/test_js_verifier.py runs both on the same inputs.
 *
 * Only Node's own modules are used. No network, no files other than the ones
 * named on the command line. Only the keys given with --key are trusted.
 * Format rules: docs/attestation-v1.md.
 */

const crypto = require('crypto')
const fs = require('fs')

const MAX_SAFE = Number.MAX_SAFE_INTEGER
const MAX_JSON_DEPTH = 512
const MAX_CANONICAL_DEPTH = 64
const MAX_FILE_BYTES = 64 * 1024 * 1024
const MAX_VERIFY_RECORDS = 5000
const MAX_TRUSTED_KEYS = 20

const PAYLOAD_TYPE = 'application/vnd.in-toto+json'
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1'
const PREDICATE_TYPE = 'https://github.com/eugene001dayne/chain-thread/attestation/v1'
const CHECKPOINT_PREDICATE_TYPE = 'https://github.com/eugene001dayne/chain-thread/checkpoint/v1'
const ENVELOPE_PREFIX = 'urn:chainthread:envelope:'
const CHAIN_PREFIX = 'urn:chainthread:chain:'

const VERIFY_FIELDS = ['envelope', 'chain', 'bundle', 'trusted_keys', 'pinned_head', 'checkpoint', 'chain_id']
const BUNDLE_FIELDS = ['bundle_version', 'chain_id', 'created_at', 'attestations', 'checkpoint', 'keys']

class StrictJSONError extends Error {}
class DSSEError extends Error {} // the envelope is malformed
class VerificationError extends Error {} // well formed, but does not verify
class StatementError extends Error {} // the signed record breaks the format rules
class CanonicalError extends Error {}
class InputError extends Error { // the request itself is unusable (exit code 2)
  constructor (code, message) {
    super(message)
    this.code = code
  }
}

const has = (object, key) => Object.prototype.hasOwnProperty.call(object, key)
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value)

/* ---------- strict JSON ---------- */

function decodeUtf8 (bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
  } catch (error) {
    throw new StrictJSONError('input is not valid UTF-8')
  }
}

// Like JSON.parse, but refuses duplicate keys, NaN and Infinity, non-integer
// numbers, integers outside the safe range and a byte order mark. Objects have
// no prototype, so a key such as "__proto__" is an ordinary key.
function loadsStrict (input) {
  const text = typeof input === 'string' ? input : decodeUtf8(input)
  if (text.charCodeAt(0) === 0xFEFF) throw new StrictJSONError('input starts with a byte order mark')
  let at = 0
  const fail = (what) => { throw new StrictJSONError(`invalid JSON: ${what} at position ${at}`) }
  const space = () => {
    while (at < text.length) {
      const c = text.charCodeAt(at)
      if (c !== 32 && c !== 9 && c !== 10 && c !== 13) break
      at++
    }
  }
  const NUMBER = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y
  const ESCAPES = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }

  function string () {
    at++ // opening quote
    let out = ''
    let start = at
    for (;;) {
      if (at >= text.length) fail('unterminated string')
      const c = text.charCodeAt(at)
      if (c === 34) { // "
        out += text.slice(start, at)
        at++
        return out
      }
      if (c < 0x20) fail('control character in string')
      if (c !== 92) { at++; continue } // not a backslash
      out += text.slice(start, at)
      const next = text[at + 1]
      if (next === 'u') {
        const hex = text.slice(at + 2, at + 6)
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('bad \\u escape')
        out += String.fromCharCode(parseInt(hex, 16))
        at += 6
      } else if (next !== undefined && has(ESCAPES, next)) {
        out += ESCAPES[next]
        at += 2
      } else {
        fail('bad escape')
      }
      start = at
    }
  }

  function value (depth) {
    if (depth > MAX_JSON_DEPTH) throw new StrictJSONError('nesting is too deep')
    space()
    const c = text[at]
    if (c === '"') return string()
    if (c === '{') {
      at++
      const object = Object.create(null)
      space()
      if (text[at] === '}') { at++; return object }
      for (;;) {
        space()
        if (text[at] !== '"') fail('expected a key')
        const key = string()
        space()
        if (text[at] !== ':') fail('expected ":"')
        at++
        const item = value(depth + 1)
        if (has(object, key)) throw new StrictJSONError('duplicate object key')
        object[key] = item
        space()
        if (text[at] === ',') { at++; continue }
        if (text[at] === '}') { at++; return object }
        fail('expected "," or "}"')
      }
    }
    if (c === '[') {
      at++
      const array = []
      space()
      if (text[at] === ']') { at++; return array }
      for (;;) {
        array.push(value(depth + 1))
        space()
        if (text[at] === ',') { at++; continue }
        if (text[at] === ']') { at++; return array }
        fail('expected "," or "]"')
      }
    }
    for (const [word, result] of [['true', true], ['false', false], ['null', null]]) {
      if (text.startsWith(word, at)) { at += word.length; return result }
    }
    for (const word of ['NaN', 'Infinity', '-Infinity']) {
      if (text.startsWith(word, at)) throw new StrictJSONError(`${word} is not allowed`)
    }
    NUMBER.lastIndex = at
    const match = NUMBER.exec(text)
    if (match === null) fail('expected a value')
    at = NUMBER.lastIndex
    if (match[1] !== undefined || match[2] !== undefined) throw new StrictJSONError('non-integer number is not allowed')
    if (match[0].length > 17) throw new StrictJSONError('integer outside the safe range')
    const number = Number(match[0])
    if (BigInt(match[0]) > BigInt(MAX_SAFE) || BigInt(match[0]) < -BigInt(MAX_SAFE)) {
      throw new StrictJSONError('integer outside the safe range')
    }
    return number
  }

  const result = value(0)
  space()
  if (at !== text.length) fail('extra data')
  return result
}

/* ---------- canonical JSON (the RFC 8785 subset) ---------- */

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

function canonicalize (value, depth = 0) {
  if (depth > MAX_CANONICAL_DEPTH) throw new CanonicalError('nesting is too deep')
  if (value === null || typeof value === 'boolean') return String(value)
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new CanonicalError('not a safe integer')
    return String(value)
  }
  if (typeof value === 'string') {
    if (LONE_SURROGATE.test(value)) throw new CanonicalError('unpaired surrogate')
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) return '[' + value.map((item) => canonicalize(item, depth + 1)).join(',') + ']'
  // The default sort compares UTF-16 code units, which is what RFC 8785 requires.
  return '{' + Object.keys(value).sort()
    .map((key) => canonicalize(key, depth) + ':' + canonicalize(value[key], depth + 1))
    .join(',') + '}'
}

const sha256Hex = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex')

/* ---------- keys ---------- */

// Returns [keyId, KeyObject] for a public Ed25519 JWK.
function publicKeyFromJwk (jwk) {
  const bad = (why) => new InputError('invalid_key', why)
  if (!isObject(jwk)) throw bad('JWK must be an object')
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') throw bad('JWK must have kty=OKP and crv=Ed25519')
  const x = jwk.x
  if (typeof x !== 'string' || !/^[A-Za-z0-9_-]*$/.test(x)) throw bad('invalid base64url text')
  const raw = Buffer.from(x, 'base64url')
  if (raw.toString('base64url') !== x) throw bad('non-canonical base64url text')
  if (raw.length !== 32) throw bad('Ed25519 public key must be 32 bytes')
  let key
  try {
    key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' })
  } catch (error) {
    throw bad('not a usable Ed25519 public key')
  }
  const thumbprint = canonicalize({ crv: 'Ed25519', kty: 'OKP', x })
  return [crypto.createHash('sha256').update(thumbprint).digest('base64url'), key]
}

function keysFrom (value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_TRUSTED_KEYS) {
    throw new InputError('invalid_key', `trusted_keys must be a list of 1-${MAX_TRUSTED_KEYS} public JWKs`)
  }
  return new Map(value.map(publicKeyFromJwk))
}

/* ---------- DSSE ---------- */

function b64Decode (text) {
  if (typeof text !== 'string') throw new DSSEError('base64 value must be a string')
  if (text.length % 4 !== 0) throw new DSSEError('base64 length must be a multiple of 4')
  const standard = /^[A-Za-z0-9+/]*={0,2}$/.test(text)
  if (!standard && !/^[A-Za-z0-9_-]*={0,2}$/.test(text)) throw new DSSEError('invalid base64 alphabet')
  const raw = Buffer.from(text, 'base64')
  let again = raw.toString('base64')
  if (!standard) again = again.replace(/\+/g, '-').replace(/\//g, '_')
  if (again !== text) throw new DSSEError('non-canonical base64')
  return raw
}

function parseEnvelope (source) {
  let object = source
  if (typeof source === 'string') {
    try {
      object = loadsStrict(source)
    } catch (error) {
      throw new DSSEError(`envelope is not acceptable JSON: ${error.message}`)
    }
  }
  if (!isObject(object)) throw new DSSEError('envelope must be a JSON object')
  const payloadType = object.payloadType
  const signatures = object.signatures
  if (typeof payloadType !== 'string' || payloadType === '') throw new DSSEError('payloadType must be a non-empty string')
  if (!Array.isArray(signatures) || signatures.length === 0) throw new DSSEError('signatures must be a non-empty list')
  const payload = b64Decode(object.payload)
  const parsed = signatures.map((entry) => {
    if (!isObject(entry)) throw new DSSEError('each signature must be an object')
    const keyid = entry.keyid === undefined ? null : entry.keyid
    if (keyid !== null && typeof keyid !== 'string') throw new DSSEError('keyid must be a string when present')
    return { keyid, sig: b64Decode(entry.sig) }
  })
  return { payloadType, payload, signatures: parsed }
}

// The payload is returned only after a signature has verified.
function verifyEnvelope (source, trusted) {
  const envelope = parseEnvelope(source)
  if (envelope.payloadType !== PAYLOAD_TYPE) throw new VerificationError('unexpected payload type')
  const type = Buffer.from(envelope.payloadType, 'utf8')
  const message = Buffer.concat([
    Buffer.from(`DSSEv1 ${type.length} `), type,
    Buffer.from(` ${envelope.payload.length} `), envelope.payload
  ])
  for (const { keyid, sig } of envelope.signatures) {
    let candidates
    if (keyid === null) candidates = [...trusted]
    else if (trusted.has(keyid)) candidates = [[keyid, trusted.get(keyid)]]
    else continue
    for (const [kid, key] of candidates) {
      if (crypto.verify(null, message, key, sig)) return { payload: envelope.payload, keyid: kid }
    }
  }
  throw new VerificationError('no valid signature from a trusted key')
}

/* ---------- the two signed formats ---------- */

function object (value, where, required, optional = []) {
  if (!isObject(value)) throw new StatementError(`${where} must be an object`)
  const missing = required.filter((key) => !has(value, key))
  const unknown = Object.keys(value).filter((key) => !required.includes(key) && !optional.includes(key))
  if (missing.length) throw new StatementError(`${where} is missing ${missing.join(', ')}`)
  if (unknown.length) throw new StatementError(`${where} has unknown fields`)
  return value
}

function matching (value, pattern, message) {
  if (typeof value !== 'string' || !pattern.test(value)) throw new StatementError(message)
  return value
}

const hex = (value, where) => matching(value, /^[0-9a-f]{64}$/, `${where} must be 64 lowercase hex characters`)
const ident = (value, where) => matching(value, /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/, `${where} is not a valid id`)
const thumbprint = (value) => matching(value, /^[A-Za-z0-9_-]{43}$/, 'kid must be a 43-character base64url key thumbprint')

function text (value, where) {
  // Length is counted in code points, as Python does, not in UTF-16 units.
  if (typeof value !== 'string' || value === '' || [...value].length > 256 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new StatementError(`${where} must be 1-256 characters with no control characters`)
  }
  return value
}

function count (value, where, minimum) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < minimum) {
    throw new StatementError(`${where} must be an integer >= ${minimum}`)
  }
  return value + 0 === 0 ? 0 : value // "-0" reads as 0
}

function timestamp (value, where) {
  const match = typeof value === 'string' &&
    /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\.[0-9]{3}Z$/.exec(value)
  if (!match) throw new StatementError(`${where} must look like 2026-12-12T10:15:30.123Z`)
  const [year, month, day, hour, minute, second] = match.slice(1).map(Number)
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > days[month - 1] || hour > 23 || minute > 59 || second > 59) {
    throw new StatementError(`${where} is not a real date and time`)
  }
  return value
}

function statementObject (payload, what, predicateType, prefix) {
  let parsed
  try {
    parsed = loadsStrict(payload)
  } catch (error) {
    throw new StatementError(`${what} is not acceptable JSON: ${error.message}`)
  }
  object(parsed, what, ['_type', 'subject', 'predicateType', 'predicate'])
  if (parsed._type !== STATEMENT_TYPE) throw new StatementError('unexpected statement _type')
  if (parsed.predicateType !== predicateType) throw new StatementError('unexpected predicateType')
  if (!Array.isArray(parsed.subject) || parsed.subject.length !== 1) throw new StatementError('subject must contain exactly one entry')
  const subject = object(parsed.subject[0], 'subject[0]', ['name', 'digest'])
  const digest = object(subject.digest, 'subject[0].digest', ['sha256'])
  const sha256 = hex(digest.sha256, 'subject[0].digest.sha256')
  if (typeof subject.name !== 'string' || !subject.name.startsWith(prefix)) throw new StatementError(`subject name must start with ${prefix}`)
  const id = ident(subject.name.slice(prefix.length), 'subject id')
  return { parsed, sha256, id }
}

function requireCanonical (parsed, payload) {
  if (!Buffer.from(canonicalize(parsed), 'utf8').equals(payload)) throw new StatementError('payload is not in canonical form')
}

function parseStatement (payload) {
  const { parsed, sha256, id } = statementObject(payload, 'statement', PREDICATE_TYPE, ENVELOPE_PREFIX)
  const predicate = object(parsed.predicate, 'predicate',
    ['chainId', 'seq', 'prev', 'issuedAt', 'kid', 'evaluation', 'evaluator'])
  const chainId = ident(predicate.chainId, 'chainId')
  const seq = count(predicate.seq, 'seq', 1)
  let prev = predicate.prev
  if (seq === 1) {
    if (prev !== null) throw new StatementError('prev must be null when seq is 1')
  } else {
    prev = hex(prev, 'prev')
  }
  const issuedAt = timestamp(predicate.issuedAt, 'issuedAt')
  const kid = thumbprint(predicate.kid)
  const evaluation = object(predicate.evaluation, 'evaluation', ['contract', 'result', 'violationCount', 'violationsSha256'])
  const contract = object(evaluation.contract, 'evaluation.contract', ['sha256'], ['name', 'version'])
  const contractSha256 = hex(contract.sha256, 'evaluation.contract.sha256')
  if (has(contract, 'name')) text(contract.name, 'contract name')
  if (has(contract, 'version')) text(contract.version, 'contract version')
  if (evaluation.result !== 'pass' && evaluation.result !== 'fail') throw new StatementError("result must be 'pass' or 'fail'")
  const violationCount = count(evaluation.violationCount, 'violationCount', 0)
  if ((evaluation.result === 'pass') !== (violationCount === 0)) throw new StatementError('result and violationCount contradict each other')
  const violationsSha256 = hex(evaluation.violationsSha256, 'violationsSha256')
  const evaluator = object(predicate.evaluator, 'evaluator', ['name', 'version'])
  const name = text(evaluator.name, 'evaluator name')
  const version = text(evaluator.version, 'evaluator version')
  requireCanonical(parsed, payload)
  return {
    chain_id: chainId,
    envelope_id: id,
    seq,
    prev,
    issued_at: issuedAt,
    kid,
    input_sha256: sha256,
    contract_sha256: contractSha256,
    result: evaluation.result,
    violation_count: violationCount,
    violations_sha256: violationsSha256,
    evaluator: { name, version },
    record_hash: sha256Hex(payload)
  }
}

function verifyRecord (envelope, trusted) {
  const verified = verifyEnvelope(envelope, trusted) // signature first
  const record = parseStatement(verified.payload) // then the strict parse
  if (record.kid !== verified.keyid) throw new VerificationError('the kid inside the signed record does not match the key that verified it')
  return record
}

function verifyCheckpoint (envelope, trusted) {
  const verified = verifyEnvelope(envelope, trusted)
  const { parsed, sha256, id } = statementObject(verified.payload, 'checkpoint', CHECKPOINT_PREDICATE_TYPE, CHAIN_PREFIX)
  const predicate = object(parsed.predicate, 'predicate', ['chainId', 'seq', 'issuedAt', 'kid'])
  const chainId = ident(predicate.chainId, 'chainId')
  if (chainId !== id) throw new StatementError('subject chain id and chainId disagree')
  const seq = count(predicate.seq, 'seq', 1)
  const issuedAt = timestamp(predicate.issuedAt, 'issuedAt')
  const kid = thumbprint(predicate.kid)
  requireCanonical(parsed, verified.payload)
  if (kid !== verified.keyid) throw new VerificationError('the kid inside the signed checkpoint does not match the key that verified it')
  return { head: { chain_id: chainId, seq, record_hash: sha256 }, issued_at: issuedAt, kid }
}

/* ---------- chains and requests ---------- */

function verifyChain (items, trusted, { expectedChainId = null, pinnedHead = null } = {}) {
  let chainId = expectedChainId
  let previous = null
  let verified = 0
  const hashes = new Map()
  const head = () => previous === null ? null : { chain_id: previous.chain_id, seq: previous.seq, record_hash: previous.record_hash }
  const fail = (index, code, message) => ({ ok: false, verified, head: head(), error: { index, code, message } })

  for (let index = 0; index < items.length; index++) {
    let record
    try {
      record = verifyRecord(items[index], trusted)
    } catch (error) {
      return fail(index, error instanceof VerificationError ? 'signature' : 'malformed', error.message)
    }
    if (chainId === null) chainId = record.chain_id
    else if (record.chain_id !== chainId) return fail(index, 'chain_id', 'record belongs to another chain')
    if (previous === null) {
      if (record.seq !== 1) return fail(index, 'sequence', `chain must start at seq 1, found seq ${record.seq}`)
    } else {
      if (record.seq !== previous.seq + 1) return fail(index, 'sequence', `expected seq ${previous.seq + 1}, found seq ${record.seq}`)
      if (record.prev !== previous.record_hash) return fail(index, 'link', 'prev does not match the hash of the preceding record')
    }
    previous = record
    hashes.set(record.seq, record.record_hash)
    verified++
  }

  if (pinnedHead !== null) {
    if (chainId !== null && pinnedHead.chain_id !== chainId) return fail(null, 'chain_id', 'pinned head is for another chain')
    const last = previous === null ? 0 : previous.seq
    if (pinnedHead.seq > last) return fail(null, 'truncated', `chain ends at seq ${last} but a head was pinned at seq ${pinnedHead.seq}`)
    if (!hashes.has(pinnedHead.seq)) return fail(null, 'head_too_old', 'pinned head is older than the supplied segment')
    if (hashes.get(pinnedHead.seq) !== pinnedHead.record_hash) return fail(null, 'head_mismatch', `the record at seq ${pinnedHead.seq} differs from the pinned head`)
  }

  if (items.length === 0) return fail(null, 'empty', 'the chain contains no records')
  return { ok: true, verified, head: head(), error: null }
}

function checkpointHead (envelope, trusted) {
  try {
    const checkpoint = verifyCheckpoint(envelope, trusted)
    return [checkpoint.head, { ok: true, seq: checkpoint.head.seq, issued_at: checkpoint.issued_at, kid: checkpoint.kid }]
  } catch (error) {
    return [null, { ok: false, error: error.message }]
  }
}

function pinnedFrom (data, trusted) {
  if (has(data, 'pinned_head') && has(data, 'checkpoint')) throw new InputError('invalid_request', 'give pinned_head or checkpoint, not both')
  if (has(data, 'pinned_head')) {
    const pin = data.pinned_head
    if (!isObject(pin) || Object.keys(pin).sort().join() !== 'chain_id,record_hash,seq' ||
        typeof pin.chain_id !== 'string' || !Number.isInteger(pin.seq) || pin.seq < 1 ||
        typeof pin.record_hash !== 'string' || !/^[0-9a-f]{64}$/.test(pin.record_hash)) {
      throw new InputError('invalid_request', 'pinned_head must be {chain_id, seq, record_hash} with a 64-character lowercase hex hash')
    }
    return [{ chain_id: pin.chain_id, seq: pin.seq, record_hash: pin.record_hash }, null]
  }
  if (has(data, 'checkpoint')) return checkpointHead(data.checkpoint, trusted)
  return [null, null]
}

// The same request and answer as POST /verify. `defaultKeys` is a Map from key
// id to KeyObject, used when the request names no trusted_keys.
function verifyRequest (data, defaultKeys = new Map(), maxRecords = MAX_VERIFY_RECORDS) {
  if (!isObject(data)) throw new InputError('invalid_body', 'body must be an object')
  if (Object.keys(data).some((key) => !VERIFY_FIELDS.includes(key))) throw new InputError('invalid_field', 'unknown fields')
  const modes = ['envelope', 'chain', 'bundle'].filter((mode) => has(data, mode))
  if (modes.length !== 1) throw new InputError('invalid_request', 'give exactly one of envelope, chain or bundle')
  const mode = modes[0]
  const trusted = has(data, 'trusted_keys') ? keysFrom(data.trusted_keys) : new Map(defaultKeys)
  let expectedChain = has(data, 'chain_id') ? data.chain_id : null
  if (expectedChain !== null && typeof expectedChain !== 'string') throw new InputError('invalid_request', 'chain_id must be a string')

  let response
  if (mode === 'envelope') {
    if (has(data, 'pinned_head') || has(data, 'checkpoint')) throw new InputError('invalid_request', 'pinned_head and checkpoint apply to chains and bundles')
    try {
      response = { ok: true, record: verifyRecord(data.envelope, trusted), error: null }
    } catch (error) {
      const code = error instanceof VerificationError ? 'signature' : 'malformed'
      response = { ok: false, record: null, error: { code, message: error.message } }
    }
  } else {
    let items
    let bundleCheckpoint = null
    if (mode === 'chain') {
      items = data.chain
      if (!Array.isArray(items)) throw new InputError('invalid_request', 'chain must be a list of envelopes')
    } else {
      const bundle = data.bundle
      if (!isObject(bundle) || Object.keys(bundle).some((key) => !BUNDLE_FIELDS.includes(key)) ||
          bundle.bundle_version !== 1 || !Array.isArray(bundle.attestations) || typeof bundle.chain_id !== 'string') {
        throw new InputError('invalid_bundle', 'bundle must be a version 1 bundle with chain_id and attestations')
      }
      items = bundle.attestations
      bundleCheckpoint = bundle.checkpoint === undefined ? null : bundle.checkpoint
      expectedChain = expectedChain || bundle.chain_id
    }
    if (items.length > maxRecords) throw new InputError('too_many_records', `at most ${maxRecords} records per request`)
    let [pinned, report] = pinnedFrom(data, trusted)
    if (pinned === null && bundleCheckpoint !== null && !has(data, 'pinned_head') && !has(data, 'checkpoint')) {
      [pinned, report] = checkpointHead(bundleCheckpoint, trusted)
    }
    const result = verifyChain(items, trusted, { expectedChainId: expectedChain, pinnedHead: pinned })
    response = { ok: result.ok, mode, verified: result.verified, head: result.head, error: result.error, checkpoint: report }
    if (result.ok && report !== null && !report.ok) {
      response.ok = false
      response.error = { index: null, code: 'checkpoint', message: report.error }
    }
  }
  response.mode = mode
  response.trusted_key_ids = [...trusted.keys()].sort()
  return response
}

/* ---------- command line ---------- */

const USAGE = 'usage: node verify.js FILE --key KEYFILE [--key ...] [--checkpoint FILE | --pinned-head FILE] [--chain-id ID]\n' +
  'Verifies a ChainThread bundle, chain or attestation offline, trusting only the keys given.\n' +
  'Exit codes: 0 verified, 1 did not verify, 2 usage error or unreadable input.\n'

class Problem extends Error {}

// Printable text for the terminal: messages can quote data.
function clean (value, limit = 300) {
  const out = String(value).replace(/[^\p{L}\p{M}\p{N}\p{P}\p{S} ]/gu, '?')
  return out.length <= limit ? out : out.slice(0, limit - 3) + '...'
}

function parseArguments (argv) {
  const options = { file: null, keys: [], checkpoint: null, pinnedHead: null, chainId: null, help: false }
  const names = { '--key': 'keys', '--checkpoint': 'checkpoint', '--pinned-head': 'pinnedHead', '--chain-id': 'chainId' }
  for (let i = 0; i < argv.length; i++) {
    let argument = argv[i]
    let value = null
    if (argument === '-h' || argument === '--help') { options.help = true; continue }
    if (argument.startsWith('--') && argument.includes('=')) {
      value = argument.slice(argument.indexOf('=') + 1)
      argument = argument.slice(0, argument.indexOf('='))
    }
    if (has(names, argument)) {
      if (value === null) {
        value = argv[++i]
        if (value === undefined || (value.startsWith('-') && value !== '-')) throw new Problem(`${argument} needs a value`)
      }
      if (argument === '--key') options.keys.push(value)
      else options[names[argument]] = value
    } else if (argument.startsWith('-') && argument !== '-') {
      throw new Problem(`unknown option ${argument}`)
    } else if (options.file === null) {
      options.file = argument
    } else {
      throw new Problem('give exactly one input file')
    }
  }
  if (!options.help && options.file === null) throw new Problem('no input file given')
  return options
}

function readBytes (path) {
  const handle = path === '-' ? 0 : fs.openSync(path, 'r')
  try {
    const chunks = []
    let total = 0
    const buffer = Buffer.alloc(1 << 16)
    for (;;) {
      let read
      try {
        read = fs.readSync(handle, buffer, 0, buffer.length, null)
      } catch (error) {
        if (error.code === 'EOF') break
        if (error.code === 'EAGAIN') continue
        throw error
      }
      if (read === 0) break
      chunks.push(Buffer.from(buffer.subarray(0, read)))
      total += read
      if (total > MAX_FILE_BYTES) break
    }
    return Buffer.concat(chunks)
  } finally {
    if (handle !== 0) fs.closeSync(handle)
  }
}

function readJson (path, what, io) {
  let data
  try {
    data = io.read(path)
  } catch (error) {
    throw new Problem(`cannot read ${what} '${path}': ${error.code || error.message}`)
  }
  if (data.length > io.maxFileBytes) throw new Problem(`${what} '${path}' is larger than ${io.maxFileBytes / (1024 * 1024)} MiB`)
  let value
  try {
    value = loadsStrict(data)
  } catch (error) {
    const bom = data.length >= 2 && ((data[0] === 0xEF && data[1] === 0xBB) || (data[0] === 0xFF && data[1] === 0xFE) || (data[0] === 0xFE && data[1] === 0xFF))
    const hint = bom ? ' (the file starts with a byte order mark: save it as UTF-8 without BOM)' : ''
    throw new Problem(`${what} '${path}' is not acceptable JSON: ${clean(error.message)}${hint}`)
  }
  // A file saved from a failed request holds the server's error, not data.
  if (isObject(value) && Object.keys(value).join() === 'error' && isObject(value.error) &&
      has(value.error, 'code') && has(value.error, 'message')) {
    const advice = value.error.code === 'unauthorized' ? ' Fetch it again with a valid API key.' : ''
    throw new Problem(`${what} '${path}' holds an error reply from the server, not the data: ` +
      `${clean(value.error.code)}: ${clean(value.error.message)}.${advice}`)
  }
  return value
}

function jwks (value, path) {
  if (isObject(value) && Array.isArray(value.keys)) return value.keys
  if (isObject(value) && has(value, 'kty')) return [value]
  if (Array.isArray(value)) return value
  throw new Problem(`key file '${path}' must hold a public JWK, a JWK set or a list of JWKs`)
}

const unwrap = (value, name) => isObject(value) && has(value, name) ? value[name] : value

function detectMode (document) {
  if (Array.isArray(document)) return 'chain'
  if (isObject(document) && has(document, 'bundle_version')) return 'bundle'
  if (isObject(document) && has(document, 'payloadType') && has(document, 'signatures')) return 'envelope'
  throw new Problem('the file is not a bundle, a list of attestations or a single attestation')
}

function completeness (mode, document, external) {
  if (external) {
    return { basis: 'external', note: 'Checked against a checkpoint or head you supplied, so a chain cut short or rewritten before that point would be caught.' }
  }
  if (mode === 'bundle' && isObject(document) && document.checkpoint !== undefined && document.checkpoint !== null) {
    return { basis: 'bundle', note: 'Checked only against the checkpoint inside the bundle. Whoever made the bundle could have cut the chain and signed a new checkpoint, so this does not prove the chain is complete. Save a checkpoint outside the server and pass it with --checkpoint.' }
  }
  if (mode === 'envelope') return { basis: 'none', note: 'A single attestation says nothing about the rest of its chain.' }
  return { basis: 'none', note: 'No checkpoint was available, so completeness was not checked.' }
}

function bundleKeyIds (bundle) {
  const ids = []
  for (const jwk of isObject(bundle) && Array.isArray(bundle.keys) ? bundle.keys : []) {
    try {
      ids.push(publicKeyFromJwk(jwk)[0])
    } catch (error) { /* an unreadable key in a bundle is simply not listed */ }
  }
  return ids
}

function summary (result) {
  if (result.ok) {
    if (result.mode === 'envelope') return `VERIFIED: attestation ${result.record.seq} of chain ${clean(result.record.chain_id)}, signed by a trusted key`
    return `VERIFIED: ${result.verified} record(s) of chain ${clean(result.head.chain_id)}, head at sequence ${result.head.seq}`
  }
  const error = result.error
  const where = error.index === undefined || error.index === null ? '' : `record ${error.index + 1}: `
  return `NOT VERIFIED: ${where}${clean(error.code)}: ${clean(error.message)}`
}

const defaultIo = () => ({
  out: (text) => process.stdout.write(text),
  err: (text) => process.stderr.write(text),
  read: readBytes,
  maxFileBytes: MAX_FILE_BYTES
})

// Returns the exit code.
function main (argv, io = defaultIo()) {
  let options, document, mode, result
  try {
    options = parseArguments(argv)
    if (options.help) { io.out(USAGE); return 0 }
    if (options.keys.length === 0) {
      throw new Problem('at least one --key is required: say which public key you trust (keys inside the bundle are never trusted automatically)')
    }
    if (options.checkpoint && options.pinnedHead) throw new Problem('give --checkpoint or --pinned-head, not both')
    document = readJson(options.file, 'input', io)
    mode = detectMode(document)
    const request = { [mode]: document }
    const trusted = []
    for (const path of options.keys) trusted.push(...jwks(readJson(path, 'key file', io), path))
    request.trusted_keys = trusted
    if (options.checkpoint) request.checkpoint = unwrap(readJson(options.checkpoint, 'checkpoint file', io), 'checkpoint')
    if (options.pinnedHead) request.pinned_head = unwrap(readJson(options.pinnedHead, 'pinned head file', io), 'head')
    if (options.chainId) request.chain_id = options.chainId
    result = verifyRequest(request)
  } catch (error) {
    if (!(error instanceof Problem || error instanceof InputError)) throw error
    io.err(`chainthread-verify: ${clean(error.message, 600)}\n`)
    return 2
  }
  result.completeness = completeness(mode, document, Boolean(options.checkpoint || options.pinnedHead))
  if (mode === 'bundle') result.bundle_key_ids = bundleKeyIds(document)
  io.out(JSON.stringify(result, null, 2) + '\n')
  io.err(summary(result) + '\n')
  if (result.ok && result.completeness.basis !== 'external' && mode !== 'envelope') io.err(`NOTE: ${result.completeness.note}\n`)
  return result.ok ? 0 : 1
}

module.exports = { InputError, canonicalize, loadsStrict, main, readBytes, verifyRequest }

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2))
}
