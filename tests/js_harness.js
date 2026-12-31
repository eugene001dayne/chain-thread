'use strict'
// Test helper: runs the JavaScript verifier on many inputs in one Node process.
//     node js_harness.js REQUEST.json
// REQUEST is {"files": {name: base64}, "cases": [{"argv": [...]}]}. The verifier
// reads the named files from memory. Writes [{code, out, err}, ...] to stdout.

const fs = require('fs')
const verifier = require('../sdk-js/verify.js')

const { files, cases } = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'))
const contents = new Map(Object.entries(files).map(([name, data]) => [name, Buffer.from(data, 'base64')]))
const read = (name) => {
  if (!contents.has(name)) throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
  return contents.get(name)
}
const results = cases.map(({ argv }) => {
  let out = ''
  let err = ''
  const io = { out: (text) => { out += text }, err: (text) => { err += text }, read, maxFileBytes: 64 * 1024 * 1024 }
  try {
    return { code: verifier.main(argv, io), out, err }
  } catch (error) {
    return { code: 'crash', out, err: String((error && error.stack) || error) }
  }
})
process.stdout.write(JSON.stringify(results))
