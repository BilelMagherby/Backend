import { after, before, test } from 'node:test'
import assert from 'node:assert/strict'

const originalEnvironment = Object.fromEntries(
  ['DATABASE_URL', 'BLOB_READ_WRITE_TOKEN', 'NODE_ENV', 'VERCEL'].map((key) => [key, process.env[key]])
)
const databaseUrl = 'postgres://taskflow:test@127.0.0.1:1/taskflow'
let server
let baseUrl

before(async () => {
  process.env.DATABASE_URL = databaseUrl
  process.env.BLOB_READ_WRITE_TOKEN = 'test'
  process.env.NODE_ENV = 'production'
  process.env.VERCEL = '1'
  const { createAppServer } = await import('../src/server.js')
  server = createAppServer()
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  baseUrl = `http://127.0.0.1:${server.address().port}`
})

after(async () => {
  await new Promise((resolve) => server.close(resolve))
  for (const [key, value] of Object.entries(originalEnvironment)) {
    if (value === undefined) delete process.env[key]
    else process.env[key] = value
  }
})

test('does not silently switch production from Postgres to temporary SQLite', async () => {
  const response = await fetch(`${baseUrl}/api/health`)
  const body = await response.json()

  assert.equal(response.status, 503)
  assert.match(body.error, /connect|closed|ECONNREFUSED/i)
  assert.equal(process.env.DATABASE_URL, databaseUrl)
})
