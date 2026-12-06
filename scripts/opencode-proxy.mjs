import http from 'node:http'
import https from 'node:https'

const KEY = process.env.OPENCODE_KEY
const TARGET = 'https://opencode.ai/zen/go'
const MODEL = 'deepseek-v4.1-flash'
const PORT = Number(process.env.OPENCODE_PROXY_PORT ?? 11435)

if (!KEY) {
  console.error('OPENCODE_KEY missing')
  process.exit(1)
}

const server = http.createServer((req, res) => {
  if (req.method === 'GET' && req.url.startsWith('/v1/models')) {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ object: 'list', data: [{ id: MODEL, object: 'model' }] }))
    return
  }
  if (req.method === 'POST' && req.url.startsWith('/v1/chat/completions')) {
    let body = ''
    req.on('data', (chunk) => { body += chunk })
    req.on('end', () => {
      const upstream = https.request(`${TARGET}/v1/chat/completions`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'authorization': `Bearer ${KEY}`,
          'x-opencode-session': 'rakazo-control-plane-demo',
          'user-agent': 'rakazo-cc/1.0',
        },
      }, (r) => {
        res.writeHead(r.statusCode ?? 502, r.headers)
        r.pipe(res)
      })
      upstream.on('error', (error) => {
        res.writeHead(502)
        res.end(String(error))
      })
      upstream.end(body)
    })
    return
  }
  res.writeHead(404)
  res.end('not found')
})

server.listen(PORT, '127.0.0.1', () => console.log(`opencode proxy on ${PORT}`))
