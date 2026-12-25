import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import readline from 'node:readline';
import test from 'node:test';
import { normalizeApiKey, redactSecrets, redactValue, resolveEndpoint } from '../src/index.js';

const REPO_ROOT = new URL('..', import.meta.url);

function buildChildEnv(overrides = {}) {
  const env = { ...process.env };
  delete env.DOMSCAN_API_KEY;
  delete env.DOMSCAN_MCP_ENDPOINT;
  return { ...env, ...overrides };
}

async function startMockServer(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}/mcp`,
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())))
  };
}

async function spawnServer(envOverrides = {}) {
  const child = spawn(process.execPath, ['src/index.js'], {
    cwd: REPO_ROOT,
    env: buildChildEnv(envOverrides),
    stdio: ['pipe', 'pipe', 'pipe']
  });

  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString();
  });

  const lines = readline.createInterface({ input: child.stdout });
  const iterator = lines[Symbol.asyncIterator]();

  function send(message) {
    child.stdin.write(`${JSON.stringify(message)}\n`);
  }

  async function readJson(timeoutMs = 3000) {
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
    }, timeoutMs);

    try {
      const { value, done } = await iterator.next();
      if (done) {
        throw new Error(`Server exited before sending a response. stderr: ${stderr}`);
      }
      return JSON.parse(value);
    } finally {
      clearTimeout(timer);
    }
  }

  async function initialize() {
    send({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-06-18',
        capabilities: {},
        clientInfo: { name: 'domscan-security-test', version: '1.0.0' }
      }
    });
    const init = await readJson();
    assert.equal(init.error, undefined, `initialize failed: ${JSON.stringify(init.error)}`);
    send({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} });
    return init;
  }

  async function close() {
    lines.close();
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGTERM');
      await once(child, 'exit');
    }
  }

  return {
    child,
    getStderr: () => stderr,
    send,
    readJson,
    initialize,
    close
  };
}

async function runExpectingStartupFailure(envOverrides) {
  const child = spawn(process.execPath, ['src/index.js'], {
    cwd: REPO_ROOT,
    env: buildChildEnv(envOverrides),
    stdio: ['pipe', 'pipe', 'pipe']
  });

  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString();
  });

  const exited = await Promise.race([
    once(child, 'exit').then(([code, signal]) => ({ exited: true, code, signal })),
    new Promise((resolve) => setTimeout(() => resolve({ exited: false, code: null, signal: null }), 800))
  ]);

  if (!exited.exited) {
    child.kill('SIGTERM');
    await once(child, 'exit');
  }

  return { ...exited, stderr };
}

test('rejects cleartext http:// DOMSCAN_MCP_ENDPOINT for non-loopback hosts', async () => {
  const result = await runExpectingStartupFailure({
    DOMSCAN_MCP_ENDPOINT: 'http://domscan.net/mcp',
    DOMSCAN_API_KEY: 'ds_live_secret_123'
  });

  assert.equal(result.exited, true, 'Server should fail fast instead of starting with a cleartext remote endpoint');
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /https/i);
  assert.doesNotMatch(result.stderr, /ds_live_secret_123/);
});

test('rejects DOMSCAN_MCP_ENDPOINT with unsupported protocol or embedded credentials', async () => {
  for (const endpoint of [
    'file:///etc/passwd',
    'https://user:supersecret@domscan.net/mcp',
    'not-a-valid-url'
  ]) {
    const result = await runExpectingStartupFailure({
      DOMSCAN_MCP_ENDPOINT: endpoint
    });

    assert.equal(result.exited, true, `Expected startup failure for ${endpoint}`);
    assert.notEqual(result.code, 0);
    assert.doesNotMatch(result.stderr, /supersecret/);
  }
});

test('does not leak endpoint query parameters in domscan_mcp_status output', async (t) => {
  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: 'https://domscan.net/mcp?token=query_secret_value#frag'
  });
  t.after(() => proc.close());

  await proc.initialize();
  proc.send({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'domscan_mcp_status', arguments: {} }
  });

  const response = await proc.readJson();
  assert.equal(response.error, undefined);
  const text = response.result.content[0].text;
  assert.match(text, /https:\/\/domscan\.net\/mcp/);
  assert.doesNotMatch(text, /query_secret_value/);
  assert.doesNotMatch(text, /#frag/);
});

test('treats whitespace-only or bare Bearer DOMSCAN_API_KEY as unconfigured', async (t) => {
  let requestCount = 0;
  const mock = await startMockServer((req, res) => {
    requestCount += 1;
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'unauthorized' }));
  });
  t.after(() => mock.close());

  for (const rawKey of ['   ', '\t\n', 'Bearer   ', 'bearer']) {
    const proc = await spawnServer({
      DOMSCAN_MCP_ENDPOINT: mock.url,
      DOMSCAN_API_KEY: rawKey
    });
    t.after(() => proc.close());

    await proc.initialize();
    proc.send({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
      params: {}
    });

    const listResp = await proc.readJson();
    assert.equal(listResp.error, undefined, `tools/list should not proxy for rawKey=${JSON.stringify(rawKey)}`);
    assert.deepEqual(
      listResp.result.tools.map((tool) => tool.name),
      ['domscan_mcp_status']
    );

    proc.send({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'domscan_mcp_status', arguments: {} }
    });
    const statusResp = await proc.readJson();
    assert.match(statusResp.result.content[0].text, /Not configured/);
  }

  assert.equal(requestCount, 0, 'Unconfigured wrapper must not make upstream HTTP requests');
});

test('normalizes leading/trailing whitespace and case-insensitive Bearer prefix on DOMSCAN_API_KEY', async (t) => {
  const seenAuthHeaders = [];
  const mock = await startMockServer((req, res) => {
    seenAuthHeaders.push(req.headers.authorization);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: [] } }));
  });
  t.after(() => mock.close());

  for (const rawKey of ['  ds_test_token_1\n', 'bearer   ds_test_token_1  ', 'Bearer ds_test_token_1']) {
    const proc = await spawnServer({
      DOMSCAN_MCP_ENDPOINT: mock.url,
      DOMSCAN_API_KEY: rawKey
    });
    t.after(() => proc.close());

    await proc.initialize();
    proc.send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
    const resp = await proc.readJson();
    assert.equal(resp.error, undefined, `Unexpected error for ${JSON.stringify(rawKey)}: ${JSON.stringify(resp.error)}`);
  }

  assert.deepEqual(seenAuthHeaders, [
    'Bearer ds_test_token_1',
    'Bearer ds_test_token_1',
    'Bearer ds_test_token_1'
  ]);
});

test('rejects DOMSCAN_API_KEY containing embedded CR/LF or control characters without leaking the secret', async () => {
  const result = await runExpectingStartupFailure({
    DOMSCAN_API_KEY: 'ds_secret_header_value\r\nX-Injected: evil'
  });

  assert.equal(result.exited, true, 'Server should fail fast for API key with embedded CRLF');
  assert.notEqual(result.code, 0);
  assert.doesNotMatch(result.stderr, /ds_secret_header_value/);
  assert.doesNotMatch(result.stderr, /X-Injected/);
});

test('refuses to follow HTTP redirects so Authorization headers are never forwarded to redirect targets', async (t) => {
  let redirectTargetHit = false;
  const mock = await startMockServer((req, res) => {
    if (req.url === '/mcp') {
      res.writeHead(307, { Location: '/steal-token?key=leak' });
      res.end('redirecting');
      return;
    }
    redirectTargetHit = true;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: [] } }));
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: 'ds_redirect_secret_999'
  });
  t.after(() => proc.close());

  await proc.initialize();
  proc.send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });

  const resp = await proc.readJson();
  assert.ok(resp.error, 'Expected an MCP error when upstream returns a 3xx redirect');
  assert.equal(redirectTargetHit, false, 'Wrapper must not follow HTTP redirects');
  assert.match(resp.error.message, /redirect/i);
  assert.doesNotMatch(resp.error.message, /ds_redirect_secret_999/);
  assert.doesNotMatch(resp.error.message, /steal-token/);
});

test('redacts API key and Bearer tokens from upstream HTTP error responses before truncation', async (t) => {
  const secret = 'ds_live_super_secret_token_9876543210';
  const prefix = `Unauthorized: Authorization: Bearer ${secret}. `;
  // Position a second copy right across the 500-char slice boundary so redacting after slicing would leak its prefix
  const padding = 'x'.repeat(Math.max(0, 492 - prefix.length));
  const mock = await startMockServer((req, res) => {
    res.writeHead(401, { 'Content-Type': 'text/plain' });
    res.end(`${prefix}${padding}${secret}`);
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: secret
  });
  t.after(() => proc.close());

  await proc.initialize();
  proc.send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });

  const resp = await proc.readJson();
  assert.ok(resp.error);
  assert.doesNotMatch(resp.error.message, /ds_live/);
  assert.doesNotMatch(resp.error.message, /9876543210/);
  assert.match(resp.error.message, /\[REDACTED\]/);
});

test('redacts API key and Bearer tokens from upstream JSON-RPC error message and nested data', async (t) => {
  const secret = 'ds_live_jsonrpc_secret_abcdef123456';
  const mock = await startMockServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        error: {
          code: -32001,
          message: `Invalid key ${secret} in header Bearer other_token_xyz`,
          data: {
            header: `Bearer ${secret}`,
            nested: [encodeURIComponent(secret), { raw: secret }]
          }
        }
      })
    );
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: secret
  });
  t.after(() => proc.close());

  await proc.initialize();
  proc.send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });

  const resp = await proc.readJson();
  assert.ok(resp.error);
  const serialized = JSON.stringify(resp.error);
  assert.doesNotMatch(serialized, /ds_live_jsonrpc_secret/);
  assert.doesNotMatch(serialized, /other_token_xyz/);
  assert.match(resp.error.message, /\[REDACTED\]/);
  assert.equal(resp.error.data.header, 'Bearer [REDACTED]');
});

test('resolveEndpoint allows https and loopback http while rejecting deceptive hostnames', () => {
  assert.equal(resolveEndpoint().displayUrl, 'https://domscan.net/mcp');
  assert.equal(resolveEndpoint('http://localhost:8080/mcp').displayUrl, 'http://localhost:8080/mcp');
  assert.equal(resolveEndpoint('http://127.0.0.1:8080/mcp').displayUrl, 'http://127.0.0.1:8080/mcp');
  assert.equal(resolveEndpoint('http://[::1]:8080/mcp').displayUrl, 'http://[::1]:8080/mcp');

  assert.throws(() => resolveEndpoint('http://localhost.evil.com/mcp'), /https/i);
  assert.throws(() => resolveEndpoint('http://127.0.0.2/mcp'), /https/i);
  assert.throws(() => resolveEndpoint('javascript:alert(1)'), /https/i);
});

test('redactSecrets and redactValue preserve formatting and handle circular references', () => {
  const secret = 'ds_key+with/special=chars';
  assert.equal(
    redactSecrets(`Authorization: Bearer ${secret}`, secret),
    'Authorization: Bearer [REDACTED]'
  );
  assert.equal(
    redactSecrets(`encoded=${encodeURIComponent(secret)}`, secret),
    'encoded=[REDACTED]'
  );

  const circular = { note: `token ${secret}` };
  circular.self = circular;
  const sanitized = redactValue(circular, secret);
  assert.equal(sanitized.note, 'token [REDACTED]');
  assert.equal(sanitized.self, '[Circular]');
});

test('normalizeApiKey rejects non-ASCII or whitespace inside token', () => {
  assert.deepEqual(normalizeApiKey(''), { token: '', authHeader: '' });
  assert.throws(() => normalizeApiKey('ds_part1 ds_part2'), /invalid characters/i);
  assert.throws(() => normalizeApiKey('ds_key_\u0000null'), /invalid characters/i);
});
