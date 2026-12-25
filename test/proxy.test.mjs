import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import readline from 'node:readline';
import test from 'node:test';
import {
  createSseParser,
  parseSseJson,
  parseTimeoutMs,
  readBoundedText,
  readSseResponse
} from '../src/index.js';

const REPO_ROOT = new URL('..', import.meta.url);

function buildChildEnv(overrides = {}) {
  const env = { ...process.env };
  delete env.DOMSCAN_API_KEY;
  delete env.DOMSCAN_MCP_ENDPOINT;
  delete env.DOMSCAN_TIMEOUT_MS;
  return { ...env, ...overrides };
}

async function readBody(req) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk.toString();
  }
  return JSON.parse(raw);
}

async function startMockServer(handler) {
  const sockets = new Set();
  const server = http.createServer(handler);
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}/mcp`,
    close: () =>
      new Promise((resolve, reject) => {
        for (const socket of sockets) {
          socket.destroy();
        }
        server.close((err) => (err ? reject(err) : resolve()));
      })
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

  async function readJson(timeoutMs = 2000) {
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error(`Timed out after ${timeoutMs}ms waiting for server response. stderr: ${stderr}`));
      }, timeoutMs);
    });

    try {
      const { value, done } = await Promise.race([iterator.next(), timeout]);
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
        clientInfo: { name: 'domscan-proxy-test', version: '1.0.0' }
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

  return { child, send, readJson, initialize, close, getStderr: () => stderr };
}

test('parses SSE response starting directly with data: without an event: line', async (t) => {
  const mock = await startMockServer(async (req, res) => {
    const body = await readBody(req);
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
    res.end(
      `data: ${JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { content: [{ type: 'text', text: 'ok-data-only' }] } })}\n\n`
    );
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: 'ds_test_key'
  });
  t.after(() => proc.close());

  await proc.initialize();
  proc.send({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'dns_lookup', arguments: { domain: 'example.com' } }
  });

  const resp = await proc.readJson();
  assert.equal(resp.error, undefined, `Unexpected error: ${JSON.stringify(resp.error)}`);
  assert.equal(resp.result.content[0].text, 'ok-data-only');
});

test('parses SSE response with CRLF delimiters, comments, and preceding notifications', async (t) => {
  const mock = await startMockServer(async (req, res) => {
    const body = await readBody(req);
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    res.end(
      [
        ': keepalive',
        '',
        'event: message',
        `data: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/progress', params: { progress: 1, total: 2 } })}`,
        '',
        'event: message',
        `data: ${JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { content: [{ type: 'text', text: 'final-result' }] } })}`,
        '',
        ''
      ].join('\r\n')
    );
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: 'ds_test_key'
  });
  t.after(() => proc.close());

  await proc.initialize();
  proc.send({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'ssl_audit', arguments: { domain: 'example.com' } }
  });

  const resp = await proc.readJson();
  assert.equal(resp.error, undefined, `Unexpected error: ${JSON.stringify(resp.error)}`);
  assert.equal(resp.result?.content?.[0]?.text, 'final-result');
});

test('resolves keep-alive SSE response immediately once matching JSON-RPC response arrives', async (t) => {
  const mock = await startMockServer(async (req, res) => {
    const body = await readBody(req);
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    res.write(
      `event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { content: [{ type: 'text', text: 'streamed-ok' }] } })}\n\n`
    );
    // Intentionally keep the HTTP response open to simulate keep-alive SSE
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: 'ds_test_key'
  });
  t.after(() => proc.close());

  await proc.initialize();
  proc.send({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'whois_lookup', arguments: { domain: 'example.com' } }
  });

  const resp = await proc.readJson(800);
  assert.equal(resp.error, undefined);
  assert.equal(resp.result.content[0].text, 'streamed-ok');
});

test('uses unique monotonic JSON-RPC request IDs across concurrent requests', async (t) => {
  const seenIds = [];
  const mock = await startMockServer(async (req, res) => {
    const body = await readBody(req);
    seenIds.push(body.id);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { tools: [] } }));
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: 'ds_test_key'
  });
  t.after(() => proc.close());

  await proc.initialize();
  for (let i = 2; i <= 7; i += 1) {
    proc.send({ jsonrpc: '2.0', id: i, method: 'tools/list', params: {} });
  }

  for (let i = 2; i <= 7; i += 1) {
    const resp = await proc.readJson();
    assert.equal(resp.error, undefined);
  }

  assert.equal(seenIds.length, 6);
  assert.equal(new Set(seenIds).size, 6, `Expected unique upstream JSON-RPC ids, got: ${JSON.stringify(seenIds)}`);
});

test('aborts stalled upstream requests after DOMSCAN_TIMEOUT_MS and returns RequestTimeout error', async (t) => {
  let abortedOnServer = false;
  const mock = await startMockServer((req, res) => {
    req.on('close', () => {
      abortedOnServer = true;
    });
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    res.write(': keepalive\n\n');
    // Stall without sending a JSON-RPC response
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: 'ds_test_key',
    DOMSCAN_TIMEOUT_MS: '150'
  });
  t.after(() => proc.close());

  await proc.initialize();
  proc.send({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'slow_scan', arguments: {} }
  });

  const resp = await proc.readJson(1000);
  assert.ok(resp.error, 'Expected timeout error response');
  assert.equal(resp.error.code, -32001);
  assert.match(resp.error.message, /timed out/i);

  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.equal(abortedOnServer, true, 'Timed-out upstream request should be aborted');
});

test('cancels in-flight upstream HTTP request when MCP client sends notifications/cancelled', async (t) => {
  let upstreamStarted;
  const startedPromise = new Promise((resolve) => {
    upstreamStarted = resolve;
  });
  let upstreamAborted;
  const abortedPromise = new Promise((resolve) => {
    upstreamAborted = resolve;
  });

  const mock = await startMockServer((req, res) => {
    req.on('close', () => {
      if (!res.writableEnded) {
        upstreamAborted(true);
      }
    });
    upstreamStarted();
    // Hold open without responding
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: 'ds_test_key',
    DOMSCAN_TIMEOUT_MS: '10000'
  });
  t.after(() => proc.close());

  await proc.initialize();
  proc.send({
    jsonrpc: '2.0',
    id: 42,
    method: 'tools/call',
    params: { name: 'slow_scan', arguments: {} }
  });

  await startedPromise;
  proc.send({
    jsonrpc: '2.0',
    method: 'notifications/cancelled',
    params: { requestId: 42, reason: 'User cancelled' }
  });

  const aborted = await Promise.race([
    abortedPromise,
    new Promise((resolve) => setTimeout(() => resolve(false), 800))
  ]);
  assert.equal(aborted, true, 'Upstream HTTP request should abort promptly on notifications/cancelled');
});

test('returns structured InternalError on malformed or null upstream JSON response', async (t) => {
  let count = 0;
  const mock = await startMockServer(async (req, res) => {
    await readBody(req);
    count += 1;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(count === 1 ? 'null' : '<html>bad gateway</html>');
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: 'ds_test_key'
  });
  t.after(() => proc.close());

  await proc.initialize();

  proc.send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  const resp1 = await proc.readJson();
  assert.ok(resp1.error);
  assert.equal(resp1.error.code, -32603);
  assert.match(resp1.error.message, /invalid JSON-RPC/i);

  proc.send({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} });
  const resp2 = await proc.readJson();
  assert.ok(resp2.error);
  assert.equal(resp2.error.code, -32603);
  assert.match(resp2.error.message, /invalid JSON/i);
});

test('forwards pagination cursors and supports resources/read and prompts/get', async (t) => {
  const received = [];
  const mock = await startMockServer(async (req, res) => {
    const body = await readBody(req);
    received.push({ method: body.method, params: body.params });

    let result;
    if (body.method === 'tools/list') {
      result = body.params?.cursor === 'page2'
        ? { tools: [{ name: 'whois_lookup', inputSchema: { type: 'object' } }] }
        : { tools: [{ name: 'dns_lookup', inputSchema: { type: 'object' } }], nextCursor: 'page2' };
    } else if (body.method === 'resources/list') {
      result = { resources: [], nextCursor: body.params?.cursor ? undefined : 'r2' };
    } else if (body.method === 'resources/read') {
      result = { contents: [{ uri: body.params.uri, mimeType: 'text/plain', text: 'resource-body' }] };
    } else if (body.method === 'prompts/get') {
      result = {
        messages: [{ role: 'user', content: { type: 'text', text: `prompt:${body.params.name}` } }]
      };
    } else {
      result = {};
    }

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
  });
  t.after(() => mock.close());

  const proc = await spawnServer({
    DOMSCAN_MCP_ENDPOINT: mock.url,
    DOMSCAN_API_KEY: 'ds_test_key'
  });
  t.after(() => proc.close());

  await proc.initialize();

  // Page 1 includes domscan_mcp_status
  proc.send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  const page1 = await proc.readJson();
  assert.deepEqual(
    page1.result.tools.map((tool) => tool.name),
    ['domscan_mcp_status', 'dns_lookup']
  );
  assert.equal(page1.result.nextCursor, 'page2');

  // Page 2 forwards cursor and does NOT duplicate domscan_mcp_status
  proc.send({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: { cursor: 'page2' } });
  const page2 = await proc.readJson();
  assert.deepEqual(
    page2.result.tools.map((tool) => tool.name),
    ['whois_lookup']
  );

  // resources/list forwards cursor
  proc.send({ jsonrpc: '2.0', id: 4, method: 'resources/list', params: { cursor: 'r2' } });
  const resList = await proc.readJson();
  assert.equal(resList.error, undefined);

  // resources/read is registered and forwarded
  proc.send({ jsonrpc: '2.0', id: 5, method: 'resources/read', params: { uri: 'domscan://docs/dns' } });
  const resRead = await proc.readJson();
  assert.equal(resRead.error, undefined, `resources/read failed: ${JSON.stringify(resRead.error)}`);
  assert.equal(resRead.result.contents[0].text, 'resource-body');

  // prompts/get is registered and forwarded
  proc.send({
    jsonrpc: '2.0',
    id: 6,
    method: 'prompts/get',
    params: { name: 'domain_audit', arguments: { domain: 'example.com' } }
  });
  const promptGet = await proc.readJson();
  assert.equal(promptGet.error, undefined, `prompts/get failed: ${JSON.stringify(promptGet.error)}`);
  assert.equal(promptGet.result.messages[0].content.text, 'prompt:domain_audit');

  assert.deepEqual(received, [
    { method: 'tools/list', params: {} },
    { method: 'tools/list', params: { cursor: 'page2' } },
    { method: 'resources/list', params: { cursor: 'r2' } },
    { method: 'resources/read', params: { uri: 'domscan://docs/dns' } },
    { method: 'prompts/get', params: { name: 'domain_audit', arguments: { domain: 'example.com' } } }
  ]);
});

test('createSseParser handles CRLF split across chunks, multi-line data, non-message events, and id matching', () => {
  const parser = createSseParser(7);

  // Non-message event with non-JSON payload should be ignored
  assert.equal(parser.push('event: ping\r\ndata: keepalive\r\n\r'), null);
  // Leading \n completes the CRLF split across chunk boundaries
  assert.equal(parser.push('\nevent: message\r\ndata: {"jsonrpc":"2.0","id":99,"result":{"wrong":true}}\r\n\r\n'), null);
  // Multi-line JSON split across data: lines and chunk boundaries
  assert.equal(parser.push('data: {\r\ndata:   "jsonrpc": "2.0",\r'), null);
  const match = parser.push('\ndata:   "id": 7,\r\ndata:   "result": {"ok": true}\r\ndata: }\r\n\r\n');

  assert.deepEqual(match, { jsonrpc: '2.0', id: 7, result: { ok: true } });
});

test('parseSseJson throws structured McpError when no matching response exists', () => {
  assert.throws(
    () => parseSseJson('event: message\ndata: {"jsonrpc":"2.0","method":"notifications/message"}\n\n', 1),
    /No JSON-RPC payload found/i
  );
});

test('readBoundedText and readSseResponse enforce maxResponseBytes cap', async () => {
  const largeJson = new Response('x'.repeat(200), {
    headers: { 'Content-Type': 'application/json' }
  });
  await assert.rejects(() => readBoundedText(largeJson, 64), /exceeded maximum allowed size/i);

  const largeSse = new Response(`data: ${'y'.repeat(200)}\n\n`, {
    headers: { 'Content-Type': 'text/event-stream' }
  });
  await assert.rejects(() => readSseResponse(largeSse, 1, 64), /exceeded maximum allowed size/i);
});

test('parseTimeoutMs defaults to 30000 and rejects invalid values', () => {
  assert.equal(parseTimeoutMs(undefined), 30_000);
  assert.equal(parseTimeoutMs(''), 30_000);
  assert.equal(parseTimeoutMs('5000'), 5000);
  assert.throws(() => parseTimeoutMs('0'), /between 1/i);
  assert.throws(() => parseTimeoutMs('-5'), /positive integer/i);
  assert.throws(() => parseTimeoutMs('not-a-number'), /positive integer/i);
});
