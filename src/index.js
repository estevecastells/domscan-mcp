#!/usr/bin/env node

import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ErrorCode,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourceTemplatesRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ReadResourceRequestSchema
} from '@modelcontextprotocol/sdk/types.js';

const DEFAULT_ENDPOINT = 'https://domscan.net/mcp';
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_TIMEOUT_MS = 2_147_483_647;
const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024;

export function resolveEndpoint(rawEndpoint = DEFAULT_ENDPOINT) {
  const candidate = String(rawEndpoint ?? '').trim() || DEFAULT_ENDPOINT;

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Invalid DOMSCAN_MCP_ENDPOINT URL.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('DOMSCAN_MCP_ENDPOINT must not contain embedded credentials.');
  }

  const isHttps = parsed.protocol === 'https:';
  const isLoopbackHttp = parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());

  if (!isHttps && !isLoopbackHttp) {
    throw new Error(
      'DOMSCAN_MCP_ENDPOINT must use https:// (http:// is only allowed for localhost/loopback).'
    );
  }

  return {
    url: parsed.toString(),
    displayUrl: `${parsed.origin}${parsed.pathname}`,
    search: parsed.search
  };
}

export function normalizeApiKey(rawApiKey = '') {
  const trimmed = String(rawApiKey ?? '').trim();
  const token = trimmed.replace(/^Bearer(?:\s+|$)/i, '').trim();

  if (!token) {
    return { token: '', authHeader: '' };
  }

  if (/[^\x21-\x7e]/.test(token)) {
    throw new Error('DOMSCAN_API_KEY contains invalid characters.');
  }

  return {
    token,
    authHeader: `Bearer ${token}`
  };
}

export function redactSecrets(text, secret = '', extraSecrets = []) {
  let sanitized = String(text ?? '');
  const candidates = new Set();

  if (secret) {
    candidates.add(secret);
    const encoded = encodeURIComponent(secret);
    if (encoded !== secret) {
      candidates.add(encoded);
    }
  }

  for (const extra of extraSecrets) {
    if (extra) {
      candidates.add(extra);
    }
  }

  for (const candidate of candidates) {
    sanitized = sanitized.replaceAll(candidate, '[REDACTED]');
  }

  return sanitized.replace(
    /\b(Bearer)\s+(?!\[REDACTED\](?:[\s"'`,;}\]]|$))[^\s"'`,;}\]]+/gi,
    '$1 [REDACTED]'
  );
}

export function redactValue(value, secret = '', extraSecrets = [], seen = new WeakSet()) {
  if (typeof value === 'string') {
    return redactSecrets(value, secret, extraSecrets);
  }

  if (!value || typeof value !== 'object') {
    return value;
  }

  if (seen.has(value)) {
    return '[Circular]';
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, secret, extraSecrets, seen));
  }

  const sanitized = {};
  for (const [key, entry] of Object.entries(value)) {
    sanitized[redactSecrets(key, secret, extraSecrets)] = redactValue(
      entry,
      secret,
      extraSecrets,
      seen
    );
  }
  return sanitized;
}

const STATUS_TOOL = {
  name: 'domscan_mcp_status',
  title: 'DomScan MCP status',
  description:
    'Check whether this wrapper is configured with a DomScan API key and show setup details for the hosted domain-intelligence MCP endpoint.',
  inputSchema: {
    type: 'object',
    properties: {},
    additionalProperties: false
  },
  annotations: {
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false
  }
};

export function parseTimeoutMs(rawTimeout) {
  if (rawTimeout === undefined || rawTimeout === null || String(rawTimeout).trim() === '') {
    return DEFAULT_TIMEOUT_MS;
  }

  const trimmed = String(rawTimeout).trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error('DOMSCAN_TIMEOUT_MS must be a positive integer.');
  }

  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value <= 0 || value > MAX_TIMEOUT_MS) {
    throw new Error(`DOMSCAN_TIMEOUT_MS must be between 1 and ${MAX_TIMEOUT_MS}.`);
  }

  return value;
}

function textResult(text) {
  return {
    content: [
      {
        type: 'text',
        text
      }
    ]
  };
}

function isMatchingJsonRpcResponse(payload, requestId) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return false;
  }

  const isResponse = 'result' in payload || 'error' in payload;
  if (!isResponse) {
    return false;
  }

  if (requestId === undefined) {
    return true;
  }

  if (payload.id === requestId) {
    return true;
  }

  return 'error' in payload && (payload.id === null || payload.id === undefined);
}

export function createSseParser(requestId) {
  let buffer = '';
  let eventType = '';
  let dataLines = [];

  function dispatchEvent() {
    const currentEvent = eventType;
    const currentData = dataLines;
    eventType = '';
    dataLines = [];

    if (currentData.length === 0) {
      return null;
    }

    const data = currentData.join('\n');
    if (!data || data === '[DONE]') {
      return null;
    }

    if (currentEvent && currentEvent !== 'message') {
      return null;
    }

    let parsed;
    try {
      parsed = JSON.parse(data);
    } catch {
      throw new McpError(
        ErrorCode.InternalError,
        'DomScan MCP endpoint returned invalid JSON in event stream.'
      );
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new McpError(
        ErrorCode.InternalError,
        'DomScan MCP endpoint returned an invalid JSON-RPC payload in event stream.'
      );
    }

    if (isMatchingJsonRpcResponse(parsed, requestId)) {
      return parsed;
    }

    return null;
  }

  function processLine(line) {
    if (line === '') {
      return dispatchEvent();
    }

    if (line.startsWith(':')) {
      return null;
    }

    if (line.startsWith('data:')) {
      dataLines.push(line[5] === ' ' ? line.slice(6) : line.slice(5));
      return null;
    }

    if (line.startsWith('event:')) {
      eventType = (line[6] === ' ' ? line.slice(7) : line.slice(6)).trim();
      return null;
    }

    return null;
  }

  function consume(chunk, isFinal = false) {
    buffer += chunk;
    let start = 0;

    for (let i = 0; i < buffer.length; i += 1) {
      const ch = buffer[i];
      if (ch === '\n' || ch === '\r') {
        if (ch === '\r' && i === buffer.length - 1 && !isFinal) {
          break;
        }

        const line = buffer.slice(start, i);
        if (ch === '\r' && buffer[i + 1] === '\n') {
          i += 1;
        }
        start = i + 1;

        const match = processLine(line);
        if (match) {
          buffer = buffer.slice(start);
          return match;
        }
      }
    }

    buffer = buffer.slice(start);

    if (isFinal) {
      if (buffer.length > 0) {
        const match = processLine(buffer);
        buffer = '';
        if (match) {
          return match;
        }
      }
      return dispatchEvent();
    }

    return null;
  }

  return {
    push: (chunk) => consume(chunk, false),
    finish: () => consume('', true)
  };
}

export function parseSseJson(text, requestId) {
  const parser = createSseParser(requestId);
  const payload = parser.push(text) || parser.finish();

  if (payload) {
    return payload;
  }

  throw new McpError(
    ErrorCode.InternalError,
    'No JSON-RPC payload found in event stream response.'
  );
}

export async function readBoundedText(response, maxBytes = DEFAULT_MAX_RESPONSE_BYTES) {
  if (!response.body) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new McpError(
        ErrorCode.InternalError,
        `DomScan MCP endpoint response exceeded maximum allowed size (${maxBytes} bytes).`
      );
    }
    return text;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let totalBytes = 0;
  let text = '';

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new McpError(
          ErrorCode.InternalError,
          `DomScan MCP endpoint response exceeded maximum allowed size (${maxBytes} bytes).`
        );
      }

      text += decoder.decode(value, { stream: true });
    }

    text += decoder.decode();
    return text;
  } finally {
    reader.releaseLock();
  }
}

export async function readSseResponse(response, requestId, maxBytes = DEFAULT_MAX_RESPONSE_BYTES) {
  if (!response.body) {
    return parseSseJson(await readBoundedText(response, maxBytes), requestId);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8');
  const parser = createSseParser(requestId);
  let totalBytes = 0;

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new McpError(
          ErrorCode.InternalError,
          `DomScan MCP endpoint response exceeded maximum allowed size (${maxBytes} bytes).`
        );
      }

      const match = parser.push(decoder.decode(value, { stream: true }));
      if (match) {
        await reader.cancel().catch(() => {});
        return match;
      }
    }

    const finalMatch = parser.push(decoder.decode()) || parser.finish();
    if (finalMatch) {
      return finalMatch;
    }

    throw new McpError(
      ErrorCode.InternalError,
      'No JSON-RPC payload found in event stream response.'
    );
  } finally {
    reader.releaseLock();
  }
}

function isSsePayload(contentType, body) {
  if (contentType.toLowerCase().includes('text/event-stream')) {
    return true;
  }

  const trimmed = body.trimStart();
  return (
    trimmed.startsWith('event:') ||
    trimmed.startsWith('data:') ||
    trimmed.startsWith(':') ||
    body.includes('\ndata:') ||
    body.includes('\rdata:')
  );
}

export function createServer(env = process.env, options = {}) {
  const endpoint = resolveEndpoint(env.DOMSCAN_MCP_ENDPOINT);
  const { token: apiKey, authHeader } = normalizeApiKey(env.DOMSCAN_API_KEY);
  const extraSecrets = endpoint.search ? [endpoint.search] : [];
  const timeoutMs = parseTimeoutMs(env.DOMSCAN_TIMEOUT_MS);
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  let nextRequestId = 1;

  function requireApiKey() {
    if (!apiKey) {
      throw new McpError(
        ErrorCode.InvalidRequest,
        'Set DOMSCAN_API_KEY to proxy calls to the hosted DomScan MCP endpoint.'
      );
    }
  }

  async function proxyRequest(method, params = {}, callerSignal) {
    requireApiKey();

    if (callerSignal?.aborted) {
      throw new McpError(ErrorCode.ConnectionClosed, 'Request cancelled.');
    }

    const requestId = nextRequestId++;
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const signal = callerSignal ? AbortSignal.any([callerSignal, timeoutSignal]) : timeoutSignal;

    let payload;
    try {
      const response = await fetch(endpoint.url, {
        method: 'POST',
        redirect: 'manual',
        signal,
        headers: {
          Accept: 'application/json, text/event-stream',
          Authorization: authHeader,
          'Content-Type': 'application/json',
          'MCP-Protocol-Version': '2025-06-18'
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: requestId,
          method,
          params
        })
      });

      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel();
        throw new McpError(
          ErrorCode.InternalError,
          `DomScan MCP endpoint returned unexpected HTTP ${response.status} redirect; redirects are not followed.`
        );
      }

      if (!response.ok) {
        const body = await readBoundedText(response, maxResponseBytes);
        const safeBody = redactSecrets(body, apiKey, extraSecrets).slice(0, 500);
        throw new McpError(
          ErrorCode.InternalError,
          `DomScan MCP endpoint returned HTTP ${response.status}: ${safeBody}`
        );
      }

      const contentType = response.headers.get('content-type') || '';
      if (contentType.toLowerCase().includes('text/event-stream')) {
        payload = await readSseResponse(response, requestId, maxResponseBytes);
      } else {
        const body = await readBoundedText(response, maxResponseBytes);
        if (isSsePayload(contentType, body)) {
          payload = parseSseJson(body, requestId);
        } else {
          try {
            payload = JSON.parse(body);
          } catch {
            throw new McpError(
              ErrorCode.InternalError,
              'DomScan MCP endpoint returned invalid JSON response.'
            );
          }
        }
      }
    } catch (error) {
      if (callerSignal?.aborted) {
        throw new McpError(ErrorCode.ConnectionClosed, 'Request cancelled.');
      }

      if (timeoutSignal.aborted) {
        throw new McpError(
          ErrorCode.RequestTimeout,
          `DomScan MCP endpoint timed out after ${timeoutMs}ms.`
        );
      }

      if (error instanceof McpError) {
        throw error;
      }

      const detail = redactSecrets(error instanceof Error ? error.message : String(error), apiKey, extraSecrets);
      throw new McpError(
        ErrorCode.InternalError,
        `Failed to reach DomScan MCP endpoint: ${detail}`
      );
    }

    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new McpError(
        ErrorCode.InternalError,
        'DomScan MCP endpoint returned an invalid JSON-RPC payload.'
      );
    }

    if (payload.error) {
      const safeMessage = redactSecrets(
        payload.error.message || 'DomScan MCP endpoint returned an error.',
        apiKey,
        extraSecrets
      );
      const safeData =
        payload.error.data !== undefined
          ? redactValue(payload.error.data, apiKey, extraSecrets)
          : undefined;
      throw new McpError(
        payload.error.code || ErrorCode.InternalError,
        safeMessage,
        safeData
      );
    }

    return payload.result || {};
  }

  async function listTools(params = {}, signal) {
    if (!apiKey) {
      return { tools: [STATUS_TOOL] };
    }

    const result = await proxyRequest('tools/list', params, signal);
    const tools = result.tools || [];

    if (params.cursor || tools.some((tool) => tool.name === STATUS_TOOL.name)) {
      return result;
    }

    return { ...result, tools: [STATUS_TOOL, ...tools] };
  }

  async function callTool(params, signal) {
    if (params.name === STATUS_TOOL.name) {
      const status = apiKey
        ? `Configured. Proxying authenticated MCP calls to ${endpoint.displayUrl}.`
        : [
            'Not configured with an API key.',
            'Set DOMSCAN_API_KEY to a DomScan API key to expose the hosted MCP tools through this wrapper.',
            `Endpoint: ${endpoint.displayUrl}`,
            'OAuth-aware clients can connect directly to the hosted endpoint instead.'
          ].join('\n');

      return textResult(status);
    }

    return proxyRequest('tools/call', params, signal);
  }

  const server = new Server(
    {
      name: 'domscan-mcp',
      version: '1.0.0'
    },
    {
      capabilities: {
        tools: { listChanged: false },
        resources: { listChanged: false, subscribe: false },
        prompts: { listChanged: false }
      },
      instructions:
        'Use this server for domain intelligence, including DNS, WHOIS/RDAP, TLS, availability, valuation, and brand protection. Set DOMSCAN_API_KEY to enable the hosted tool set.'
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async (request, extra) =>
    listTools(request.params ?? {}, extra?.signal)
  );
  server.setRequestHandler(CallToolRequestSchema, async (request, extra) =>
    callTool(request.params, extra?.signal)
  );
  server.setRequestHandler(ListResourcesRequestSchema, async (request, extra) => {
    if (!apiKey) {
      return { resources: [] };
    }

    return proxyRequest('resources/list', request.params ?? {}, extra?.signal);
  });
  server.setRequestHandler(ListResourceTemplatesRequestSchema, async (request, extra) => {
    if (!apiKey) {
      return { resourceTemplates: [] };
    }

    return proxyRequest('resources/templates/list', request.params ?? {}, extra?.signal);
  });
  server.setRequestHandler(ReadResourceRequestSchema, async (request, extra) =>
    proxyRequest('resources/read', request.params, extra?.signal)
  );
  server.setRequestHandler(ListPromptsRequestSchema, async (request, extra) => {
    if (!apiKey) {
      return { prompts: [] };
    }

    return proxyRequest('prompts/list', request.params ?? {}, extra?.signal);
  });
  server.setRequestHandler(GetPromptRequestSchema, async (request, extra) =>
    proxyRequest('prompts/get', request.params, extra?.signal)
  );

  return server;
}

function isMainModule() {
  if (!process.argv[1]) {
    return false;
  }

  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMainModule()) {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
