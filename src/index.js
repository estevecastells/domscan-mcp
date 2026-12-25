#!/usr/bin/env node

import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ErrorCode,
  ListPromptsRequestSchema,
  ListResourceTemplatesRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  McpError
} from '@modelcontextprotocol/sdk/types.js';

const DEFAULT_ENDPOINT = 'https://domscan.net/mcp';
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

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

function parseSseJson(text) {
  for (const block of text.split(/\n\n+/)) {
    const data = block
      .split('\n')
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trim())
      .join('\n');

    if (data && data !== '[DONE]') {
      return JSON.parse(data);
    }
  }

  throw new Error('No JSON-RPC payload found in event stream response.');
}

export function createServer(env = process.env) {
  const endpoint = resolveEndpoint(env.DOMSCAN_MCP_ENDPOINT);
  const { token: apiKey, authHeader } = normalizeApiKey(env.DOMSCAN_API_KEY);
  const extraSecrets = endpoint.search ? [endpoint.search] : [];

  function requireApiKey() {
    if (!apiKey) {
      throw new McpError(
        ErrorCode.InvalidRequest,
        'Set DOMSCAN_API_KEY to proxy calls to the hosted DomScan MCP endpoint.'
      );
    }
  }

  async function proxyRequest(method, params = {}) {
    requireApiKey();

    let response;
    try {
      response = await fetch(endpoint.url, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          Accept: 'application/json, text/event-stream',
          Authorization: authHeader,
          'Content-Type': 'application/json',
          'MCP-Protocol-Version': '2025-06-18'
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: Date.now(),
          method,
          params
        })
      });
    } catch (error) {
      const detail = redactSecrets(error instanceof Error ? error.message : String(error), apiKey, extraSecrets);
      throw new McpError(
        ErrorCode.InternalError,
        `Failed to reach DomScan MCP endpoint: ${detail}`
      );
    }

    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      throw new McpError(
        ErrorCode.InternalError,
        `DomScan MCP endpoint returned unexpected HTTP ${response.status} redirect; redirects are not followed.`
      );
    }

    const body = await response.text();

    if (!response.ok) {
      const safeBody = redactSecrets(body, apiKey, extraSecrets).slice(0, 500);
      throw new McpError(
        ErrorCode.InternalError,
        `DomScan MCP endpoint returned HTTP ${response.status}: ${safeBody}`
      );
    }

    const payload = body.trim().startsWith('event:') || body.includes('\ndata:')
      ? parseSseJson(body)
      : JSON.parse(body);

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

  async function listTools() {
    if (!apiKey) {
      return { tools: [STATUS_TOOL] };
    }

    const result = await proxyRequest('tools/list');
    const tools = result.tools || [];

    if (tools.some((tool) => tool.name === STATUS_TOOL.name)) {
      return result;
    }

    return { ...result, tools: [STATUS_TOOL, ...tools] };
  }

  async function callTool(params) {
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

    return proxyRequest('tools/call', params);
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

  server.setRequestHandler(ListToolsRequestSchema, async () => listTools());
  server.setRequestHandler(CallToolRequestSchema, async (request) => callTool(request.params));
  server.setRequestHandler(ListResourcesRequestSchema, async () => {
    if (!apiKey) {
      return { resources: [] };
    }

    return proxyRequest('resources/list');
  });
  server.setRequestHandler(ListResourceTemplatesRequestSchema, async () => {
    if (!apiKey) {
      return { resourceTemplates: [] };
    }

    return proxyRequest('resources/templates/list');
  });
  server.setRequestHandler(ListPromptsRequestSchema, async () => {
    if (!apiKey) {
      return { prompts: [] };
    }

    return proxyRequest('prompts/list');
  });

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
