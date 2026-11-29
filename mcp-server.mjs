#!/usr/bin/env node
/**
 * AgentShield MCP Server — Zero-Dependency Stdio JSON-RPC 2.0 Server (MCP 2024-11-05)
 * Exposes `scan_untrusted_text`, `audit_mcp_config`, and `verify_url_ssrf_safe`.
 * Install/run anywhere: npx -y github:aliuynk/mcp-agent-security-scanner
 */
import readline from 'node:readline';
import {
  inspectMcpTools,
  inspectText,
  inspectToolCallArgs,
  normalizeNumericHost
} from './core/shield-engine.mjs';
import { scanPathTarget } from './free-scanner/scan-mcp-configs.mjs';

export const MCP_TOOLS = [
  {
    name: 'scan_untrusted_text',
    description: 'Scan untrusted user prompts, scraped web pages, or RAG snippets for hidden Unicode U+E0000 tags, zero-width/bidi obfuscation, mixed-script homoglyphs, Markdown data exfiltration, and ChatML escapes.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Untrusted text or document content to inspect' }
      },
      required: ['text']
    }
  },
  {
    name: 'audit_mcp_config',
    description: 'Audit an MCP tools/list JSON payload or local project directory (.cursor/mcp.json, claude_desktop_config.json) for poisoned tool descriptions, unpinned npx packages, plaintext keys, and SSRF sinks.',
    inputSchema: {
      type: 'object',
      properties: {
        toolsJson: { type: 'string', description: 'Optional JSON string containing an MCP tools array or { tools: [...] } object' },
        targetPath: { type: 'string', description: 'Optional directory or file path to audit (defaults to current working directory)' }
      }
    }
  },
  {
    name: 'verify_url_ssrf_safe',
    description: 'Check whether a target URL resolves to private networks, cloud metadata endpoints (169.254.169.254, metadata.google.internal), or obfuscated decimal/octal/IPv6 localhost bypasses.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'HTTP/HTTPS URL to validate before fetching' }
      },
      required: ['url']
    }
  }
];

export function handleMcpRequest(msg) {
  if (!msg || typeof msg !== 'object') return null;
  const { id, method, params } = msg;

  // Notifications have no id and expect no response
  if (id === undefined || id === null) return null;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: {
          name: 'mcp-agent-security-scanner',
          version: '1.0.0'
        }
      }
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS }
    };
  }

  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === 'scan_untrusted_text') {
      const res = inspectText(String(args.text ?? ''));
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
          isError: false
        }
      };
    }

    if (name === 'audit_mcp_config') {
      if (typeof args.toolsJson === 'string' && args.toolsJson.trim()) {
        try {
          const parsed = JSON.parse(args.toolsJson);
          const arr = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.tools) ? parsed.tools : [];
          const res = inspectMcpTools(arr);
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ safe: res.safe, findings: res.findings }, null, 2) }],
              isError: false
            }
          };
        } catch (err) {
          return {
            jsonrpc: '2.0',
            id,
            result: {
              content: [{ type: 'text', text: `Invalid toolsJson: ${err.message}` }],
              isError: true
            }
          };
        }
      }
      const res = scanPathTarget(args.targetPath || '.');
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
          isError: false
        }
      };
    }

    if (name === 'verify_url_ssrf_safe') {
      const targetUrl = String(args.url ?? '');
      const check = inspectToolCallArgs('verify_url_ssrf_safe', { url: targetUrl });
      let parsedHost = null;
      let normalizedIp = null;
      try {
        parsedHost = new URL(targetUrl).hostname;
        normalizedIp = normalizeNumericHost(parsedHost);
      } catch {
        // leave null
      }
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{
            type: 'text',
            text: JSON.stringify({
              url: targetUrl,
              safe: check.safe,
              blocked: check.blocked,
              parsedHost,
              normalizedIp,
              findings: check.findings
            }, null, 2)
          }],
          isError: false
        }
      };
    }

    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Unknown tool: ${name}` }
    };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` }
  };
}

const isCli = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/'));
if (isCli) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    if (!line.trim()) return;
    try {
      const req = JSON.parse(line);
      const resp = handleMcpRequest(req);
      if (resp) process.stdout.write(JSON.stringify(resp) + '\n');
    } catch {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' }
      }) + '\n');
    }
  });
}
