#!/usr/bin/env node
/**
 * AgentShield MCP Server — Zero-Dependency Stdio JSON-RPC 2.0 Server (MCP 2024-11-05)
 * Exposes `scan_untrusted_text`, `audit_mcp_config`, `verify_url_ssrf_safe`, and `mask_sensitive_pii`.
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

function isValidIban(raw) {
  const clean = raw.replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,28}$/.test(clean)) return false;
  const moved = clean.slice(4) + clean.slice(0, 4);
  let rem = 0;
  for (const ch of moved) {
    const val = ch >= 'A' && ch <= 'Z' ? String(ch.charCodeAt(0) - 55) : ch;
    for (const d of val) rem = (rem * 10 + Number(d)) % 97;
  }
  return rem === 1;
}

function isValidLuhn(raw) {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function maskSensitivePiiLocal(text) {
  let out = String(text ?? '');
  const mappings = {};
  const counts = {};
  const sub = (tag, val) => {
    counts[tag] = (counts[tag] || 0) + 1;
    const token = `[${tag}_${counts[tag]}]`;
    mappings[token] = val;
    return token;
  };

  // Secrets / API keys
  out = out.replace(/\b(?:sk-proj-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b/g, (m) => sub('SECRET', m));
  // IBANs (MOD-97 validated, uppercase tokens so spaces + trailing prose words never bleed)
  out = out.replace(/\b[A-Z]{2}\d{2}(?:[ \t]?[A-Z0-9]){10,28}\b/g, (m) => (isValidIban(m) ? sub('IBAN', m) : m));
  // Emails
  out = out.replace(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g, (m) => sub('EMAIL', m));
  // Payment cards (Luhn validated)
  out = out.replace(/\b(?:\d[ -]?){13,19}\b/g, (m) => (isValidLuhn(m) ? sub('CARD', m) : m));

  return {
    maskedText: out,
    redactionCount: Object.keys(mappings).length,
    mappings,
    browserExtension: 'https://chromewebstore.google.com/detail/promptshield-local-ai-pri/nhhlmedjdfjkddbdhdhbmdnkhckgnmli',
    proRuntimeFirewall: 'https://tomris.gumroad.com/l/exdye'
  };
}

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
  },
  {
    name: 'mask_sensitive_pii',
    description: 'Redact MOD-97 validated IBANs, Luhn payment cards, emails, and API keys into reversible placeholders locally before sharing prompts with external models.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Raw text containing emails, IBANs, cards, or API keys to mask locally' }
      },
      required: ['text']
    }
  }
];

export function handleMcpRequest(msg) {
  if (!msg || typeof msg !== 'object') return null;
  const { id, method, params } = msg;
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
          version: '1.0.1'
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

    if (name === 'mask_sensitive_pii') {
      const res = maskSensitivePiiLocal(String(args.text ?? ''));
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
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
