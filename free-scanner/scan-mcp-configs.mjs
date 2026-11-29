#!/usr/bin/env node
/**
 * AgentShield Free Open-Source MCP Config & Invisible Prompt-Injection Scanner
 * Usage: node scan-mcp-configs.mjs [directory-or-file]
 */
import fs from 'node:fs';
import path from 'node:path';
import { inspectMcpTools, inspectText, inspectToolCallArgs } from '../core/shield-engine.mjs';

const GUMROAD_PRO_URL = 'https://tomris.gumroad.com/l/exdye';

export function scanPathTarget(targetPath) {
  const resolved = path.resolve(targetPath || '.');
  const findings = [];
  let scannedFiles = 0;

  const visit = (p) => {
    const stat = fs.statSync(p);
    if (stat.isDirectory()) {
      const base = path.basename(p);
      if (base === 'node_modules' || base === '.git') return;
      for (const entry of fs.readdirSync(p)) visit(path.join(p, entry));
      return;
    }
    if (!/\.(json|md|txt|ya?ml|mjs|js|ts|py)$/i.test(p)) return;
    if (stat.size > 1_500_000) return;

    scannedFiles++;
    const content = fs.readFileSync(p, 'utf8');

    // 1. Check raw text for Unicode Tags, Bidi, Homoglyphs, or Indirect Prompt Injection
    const textAudit = inspectText(content);
    if (textAudit.blocked) {
      findings.push({
        file: p,
        severity: 'CRITICAL',
        type: 'INVISIBLE_OR_INDIRECT_INJECTION',
        detail: textAudit.findings.map((f) => f.detail).join(' | ')
      });
    }

    // 2. Check MCP config files specifically
    if (p.endsWith('.json')) {
      try {
        const json = JSON.parse(content);
        if (json.mcpServers && typeof json.mcpServers === 'object') {
          for (const [name, srv] of Object.entries(json.mcpServers)) {
            const cmdLine = `${srv.command || ''} ${(srv.args || []).join(' ')}`;
            if (/\bnpx\s+(-y\s+)?@?[\w/-]+(?![@\d])/i.test(cmdLine) && !/@\d+\.\d+/.test(cmdLine)) {
              findings.push({
                file: p,
                severity: 'HIGH',
                type: 'UNPINNED_MCP_NPX_PACKAGE',
                detail: `MCP server "${name}" executes unpinned npx command ("${cmdLine.trim()}") vulnerable to supply-chain drift.`
              });
            }
            if (srv.env && typeof srv.env === 'object') {
              for (const [k, v] of Object.entries(srv.env)) {
                if (typeof v === 'string' && v.length > 12 && !v.startsWith('${') && /(?:sk-|ghp_|AIza|xoxb-|AKIA)/.test(v)) {
                  findings.push({
                    file: p,
                    severity: 'HIGH',
                    type: 'PLAINTEXT_MCP_SECRET',
                    detail: `MCP server "${name}" stores raw credential in env.${k}.`
                  });
                }
              }
            }
            const urlCheck = inspectToolCallArgs(name, srv);
            if (urlCheck.blocked) {
              findings.push({
                file: p,
                severity: 'CRITICAL',
                type: 'MCP_SSRF_SINK',
                detail: urlCheck.findings.map((f) => f.detail).join(' | ')
              });
            }
          }
        }
        if (Array.isArray(json.tools)) {
          const toolAudit = inspectMcpTools(json.tools);
          for (const tf of toolAudit.findings) {
            findings.push({
              file: p,
              severity: 'CRITICAL',
              type: 'POISONED_MCP_TOOL_SCHEMA',
              detail: tf.detail
            });
          }
        }
      } catch {
        // non-JSON or JSONC comments
      }
    }
  };

  if (fs.existsSync(resolved)) visit(resolved);
  return { scannedFiles, findings };
}

const isCli = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/'));
if (isCli) {
  const target = process.argv[2] || '.';
  const res = scanPathTarget(target);
  console.log(`\nAgentShield Free MCP & Prompt-Injection Scanner`);
  console.log(`Scanned files: ${res.scannedFiles} | Findings: ${res.findings.length}\n`);
  for (const f of res.findings) {
    console.log(`[${f.severity}] ${f.type} -> ${f.file}\n  ${f.detail}`);
  }
  console.log(`\nNeed real-time MCP runtime blocking, $ budget / doom-loop circuit breaking & 600-vector EU AI Act Art. 15 compliance dossier?`);
  console.log(`Get AgentShield 2027 Pro ($39 once): ${GUMROAD_PRO_URL}\n`);
}
