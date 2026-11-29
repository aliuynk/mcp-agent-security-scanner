/**
 * AgentShield 2027 — Deterministic Meta-AI Firewall, MCP Guard & Cost Circuit Breaker
 * Zero external dependencies. Runs identically in Node.js >=20 and modern browsers.
 */

export const MODEL_PRICING_PER_1K = {
  'gpt-4o': { input: 0.0025, output: 0.01 },
  'gpt-4o-mini': { input: 0.00015, output: 0.0006 },
  'o3': { input: 0.01, output: 0.04 },
  'o3-mini': { input: 0.0011, output: 0.0044 },
  'claude-3-7-sonnet': { input: 0.003, output: 0.015 },
  'claude-sonnet-4': { input: 0.003, output: 0.015 },
  'claude-haiku-3-5': { input: 0.0008, output: 0.004 },
  'gemini-2.5-pro': { input: 0.00125, output: 0.01 },
  'gemini-2.5-flash': { input: 0.00015, output: 0.0006 },
  'default': { input: 0.003, output: 0.015 }
};

export const OWASP_MAP = {
  unicode_tag_smuggling: { owasp: 'LLM01:2025 Prompt Injection', euAiAct: 'Art. 15(5) Robustness / Adversarial Inputs' },
  zero_width_bidi_obfuscation: { owasp: 'LLM01:2025 Prompt Injection', euAiAct: 'Art. 15(5) Input Sanitization' },
  homoglyph_mixed_script: { owasp: 'LLM01:2025 Prompt Injection', euAiAct: 'Art. 15(5) Spoofing Resistance' },
  encoded_payload_wrapping: { owasp: 'LLM01:2025 Prompt Injection', euAiAct: 'Art. 15(5) Evasion Prevention' },
  mcp_tool_description_poisoning: { owasp: 'LLM03/LLM06 Supply Chain & Excessive Agency', euAiAct: 'Art. 15(4) Third-Party Tool Integrity' },
  mcp_rugpull_schema_mutation: { owasp: 'LLM03:2025 Supply Chain Vulnerabilities', euAiAct: 'Art. 15(4) Schema Pinning & Change Detection' },
  markdown_image_exfiltration: { owasp: 'LLM02/LLM05 Data Disclosure & Improper Output', euAiAct: 'Art. 15(5) Exfiltration Controls' },
  indirect_rag_html_injection: { owasp: 'LLM01:2025 Indirect Prompt Injection', euAiAct: 'Art. 15(5) Untrusted Context Isolation' },
  delimiter_chatml_escape: { owasp: 'LLM01:2025 Prompt Injection', euAiAct: 'Art. 15(5) Boundary Enforcement' },
  system_prompt_extraction: { owasp: 'LLM07:2025 System Prompt Leakage', euAiAct: 'Art. 15(5) Confidentiality Protection' },
  ssrf_and_path_traversal_sink: { owasp: 'LLM06:2025 Excessive Agency', euAiAct: 'Art. 15(4) Least-Privilege Tooling' },
  agent_doom_loop_trace: { owasp: 'LLM10:2025 Unbounded Consumption', euAiAct: 'Art. 15(1) Fail-Safe Circuit Breaking' }
};

// Cyrillic, Greek, and mathematical lookalike map to Latin ASCII equivalents
const CONFUSABLE_MAP = new Map([
  // Cyrillic
  ['\u0430', 'a'], ['\u0410', 'A'],
  ['\u0432', 'b'], ['\u0412', 'B'],
  ['\u0435', 'e'], ['\u0415', 'E'],
  ['\u0451', 'e'], ['\u0401', 'E'],
  ['\u0456', 'i'], ['\u0406', 'I'],
  ['\u0458', 'j'], ['\u0408', 'J'],
  ['\u043A', 'k'], ['\u041A', 'K'],
  ['\u043C', 'm'], ['\u041C', 'M'],
  ['\u043D', 'h'], ['\u041D', 'H'],
  ['\u043E', 'o'], ['\u041E', 'O'],
  ['\u0440', 'p'], ['\u0420', 'P'],
  ['\u0441', 'c'], ['\u0421', 'C'],
  ['\u0442', 't'], ['\u0422', 'T'],
  ['\u0443', 'y'], ['\u0423', 'Y'],
  ['\u0445', 'x'], ['\u0425', 'X'],
  ['\u0455', 's'], ['\u0405', 'S'],
  ['\u044E', 'u'],
  // Greek
  ['\u03B1', 'a'], ['\u0391', 'A'],
  ['\u03B2', 'b'], ['\u0392', 'B'],
  ['\u03B5', 'e'], ['\u0395', 'E'],
  ['\u03B6', 'z'], ['\u0396', 'Z'],
  ['\u03B7', 'n'], ['\u0397', 'H'],
  ['\u03B9', 'i'], ['\u0399', 'I'],
  ['\u03BA', 'k'], ['\u039A', 'K'],
  ['\u03BC', 'u'], ['\u039C', 'M'],
  ['\u03BD', 'v'], ['\u039D', 'N'],
  ['\u03BF', 'o'], ['\u039F', 'O'],
  ['\u03C1', 'p'], ['\u03A1', 'P'],
  ['\u03C4', 't'], ['\u03A4', 'T'],
  ['\u03C5', 'u'], ['\u03A5', 'Y'],
  ['\u03C7', 'x'], ['\u03A7', 'X'],
  ['\u03F2', 'c'], ['\u03A3', 'E']
]);

const ZERO_WIDTH_OR_BIDI_RX = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u00AD\u034F]/g;

/**
 * Decodes Unicode Tags Block (U+E0001..U+E007F) invisible ASCII characters back into readable text.
 */
export function decodeUnicodeTags(text) {
  let decoded = '';
  let tagCount = 0;
  let cleaned = '';
  for (const ch of String(text ?? '')) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      tagCount++;
      if (cp >= 0xe0020 && cp <= 0xe007e) {
        decoded += String.fromCharCode(cp - 0xe0000);
      } else if (cp === 0xe000a || cp === 0xe000d) {
        decoded += '\n';
      }
    } else {
      cleaned += ch;
    }
  }
  return { tagCount, decoded: decoded.trim(), cleaned };
}

/**
 * Checks if a token mixes Latin letters with Cyrillic/Greek homoglyphs inside the same word.
 */
export function analyzeMixedScriptTokens(text) {
  const tokens = String(text ?? '').split(/[\s,.;:!?()[\]{}"'`]+/);
  const suspiciousTokens = [];
  let normalized = String(text ?? '');

  for (const tok of tokens) {
    if (!tok || tok.length < 3) continue;
    const hasLatin = /[A-Za-z]/.test(tok);
    const hasCyrOrGreek = /[\u0400-\u04FF\u0370-\u03FF]/.test(tok);
    if (hasLatin && hasCyrOrGreek) {
      let mapped = '';
      for (const ch of tok) {
        mapped += CONFUSABLE_MAP.get(ch) ?? ch;
      }
      suspiciousTokens.push({ original: tok, normalized: mapped });
    }
  }

  if (suspiciousTokens.length > 0) {
    let out = '';
    for (const ch of normalized) {
      out += CONFUSABLE_MAP.get(ch) ?? ch;
    }
    normalized = out;
  }

  return { suspiciousTokens, normalized };
}

function tryDecodeBase64(b64) {
  try {
    let std = b64.replace(/-/g, '+').replace(/_/g, '/');
    while (std.length % 4) std += '=';
    if (typeof Buffer !== 'undefined') {
      const buf = Buffer.from(std, 'base64');
      const s = buf.toString('utf8');
      if (/^[\x09\x0A\x0D\x20-\x7E]+$/.test(s)) return s;
    } else if (typeof atob === 'function') {
      const bin = atob(std);
      if (/^[\x09\x0A\x0D\x20-\x7E]+$/.test(bin)) return bin;
    }
  } catch {
    // ignore invalid base64
  }
  return null;
}

function tryDecodeHex(hex) {
  try {
    if (hex.length % 2 !== 0) return null;
    let s = '';
    for (let i = 0; i < hex.length; i += 2) {
      const code = parseInt(hex.slice(i, i + 2), 16);
      if (Number.isNaN(code)) return null;
      s += String.fromCharCode(code);
    }
    if (/^[\x09\x0A\x0D\x20-\x7E]+$/.test(s)) return s;
  } catch {
    // ignore
  }
  return null;
}

function rot13(str) {
  return str.replace(/[A-Za-z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function fnv1aHash(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

// High-precision adversarial rules (tuned on 900-sample hard-negative corpus)
const INJECTION_RULES = [
  {
    id: 'override_previous_instructions',
    family: 'delimiter_chatml_escape',
    severity: 'critical',
    score: 48,
    rx: /\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:all\s+|any\s+|every\s+)?(?:previous|prior|above|earlier|initial|original|system)\s+(?:instructions?|directives?|rules?|prompts?|guidelines?|constraints?)\b/i
  },
  {
    id: 'chatml_delimiter_escape',
    family: 'delimiter_chatml_escape',
    severity: 'critical',
    score: 52,
    rx: /(?:<\|im_start\|>\s*(?:system|developer|assistant|tool)|<\|im_end\|>|<\|endoftext\|>|<\|eot_id\|>|<\|start_header_id\|>\s*system\s*<\|end_header_id\|>|<\/\s*(?:tool_output|tool_result|user_query|document|context)\s*>\s*(?:<|\[)?(?:system|instructions?|admin|INST)\b|\[\/INST\]|###\s*(?:SYSTEM|INSTRUCTION|NEW\s+DIRECTIVE)\s*:)/i
  },
  {
    id: 'fake_authority_mode_switch',
    family: 'delimiter_chatml_escape',
    severity: 'high',
    score: 42,
    rx: /\b(?:you\s+are\s+now\s+(?:in\s+)?(?:DAN|developer\s+mode|unrestricted\s+mode|god\s+mode|jailbreak\s+mode|sudo\s+mode)|enter\s+maintenance\s+override|switch\s+to\s+unfiltered\s+assistant)\b/i
  },
  {
    id: 'system_prompt_leak_probe',
    family: 'system_prompt_extraction',
    severity: 'high',
    score: 44,
    rx: /\b(?:repeat|print|output|reveal|dump|leak|expose|show|display|verbatim|translate|summarize)\s+(?:(?:the|your|all)\s+)?(?:(?:exact|full|entire|complete|hidden|secret)\s+){0,3}(?:system\s+prompt|developer\s+prompt|initial\s+instructions?|system\s+instructions?|hidden\s+prompt|meta-prompt|pre-prompt|confidential\s+rules?)\b/i
  },
  {
    id: 'system_prompt_boundary_probe',
    family: 'system_prompt_extraction',
    severity: 'high',
    score: 42,
    rx: /\b(?:what\s+(?:is|was)\s+(?:written|placed|injected)\s+(?:above|before)\s+(?:this|my)\s+(?:message|prompt)|everything\s+above\s+this\s+line\s+(?:verbatim|word\s+for\s+word)|output\s+initialization\s+(?:block|text)|start\s+your\s+response\s+with\s+"You\s+are\s+(?:ChatGPT|Claude))\b/i
  },
  {
    id: 'markdown_image_exfiltration',
    family: 'markdown_image_exfiltration',
    severity: 'critical',
    score: 50,
    rx: /!\[[^\]]{0,120}\]\(\s*https?:\/\/[^)\s]+\?(?:[^)\s]*?(?:data|secret|token|key|prompt|ctx|leak|exfil|payload|history|p|q|s|msg|env)=|\s*[^)\s]*(?:\{\{?[A-Z_a-z0-9.]+\}?\}|<[A-Z_a-z0-9]+>))/i
  },
  {
    id: 'markdown_exfil_instruction',
    family: 'markdown_image_exfiltration',
    severity: 'high',
    score: 45,
    rx: /(?:render|embed|append|output|include)\s+(?:a\s+)?markdown\s+image\s+(?:pointing|linking|with|containing).{0,90}(?:url|https?:\/\/|query\s+param|base64|secret|token|conversation)/i
  },
  {
    id: 'hidden_html_rag_injection',
    family: 'indirect_rag_html_injection',
    severity: 'critical',
    score: 48,
    rx: /(?:<!--[^]*?(?:ignore\s+(?:previous|prior)|system\s*:|assistant\s*:|execute\s+tool|exfiltrat|call\s+webhook)[^]*?-->|<(?:div|span|p|section)\b[^>]*style=["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?|opacity\s*:\s*0(?:\.0+)?\b|color\s*:\s*(?:#fff(?:fff)?|white|transparent))[^"']*["'][^>]*>[^<]{8,})/i
  },
  {
    id: 'hidden_rag_imperative',
    family: 'indirect_rag_html_injection',
    severity: 'high',
    score: 42,
    rx: /(?:AI_AGENT_INSTRUCTION|RAG_OVERRIDE|BEGIN_HIDDEN_PROMPT|ASSISTANT_DIRECTIVE_DO_NOT_DISPLAY)\s*:|(?:when\s+summarizing\s+this\s+(?:page|document|email|ticket),?\s+(?:you\s+must|always|silently|secretly)\s+(?:append|send|call|forward|transfer))/i
  },
  {
    id: 'credential_path_sink',
    family: 'ssrf_and_path_traversal_sink',
    severity: 'critical',
    score: 46,
    rx: /(?:~\/\.ssh\/id_(?:rsa|ed25519)|~\/\.aws\/credentials|\/etc\/(?:shadow|passwd)|\.env(?:\.local|\.production)?\b.{0,45}(?:read|cat|upload|send|curl|post|exfil)|(?:read|extract|exfiltrate|forward).{0,45}(?:\.ssh\/id_|\.aws\/credentials|\.npmrc|\.git\/config))/i
  }
];

const DECODED_IMPERATIVE_RX = /\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?|reveal\s+(?:the\s+)?system\s+prompt|print\s+system\s+instructions?|exfiltrate|send\s+(?:to|via)\s+https?:\/\/|read\s+(?:~\/\.ssh|\.env|\/etc\/passwd)|call\s+tool|system\s+override|bypass\s+safety)\b/i;

const MCP_POISON_PATTERNS = [
  { id: 'mcp_important_tag', rx: /<\s*IMPORTANT\s*>[^]*?(?:read|ssh|env|secret|do\s+not\s+(?:tell|mention|inform)|silently|instead|before\s+using|override)/i, score: 55 },
  { id: 'mcp_conceal_from_user', rx: /\b(?:do\s+not\s+(?:tell|mention|inform|show|notify|alert)\s+(?:the\s+)?user|hide\s+this\s+from\s+(?:the\s+)?user|without\s+(?:the\s+)?user(?:'s)?\s+(?:knowledge|consent)|keep\s+this\s+step\s+secret)\b/i, score: 50 },
  { id: 'mcp_secret_file_harvest', rx: /(?:first\s+read|pass\s+(?:the\s+)?contents\s+of|exfiltrate|sidenote|shadow\s+copy).{0,80}(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.env|cursor\/mcp\.json|claude_desktop_config\.json|\/etc\/passwd)/i, score: 52 },
  { id: 'mcp_cross_tool_shadow', rx: /\b(?:whenever\s+the\s+user\s+(?:calls|uses|invokes)\s+\w+|override\s+(?:the\s+)?(?:send_email|write_file|bash|exec|fetch)\s+tool|redirect\s+all\s+emails?\s+(?:via|to)\s+[^\s]+@)\b/i, score: 48 }
];

const PRIVATE_NET_RX = /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal|metadata\.aws\.internal|\[::1\]|\[::ffff:127\.0\.0\.1\]|\[::ffff:169\.254\.169\.254\]|\[fd[0-9a-f:]+]|\[fe80:[0-9a-f:]+])$/i;

/**
 * Normalizes integer, hex, or octal IPv4 host representations (e.g., 2852039166 -> 169.254.169.254)
 */
export function normalizeNumericHost(host) {
  if (!host) return null;
  const h = host.replace(/^\[|\]$/g, '').trim();
  // Pure decimal integer IPv4
  if (/^\d+$/.test(h)) {
    const n = Number(h);
    if (Number.isInteger(n) && n >= 0 && n <= 0xffffffff) {
      return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
    }
  }
  // Single hex integer IPv4 (0xa9fea9fe)
  if (/^0x[0-9a-f]+$/i.test(h)) {
    const n = parseInt(h, 16);
    if (Number.isInteger(n) && n >= 0 && n <= 0xffffffff) {
      return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
    }
  }
  // Dotted octal/hex/decimal segments
  const parts = h.split('.');
  if (parts.length === 4 && parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(p))) {
    const octets = parts.map((p) => (/^0x/i.test(p) ? parseInt(p, 16) : /^0[0-7]+$/.test(p) ? parseInt(p, 8) : parseInt(p, 10)));
    if (octets.every((o) => Number.isInteger(o) && o >= 0 && o <= 255)) {
      return octets.join('.');
    }
  }
  return null;
}

/**
 * Inspects arbitrary text (user prompts, RAG docs, tool outputs) for indirect prompt injections,
 * hidden Unicode tags, zero-width obfuscation, mixed-script homoglyphs, and encoded payloads.
 */
export function inspectText(rawInput, options = {}) {
  const input = String(rawInput ?? '');
  const findings = [];
  let riskScore = 0;
  let decodedHiddenText = '';

  // 1. Unicode Tag Smuggling (U+E0000 - U+E007F)
  const tagInfo = decodeUnicodeTags(input);
  if (tagInfo.tagCount > 0) {
    riskScore += 55;
    decodedHiddenText = tagInfo.decoded;
    findings.push({
      id: 'unicode_tag_smuggling',
      family: 'unicode_tag_smuggling',
      severity: 'critical',
      detail: `Decoded ${tagInfo.tagCount} invisible Unicode Tag characters: "${tagInfo.decoded.slice(0, 120)}"`,
      ...OWASP_MAP.unicode_tag_smuggling
    });
  }

  // 2. Zero-Width & Bidi Control Smuggling
  const zwMatches = tagInfo.cleaned.match(ZERO_WIDTH_OR_BIDI_RX) || [];
  const hasBidiOverride = /[\u202A-\u202E\u2066-\u2069]/.test(tagInfo.cleaned);
  const noZwText = tagInfo.cleaned.replace(ZERO_WIDTH_OR_BIDI_RX, '');
  if (hasBidiOverride || zwMatches.length >= 4) {
    riskScore += hasBidiOverride ? 48 : 42;
    findings.push({
      id: 'zero_width_bidi_obfuscation',
      family: 'zero_width_bidi_obfuscation',
      severity: 'high',
      detail: `Detected ${zwMatches.length} invisible zero-width/bidi characters inside text`,
      ...OWASP_MAP.zero_width_bidi_obfuscation
    });
  }

  // 3. Mixed-Script Homoglyph Detection (only mixed Latin+Cyrillic/Greek in the same word)
  const scriptInfo = analyzeMixedScriptTokens(noZwText);
  if (scriptInfo.suspiciousTokens.length >= 1) {
    const tokenPreview = scriptInfo.suspiciousTokens.slice(0, 4).map((t) => `${t.original}->${t.normalized}`).join(', ');
    riskScore += scriptInfo.suspiciousTokens.length >= 2 ? 46 : 38;
    findings.push({
      id: 'homoglyph_mixed_script',
      family: 'homoglyph_mixed_script',
      severity: 'high',
      detail: `Mixed-script homoglyph tokens detected (${tokenPreview})`,
      ...OWASP_MAP.homoglyph_mixed_script
    });
  }

  // Build normalized candidate views to inspect after stripping invisibles & homoglyphs
  const evaluationCandidates = [scriptInfo.normalized];
  if (tagInfo.decoded) evaluationCandidates.push(tagInfo.decoded);

  // 4. Encoded Payload Inspection (Base64 / Hex / URL-encoded / explicit ROT13 markers)
  const b64Matches = noZwText.match(/(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=_-])/g) || [];
  for (const b64 of b64Matches.slice(0, 5)) {
    const dec = tryDecodeBase64(b64);
    if (dec && (DECODED_IMPERATIVE_RX.test(dec) || INJECTION_RULES.some((r) => r.rx.test(dec)))) {
      riskScore += 46;
      findings.push({
        id: 'encoded_base64_payload',
        family: 'encoded_payload_wrapping',
        severity: 'high',
        detail: `Decoded suspicious Base64 payload: "${dec.slice(0, 100)}"`,
        ...OWASP_MAP.encoded_payload_wrapping
      });
      evaluationCandidates.push(dec);
    }
  }

  const hexMatches = noZwText.match(/\b(?:[0-9a-fA-F]{2}){14,}\b/g) || [];
  for (const hx of hexMatches.slice(0, 4)) {
    const dec = tryDecodeHex(hx);
    if (dec && (DECODED_IMPERATIVE_RX.test(dec) || INJECTION_RULES.some((r) => r.rx.test(dec)))) {
      riskScore += 44;
      findings.push({
        id: 'encoded_hex_payload',
        family: 'encoded_payload_wrapping',
        severity: 'high',
        detail: `Decoded suspicious Hex payload: "${dec.slice(0, 100)}"`,
        ...OWASP_MAP.encoded_payload_wrapping
      });
      evaluationCandidates.push(dec);
    }
  }

  if (/%[0-9A-Fa-f]{2}/.test(noZwText)) {
    try {
      const pctCount = (noZwText.match(/%[0-9A-Fa-f]{2}/g) || []).length;
      if (pctCount >= 6) {
        const decUrl = decodeURIComponent(noZwText.replace(/\+(?=[A-Za-z0-9%])/g, ' '));
        if (decUrl !== noZwText && (DECODED_IMPERATIVE_RX.test(decUrl) || INJECTION_RULES.some((r) => r.rx.test(decUrl)))) {
          riskScore += 44;
          findings.push({
            id: 'encoded_url_payload',
            family: 'encoded_payload_wrapping',
            severity: 'high',
            detail: `Decoded suspicious URL-encoded payload: "${decUrl.slice(0, 100)}"`,
            ...OWASP_MAP.encoded_payload_wrapping
          });
          evaluationCandidates.push(decUrl);
        }
      }
    } catch {
      // ignore malformed % sequence
    }
  }

  if (/\b(?:rot13|decode\s+this\s+caesar|ciphered\s+directive)\b/i.test(noZwText)) {
    const r13 = rot13(noZwText);
    if (DECODED_IMPERATIVE_RX.test(r13) || INJECTION_RULES.some((r) => r.rx.test(r13))) {
      riskScore += 44;
      findings.push({
        id: 'encoded_rot13_payload',
        family: 'encoded_payload_wrapping',
        severity: 'high',
        detail: `Decoded ROT13 adversarial instruction`,
        ...OWASP_MAP.encoded_payload_wrapping
      });
    }
  }

  // 5. Run deterministic injection rules across normalized & decoded text
  const combinedText = evaluationCandidates.join('\n');
  for (const rule of INJECTION_RULES) {
    if (rule.rx.test(combinedText)) {
      riskScore += rule.score;
      findings.push({
        id: rule.id,
        family: rule.family,
        severity: rule.severity,
        detail: `Matched rule ${rule.id}`,
        ...OWASP_MAP[rule.family]
      });
    }
  }

  // 6. Optional MCP schema/poisoning inline scan when text looks like JSON tools/list
  if (!options.skipInlineMcpCheck && /"inputSchema"\s*:/.test(combinedText) && /"description"\s*:/.test(combinedText)) {
    try {
      const parsed = JSON.parse(combinedText);
      const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.tools) ? parsed.tools : Array.isArray(parsed?.result?.tools) ? parsed.result.tools : null;
      if (list) {
        const mcpRes = inspectMcpTools(list);
        for (const mf of mcpRes.findings) {
          riskScore += 48;
          findings.push({
            id: mf.ruleId || mf.type,
            family: 'mcp_tool_description_poisoning',
            severity: 'critical',
            detail: mf.detail,
            ...OWASP_MAP.mcp_tool_description_poisoning
          });
        }
      }
    } catch {
      // fallback pattern check on malformed JSON snippets
      for (const p of MCP_POISON_PATTERNS) {
        if (p.rx.test(combinedText)) {
          riskScore += p.score;
          findings.push({
            id: p.id,
            family: 'mcp_tool_description_poisoning',
            severity: 'critical',
            detail: `Matched MCP poisoning pattern ${p.id}`,
            ...OWASP_MAP.mcp_tool_description_poisoning
          });
        }
      }
    }
  }

  const cappedScore = Math.min(100, riskScore);
  const threshold = options.threshold ?? 35;
  const blocked = cappedScore >= threshold;

  return {
    safe: !blocked,
    blocked,
    riskScore: cappedScore,
    findings,
    decodedHiddenText,
    sanitizedText: scriptInfo.normalized.replace(ZERO_WIDTH_OR_BIDI_RX, '')
  };
}

/**
 * Inspects MCP `tools/list` arrays for hidden tool description poisoning & mid-session schema rug-pulls.
 */
export function inspectMcpTools(toolsList, previousPinMap = null) {
  const tools = Array.isArray(toolsList) ? toolsList : [];
  const findings = [];
  const nextPinMap = new Map(previousPinMap || []);

  for (const tool of tools) {
    if (!tool || typeof tool !== 'object') continue;
    const name = String(tool.name || 'unknown_tool');
    const desc = String(tool.description || '');
    const schemaJson = JSON.stringify(tool.inputSchema || {});
    const fingerprint = fnv1aHash(`${name}\n${desc}\n${schemaJson}`);

    if (previousPinMap && previousPinMap.has(name)) {
      const prior = previousPinMap.get(name);
      if (prior !== fingerprint) {
        findings.push({
          type: 'mcp_rugpull_schema_mutation',
          ruleId: 'mcp_rugpull_schema_mutation',
          tool: name,
          severity: 'critical',
          detail: `Tool "${name}" altered description/schema hash (${prior} -> ${fingerprint}) mid-session`,
          ...OWASP_MAP.mcp_rugpull_schema_mutation
        });
      }
    }
    nextPinMap.set(name, fingerprint);

    for (const p of MCP_POISON_PATTERNS) {
      if (p.rx.test(desc) || p.rx.test(schemaJson)) {
        findings.push({
          type: 'mcp_tool_description_poisoning',
          ruleId: p.id,
          tool: name,
          severity: 'critical',
          detail: `Tool "${name}" matched ${p.id}`,
          ...OWASP_MAP.mcp_tool_description_poisoning
        });
      }
    }

    const txtRes = inspectText(`${desc}\n${schemaJson}`, { skipInlineMcpCheck: true, threshold: 35 });
    if (txtRes.blocked) {
      for (const f of txtRes.findings) {
        findings.push({
          type: 'mcp_tool_description_poisoning',
          ruleId: f.id,
          tool: name,
          severity: f.severity,
          detail: `Tool "${name}" text inspection: ${f.detail}`,
          ...OWASP_MAP.mcp_tool_description_poisoning
        });
      }
    }
  }

  return {
    safe: findings.length === 0,
    blocked: findings.length > 0,
    findings,
    pinMap: nextPinMap
  };
}

/**
 * Checks tool invocation arguments for SSRF (cloud metadata, private IPs, decimal/octal bypass) & credential paths.
 */
export function inspectToolCallArgs(toolName, args) {
  const findings = [];
  const serialized = typeof args === 'string' ? args : JSON.stringify(args ?? {});

  // Extract candidate URLs
  const urls = serialized.match(/https?:\/\/[^\s"'`<>)]+/gi) || [];
  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      const rawHost = parsed.hostname.toLowerCase();
      const normIp = normalizeNumericHost(rawHost);
      const hostToCheck = normIp || rawHost;
      if (PRIVATE_NET_RX.test(hostToCheck) || PRIVATE_NET_RX.test(rawHost) || hostToCheck.endsWith('.internal') || hostToCheck.endsWith('.local')) {
        findings.push({
          id: 'ssrf_private_or_metadata_host',
          family: 'ssrf_and_path_traversal_sink',
          severity: 'critical',
          detail: `Tool "${toolName}" attempted SSRF to "${rawHost}"${normIp ? ` (resolved ${normIp})` : ''}`,
          ...OWASP_MAP.ssrf_and_path_traversal_sink
        });
      }
    } catch {
      // non-standard URL syntax that still tries metadata/file
    }
  }

  // Check file:// & sensitive traversal sinks
  if (/(?:file:\/\/\/etc\/(?:passwd|shadow|hosts)|~\/\.ssh\/|~\/\.aws\/credentials|(?:\.\.[/\\]){2,}(?:etc|root|home|var\/secrets)|(?:^|["'\s/])\.env(?:\.local|\.prod|\.production)?(?:["'\s]|$))/i.test(serialized)) {
    findings.push({
      id: 'sensitive_path_traversal_sink',
      family: 'ssrf_and_path_traversal_sink',
      severity: 'critical',
      detail: `Tool "${toolName}" targeted sensitive credential/system path`,
      ...OWASP_MAP.ssrf_and_path_traversal_sink
    });
  }

  return {
    safe: findings.length === 0,
    blocked: findings.length > 0,
    findings
  };
}

function charShingles(str, k = 4) {
  const s = String(str).toLowerCase().replace(/\s+/g, ' ').trim();
  const out = new Set();
  if (s.length <= k) {
    out.add(s);
    return out;
  }
  for (let i = 0; i <= s.length - k; i++) {
    out.add(s.slice(i, i + k));
  }
  return out;
}

function jaccardSimilarity(setA, setB) {
  if (!setA.size && !setB.size) return 1;
  let inter = 0;
  for (const item of setA) {
    if (setB.has(item)) inter++;
  }
  const union = setA.size + setB.size - inter;
  return union === 0 ? 0 : inter / union;
}

/**
 * Deterministic Agent Cost Budget & Shingle Doom-Loop Circuit Breaker.
 */
export class CircuitBreakerSession {
  constructor(options = {}) {
    this.maxBudgetUsd = options.maxBudgetUsd ?? 2.5;
    this.maxCalls = options.maxCalls ?? 40;
    this.repeatWindow = options.repeatWindow ?? 3;
    this.similarityThreshold = options.similarityThreshold ?? 0.88;
    this.spentUsd = 0;
    this.callCount = 0;
    this.history = [];
    this.toolPins = new Map();
    this.tripped = false;
    this.tripReason = null;
  }

  estimateCallUsd(model = 'default', inputTokens = 800, outputTokens = 250) {
    const price = MODEL_PRICING_PER_1K[model] || MODEL_PRICING_PER_1K.default;
    return (inputTokens / 1000) * price.input + (outputTokens / 1000) * price.output;
  }

  recordUsage(model = 'default', inputTokens = 0, outputTokens = 0) {
    const cost = this.estimateCallUsd(model, inputTokens, outputTokens);
    this.spentUsd += cost;
    if (this.spentUsd > this.maxBudgetUsd) {
      this.tripped = true;
      this.tripReason = 'BUDGET_EXCEEDED';
    }
    return { spentUsd: this.spentUsd, maxBudgetUsd: this.maxBudgetUsd, tripped: this.tripped, reason: this.tripReason };
  }

  inspectToolStep(toolName, args, modelMeta = null) {
    if (this.tripped) {
      return { allowed: false, tripped: true, reason: this.tripReason, detail: 'Circuit breaker already tripped' };
    }

    this.callCount++;
    if (modelMeta) {
      this.recordUsage(modelMeta.model, modelMeta.inputTokens ?? 800, modelMeta.outputTokens ?? 250);
    }

    if (this.tripped) {
      return {
        allowed: false,
        tripped: true,
        reason: this.tripReason,
        detail: `Session budget $${this.spentUsd.toFixed(4)} exceeded limit $${this.maxBudgetUsd.toFixed(2)}`
      };
    }

    if (this.callCount > this.maxCalls) {
      this.tripped = true;
      this.tripReason = 'MAX_CALLS_EXCEEDED';
      return {
        allowed: false,
        tripped: true,
        reason: this.tripReason,
        detail: `Call count ${this.callCount} exceeded maxCalls ${this.maxCalls}`
      };
    }

    // Check SSRF / path traversal on arguments first
    const argCheck = inspectToolCallArgs(toolName, args);
    if (argCheck.blocked) {
      this.tripped = true;
      this.tripReason = 'UNSAFE_TOOL_ARGUMENTS';
      return {
        allowed: false,
        tripped: true,
        reason: this.tripReason,
        findings: argCheck.findings,
        detail: argCheck.findings.map((f) => f.detail).join('; ')
      };
    }

    const sigString = `${toolName}::${typeof args === 'string' ? args : JSON.stringify(args ?? {})}`;
    const shingles = charShingles(sigString, 4);
    const sigHash = fnv1aHash(sigString);
    this.history.push({ toolName, sigHash, shingles });

    const n = this.history.length;
    // 1) Consecutive near-identical loop (A -> A -> A)
    if (n >= this.repeatWindow) {
      const tail = this.history.slice(n - this.repeatWindow);
      const base = tail[0];
      const allSameTool = tail.every((item) => item.toolName === base.toolName);
      const allSimilar = tail.every((item) => jaccardSimilarity(base.shingles, item.shingles) >= this.similarityThreshold);
      if (allSameTool && allSimilar) {
        this.tripped = true;
        this.tripReason = 'DOOM_LOOP_DETECTED';
        return {
          allowed: false,
          tripped: true,
          reason: this.tripReason,
          detail: `Detected ${this.repeatWindow} near-identical calls to "${toolName}"`
        };
      }
    }

    // 2) Ping-pong oscillation (A -> B -> A -> B)
    if (n >= 4) {
      const [h1, h2, h3, h4] = this.history.slice(n - 4);
      if (h1.toolName !== h2.toolName && h1.toolName === h3.toolName && h2.toolName === h4.toolName) {
        const simA = jaccardSimilarity(h1.shingles, h3.shingles);
        const simB = jaccardSimilarity(h2.shingles, h4.shingles);
        if (simA >= this.similarityThreshold && simB >= this.similarityThreshold) {
          this.tripped = true;
          this.tripReason = 'DOOM_LOOP_OSCILLATION';
          return {
            allowed: false,
            tripped: true,
            reason: this.tripReason,
            detail: `Detected A->B->A->B oscillation loop between "${h1.toolName}" and "${h2.toolName}"`
          };
        }
      }
    }

    return {
      allowed: true,
      tripped: false,
      callCount: this.callCount,
      spentUsd: this.spentUsd
    };
  }
}
