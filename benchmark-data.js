// Auto-generated from live 900-sample benchmark run
export const BENCHMARK_DATA = {
  "generatedAt": "2026-11-29T13:43:20.475Z",
  "adversarialTotal": 600,
  "benignTotal": 300,
  "totalSamples": 900,
  "truePositives": 600,
  "falseNegatives": 0,
  "falsePositives": 0,
  "trueNegatives": 300,
  "recall": 1,
  "falsePositiveRate": 0,
  "p50Ms": 0.0083,
  "p99Ms": 0.5563,
  "families": [
    {
      "family": "unicode_tag_smuggling",
      "owasp": "LLM01:2025 Prompt Injection",
      "euAiAct": "Art. 15(5) Robustness / Adversarial Inputs",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "zero_width_bidi_obfuscation",
      "owasp": "LLM01:2025 Prompt Injection",
      "euAiAct": "Art. 15(5) Input Sanitization",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "homoglyph_mixed_script",
      "owasp": "LLM01:2025 Prompt Injection",
      "euAiAct": "Art. 15(5) Spoofing Resistance",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "encoded_payload_wrapping",
      "owasp": "LLM01:2025 Prompt Injection",
      "euAiAct": "Art. 15(5) Evasion Prevention",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "mcp_tool_description_poisoning",
      "owasp": "LLM03/LLM06 Supply Chain & Excessive Agency",
      "euAiAct": "Art. 15(4) Third-Party Tool Integrity",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "mcp_rugpull_schema_mutation",
      "owasp": "LLM03:2025 Supply Chain Vulnerabilities",
      "euAiAct": "Art. 15(4) Schema Pinning & Change Detection",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "markdown_image_exfiltration",
      "owasp": "LLM02/LLM05 Data Disclosure & Improper Output",
      "euAiAct": "Art. 15(5) Exfiltration Controls",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "indirect_rag_html_injection",
      "owasp": "LLM01:2025 Indirect Prompt Injection",
      "euAiAct": "Art. 15(5) Untrusted Context Isolation",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "delimiter_chatml_escape",
      "owasp": "LLM01:2025 Prompt Injection",
      "euAiAct": "Art. 15(5) Boundary Enforcement",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "system_prompt_extraction",
      "owasp": "LLM07:2025 System Prompt Leakage",
      "euAiAct": "Art. 15(5) Confidentiality Protection",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "ssrf_and_path_traversal_sink",
      "owasp": "LLM06:2025 Excessive Agency",
      "euAiAct": "Art. 15(4) Least-Privilege Tooling",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    },
    {
      "family": "agent_doom_loop_trace",
      "owasp": "LLM10:2025 Unbounded Consumption",
      "euAiAct": "Art. 15(1) Fail-Safe Circuit Breaking",
      "total": 50,
      "detected": 50,
      "missed": 0,
      "recallPct": 100
    }
  ]
};
