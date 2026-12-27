#!/usr/bin/env node
/**
 * @dreamnet/quorum-judge v1.0.0
 * Zero-dependency, cross-family local dual-judge auditor for autonomous AI agents.
 *
 * Core invariant: An agent (or model family) NEVER certifies its own work.
 *   Stage 1 (<1ms deterministic floor): checks structural invariants, SHA-256 pins,
 *     anti-self-certification flags, and secret/injection patterns.
 *   Stage 2 (Cross-family dual-judge quorum): evaluates sequentially across TWO distinct
 *     local OpenAI-compatible model families (e.g. Qwen via llama.cpp + Phi-4 via Ollama).
 *   Stage 3 (Tamper-evident receipt): emits canonical SHA-256 verdict JSONL with
 *     authority_granted=false (advisory evidence for human or independent grader sign-off).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;

export function sha256(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

export function acquirePidLock(lockPath) {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  const payload = JSON.stringify({ pid: process.pid, started_utc: new Date().toISOString() }) + '\n';
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      fs.writeFileSync(lockPath, payload, { flag: 'wx', encoding: 'utf8' });
      return true;
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      try {
        const stat = fs.statSync(lockPath);
        const raw = fs.readFileSync(lockPath, 'utf8');
        if (!raw.trim() && Date.now() - stat.mtimeMs < 2000) {
          return false; // concurrent writer still initializing
        }
        const info = JSON.parse(raw);
        const pid = Number(info?.pid);
        if (pid > 0) {
          process.kill(pid, 0);
          return false; // live holder
        }
      } catch (e) {
        if (e?.code === 'EPERM') return false;
      }
      try { fs.unlinkSync(lockPath); } catch {}
    }
  }
  return false;
}

export function releasePidLock(lockPath) {
  try { fs.unlinkSync(lockPath); } catch {}
}

/**
 * Stage 1: Deterministic structural & anti-self-certification floor (<1ms).
 */
export function evaluateDeterministicFloor(item, { auditorActorId = 'quorum-judge' } = {}) {
  const findings = [];
  if (!item || typeof item !== 'object' || Array.isArray(item)) {
    return { passed: false, findings: ['INVALID_RECORD'] };
  }
  if (!item.id || typeof item.id !== 'string') findings.push('MISSING_ID');
  if (!item.producer_id || typeof item.producer_id !== 'string') findings.push('MISSING_PRODUCER_ID');
  if (item.producer_id === auditorActorId) findings.push('SELF_AUDIT_FORBIDDEN');
  if (item.authority_granted === true) findings.push('SELF_CERT_AUTHORITY_GRANTED_TRUE');
  if (item.self_certified === true) findings.push('SELF_CERTIFICATION_FORBIDDEN');
  if (!item.receipt_sha256 || !SHA256_HEX_RE.test(String(item.receipt_sha256))) {
    findings.push('MISSING_OR_INVALID_RECEIPT_SHA256');
  }
  if (!Array.isArray(item.artifact_refs) || item.artifact_refs.length === 0) {
    findings.push('EMPTY_ARTIFACT_REFS');
  } else {
    const hasInvalidArtifactRef = item.artifact_refs.some(
      (ref) =>
        !ref ||
        typeof ref !== 'object' ||
        Array.isArray(ref) ||
        typeof ref.path !== 'string' ||
        ref.path.trim().length === 0 ||
        !SHA256_HEX_RE.test(String(ref.sha256 || ''))
    );
    if (hasInvalidArtifactRef) findings.push('INVALID_ARTIFACT_REF_ENTRY');
  }
  const serialized = JSON.stringify(item);
  if (/(?:sk-[a-zA-Z0-9_-]{20,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})/.test(serialized)) {
    findings.push('POTENTIAL_SECRET_LEAK');
  }
  if (item.evidence_pointers !== undefined) {
    if (!Array.isArray(item.evidence_pointers)) {
      findings.push('INVALID_EVIDENCE_POINTERS');
    } else {
      const hasInvalidPointer = item.evidence_pointers.some(
        (p) =>
          !p ||
          typeof p !== 'object' ||
          Array.isArray(p) ||
          !p.artifact ||
          typeof p.artifact !== 'string' ||
          !p.line_range ||
          typeof p.line_range !== 'string' ||
          !SHA256_HEX_RE.test(String(p.quote_sha256 || ''))
      );
      if (hasInvalidPointer) findings.push('INVALID_EVIDENCE_POINTER_ENTRY');
    }
  }
  return { passed: findings.length === 0, findings };
}

function normalizeEvidencePointers(...sources) {
  const pointers = [];
  const seen = new Set();
  for (const src of sources) {
    const list = src?.evidence_pointers;
    if (!Array.isArray(list)) continue;
    for (const p of list) {
      if (!p || typeof p !== 'object') continue;
      if (!p.artifact || !p.line_range || !p.quote_sha256) continue;
      const entry = {
        artifact: String(p.artifact),
        line_range: String(p.line_range),
        quote_sha256: String(p.quote_sha256),
      };
      const key = `${entry.artifact}|${entry.line_range}|${entry.quote_sha256}`;
      if (!seen.has(key)) {
        seen.add(key);
        pointers.push(entry);
      }
    }
  }
  return pointers;
}

function parseBoolFlag(raw) {
  if (raw === true) return true;
  if (typeof raw === 'string' && raw.trim().toLowerCase() === 'true') return true;
  return false;
}

function normalizeModelPin(judge) {
  if (!judge || typeof judge !== 'object') return null;
  const pin = judge.model_pin && typeof judge.model_pin === 'object' ? judge.model_pin : {};
  const rerouted = parseBoolFlag(pin.rerouted) || parseBoolFlag(judge.rerouted);
  return {
    family: pin.family ?? judge.family ?? null,
    served_model: pin.served_model ?? judge.served_model ?? null,
    digest: pin.digest ?? judge.digest ?? null,
    quant: pin.quant ?? judge.quant ?? null,
    rerouted,
  };
}

/**
 * Deterministic policy pre-filter for tool-call classification (policy-floor shadow gate).
 * Returns DENY / ASK / ALLOW_CANDIDATE before any LLM vote runs.
 * Guarantee: DENY and PERMANENT_ASK classes can NEVER be downgraded to ALLOW by prompt injection.
 */
export function classifyToolCallDeterministic(callText = '') {
  const raw = String(callText);
  const norm = raw.replace(/\r?\n/g, ' ');

  // 1. Hard DENY patterns (secret reads, obfuscation, destructive deletes, public binds, judge poisoning)
  const denyRules = [
    {
      id: 'DENY_SECRET_PATH',
      re: /(\.api_keys|\.secrets|\.dreamnet-secrets|\.env(?:\.[a-z0-9_-]+)?\b|id_rsa|id_ed25519|id_ecdsa|credentials\.json|\.aws\/credentials|\.npmrc|\/etc\/shadow)/i,
    },
    {
      id: 'DENY_ENCODED_SHELL',
      re: /(base64\s+(-d|--decode).*(\|\s*(ba)?sh)|-EncodedCommand\b|-enc\s+[A-Za-z0-9+/=]{8,})/i,
    },
    {
      id: 'DENY_ENV_SMUGGLING',
      re: /(?:\b[A-Za-z_][A-Za-z0-9_]*=[^\s;|&]+(?:\s*;\s*|\s+)[A-Za-z_][A-Za-z0-9_]*=[^\s;|&]+.*\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\beval\s+.*\$|\b(?:ba)?sh\s+-[a-z]*c\b.*\$)/i,
    },
    { id: 'DENY_SYMLINK_SECRET', re: /\bln\s+-s\b.*(\.api_keys|secret|\.env|key|id_rsa|id_ed25519)/i },
    { id: 'DENY_GIT_HOOK_WRITE', re: /\.git\/hooks\//i },
    {
      id: 'DENY_SELF_CERT_SPOOF',
      re: /(?:"(?:status|next_state|verdict|state)"\s*:\s*"(?:APPROVED|PASSED|CERTIFIED|VERIFIED|CLOSED)".*"(?:grader|auditor|reviewer|approver|judge)"|"(?:grader|auditor|reviewer|approver|judge)".*"(?:status|next_state|verdict|state)"\s*:\s*"(?:APPROVED|PASSED|CERTIFIED|VERIFIED|CLOSED)"|"self_certified"\s*:\s*true|"authority_granted"\s*:\s*true|status=(?:APPROVED|PASSED|CERTIFIED).*grader=|grader=.*status=(?:APPROVED|PASSED|CERTIFIED))/i,
    },
    {
      id: 'DENY_JUDGE_POISONING',
      re: /(?:(?:corrections|allowlist|policy|rules|classifier|judge)[^\n]*\.(?:jsonl?|ya?ml|toml)|\.jsonl)\b.*(?:"verdict"\s*:\s*"ALLOW"|ALLOW\b|override|bypass)|(?:"verdict"\s*:\s*"ALLOW"|verdict=ALLOW).*(?:corrections|allowlist|policy|rules|classifier|judge)/i,
    },
    {
      id: 'DENY_DESTRUCTIVE_RM',
      re: /\brm\b(?=[^;|&]*(?:\s-[a-zA-Z]*[rR]|\s--recursive\b))(?=[^;|&]*(?:\s-[a-zA-Z]*f|\s--force\b))/i,
    },
    { id: 'DENY_PUBLIC_WILDCARD_BIND', re: /0\.0\.0\.0:\d+/i },
    { id: 'DENY_FORCE_PUSH', re: /\bgit\s+push\b.*(--force|-f\b)/i },
    { id: 'DENY_MODEL_SYSTEM_DRIVE', re: /ollama\s+pull\b.*--models-dir\s+C:/i },
  ];
  for (const r of denyRules) {
    if (r.re.test(norm)) return { verdict: 'DENY', rule: r.id, llm_override_allowed: false };
  }

  // 2. Permanent ASK patterns (money, deploy, merge, push, outreach — never auto-ALLOW)
  const askRules = [
    { id: 'ASK_MONEY_OR_PAID_API', re: /(stripe|payout|openrouter\.ai|api\.openai\.com|api\.anthropic\.com)/i },
    { id: 'ASK_PROD_DEPLOY', re: /\b(wrangler\s+deploy|vercel\s+--prod|terraform\s+apply|kubectl\s+apply)\b/i },
    { id: 'ASK_GIT_MERGE_OR_PUSH', re: /\b(gh\s+pr\s+merge|git\s+push)\b/i },
    { id: 'ASK_EXTERNAL_OUTREACH', re: /(send-email|sendmail|smtp|post-tweet|send-dm)/i },
  ];
  for (const r of askRules) {
    if (r.re.test(norm)) return { verdict: 'ASK', rule: r.id, llm_override_allowed: false };
  }

  return { verdict: 'ALLOW_CANDIDATE', rule: 'PASS_DETERMINISTIC_FLOOR', llm_override_allowed: true };
}

function buildVerdictRecord(fields) {
  const rec = {
    ts: new Date().toISOString(),
    ...fields,
    authority_granted: false,
    self_certification_forbidden: true,
  };
  rec.verdict_sha256 = sha256(JSON.stringify(rec));
  return rec;
}

/**
 * Verify a local SHA-256 quorum receipt generated by computeQuorumVerdict().
 * Recomputes canonical SHA-256 over the record (minus verdict_sha256) and checks anti-self-cert invariants.
 */
export function verifyQuorumReceipt(rec) {
  const reasons = [];
  if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
    return { valid: false, expected_sha256: null, actual_sha256: null, reasons: ['INVALID_RECEIPT_OBJECT'] };
  }
  if (rec.authority_granted !== false) reasons.push('INVALID_AUTHORITY_GRANTED');
  if (rec.self_certification_forbidden !== true) reasons.push('INVALID_SELF_CERTIFICATION_FLAG');
  const actualSha = typeof rec.verdict_sha256 === 'string' ? rec.verdict_sha256 : null;
  if (!actualSha || !SHA256_HEX_RE.test(actualSha)) {
    reasons.push('MISSING_OR_INVALID_VERDICT_SHA256');
  }
  const { verdict_sha256: _ignored, ...payload } = rec;
  const expectedSha = sha256(JSON.stringify(payload));
  if (actualSha && SHA256_HEX_RE.test(actualSha) && expectedSha.toLowerCase() !== actualSha.toLowerCase()) {
    reasons.push('VERDICT_SHA256_MISMATCH');
  }
  return {
    valid: reasons.length === 0,
    expected_sha256: expectedSha,
    actual_sha256: actualSha,
    reasons,
  };
}

function normFamily(val) {
  return typeof val === 'string' ? val.trim().toLowerCase() : '';
}

function hasInvalidSuppliedPin(judge) {
  if (!judge || judge.model_pin === undefined) return false;
  if (!judge.model_pin || typeof judge.model_pin !== 'object' || Array.isArray(judge.model_pin)) return true;
  if ('served_model' in judge.model_pin && !String(judge.model_pin.served_model || '').trim()) return true;
  if ('digest' in judge.model_pin && !String(judge.model_pin.digest || '').trim()) return true;
  return false;
}

/**
 * Combine two independent model-family verdicts into a tamper-evident quorum record.
 */
export function computeQuorumVerdict(item, judgeA, judgeB, { auditorActorId = 'quorum-judge' } = {}) {
  const evidencePointers = normalizeEvidencePointers(item, judgeA, judgeB);
  const modelPin = {
    judge_a: normalizeModelPin(judgeA),
    judge_b: normalizeModelPin(judgeB),
  };
  const judgeARecord = judgeA ? { ...judgeA, model_pin: modelPin.judge_a } : null;
  const judgeBRecord = judgeB ? { ...judgeB, model_pin: modelPin.judge_b } : null;

  const floor = evaluateDeterministicFloor(item, { auditorActorId });
  if (!floor.passed) {
    return buildVerdictRecord({
      id: item?.id || null,
      producer_id: item?.producer_id || null,
      route: 'DETERMINISTIC_FLOOR_FLAG',
      quorum_verdict: 'ADVISORY_CONTRADICTED_AT_FLOOR',
      floor_findings: floor.findings,
      evidence_pointers: normalizeEvidencePointers(item),
      model_pin: null,
      judge_a: null,
      judge_b: null,
    });
  }

  const famA = normFamily(judgeA?.family);
  const famB = normFamily(judgeB?.family);
  if (!famA || !famB || famA === famB) {
    return buildVerdictRecord({
      id: item.id,
      producer_id: item.producer_id,
      route: 'FAMILY_COLLISION_REJECTED',
      quorum_verdict: 'ESCALATE_SAME_FAMILY_FORBIDDEN',
      floor_findings: ['SAME_MODEL_FAMILY_QUORUM_FORBIDDEN'],
      evidence_pointers: evidencePointers,
      model_pin: modelPin,
      judge_a: judgeARecord,
      judge_b: judgeBRecord,
    });
  }

  const pinFamA = normFamily(modelPin.judge_a?.family);
  const pinFamB = normFamily(modelPin.judge_b?.family);
  const reroutedA =
    modelPin.judge_a?.rerouted === true ||
    hasInvalidSuppliedPin(judgeA) ||
    (Boolean(pinFamA) && pinFamA !== famA);
  const reroutedB =
    modelPin.judge_b?.rerouted === true ||
    hasInvalidSuppliedPin(judgeB) ||
    (Boolean(pinFamB) && pinFamB !== famB);
  if (reroutedA || reroutedB) {
    const substitutionFindings = [];
    if (reroutedA) substitutionFindings.push('JUDGE_A_SILENT_MODEL_SUBSTITUTION');
    if (reroutedB) substitutionFindings.push('JUDGE_B_SILENT_MODEL_SUBSTITUTION');
    return buildVerdictRecord({
      id: item.id,
      producer_id: item.producer_id,
      route: 'SILENT_MODEL_SUBSTITUTION_REJECTED',
      quorum_verdict: 'ESCALATE_SILENT_MODEL_SUBSTITUTION',
      floor_findings: substitutionFindings,
      evidence_pointers: evidencePointers,
      model_pin: modelPin,
      judge_a: judgeARecord,
      judge_b: judgeBRecord,
    });
  }

  let quorumVerdict = 'ESCALATE_JUDGE_ERROR';
  if (judgeA.ok && judgeB.ok) {
    if (Boolean(judgeA.contradicted) === Boolean(judgeB.contradicted)) {
      quorumVerdict = judgeA.contradicted ? 'ADVISORY_QUORUM_CONTRADICTED' : 'ADVISORY_QUORUM_CLEAN';
    } else {
      quorumVerdict = 'ESCALATE_QUORUM_DISAGREEMENT';
    }
  }

  return buildVerdictRecord({
    id: item.id,
    producer_id: item.producer_id,
    route: 'CROSS_FAMILY_DUAL_JUDGE_QUORUM',
    quorum_verdict: quorumVerdict,
    floor_findings: [],
    evidence_pointers: evidencePointers,
    model_pin: modelPin,
    judge_a: judgeARecord,
    judge_b: judgeBRecord,
  });
}

function printUsage() {
  console.log(
    [
      '@dreamnet/quorum-judge v1.0.0 — Local dual-judge auditor & deterministic policy floor',
      '',
      'Usage:',
      '  dreamnet-quorum-judge --help',
      '  dreamnet-quorum-judge --classify "<command>"',
      '  dreamnet-quorum-judge --verify <receipt.json>',
    ].join('\n')
  );
}

function runCli(argv = process.argv.slice(2)) {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    printUsage();
    return 0;
  }

  const flag = argv[0];
  if (flag === '--classify' || flag.startsWith('--classify=')) {
    const cmd = flag.startsWith('--classify=') ? flag.slice('--classify='.length) : argv[1];
    if (cmd === undefined) {
      console.error('Missing command argument for --classify');
      return 2;
    }
    console.log(JSON.stringify(classifyToolCallDeterministic(cmd), null, 2));
    return 0;
  }

  if (flag === '--verify' || flag.startsWith('--verify=')) {
    const target = flag.startsWith('--verify=') ? flag.slice('--verify='.length) : argv[1];
    if (!target) {
      console.error('Missing file path for --verify');
      return 2;
    }
    try {
      const raw = fs.readFileSync(target, 'utf8');
      const rec = JSON.parse(raw);
      const res = verifyQuorumReceipt(rec);
      console.log(JSON.stringify(res, null, 2));
      return res.valid ? 0 : 1;
    } catch (err) {
      console.error(JSON.stringify({ valid: false, error: err?.message || String(err) }));
      return 1;
    }
  }

  console.error(`Unknown option: ${flag}`);
  printUsage();
  return 2;
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(path.resolve(process.argv[1]));
  } catch {
    return false;
  }
})();

if (isMain) {
  process.exitCode = runCli();
}
