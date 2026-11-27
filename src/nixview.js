'use strict';
// Offline parser and static auditor for flake.nix, flake.lock, devbox.json and devenv.nix.
// Pure JavaScript, zero network or child_process calls.

const SECRET_RE = /\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|glpat-[A-Za-z0-9_-]{18,})\b/;
const HTTP_URL_RE = /http:\/\/[^\s"';)]+/i;

function detectFormat(text, fileName) {
  const lower = String(fileName || '').toLowerCase();
  const trimmed = String(text || '').trim();
  if (lower.endsWith('flake.lock') || (trimmed.startsWith('{') && /"nodes"\s*:/.test(trimmed) && /"root"\s*:/.test(trimmed))) {
    return 'Flake Lock';
  }
  if (lower.endsWith('devbox.json') || (trimmed.startsWith('{') && /"packages"\s*:/.test(trimmed))) {
    return 'Devbox Config';
  }
  if (lower.endsWith('devenv.nix')) return 'Devenv Config';
  return 'Nix Flake';
}

function lineOfOffset(text, idx) {
  let n = 1;
  for (let i = 0; i < idx && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) n += 1;
  }
  return n;
}

function fmtDate(epochSec) {
  if (!epochSec || !Number.isFinite(Number(epochSec))) return '-';
  try {
    return new Date(Number(epochSec) * 1000).toISOString().slice(0, 10);
  } catch (e) {
    return String(epochSec);
  }
}

function parseFlakeLock(text, rows, graphItems, pinItems, hygieneItems, findings) {
  let obj;
  try {
    obj = JSON.parse(text);
  } catch (e) {
    findings.push({
      severity: 'error',
      category: 'Syntax',
      rule: 'nix-lock-json-invalid',
      line: 1,
      target: 'flake.lock',
      message: `Invalid JSON in flake.lock: ${e.message}`,
    });
    return { description: 'flake.lock', version: '-' };
  }

  const version = obj.version != null ? `v${obj.version}` : '-';
  const rootName = obj.root || 'root';
  const nodes = obj.nodes && typeof obj.nodes === 'object' ? obj.nodes : {};

  for (const [nodeName, node] of Object.entries(nodes)) {
    const idx = text.indexOf(`"${nodeName}"`);
    const line = idx >= 0 ? lineOfOffset(text, idx) : 1;
    const rowFindings = [];

    if (node.inputs && typeof node.inputs === 'object') {
      for (const [inKey, inTarget] of Object.entries(node.inputs)) {
        const tgt = Array.isArray(inTarget) ? inTarget.join('/') : String(inTarget);
        graphItems.push({
          line,
          source: nodeName,
          relation: Array.isArray(inTarget) ? 'follows' : 'input',
          target: `${inKey} -> ${tgt}`,
          detail: nodeName === rootName ? 'root input' : 'transitive input',
        });
      }
    }

    if (nodeName === rootName) {
      rows.push({
        index: rows.length + 1,
        line,
        name: nodeName,
        scope: 'root',
        kind: 'general',
        value: `${Object.keys(node.inputs || {}).length} direct inputs`,
        security: `lock ${version}`,
        badge: 'ROOT',
        risk: 'clean',
        errorCount: 0,
        warningCount: 0,
        findings: [],
        raw: JSON.stringify(node, null, 2),
        attrs: [
          { key: 'Root Node', value: nodeName },
          { key: 'Lock Version', value: version },
          { key: 'Inputs', value: Object.keys(node.inputs || {}).join(', ') || '-' },
        ],
      });
      continue;
    }

    const locked = node.locked || {};
    const rev = locked.rev ? String(locked.rev).slice(0, 12) : '-';
    const narHash = locked.narHash ? String(locked.narHash).slice(0, 20) + '...' : '-';
    const modDate = fmtDate(locked.lastModified);
    const repoStr = locked.owner && locked.repo
      ? `${locked.type || 'github'}:${locked.owner}/${locked.repo}`
      : (locked.url || locked.path || locked.type || '-');

    if (!locked.narHash && locked.type !== 'path') {
      const f = {
        severity: 'error',
        category: 'Integrity',
        rule: 'nix-lock-missing-narhash',
        line,
        target: nodeName,
        message: `Locked input "${nodeName}" has no narHash integrity digest.`,
      };
      rowFindings.push(f);
      findings.push(f);
      hygieneItems.push({ line, target: nodeName, check: 'narhash-pin', status: 'error', detail: f.message });
    }
    if (HTTP_URL_RE.test(repoStr)) {
      const f = {
        severity: 'error',
        category: 'Supply Chain',
        rule: 'nix-plaintext-http-url',
        line,
        target: nodeName,
        message: `Input "${nodeName}" uses plaintext HTTP (${repoStr}).`,
      };
      rowFindings.push(f);
      findings.push(f);
      hygieneItems.push({ line, target: nodeName, check: 'https-url', status: 'error', detail: f.message });
    }

    pinItems.push({
      line,
      name: nodeName,
      kind: (locked.type || 'input').toUpperCase(),
      pin: rev,
      hash: narHash,
      detail: `${repoStr} (${modDate})`,
    });

    const errs = rowFindings.filter((x) => x.severity === 'error').length;
    const warns = rowFindings.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: rows.length + 1,
      line,
      name: nodeName,
      scope: 'locked-node',
      kind: 'pin',
      value: `${repoStr} @ ${rev}`,
      security: locked.narHash ? `narHash ok (${modDate})` : 'no narHash',
      badge: (locked.type || 'LOCK').toUpperCase(),
      risk: errs ? `${errs} error` : (warns ? `${warns} warning` : 'clean'),
      errorCount: errs,
      warningCount: warns,
      findings: rowFindings,
      raw: JSON.stringify(node, null, 2),
      attrs: [
        { key: 'Node', value: nodeName },
        { key: 'Source', value: repoStr },
        { key: 'Revision', value: locked.rev || '-' },
        { key: 'narHash', value: locked.narHash || '-' },
        { key: 'Last Modified', value: modDate },
      ],
    });
  }

  return { description: 'Nix Flake Lockfile', version };
}

function parseDevbox(text, rows, graphItems, pinItems, hygieneItems, findings) {
  let obj;
  try {
    obj = JSON.parse(text);
  } catch (e) {
    findings.push({
      severity: 'error',
      category: 'Syntax',
      rule: 'devbox-json-invalid',
      line: 1,
      target: 'devbox.json',
      message: `Invalid JSON in devbox.json: ${e.message}`,
    });
    return { description: 'devbox.json', version: '-' };
  }

  const pkgs = Array.isArray(obj.packages)
    ? obj.packages.map((p) => (typeof p === 'string' ? [p, p] : [String(p), String(p)]))
    : Object.entries(obj.packages || {}).map(([k, v]) => [k, typeof v === 'string' ? `${k}@${v}` : `${k}@${(v && v.version) || 'latest'}`]);

  for (const [rawKey, spec] of pkgs) {
    const idx = text.indexOf(rawKey);
    const line = idx >= 0 ? lineOfOffset(text, idx) : 1;
    const rowFindings = [];
    const isLatest = /@latest$/i.test(spec) || !spec.includes('@');
    if (isLatest) {
      const f = {
        severity: 'warning',
        category: 'Pinning',
        rule: 'devbox-unpinned-package',
        line,
        target: spec,
        message: `Devbox package "${spec}" uses @latest or has no explicit version pin.`,
      };
      rowFindings.push(f);
      findings.push(f);
      hygieneItems.push({ line, target: spec, check: 'package-pin', status: 'warning', detail: f.message });
    }
    pinItems.push({
      line,
      name: spec.split('@')[0],
      kind: 'PACKAGE',
      pin: spec.includes('@') ? spec.split('@')[1] : 'unpinned',
      hash: '-',
      detail: isLatest ? 'floating' : 'pinned',
    });
    rows.push({
      index: rows.length + 1,
      line,
      name: spec,
      scope: 'packages',
      kind: 'pin',
      value: spec.includes('@') ? spec.split('@')[1] : 'unpinned',
      security: isLatest ? 'floating version' : 'pinned',
      badge: 'PACKAGE',
      risk: rowFindings.length ? '1 warning' : 'clean',
      errorCount: 0,
      warningCount: rowFindings.length,
      findings: rowFindings,
      raw: JSON.stringify(spec),
      attrs: [
        { key: 'Package', value: spec },
        { key: 'Pinned', value: isLatest ? 'no' : 'yes' },
      ],
    });
  }

  for (const inc of Array.isArray(obj.include) ? obj.include : []) {
    const idx = text.indexOf(String(inc));
    const line = idx >= 0 ? lineOfOffset(text, idx) : 1;
    graphItems.push({ line, source: 'devbox.json', relation: 'include', target: String(inc), detail: 'plugin/flake include' });
  }

  const envObj = obj.env && typeof obj.env === 'object' ? obj.env : {};
  for (const [k, v] of Object.entries(envObj)) {
    const idx = text.indexOf(`"${k}"`);
    const line = idx >= 0 ? lineOfOffset(text, idx) : 1;
    const rowFindings = [];
    if (SECRET_RE.test(String(v))) {
      const f = {
        severity: 'error',
        category: 'Secrets',
        rule: 'nix-hardcoded-secret',
        line,
        target: k,
        message: `Environment variable "${k}" contains a hardcoded API key or token.`,
      };
      rowFindings.push(f);
      findings.push(f);
      hygieneItems.push({ line, target: k, check: 'secret-leak', status: 'error', detail: f.message });
    }
    rows.push({
      index: rows.length + 1,
      line,
      name: k,
      scope: 'env',
      kind: 'hygiene',
      value: rowFindings.length ? '[REDACTED SECRET]' : String(v),
      security: rowFindings.length ? 'hardcoded secret' : 'env var',
      badge: 'ENV',
      risk: rowFindings.length ? '1 error' : 'clean',
      errorCount: rowFindings.length,
      warningCount: 0,
      findings: rowFindings,
      raw: `"${k}": ${JSON.stringify(rowFindings.length ? '[REDACTED]' : v)}`,
      attrs: [{ key: 'Variable', value: k }, { key: 'Status', value: rowFindings.length ? 'secret detected' : 'ok' }],
    });
  }

  const scripts = obj.shell && obj.shell.scripts && typeof obj.shell.scripts === 'object' ? obj.shell.scripts : {};
  for (const [sName, sVal] of Object.entries(scripts)) {
    const idx = text.indexOf(`"${sName}"`);
    const line = idx >= 0 ? lineOfOffset(text, idx) : 1;
    const cmdText = Array.isArray(sVal) ? sVal.join(' && ') : String(sVal);
    rows.push({
      index: rows.length + 1,
      line,
      name: sName,
      scope: 'shell.scripts',
      kind: 'general',
      value: cmdText.slice(0, 80),
      security: 'script',
      badge: 'SCRIPT',
      risk: 'clean',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      raw: cmdText,
      attrs: [{ key: 'Script', value: sName }, { key: 'Command', value: cmdText }],
    });
  }

  return { description: 'Devbox Environment', version: obj.$schema ? 'schema' : 'v0.2' };
}

function parseFlakeNix(text, format, rows, graphItems, pinItems, hygieneItems, findings) {
  const descM = text.match(/\bdescription\s*=\s*"([^"]+)"/);
  const description = descM ? descM[1] : format;

  // Extract inputs.<name>.url = "..." and inputs.<name>.inputs.<dep>.follows = "..."
  const inputUrls = new Map();
  const urlRe = /\b(?:inputs\.)?([A-Za-z0-9_-]+)\.url\s*=\s*"([^"]+)"/g;
  let m;
  while ((m = urlRe.exec(text)) !== null) {
    const name = m[1];
    const url = m[2];
    const line = lineOfOffset(text, m.index);
    inputUrls.set(name, { url, line, raw: m[0] });
    graphItems.push({ line, source: 'flake', relation: 'input', target: `${name} (${url})`, detail: 'flake input' });
  }

  // Also match nested `name = { url = "..."; ... };`
  const blockInputRe = /\b([A-Za-z0-9_-]+)\s*=\s*\{([^{}]*\burl\s*=\s*"([^"]+)"[^{}]*)\}/g;
  while ((m = blockInputRe.exec(text)) !== null) {
    const name = m[1];
    const url = m[3];
    if (inputUrls.has(name)) continue;
    const line = lineOfOffset(text, m.index);
    inputUrls.set(name, { url, line, raw: m[0].trim() });
    graphItems.push({ line, source: 'flake', relation: 'input', target: `${name} (${url})`, detail: 'flake input' });
  }

  for (const [name, info] of inputUrls.entries()) {
    const rowFindings = [];
    const { url, line, raw } = info;
    if (HTTP_URL_RE.test(url)) {
      const f = {
        severity: 'error',
        category: 'Supply Chain',
        rule: 'nix-plaintext-http-url',
        line,
        target: name,
        message: `Flake input "${name}" uses plaintext HTTP URL (${url}).`,
      };
      rowFindings.push(f);
      findings.push(f);
      hygieneItems.push({ line, target: name, check: 'https-url', status: 'error', detail: f.message });
    }
    const isUnpinnedGithub = /^github:[^/]+\/[^/?#]+$/i.test(url);
    if (isUnpinnedGithub) {
      const f = {
        severity: 'warning',
        category: 'Pinning',
        rule: 'nix-input-no-branch-or-ref',
        line,
        target: name,
        message: `Flake input "${name}" (${url}) has no explicit branch, tag, or revision; relies solely on flake.lock.`,
      };
      rowFindings.push(f);
      findings.push(f);
      hygieneItems.push({ line, target: name, check: 'input-ref', status: 'warning', detail: f.message });
    }
    pinItems.push({
      line,
      name,
      kind: 'INPUT',
      pin: url.includes('/') ? url.split('/').slice(2).join('/') || 'default' : url,
      hash: '-',
      detail: url,
    });
    const errs = rowFindings.filter((x) => x.severity === 'error').length;
    const warns = rowFindings.filter((x) => x.severity === 'warning').length;
    rows.push({
      index: rows.length + 1,
      line,
      name,
      scope: 'inputs',
      kind: 'input',
      value: url,
      security: errs ? 'insecure URL' : (warns ? 'default branch' : 'ref specified'),
      badge: 'INPUT',
      risk: errs ? `${errs} error` : (warns ? `${warns} warning` : 'clean'),
      errorCount: errs,
      warningCount: warns,
      findings: rowFindings,
      raw,
      attrs: [{ key: 'Input', value: name }, { key: 'URL', value: url }],
    });
  }

  const followsRe = /\b([A-Za-z0-9_-]+)\.inputs\.([A-Za-z0-9_-]+)\.follows\s*=\s*"([^"]+)"/g;
  while ((m = followsRe.exec(text)) !== null) {
    const line = lineOfOffset(text, m.index);
    graphItems.push({ line, source: m[1], relation: `follows (${m[2]})`, target: m[3], detail: 'deduplicated input' });
  }

  // Outputs summary
  const outputRe = /\b(devShells|packages|apps|overlays|nixosConfigurations|checks|formatter)\b/g;
  const seenOut = new Set();
  while ((m = outputRe.exec(text)) !== null) {
    const outName = m[1];
    if (seenOut.has(outName)) continue;
    seenOut.add(outName);
    const line = lineOfOffset(text, m.index);
    pinItems.push({ line, name: outName, kind: 'OUTPUT', pin: 'declared', hash: '-', detail: 'flake output attribute' });
    rows.push({
      index: rows.length + 1,
      line,
      name: outName,
      scope: 'outputs',
      kind: 'output',
      value: 'flake output',
      security: 'declared',
      badge: 'OUTPUT',
      risk: 'clean',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      raw: `${outName} = ...`,
      attrs: [{ key: 'Output Attribute', value: outName }],
    });
  }

  // Hygiene scans line-by-line
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const line = i + 1;
    if (/^\s*#/.test(rawLine)) continue;

    if (/\ballowUnfree\s*=\s*true\b/.test(rawLine)) {
      const f = {
        severity: 'warning',
        category: 'License Policy',
        rule: 'nix-allow-unfree',
        line,
        target: 'allowUnfree',
        message: 'allowUnfree = true permits unfree proprietary packages globally in this flake.',
      };
      findings.push(f);
      hygieneItems.push({ line, target: 'allowUnfree', check: 'license-policy', status: 'warning', detail: f.message });
      rows.push({
        index: rows.length + 1,
        line,
        name: 'allowUnfree',
        scope: 'hygiene',
        kind: 'hygiene',
        value: 'true',
        security: 'unfree allowed',
        badge: 'POLICY',
        risk: '1 warning',
        errorCount: 0,
        warningCount: 1,
        findings: [f],
        raw: rawLine.trim(),
        attrs: [{ key: 'Setting', value: 'allowUnfree = true' }],
      });
    }

    if (/\bbuiltins\.currentSystem\b/.test(rawLine)) {
      const f = {
        severity: 'error',
        category: 'Purity',
        rule: 'nix-impure-current-system',
        line,
        target: 'builtins.currentSystem',
        message: 'builtins.currentSystem breaks pure flake evaluation (requires --impure).',
      };
      findings.push(f);
      hygieneItems.push({ line, target: 'builtins.currentSystem', check: 'flake-purity', status: 'error', detail: f.message });
      rows.push({
        index: rows.length + 1,
        line,
        name: 'builtins.currentSystem',
        scope: 'hygiene',
        kind: 'hygiene',
        value: 'impure builtin',
        security: 'requires --impure',
        badge: 'IMPURE',
        risk: '1 error',
        errorCount: 1,
        warningCount: 0,
        findings: [f],
        raw: rawLine.trim(),
        attrs: [{ key: 'Builtin', value: 'builtins.currentSystem' }],
      });
    }

    if (/\bextra-trusted-substituters\b/.test(rawLine)) {
      const f = {
        severity: 'warning',
        category: 'Supply Chain',
        rule: 'nix-extra-trusted-substituters',
        line,
        target: 'nixConfig',
        message: 'nixConfig sets extra-trusted-substituters; verify binary cache public keys before trusting.',
      };
      findings.push(f);
      hygieneItems.push({ line, target: 'nixConfig', check: 'substituters', status: 'warning', detail: f.message });
    }

    if (SECRET_RE.test(rawLine)) {
      const f = {
        severity: 'error',
        category: 'Secrets',
        rule: 'nix-hardcoded-secret',
        line,
        target: `line:${line}`,
        message: 'Hardcoded API key or token detected in Nix expression or shellHook.',
      };
      findings.push(f);
      hygieneItems.push({ line, target: `line:${line}`, check: 'secret-leak', status: 'error', detail: f.message });
      rows.push({
        index: rows.length + 1,
        line,
        name: `secret@line:${line}`,
        scope: 'hygiene',
        kind: 'hygiene',
        value: '[REDACTED SECRET]',
        security: 'hardcoded secret',
        badge: 'SECRET',
        risk: '1 error',
        errorCount: 1,
        warningCount: 0,
        findings: [f],
        raw: '[REDACTED]',
        attrs: [{ key: 'Line', value: String(line) }, { key: 'Finding', value: 'Hardcoded secret' }],
      });
    }
  }

  return { description, version: 'flake' };
}

function parseNixConfig(input, fileName = 'flake.nix') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const format = detectFormat(text, fileName);
  const totalLines = text ? text.split(/\r?\n/).length : 0;
  const rows = [];
  const graphItems = [];
  const pinItems = [];
  const hygieneItems = [];
  const findings = [];

  let metaInfo = { description: '-', version: '-' };
  if (format === 'Flake Lock') {
    metaInfo = parseFlakeLock(text, rows, graphItems, pinItems, hygieneItems, findings);
  } else if (format === 'Devbox Config') {
    metaInfo = parseDevbox(text, rows, graphItems, pinItems, hygieneItems, findings);
  } else {
    metaInfo = parseFlakeNix(text, format, rows, graphItems, pinItems, hygieneItems, findings);
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format, ...metaInfo },
    totalLines,
    rows,
    graphItems,
    pinItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      graphCount: graphItems.length,
      pinCount: pinItems.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# Nix Flake & Devbox Security Audit', ''];
  let totalErr = 0;
  let totalWarn = 0;
  for (const e of entries) {
    totalErr += e.parsed.stats.findingErrors;
    totalWarn += e.parsed.stats.findingWarnings;
  }
  lines.push(`- Files audited: **${entries.length}**`);
  lines.push(`- Errors: **${totalErr}** | Warnings: **${totalWarn}**`, '');
  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName} (${p.meta.format})`, '');
    lines.push(`- Entries: ${p.stats.rowCount} | Graph Edges: ${p.stats.graphCount} | Pins/Outputs: ${p.stats.pinCount}`);
    if (p.findings.length) {
      lines.push('', '| Severity | Rule | Line | Target | Message |', '| --- | --- | ---: | --- | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
      }
    } else {
      lines.push('', 'No static Nix or Devbox hygiene findings.');
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [`# Nix Flake & Devbox Diff: ${leftName} vs ${rightName}`, ''];
  const lMap = new Map(left.rows.map((r) => [`${r.scope}:${r.name}`, r]));
  const rMap = new Map(right.rows.map((r) => [`${r.scope}:${r.name}`, r]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, r] of rMap.entries()) {
    if (!lMap.has(k)) added.push(r);
    else if (lMap.get(k).value !== r.value || lMap.get(k).security !== r.security) {
      changed.push({ key: k, before: lMap.get(k), after: r });
    }
  }
  for (const [k, r] of lMap.entries()) {
    if (!rMap.has(k)) removed.push(r);
  }
  lines.push(`- Added: **${added.length}** | Removed: **${removed.length}** | Changed: **${changed.length}**`, '');
  if (added.length) lines.push('## Added', ...added.map((r) => `- \`${r.name}\` (${r.scope}): ${r.value}`), '');
  if (removed.length) lines.push('## Removed', ...removed.map((r) => `- \`${r.name}\` (${r.scope}): ${r.value}`), '');
  if (changed.length) lines.push('## Changed', ...changed.map((c) => `- \`${c.key}\`: \`${c.before.value}\` -> \`${c.after.value}\``), '');
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const head = ['line', 'name', 'scope', 'kind', 'value', 'posture', 'risk'].join(',');
  const body = parsed.rows.map((r) => [r.line, r.name, r.scope, r.kind, r.value, r.security, r.risk].map(csvCell).join(','));
  return [head, ...body].join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Nix Flake & Devbox Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Entries: ${parsed.stats.rowCount} | Graph Edges: ${parsed.stats.graphCount} | Pins/Outputs: ${parsed.stats.pinCount}`,
    `- Errors: ${parsed.stats.findingErrors} | Warnings: ${parsed.stats.findingWarnings}`,
    '',
    '| Line | Entry | Scope | Summary | Posture | Status |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | \`${r.name}\` | \`${r.scope}\` | ${r.value} | ${r.security} | ${r.risk} |`);
  }
  return lines.join('\n') + '\n';
}

module.exports = {
  parseNixConfig,
  detectFormat,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
