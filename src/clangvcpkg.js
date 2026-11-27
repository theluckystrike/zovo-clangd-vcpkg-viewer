'use strict';
// Offline parser and static hardening/supply-chain auditor for .clangd, .clang-format, .clang-tidy,
// compile_commands.json, vcpkg.json and conanfile.txt. Pure JavaScript, zero network calls.

const SECRET_RE = /(password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key|token)/i;
const SAFE_VAL_RE = /^(\$\{?|\$[A-Z0-9_]+|<|changeme|example|placeholder|xxx|dummy|""|''|true|false|0|1)$/i;
const DEV_HOME_RE = /(^|[\s"'])(\/Users\/[^/\s"']+|\/home\/[^/\s"']+|[A-Za-z]:\\Users\\[^\\\s"']+)/;

function stripQuotes(s) {
  const t = String(s == null ? '' : s).trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) return t.slice(1, -1);
  return t;
}

function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i);
  }
  return line;
}

function detectFormat(fileName, text) {
  const low = String(fileName || '').toLowerCase();
  if (low.endsWith('compile_commands.json')) return 'compile_commands';
  if (low.endsWith('vcpkg.json')) return 'vcpkg';
  if (low.endsWith('conanfile.txt')) return 'conan';
  if (low.endsWith('.clang-tidy')) return 'clang-tidy';
  if (low.endsWith('.clang-format')) return 'clang-format';
  if (low.endsWith('.clangd')) return 'clangd';
  const trimmed = text.trim();
  if (trimmed.startsWith('[')) return 'compile_commands';
  if (trimmed.startsWith('{')) return 'vcpkg';
  if (/^\s*\[(requires|generators|options|imports|layout)\]/m.test(text)) return 'conan';
  if (/^\s*Checks\s*:/m.test(text)) return 'clang-tidy';
  if (/^\s*BasedOnStyle\s*:/m.test(text)) return 'clang-format';
  return 'clangd';
}

function splitArgs(cmd) {
  const out = [];
  let cur = '';
  let q = null;
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i];
    if (q) {
      if (ch === q) q = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      q = ch;
    } else if (/\s/.test(ch)) {
      if (cur) { out.push(cur); cur = ''; }
    } else {
      cur += ch;
    }
  }
  if (cur) out.push(cur);
  return out;
}

function addFinding(findings, rf, f) {
  findings.push(f);
  if (rf) rf.push(f);
}

function makeRow(rows, line, name, scope, kind, value, security, badge, raw, rf, attrs) {
  const errN = rf.filter((x) => x.severity === 'error').length;
  const warnN = rf.filter((x) => x.severity === 'warning').length;
  const risk = errN ? `${errN} error${errN > 1 ? 's' : ''}` : (warnN ? `${warnN} warning${warnN > 1 ? 's' : ''}` : 'ok');
  rows.push({
    index: rows.length,
    line,
    name,
    scope,
    kind,
    value,
    security,
    badge,
    risk,
    errorCount: errN,
    warningCount: warnN,
    raw,
    findings: rf,
    attrs,
  });
}

function parseCompileCommands(text, lines) {
  const rows = [];
  const stageItems = [];
  const fieldItems = [];
  const hygieneItems = [];
  const findings = [];
  let arr;
  try {
    arr = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid compile_commands.json: ${e.message}`);
  }
  if (!Array.isArray(arr)) throw new Error('compile_commands.json root must be a JSON array.');

  const includes = new Set();
  const macros = new Set();

  arr.forEach((entry, idx) => {
    const file = String(entry.file || `(unit-${idx + 1})`);
    const dir = String(entry.directory || '');
    const args = Array.isArray(entry.arguments) ? entry.arguments.map(String) : splitArgs(String(entry.command || ''));
    const rf = [];
    const lineNum = Math.min(lines.length, idx * 4 + 2);

    let stdFlag = '';
    let optFlag = '';
    let hasStackProt = false;
    let hasFortify = false;
    let suppressAllWarn = false;
    let disableFormatSec = false;
    const unitIncludes = [];
    const unitMacros = [];

    for (let i = 0; i < args.length; i += 1) {
      const a = args[i];
      if (a === '-I' || a === '-isystem') {
        const next = args[i + 1] || '';
        if (next) { unitIncludes.push(next); includes.add(next); }
        i += 1;
      } else if (a.startsWith('-I') && a.length > 2) {
        const p = a.slice(2);
        unitIncludes.push(p);
        includes.add(p);
      } else if (a.startsWith('-D') && a.length > 2) {
        const d = a.slice(2);
        unitMacros.push(d);
        macros.add(d);
        if (/^_FORTIFY_SOURCE=[23]/.test(d)) hasFortify = true;
        const eq = d.indexOf('=');
        if (eq > 0) {
          const mk = d.slice(0, eq);
          const mv = stripQuotes(d.slice(eq + 1));
          if (SECRET_RE.test(mk) && mv.length >= 4 && !SAFE_VAL_RE.test(mv)) {
            const f = { severity: 'error', category: 'Secrets', rule: 'CLANG-HARDCODED-SECRET', line: lineNum, target: `${file} (-D${mk})`, message: `Possible hardcoded secret passed via preprocessor macro -D${mk}.` };
            addFinding(findings, rf, f);
            hygieneItems.push({ line: lineNum, target: mk, check: f.rule, status: 'error', detail: f.message });
          }
        }
      } else if (a.startsWith('-std=')) {
        stdFlag = a.slice(5);
      } else if (/^-O[0-3szg]$/.test(a)) {
        optFlag = a;
      } else if (a.startsWith('-fstack-protector')) {
        hasStackProt = true;
      } else if (a === '-w') {
        suppressAllWarn = true;
      } else if (a === '-Wno-format-security') {
        disableFormatSec = true;
      }
    }

    if (suppressAllWarn || disableFormatSec) {
      const flag = suppressAllWarn ? '-w' : '-Wno-format-security';
      const f = { severity: 'warning', category: 'Hardening', rule: 'CLANG-WNO-ERROR', line: lineNum, target: file, message: `Compiler flag "${flag}" suppresses security-relevant warnings.` };
      addFinding(findings, rf, f);
      hygieneItems.push({ line: lineNum, target: file, check: f.rule, status: 'warning', detail: f.message });
    }
    if ((optFlag === '-O2' || optFlag === '-O3') && !hasStackProt && !hasFortify) {
      const f = { severity: 'warning', category: 'Hardening', rule: 'CLANG-NO-HARDENING', line: lineNum, target: file, message: `Release unit (${optFlag}) has neither -fstack-protector* nor -D_FORTIFY_SOURCE=2/3.` };
      addFinding(findings, rf, f);
      hygieneItems.push({ line: lineNum, target: file, check: f.rule, status: 'warning', detail: f.message });
    }
    if (DEV_HOME_RE.test(dir) || unitIncludes.some((p) => DEV_HOME_RE.test(p))) {
      const f = { severity: 'warning', category: 'Portability', rule: 'CLANG-ABS-HOST-PATH', line: lineNum, target: file, message: 'Absolute developer home path (/Users/ or /home/) found in directory or -I include path.' };
      addFinding(findings, rf, f);
      hygieneItems.push({ line: lineNum, target: file, check: f.rule, status: 'warning', detail: f.message });
    }

    const baseName = file.split(/[\\/]/).pop() || file;
    stageItems.push({
      line: lineNum,
      name: baseName,
      kind: 'unit',
      findingCount: rf.length,
      detail: `${stdFlag || 'default std'} · ${optFlag || '-O0'} · ${unitIncludes.length} includes`,
    });
    makeRow(
      rows,
      lineNum,
      baseName,
      dir || 'compile_commands',
      'unit',
      `${stdFlag || 'default'} ${optFlag}`.trim(),
      'compile-unit',
      stdFlag || 'C++',
      JSON.stringify(entry, null, 2),
      rf,
      [
        { key: 'File', value: file },
        { key: 'Directory', value: dir || '(none)' },
        { key: 'Standard', value: stdFlag || '(default)' },
        { key: 'Optimization', value: optFlag || '(default)' },
        { key: 'Includes', value: unitIncludes.join(', ') || '(none)' },
        { key: 'Macros', value: unitMacros.join(', ') || '(none)' },
      ],
    );
  });

  for (const inc of includes) {
    fieldItems.push({ line: 1, name: inc, scope: 'include (-I)', status: DEV_HOME_RE.test(inc) ? 'warning' : 'ok', value: 'include path' });
  }
  for (const mac of macros) {
    fieldItems.push({ line: 1, name: mac, scope: 'macro (-D)', status: 'ok', value: 'define' });
  }

  return {
    meta: {
      format: 'compile_commands.json',
      posture: findings.some((x) => x.severity === 'error') ? 'Needs fixes' : (findings.length ? 'Warnings' : 'Hardened'),
    },
    rows,
    stageItems,
    fieldItems,
    hygieneItems,
    findings,
  };
}

function parseVcpkgJson(text) {
  const rows = [];
  const stageItems = [];
  const fieldItems = [];
  const hygieneItems = [];
  const findings = [];
  let obj;
  try {
    obj = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid vcpkg.json: ${e.message}`);
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('vcpkg.json root must be a JSON object.');

  const hasBaseline = typeof obj['builtin-baseline'] === 'string' && obj['builtin-baseline'].trim().length >= 7;
  if (!hasBaseline) {
    const f = { severity: 'warning', category: 'Supply Chain', rule: 'VCPKG-NO-BASELINE', line: 1, target: 'builtin-baseline', message: 'vcpkg.json has no builtin-baseline commit SHA; dependency resolution is unpinned.' };
    findings.push(f);
    hygieneItems.push({ line: 1, target: 'builtin-baseline', check: f.rule, status: 'warning', detail: f.message });
  }

  const topKeys = Object.keys(obj);
  topKeys.forEach((k, idx) => {
    const v = obj[k];
    const line = idx + 2;
    const rf = [];
    const strVal = typeof v === 'string' ? v : JSON.stringify(v);

    if (/http:\/\//i.test(strVal) && !/localhost|127\.0\.0\.1/.test(strVal)) {
      const f = { severity: 'error', category: 'Transport', rule: 'VCPKG-PLAIN-HTTP', line, target: k, message: `Plain http:// registry or URL found in "${k}". Use https://.` };
      addFinding(findings, rf, f);
      hygieneItems.push({ line, target: k, check: f.rule, status: 'error', detail: f.message });
    }
    if (SECRET_RE.test(k) && typeof v === 'string' && v.length >= 4 && !SAFE_VAL_RE.test(v)) {
      const f = { severity: 'error', category: 'Secrets', rule: 'VCPKG-HARDCODED-SECRET', line, target: k, message: `Possible hardcoded secret in "${k}".` };
      addFinding(findings, rf, f);
      hygieneItems.push({ line, target: k, check: f.rule, status: 'error', detail: f.message });
    }

    stageItems.push({ line, name: k, kind: 'section', findingCount: rf.length, detail: Array.isArray(v) ? `${v.length} items` : typeof v });

    if (k === 'dependencies' && Array.isArray(v)) {
      v.forEach((dep, di) => {
        const depName = typeof dep === 'string' ? dep : (dep && dep.name) || `dep-${di}`;
        const depVer = typeof dep === 'object' && dep ? (dep['version>='] || dep.version || (dep.features ? `features: ${dep.features.join(',')}` : 'baseline')) : 'baseline';
        fieldItems.push({ line: line + di, name: depName, scope: 'dependencies', status: 'ok', value: String(depVer) });
        makeRow(rows, line + di, depName, 'dependencies', 'package', String(depVer), 'dependency', 'vcpkg', JSON.stringify(dep), [], [
          { key: 'Package', value: depName },
          { key: 'Version / Features', value: String(depVer) },
        ]);
      });
    } else {
      const disp = typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' ? String(v) : `${Array.isArray(v) ? v.length + ' items' : 'object'}`;
      fieldItems.push({ line, name: k, scope: 'vcpkg.json', status: rf.length ? 'error' : 'ok', value: disp });
      makeRow(rows, line, k, 'vcpkg.json', 'setting', disp, 'manifest', 'field', JSON.stringify(v, null, 2), rf, [
        { key: 'Field', value: k },
        { key: 'Value', value: disp },
      ]);
    }
  });

  return {
    meta: {
      format: 'vcpkg.json',
      posture: findings.some((x) => x.severity === 'error') ? 'Needs fixes' : (findings.length ? 'Warnings' : 'Pinned'),
    },
    rows,
    stageItems,
    fieldItems,
    hygieneItems,
    findings,
  };
}

function parseConanfile(lines) {
  const rows = [];
  const stageItems = [];
  const fieldItems = [];
  const hygieneItems = [];
  const findings = [];
  let section = 'root';

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const clean = raw.replace(/#.*$/, '').trim();
    if (!clean) continue;
    const sec = clean.match(/^\[([^\]]+)\]$/);
    if (sec) {
      section = sec[1].trim();
      stageItems.push({ line: i + 1, name: section, kind: 'section', findingCount: 0, detail: `[${section}]` });
      makeRow(rows, i + 1, `[${section}]`, 'conanfile.txt', 'section', '(block)', 'section', 'conan', raw, [], [
        { key: 'Section', value: section },
      ]);
      continue;
    }

    const rf = [];
    if (section === 'requires' && (/\[[^\]]*\]/.test(clean) || /\*/.test(clean))) {
      const f = { severity: 'warning', category: 'Supply Chain', rule: 'CONAN-UNPINNED-RANGE', line: i + 1, target: clean, message: `Unpinned Conan version range "${clean}" can drift across builds.` };
      addFinding(findings, rf, f);
      hygieneItems.push({ line: i + 1, target: clean, check: f.rule, status: 'warning', detail: f.message });
    }
    const kind = section === 'requires' ? 'package' : 'setting';
    fieldItems.push({ line: i + 1, name: clean, scope: section, status: rf.length ? 'warning' : 'ok', value: kind });
    makeRow(rows, i + 1, clean, section, kind, section, kind, section, raw, rf, [
      { key: 'Entry', value: clean },
      { key: 'Section', value: section },
    ]);
  }

  return {
    meta: {
      format: 'conanfile.txt',
      posture: findings.length ? 'Warnings' : 'Pinned',
    },
    rows,
    stageItems,
    fieldItems,
    hygieneItems,
    findings,
  };
}

function parseClangYaml(lines, format) {
  const rows = [];
  const stageItems = [];
  const fieldItems = [];
  const hygieneItems = [];
  const findings = [];
  const stack = [];
  const topSections = new Map();

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const clean = stripYamlComment(raw).replace(/\s+$/, '');
    if (!clean.trim() || clean.trim() === '---') continue;
    const indent = raw.match(/^\s*/)[0].length;
    const trimmed = clean.trim();
    while (stack.length && stack[stack.length - 1].indent >= indent) stack.pop();

    const isList = trimmed.startsWith('- ');
    const body = isList ? trimmed.slice(2).trim() : trimmed;
    const kv = body.match(/^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
    const scope = stack.length ? stack.map((s) => s.key).join('.') : 'root';
    const key = kv ? kv[1] : (stack.length ? stack[stack.length - 1].key : 'item');
    const val = kv ? stripQuotes(kv[2].trim()) : stripQuotes(body);
    const fullPath = scope === 'root' ? key : `${scope}.${key}`;
    const top = fullPath.split('.')[0];

    if (scope === 'root' && kv && !topSections.has(top)) {
      topSections.set(top, { line: i + 1, name: top, kind: 'section', findingCount: 0, detail: val || '(section)' });
    }
    if (kv && (!kv[2].trim() || kv[2].trim() === '|' || kv[2].trim() === '>')) {
      stack.push({ indent: isList ? indent + 2 : indent, key });
    }

    const rf = [];
    if (format === 'clang-tidy' && (key === 'Checks' || scope === 'Checks')) {
      if (/(^|,)\s*-(cert|bugprone|clang-analyzer-security)/i.test(val)) {
        const f = { severity: 'warning', category: 'Static Analysis', rule: 'CLANGTIDY-DISABLED-SECURITY', line: i + 1, target: fullPath, message: `Security/CERT clang-tidy check group explicitly disabled in "${val}".` };
        addFinding(findings, rf, f);
        hygieneItems.push({ line: i + 1, target: fullPath, check: f.rule, status: 'warning', detail: f.message });
      }
    }
    if (format === 'clangd') {
      if (fullPath === 'Diagnostics.Suppress' && val === '*') {
        const f = { severity: 'error', category: 'Diagnostics', rule: 'CLANGD-SUPPRESS-ALL', line: i + 1, target: fullPath, message: 'Diagnostics.Suppress: "*" hides all clangd warnings and errors.' };
        addFinding(findings, rf, f);
        hygieneItems.push({ line: i + 1, target: fullPath, check: f.rule, status: 'error', detail: f.message });
      }
      if (fullPath === 'Index.Background' && /^skip$/i.test(val)) {
        const f = { severity: 'warning', category: 'Indexing', rule: 'CLANGD-INDEX-DISABLED', line: i + 1, target: fullPath, message: 'Index.Background: Skip disables background symbol indexing.' };
        addFinding(findings, rf, f);
        hygieneItems.push({ line: i + 1, target: fullPath, check: f.rule, status: 'warning', detail: f.message });
      }
      if (DEV_HOME_RE.test(val)) {
        const f = { severity: 'warning', category: 'Portability', rule: 'CLANG-ABS-HOST-PATH', line: i + 1, target: fullPath, message: `Hardcoded developer home path in "${val}".` };
        addFinding(findings, rf, f);
        hygieneItems.push({ line: i + 1, target: fullPath, check: f.rule, status: 'warning', detail: f.message });
      }
    }

    if (topSections.has(top) && rf.length) topSections.get(top).findingCount += rf.length;
    const kind = scope === 'root' && !val ? 'section' : (key === 'Checks' || scope === 'Checks' ? 'rule' : 'setting');
    if (val) {
      fieldItems.push({ line: i + 1, name: isList && !kv ? val : key, scope, status: rf.some((x) => x.severity === 'error') ? 'error' : (rf.length ? 'warning' : 'ok'), value: val });
    }
    makeRow(rows, i + 1, isList && !kv ? val : key, scope, kind, val || '(section)', kind, top, raw, rf, [
      { key: 'Path', value: fullPath },
      { key: 'Section', value: scope },
      { key: 'Value', value: val || '(section)' },
    ]);
  }

  for (const st of topSections.values()) stageItems.push(st);
  return {
    meta: {
      format: `.${format}`,
      posture: findings.some((x) => x.severity === 'error') ? 'Needs fixes' : (findings.length ? 'Warnings' : 'Clean'),
    },
    rows,
    stageItems,
    fieldItems,
    hygieneItems,
    findings,
  };
}

function parseClangVcpkgConfig(buf, fileName) {
  const text = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName, text);

  let res;
  if (format === 'compile_commands') res = parseCompileCommands(text, lines);
  else if (format === 'vcpkg') res = parseVcpkgJson(text);
  else if (format === 'conan') res = parseConanfile(lines);
  else res = parseClangYaml(lines, format);

  const findingErrors = res.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = res.findings.filter((f) => f.severity === 'warning').length;
  return {
    totalLines: lines.length,
    meta: res.meta,
    rows: res.rows,
    stageItems: res.stageItems,
    fieldItems: res.fieldItems,
    hygieneItems: res.hygieneItems,
    findings: res.findings,
    stats: {
      rowCount: res.rows.length,
      stageCount: res.stageItems.length,
      fieldCount: res.fieldItems.length,
      hygieneCount: res.hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Clangd & vcpkg Security Audit', ''];
  let errs = 0;
  let warns = 0;
  for (const e of entries) {
    errs += e.parsed.stats.findingErrors;
    warns += e.parsed.stats.findingWarnings;
  }
  out.push(`- Files audited: **${entries.length}**`);
  out.push(`- Errors: **${errs}** | Warnings: **${warns}**`, '');
  for (const item of entries) {
    const p = item.parsed;
    out.push(`## ${item.fileName} (${p.meta.format})`);
    out.push(`- Entries: ${p.stats.rowCount} | Units/Sections: ${p.stats.stageCount} | Posture: ${p.meta.posture}`);
    if (!p.findings.length) {
      out.push('- No static findings.');
    } else {
      out.push('', '| Severity | Rule | Line | Target | Message |', '|---|---|---:|---|---|');
      for (const f of p.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
      }
    }
    out.push('');
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const leftMap = new Map(leftParsed.rows.map((r) => [`${r.scope}.${r.name}`, r.value]));
  const rightMap = new Map(rightParsed.rows.map((r) => [`${r.scope}.${r.name}`, r.value]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, v] of rightMap.entries()) {
    if (!leftMap.has(k)) added.push({ k, v });
    else if (leftMap.get(k) !== v) changed.push({ k, from: leftMap.get(k), to: v });
  }
  for (const [k, v] of leftMap.entries()) {
    if (!rightMap.has(k)) removed.push({ k, v });
  }
  const out = [
    `# C++ Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- Baseline: **${leftName}** (${leftParsed.stats.rowCount} entries, ${leftParsed.findings.length} findings)`,
    `- Compared: **${rightName}** (${rightParsed.stats.rowCount} entries, ${rightParsed.findings.length} findings)`,
    `- Added: **${added.length}** | Removed: **${removed.length}** | Changed: **${changed.length}**`,
    '',
  ];
  if (changed.length) {
    out.push('## Changed', '', '| Path | Baseline | Compared |', '|---|---|---|');
    for (const c of changed) out.push(`| \`${c.k}\` | \`${c.from}\` | \`${c.to}\` |`);
    out.push('');
  }
  if (added.length) {
    out.push('## Added', '');
    for (const a of added) out.push(`- \`${a.k}\`: \`${a.v}\``);
    out.push('');
  }
  if (removed.length) {
    out.push('## Removed', '');
    for (const r of removed) out.push(`- \`${r.k}\`: \`${r.v}\``);
    out.push('');
  }
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['line,section,name,kind,value,risk'];
  for (const r of parsed.rows) {
    lines.push([r.line, r.scope, r.name, r.kind, r.value, r.risk].map(csvCell).join(','));
  }
  return lines.join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# C++ Config Inventory: ${fileName}`,
    '',
    `- Format: **${parsed.meta.format}**`,
    `- Entries: **${parsed.stats.rowCount}** | Units/Sections: **${parsed.stats.stageCount}** | Findings: **${parsed.findings.length}**`,
    '',
    '| Line | Section | Key / Unit | Kind | Value | Status |',
    '|---:|---|---|---|---|---|',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | \`${r.scope}\` | \`${r.name}\` | ${r.kind} | \`${r.value}\` | ${r.risk} |`);
  }
  return out.join('\n') + '\n';
}

module.exports = {
  parseClangVcpkgConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
