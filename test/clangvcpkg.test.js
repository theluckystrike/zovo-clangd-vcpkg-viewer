'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  parseClangVcpkgConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/clangvcpkg');
const { ClangVcpkgViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('Clangd & vcpkg parser', () => {
  it('parses compile_commands.json and flags hardening, -w, dev path and secret macro', () => {
    const sample = JSON.stringify([
      {
        directory: '/workspace/build',
        command: 'clang++ -std=c++20 -O2 -fstack-protector-strong -I/workspace/inc -c main.cpp',
        file: '/workspace/src/main.cpp',
      },
      {
        directory: '/Users/alice/build',
        command: 'clang++ -std=c++17 -O3 -w -DAPI_TOKEN=supersecret123 -c net.cpp',
        file: '/workspace/src/net.cpp',
      },
    ]);
    const parsed = parseClangVcpkgConfig(sample, 'compile_commands.json');
    assert.equal(parsed.meta.format, 'compile_commands.json');
    assert.equal(parsed.stats.rowCount, 2);
    const rules = parsed.findings.map((f) => f.rule);
    assert.ok(rules.includes('CLANG-HARDCODED-SECRET'));
    assert.ok(rules.includes('CLANG-WNO-ERROR'));
    assert.ok(rules.includes('CLANG-NO-HARDENING'));
    assert.ok(rules.includes('CLANG-ABS-HOST-PATH'));
  });

  it('parses vcpkg.json and flags missing baseline and plain http registry', () => {
    const sample = JSON.stringify({
      name: 'demo',
      dependencies: ['fmt', { name: 'openssl', 'version>=': '3.2.0' }],
      'vcpkg-configuration': { registries: [{ kind: 'git', repository: 'http://mirror.local/reg' }] },
    });
    const parsed = parseClangVcpkgConfig(sample, 'vcpkg.json');
    assert.equal(parsed.meta.format, 'vcpkg.json');
    const rules = parsed.findings.map((f) => f.rule);
    assert.ok(rules.includes('VCPKG-NO-BASELINE'));
    assert.ok(rules.includes('VCPKG-PLAIN-HTTP'));
  });

  it('parses .clang-tidy, .clangd and conanfile.txt', () => {
    const tidy = parseClangVcpkgConfig("Checks: '*, -cert-err58-cpp, -bugprone-narrowing-conversions'\nWarningsAsErrors: '*'\n", '.clang-tidy');
    assert.ok(tidy.findings.some((f) => f.rule === 'CLANGTIDY-DISABLED-SECURITY'));

    const clangd = parseClangVcpkgConfig("Diagnostics:\n  Suppress: '*'\nIndex:\n  Background: Skip\n", '.clangd');
    assert.ok(clangd.findings.some((f) => f.rule === 'CLANGD-SUPPRESS-ALL'));
    assert.ok(clangd.findings.some((f) => f.rule === 'CLANGD-INDEX-DISABLED'));

    const conan = parseClangVcpkgConfig("[requires]\nfmt/[>=10.0]\n[generators]\nCMakeDeps\n", 'conanfile.txt');
    assert.ok(conan.findings.some((f) => f.rule === 'CONAN-UNPINNED-RANGE'));
  });

  it('builds view model, CSP, audit, diff and CSV/Markdown inventories', () => {
    const p1 = parseClangVcpkgConfig('[{"directory":"/ws","command":"clang++ -O2 -c a.cpp","file":"a.cpp"}]', 'compile_commands.json');
    const p2 = parseClangVcpkgConfig('[{"directory":"/ws","command":"clang++ -O2 -fstack-protector-strong -c a.cpp","file":"a.cpp"}]', 'compile_commands.json');
    const vm = new ClangVcpkgViewModel(p1, 'compile_commands.json', 120);
    assert.equal(vm.count(), 1);
    assert.equal(vm.setFilter({ kind: 'findings' }), 1);
    assert.ok(vm.detail(0).name === 'a.cpp');

    const md = buildAuditMarkdown([{ fileName: 'compile_commands.json', parsed: p1 }]);
    assert.ok(md.includes('CLANG-NO-HARDENING'));
    const diff = buildDiffMarkdown('a.json', p1, 'b.json', p2);
    assert.ok(diff.includes('C++ Config Diff'));
    const csv = buildInventoryCsv(p1);
    assert.ok(csv.startsWith('line,section,name,kind,value,risk\n'));
    const inv = buildInventoryMarkdown(p1, 'compile_commands.json');
    assert.ok(inv.includes('C++ Config Inventory'));

    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'test', nonce: 'n1' });
    assert.ok(html.includes(csp('vscode-webview://x', 'n1')));
  });
});
