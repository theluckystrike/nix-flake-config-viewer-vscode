'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const {
  parseNixConfig,
  detectFormat,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/nixview');
const { NixViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleFlake = fs.readFileSync(path.join(__dirname, '..', 'samples', 'flake.nix'), 'utf8');
const sampleLock = fs.readFileSync(path.join(__dirname, '..', 'samples', 'flake.lock'), 'utf8');
const sampleDevbox = fs.readFileSync(path.join(__dirname, '..', 'samples', 'devbox.json'), 'utf8');

describe('nixview parser and auditor', () => {
  it('detects flake.nix, flake.lock, devbox.json and devenv.nix', () => {
    assert.equal(detectFormat(sampleFlake, 'flake.nix'), 'Nix Flake');
    assert.equal(detectFormat(sampleLock, 'flake.lock'), 'Flake Lock');
    assert.equal(detectFormat(sampleDevbox, 'devbox.json'), 'Devbox Config');
    assert.equal(detectFormat('{ pkgs, ... }: {}', 'devenv.nix'), 'Devenv Config');
  });

  it('parses flake.nix inputs, follows graph, outputs and hygiene findings', () => {
    const parsed = parseNixConfig(sampleFlake, 'flake.nix');
    assert.equal(parsed.meta.format, 'Nix Flake');
    assert.equal(parsed.meta.description, 'Reproducible Rust & Node API workspace');
    assert.ok(parsed.stats.rowCount >= 7);
    assert.ok(parsed.stats.graphCount >= 5);
    const rules = parsed.findings.map((f) => f.rule);
    assert.ok(rules.includes('nix-plaintext-http-url'));
    assert.ok(rules.includes('nix-input-no-branch-or-ref'));
    assert.ok(rules.includes('nix-allow-unfree'));
    assert.ok(rules.includes('nix-impure-current-system'));
    assert.ok(rules.includes('nix-hardcoded-secret'));
  });

  it('parses flake.lock nodes, revisions and narHash integrity', () => {
    const parsed = parseNixConfig(sampleLock, 'flake.lock');
    assert.equal(parsed.meta.format, 'Flake Lock');
    assert.equal(parsed.stats.rowCount, 3);
    assert.equal(parsed.stats.graphCount, 2);
    assert.equal(parsed.stats.findingErrors, 0);
  });

  it('parses devbox.json packages, scripts and flags @latest', () => {
    const parsed = parseNixConfig(sampleDevbox, 'devbox.json');
    assert.equal(parsed.meta.format, 'Devbox Config');
    assert.ok(parsed.stats.rowCount >= 4);
    assert.ok(parsed.findings.some((f) => f.rule === 'devbox-unpinned-package'));
  });

  it('filters view model rows by kind and text', () => {
    const parsed = parseNixConfig(sampleFlake, 'flake.nix');
    const vm = new NixViewModel(parsed, 'flake.nix', Buffer.byteLength(sampleFlake));
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings', text: '' });
    assert.ok(fCount >= 3);
    const inCount = vm.setFilter({ kind: 'input', text: 'nixpkgs' });
    assert.equal(inCount, 1);
    const det = vm.detail(vm.rows(0, 10)[0].index);
    assert.equal(det.name, 'nixpkgs');
  });

  it('generates audit, diff, CSV and Markdown inventory reports', () => {
    const p1 = parseNixConfig(sampleFlake, 'flake.nix');
    const p2 = parseNixConfig(sampleDevbox, 'devbox.json');
    const audit = buildAuditMarkdown([{ fileName: 'flake.nix', parsed: p1 }]);
    assert.match(audit, /Nix Flake & Devbox Security Audit/);
    assert.match(audit, /nix-impure-current-system/);
    const diff = buildDiffMarkdown('flake.nix', p1, 'devbox.json', p2);
    assert.match(diff, /Nix Flake & Devbox Diff/);
    const csv = buildInventoryCsv(p1);
    assert.match(csv, /line,name,scope,kind,value,posture,risk/);
    const md = buildInventoryMarkdown(p1, 'flake.nix');
    assert.match(md, /Nix Flake & Devbox Inventory: flake\.nix/);
  });

  it('renders strict CSP HTML with nonce', () => {
    const policy = csp('vscode-resource:', 'xyz789');
    assert.match(policy, /default-src 'none'/);
    assert.match(policy, /script-src 'nonce-xyz789'/);
    const html = editorHtml({ cspSource: 'vscode-resource:', script: 'viewer.js', styleUri: 'viewer.css', title: 'flake.nix', nonce: 'xyz789' });
    assert.match(html, /Content-Security-Policy/);
    assert.match(html, /flake\.nix/);
  });
});
