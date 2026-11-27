'use strict';
module.exports = {
  prefix: 'zovoNixview',
  triesKey: 'zovoNixview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditNixConfig', title: 'Audit Nix Flake & Devbox security', command: 'zovoNixview.auditNixConfig' },
    { id: 'diffNixConfigs', title: 'Compare two Nix Flake or Devbox configs', command: 'zovoNixview.diffNixConfigs' },
    { id: 'exportNixInventory', title: 'Export Nix Flake & Devbox inventory', command: 'zovoNixview.exportNixInventory' },
  ],
};
