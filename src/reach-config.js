'use strict';
module.exports = {
  prefix: 'zovoClangvcpkg',
  triesKey: 'zovoClangvcpkg.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditClangVcpkgConfig', title: 'Audit Clangd & vcpkg security', command: 'zovoClangvcpkg.auditClangVcpkgConfig' },
    { id: 'diffClangVcpkgConfig', title: 'Compare two C++ config files', command: 'zovoClangvcpkg.diffClangVcpkgConfig' },
    { id: 'exportClangVcpkgInventory', title: 'Export C++ config inventory', command: 'zovoClangvcpkg.exportClangVcpkgInventory' },
  ],
};
