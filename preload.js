const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('api', {
  openDirectory:   ()            => ipcRenderer.invoke('open-directory'),
  readFile:        (p)           => ipcRenderer.invoke('read-file', p),
  scanAppDir:      (p)           => ipcRenderer.invoke('scan-app-dir', p),
  scanGitInfo:     (p)           => ipcRenderer.invoke('scan-git-info', p),
  fetchCvesBatch:  (pkgs)        => ipcRenderer.invoke('fetch-cves-batch', pkgs),
  fetchEol:        (prod, v)     => ipcRenderer.invoke('fetch-eol', prod, v),
  notify:          (opts)        => ipcRenderer.invoke('notify', opts),
  exportMkdocs:    (data)        => ipcRenderer.invoke('export-mkdocs', data),
  chooseExportDir: ()            => ipcRenderer.invoke('choose-export-dir'),
  openInFinder:    (p)           => ipcRenderer.invoke('open-in-finder', p),
  openExternal:    (url)         => ipcRenderer.invoke('open-external', url),
});
