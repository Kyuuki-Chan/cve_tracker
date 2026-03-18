const { app, BrowserWindow, ipcMain, dialog, Notification, shell } = require('electron');
const path = require('path');
const fs   = require('fs');
const fetch = require('node-fetch');

function createWindow() {
  const win = new BrowserWindow({
    width: 1400, height: 900, minWidth: 1000, minHeight: 650,
    titleBarStyle: 'hiddenInset',
    backgroundColor: '#07090f',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });
  win.loadFile('renderer/index.html');
}

app.whenReady().then(createWindow);
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });

// ── open-directory ──────────────────────────────────────────────────────────
ipcMain.handle('open-directory', async () => {
  const r = await dialog.showOpenDialog({ properties: ['openDirectory', 'multiSelections'] });
  return r.canceled ? [] : r.filePaths;
});

// ── read-file ───────────────────────────────────────────────────────────────
ipcMain.handle('read-file', async (_, p) => {
  try { return fs.readFileSync(p, 'utf-8'); } catch { return null; }
});

// ── scan-app-dir ─────────────────────────────────────────────────────────────
ipcMain.handle('scan-app-dir', async (_, dirPath) => {
  const DEP  = ['package.json','requirements.txt','Pipfile','pom.xml','build.gradle','composer.json','Gemfile','go.mod','Cargo.toml','requirements.yml','Jenkinsfile','Dockerfile','.npmrc'];
  const RUN  = ['.nvmrc','.node-version','.python-version','runtime.txt','.ruby-version','.php-version','.java-version','.tool-versions','Jenkinsfile','Dockerfile'];
  const SKIP = new Set(['node_modules','.git','vendor','__pycache__','.venv','venv','dist','build','target','.cache','.npm','coverage']);
  const depFiles = [], runtimeFiles = [];

  const walk = (dir, d) => {
    if (d > 5) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (SKIP.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) { walk(full, d + 1); }
      else {
        const lo = e.name.toLowerCase();
        if (DEP.map(x => x.toLowerCase()).includes(lo))
          depFiles.push({ name: e.name, path: full, rel: path.relative(dirPath, full) });
        if (RUN.map(x => x.toLowerCase()).includes(lo))
          runtimeFiles.push({ name: e.name, path: full });
      }
    }
  };
  walk(dirPath, 0);
  return { depFiles, runtimeFiles };
});

// ── fetch-cves-batch ─────────────────────────────────────────────────────────
ipcMain.handle('fetch-cves-batch', async (_, packages) => {
  const results = [];
  const BATCH = 12;
  for (let i = 0; i < packages.length; i += BATCH) {
    const slice = packages.slice(i, i + BATCH);
    const done = await Promise.all(slice.map(async pkg => {
      if (!pkg.version || pkg.version === 'unknown') return { pkg, vulns: [] };
      try {
        const res = await fetch('https://api.osv.dev/v1/query', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ version: pkg.version, package: { name: pkg.name, ecosystem: pkg.ecosystem } }),
          timeout: 12000
        });
        const data = await res.json();
        return { pkg, vulns: data.vulns || [] };
      } catch { return { pkg, vulns: [] }; }
    }));
    results.push(...done);
  }
  return results;
});

// ── fetch-eol ────────────────────────────────────────────────────────────────
ipcMain.handle('fetch-eol', async (_, product, version) => {
  const clean = version.replace(/[^0-9.]/g, '').split('.');
  const cycles = [clean.slice(0, 2).join('.'), clean[0]].filter(Boolean);
  for (const cycle of cycles) {
    try {
      const res = await fetch(`https://endoflife.date/api/${product}/${cycle}.json`, { timeout: 8000 });
      if (res.ok) return res.json();
    } catch {}
  }
  return null;
});

// ── notify ───────────────────────────────────────────────────────────────────
ipcMain.handle('notify', async (_, { title, body }) => {
  if (!Notification.isSupported()) return;
  new Notification({ title, body, silent: false }).show();
});

// ── choose-export-dir ────────────────────────────────────────────────────────
ipcMain.handle('choose-export-dir', async () => {
  const r = await dialog.showOpenDialog({ properties: ['openDirectory', 'createDirectory'] });
  return r.canceled ? null : r.filePaths[0];
});

// ── open-in-finder ───────────────────────────────────────────────────────────
ipcMain.handle('open-in-finder', async (_, dirPath) => {
  shell.openPath(dirPath);
});

// ── export-mkdocs ────────────────────────────────────────────────────────────
ipcMain.handle('export-mkdocs', async (_, { apps, outputDir }) => {
  const docsDir = path.join(outputDir, 'docs');
  const appsDir = path.join(docsDir, 'apps');
  fs.mkdirSync(appsDir, { recursive: true });

  // mkdocs.yml
  const yml = `site_name: CVE Tracker — Rapport de sécurité
theme:
  name: material
  palette:
    scheme: slate
    primary: indigo
    accent: blue
  features:
    - navigation.tabs
    - navigation.sections
    - content.code.copy
plugins:
  - search
nav:
  - Accueil: index.md
  - Applications:
${apps.map(a => `    - ${a.label}: apps/${slugify(a.label)}.md`).join('\n')}
`;
  fs.writeFileSync(path.join(outputDir, 'mkdocs.yml'), yml);

  // index.md
  const now = new Date().toLocaleString('fr-FR');
  const totalNok  = apps.reduce((s, a) => s + a.data.packages.filter(p => p.vulns.length > 0).length, 0);
  const totalOk   = apps.reduce((s, a) => s + a.data.packages.filter(p => p.vulns.length === 0).length, 0);
  const totalEol  = apps.reduce((s, a) => s + a.data.runtimes.filter(r => r.eolStatus === 'eol').length, 0);
  const totalCrit = apps.reduce((s, a) => s + a.data.packages.flatMap(p => p.vulns).filter(v => v._sev === 'CRITICAL').length, 0);

  const index = `# 🛡️ Rapport de Sécurité CVE

> Généré le **${now}** — ${apps.length} application(s) analysée(s)

## Résumé global

| Indicateur | Valeur |
|---|---|
| 🔴 Paquets NOK | **${totalNok}** |
| 🟢 Paquets OK | **${totalOk}** |
| 🔴 Runtimes EOL | **${totalEol}** |
| 💀 CVEs critiques | **${totalCrit}** |

## Applications

| Application | Paquets | NOK | EOL | Criticité max |
|---|---|---|---|---|
${apps.map(a => {
  const nok  = a.data.packages.filter(p => p.vulns.length > 0).length;
  const eol  = a.data.runtimes.filter(r => r.eolStatus === 'eol').length;
  const sevs = a.data.packages.flatMap(p => p.vulns.map(v => v._sev));
  const worst = ['CRITICAL','HIGH','MEDIUM','LOW'].find(s => sevs.includes(s)) || '✅ Clean';
  const badge = { CRITICAL:'🔴 CRITICAL', HIGH:'🟠 HIGH', MEDIUM:'🟡 MEDIUM', LOW:'🟢 LOW', '✅ Clean':'✅ Clean' }[worst] || worst;
  return `| [${a.label}](apps/${slugify(a.label)}.md) | ${a.data.packages.length} | ${nok} | ${eol} | ${badge} |`;
}).join('\n')}
`;
  fs.writeFileSync(path.join(docsDir, 'index.md'), index);

  // Une page par app
  for (const a of apps) {
    fs.writeFileSync(path.join(appsDir, `${slugify(a.label)}.md`), buildAppPage(a));
  }
  return outputDir;
});

function slugify(str) {
  return str.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

function formatGitRemoteNode(remote) {
  if (!remote) return null;
  const ssh = remote.match(/^git@([^:]+):(.+?)(?:\.git)?$/);
  if (ssh) return { display: `${ssh[1]}/${ssh[2]}`, url: `https://${ssh[1]}/${ssh[2]}` };
  const https = remote.match(/^https?:\/\/(.+?)(?:\.git)?$/);
  if (https) return { display: https[1], url: remote.replace(/\.git$/, '') };
  return { display: remote, url: null };
}

function buildAppPage(appData) {
  const now = new Date().toLocaleString('fr-FR');
  const nok = appData.data.packages.filter(p => p.vulns.length > 0);
  const ok  = appData.data.packages.filter(p => p.vulns.length === 0);
  const counts = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0, UNKNOWN:0 };
  appData.data.packages.flatMap(p => p.vulns).forEach(v => { counts[v._sev || 'UNKNOWN']++; });

  let md = `# ${appData.label}\n\n> \`${appData.dirPath}\` — Scanné le ${now}\n\n## Résumé\n\n| | |\n|---|---|\n| 📦 Total | **${appData.data.packages.length}** |\n| 🔴 NOK | **${nok.length}** |\n| 🟢 OK | **${ok.length}** |\n| 🔴 CRITICAL | **${counts.CRITICAL}** |\n| 🟠 HIGH | **${counts.HIGH}** |\n| 🟡 MEDIUM | **${counts.MEDIUM}** |\n| 🟢 LOW | **${counts.LOW}** |\n\n`;

  // Git repos section
  if (appData.data.gitRepos && appData.data.gitRepos.length > 0) {
    md += `## ⎇ Dépôts Git\n\n| Chemin | Remote | Branche |\n|---|---|---|\n`;
    for (const repo of appData.data.gitRepos) {
      const gitInfo = repo.remote ? formatGitRemoteNode(repo.remote) : null;
      const remoteCell = gitInfo ? (gitInfo.url ? `[${gitInfo.display}](${gitInfo.url})` : gitInfo.display) : '—';
      md += `| \`${repo.relPath}\` | ${remoteCell} | \`${repo.branch || '?'}\` |\n`;
    }
    md += '\n';
  }

  if (appData.data.runtimes.length > 0) {
    md += `## 🔧 Runtimes\n\n| Runtime | Version | Statut | Fin support |\n|---|---|---|---|\n`;
    for (const rt of appData.data.runtimes) {
      const badge = { ok:'✅ Supporté', eol:'🔴 EOL', warn:'⚠️ Fin proche', unknown:'❓ Inconnu' }[rt.eolStatus || 'unknown'];
      const date  = typeof rt.eolData?.eol === 'string' ? rt.eolData.eol : '—';
      md += `| **${rt.label}** | \`${rt.version}\` | ${badge} | ${date} |\n`;
    }
    md += '\n';
  }

  if (nok.length > 0) {
    md += `## 🔴 Paquets NOK\n\n`;
    const sevOrder = { CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3, UNKNOWN:4 };
    nok.sort((a, b) => Math.min(...a.vulns.map(v => sevOrder[v._sev]??4)) - Math.min(...b.vulns.map(v => sevOrder[v._sev]??4)));
    for (const pkg of nok) {
      const worst = ['CRITICAL','HIGH','MEDIUM','LOW'].find(s => pkg.vulns.some(v => v._sev === s)) || 'UNKNOWN';
      const icon  = { CRITICAL:'🔴', HIGH:'🟠', MEDIUM:'🟡', LOW:'🟢', UNKNOWN:'⚪' }[worst];
      md += `### ${icon} \`${pkg.name}\` — v${pkg.version} (${pkg.ecosystem})\n\n| CVE | Sévérité | Description | Fix |\n|---|---|---|---|\n`;
      for (const v of pkg.vulns) {
        const fix  = v.affected?.[0]?.ranges?.[0]?.events?.find(e => e.fixed)?.fixed;
        const sev  = { CRITICAL:'🔴 CRITICAL', HIGH:'🟠 HIGH', MEDIUM:'🟡 MEDIUM', LOW:'🟢 LOW', UNKNOWN:'⚪' }[v._sev] || v._sev;
        const desc = (v.summary || '—').replace(/\|/g, '\\|').slice(0, 120);
        md += `| \`${v.id}\` | ${sev} | ${desc} | ${fix ? `\`v${fix}\`` : '—'} |\n`;
      }
      md += '\n';
    }
  }

  if (ok.length > 0) {
    md += `## 🟢 Paquets OK\n\n| Paquet | Écosystème | Version |\n|---|---|---|\n`;
    for (const pkg of ok) md += `| \`${pkg.name}\` | ${pkg.ecosystem} | \`${pkg.version}\` | ${pkg.sourceFile || '—'} | ${pkg.gitRemote ? (pkg.gitUrl ? `[${pkg.gitRemote.split('/').slice(-2).join('/')}](${pkg.gitUrl})` : pkg.gitRemote) : '—'} |\n`;
  }
  return md;
}

// ── scan-git-info ─────────────────────────────────────────────────────────────
// Trouve tous les dépôts git dans le dossier racine de l'app
// Retourne: { rootRemote, subRepos: [ { relPath, remote, branch } ] }
ipcMain.handle('scan-git-info', async (_, dirPath) => {
  const SKIP = new Set(['node_modules','.venv','venv','vendor','dist','build','target','coverage']);

  function parseGitConfig(configPath) {
    try {
      const content = fs.readFileSync(configPath, 'utf-8');
      // Extract remote "origin" url
      const remoteMatch = content.match(/\[remote\s+"origin"\][\s\S]*?url\s*=\s*(.+)/);
      // Extract current branch from HEAD
      const headPath = path.join(path.dirname(configPath), 'HEAD');
      let branch = 'unknown';
      try {
        const head = fs.readFileSync(headPath, 'utf-8').trim();
        const branchMatch = head.match(/ref: refs\/heads\/(.+)/);
        if (branchMatch) branch = branchMatch[1];
        else branch = head.slice(0, 8); // detached HEAD → short SHA
      } catch {}
      return {
        remote: remoteMatch ? remoteMatch[1].trim() : null,
        branch
      };
    } catch { return null; }
  }

  function findGitRepos(dir, depth) {
    if (depth > 4) return [];
    const repos = [];
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return repos; }

    // Check if this dir itself is a git repo
    const gitConfigPath = path.join(dir, '.git', 'config');
    if (fs.existsSync(gitConfigPath)) {
      const info = parseGitConfig(gitConfigPath);
      if (info) repos.push({ absPath: dir, relPath: path.relative(dirPath, dir) || '.', ...info });
      // Don't recurse further inside a git repo (unless submodules, handled below)
    }

    for (const e of entries) {
      if (!e.isDirectory()) continue;
      if (SKIP.has(e.name) || e.name === '.git') continue;
      repos.push(...findGitRepos(path.join(dir, e.name), depth + 1));
    }
    return repos;
  }

  const repos = findGitRepos(dirPath, 0);
  return repos;
});

// ── open-external (links in CVE panel) ───────────────────────────────────────
ipcMain.handle('open-external', async (_, url) => {
  if (url && (url.startsWith('https://') || url.startsWith('http://')))
    shell.openExternal(url);
});
