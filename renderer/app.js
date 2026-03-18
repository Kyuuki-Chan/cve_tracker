// ─── State ────────────────────────────────────────────────────────────────────
const state = { apps: {}, current: null };

// ─── DOM refs ─────────────────────────────────────────────────────────────────
const appList       = document.getElementById('app-list');
const welcome       = document.getElementById('welcome');
const appView       = document.getElementById('app-view');
const appTitle      = document.getElementById('app-title');
const appPathEl     = document.getElementById('app-path');
const appSummary    = document.getElementById('app-summary');
const loadingBar    = document.getElementById('loading-bar');
const loadingMsg    = document.getElementById('loading-msg');
const runtimesSec   = document.getElementById('runtimes-section');
const runtimesGrid  = document.getElementById('runtimes-grid');
const packagesSec   = document.getElementById('packages-section');
const packagesTable = document.getElementById('packages-table');

// ─── CVE Detail Panel ─────────────────────────────────────────────────────────
function openCvePanel(vuln, pkgName, pkgVersion) {
  // Remove existing panel
  document.getElementById('cve-panel')?.remove();
  document.getElementById('cve-overlay')?.remove();

  const sev = vuln._sev || getSeverity(vuln);
  const fix = vuln.affected?.[0]?.ranges?.[0]?.events?.find(e => e.fixed)?.fixed;

  // CVSS score
  let cvssScore = null, cvssVector = null;
  for (const s of (vuln.severity || [])) {
    if (s.type === 'CVSS_V3' || s.type === 'CVSS_V2') {
      // score is either a number or a vector string
      if (/^[0-9]/.test(s.score)) { cvssScore = parseFloat(s.score); }
      else { cvssVector = s.score; const base = s.score.match(/AV:[^\s\/]+/); }
    }
  }
  if (!cvssScore && vuln.database_specific?.cvss_v3) cvssScore = vuln.database_specific.cvss_v3;

  const sevColors = { CRITICAL:'#fca5a5', HIGH:'#fdba74', MEDIUM:'#fcd34d', LOW:'#86efac', UNKNOWN:'#94a3b8' };
  const sevBg = { CRITICAL:'rgba(220,38,38,0.12)', HIGH:'rgba(234,88,12,0.12)', MEDIUM:'rgba(217,119,6,0.12)', LOW:'rgba(22,163,74,0.12)', UNKNOWN:'rgba(148,163,184,0.08)' };

  // Affected ranges
  const ranges = [];
  for (const affected of (vuln.affected || [])) {
    for (const range of (affected.ranges || [])) {
      const intro = range.events?.find(e => e.introduced)?.introduced;
      const fixed2 = range.events?.find(e => e.fixed)?.fixed;
      if (intro || fixed2) ranges.push({ type: range.type, intro, fixed: fixed2 });
    }
  }

  // References
  const refs = (vuln.references || []).slice(0, 8);

  // Aliases (CVE-xxxx-xxxx)
  const aliases = (vuln.aliases || []).filter(a => a.startsWith('CVE-'));

  // Score gauge
  const scoreHtml = cvssScore != null ? `
    <div class="cve-score-wrap">
      <svg viewBox="0 0 120 70" class="cve-gauge">
        <path d="M10,60 A50,50 0 0,1 110,60" fill="none" stroke="#1c2333" stroke-width="10" stroke-linecap="round"/>
        <path d="M10,60 A50,50 0 0,1 110,60" fill="none" stroke="${sevColors[sev]}"
          stroke-width="10" stroke-linecap="round"
          stroke-dasharray="${(cvssScore/10)*157} 157"
          style="filter:drop-shadow(0 0 6px ${sevColors[sev]})"/>
        <text x="60" y="58" text-anchor="middle" fill="#fff" font-size="22" font-weight="700" font-family="JetBrains Mono,monospace">${cvssScore.toFixed(1)}</text>
        <text x="60" y="70" text-anchor="middle" fill="${sevColors[sev]}" font-size="9" font-weight="700" font-family="Syne,sans-serif">${sev}</text>
      </svg>
    </div>` : `<div class="cve-score-wrap"><div class="cve-no-score" style="color:${sevColors[sev]}">${sev}</div></div>`;

  const overlay = document.createElement('div');
  overlay.id = 'cve-overlay';
  overlay.onclick = closeCvePanel;

  const panel = document.createElement('div');
  panel.id = 'cve-panel';
  panel.innerHTML = `
    <div class="cve-panel-header" style="border-top:3px solid ${sevColors[sev]}">
      <div class="cve-panel-title-row">
        <div>
          <div class="cve-panel-id">${vuln.id}</div>
          ${aliases.length ? `<div class="cve-aliases">${aliases.map(a => `<span class="cve-alias-chip">${a}</span>`).join('')}</div>` : ''}
        </div>
        <button class="cve-close-btn" onclick="closeCvePanel()">✕</button>
      </div>
      <div class="cve-panel-pkg">
        Affecte <code>${pkgName}</code> <span class="cve-pkg-ver">v${pkgVersion}</span>
      </div>
    </div>

    <div class="cve-panel-body">
      <div class="cve-top-row">
        ${scoreHtml}
        <div class="cve-meta-grid">
          <div class="cve-meta-item">
            <div class="cve-meta-label">Statut fix</div>
            <div class="cve-meta-val ${fix ? 'ok' : 'nok'}">${fix ? `✅ v${fix} disponible` : '⚠️ Pas de fix connu'}</div>
          </div>
          ${cvssVector ? `<div class="cve-meta-item"><div class="cve-meta-label">Vecteur CVSS</div><div class="cve-meta-val mono">${cvssVector}</div></div>` : ''}
          ${vuln.published ? `<div class="cve-meta-item"><div class="cve-meta-label">Publié</div><div class="cve-meta-val">${new Date(vuln.published).toLocaleDateString('fr-FR')}</div></div>` : ''}
          ${vuln.modified ? `<div class="cve-meta-item"><div class="cve-meta-label">Mis à jour</div><div class="cve-meta-val">${new Date(vuln.modified).toLocaleDateString('fr-FR')}</div></div>` : ''}
        </div>
      </div>

      <div class="cve-section">
        <div class="cve-section-title">Description</div>
        <div class="cve-description">${vuln.details || vuln.summary || 'Pas de description disponible.'}</div>
      </div>

      ${ranges.length ? `
      <div class="cve-section">
        <div class="cve-section-title">Versions affectées</div>
        <div class="cve-ranges">
          ${ranges.map(r => `
            <div class="cve-range-row">
              <span class="cve-range-type">${r.type}</span>
              <span class="cve-range-intro">depuis <code>${r.intro || '*'}</code></span>
              ${r.fixed ? `<span class="cve-range-arrow">→</span><span class="cve-range-fixed">fix <code>${r.fixed}</code></span>` : '<span class="cve-range-nofixed">pas de fix</span>'}
            </div>`).join('')}
        </div>
      </div>` : ''}

      ${refs.length ? `
      <div class="cve-section">
        <div class="cve-section-title">Références</div>
        <div class="cve-refs">
          ${refs.map(r => `<a class="cve-ref-link" href="${r.url}" data-url="${r.url}">
            <span class="cve-ref-type">${r.type || 'WEB'}</span>
            <span class="cve-ref-url">${r.url.replace(/^https?:\/\//, '').slice(0, 60)}${r.url.length > 66 ? '…' : ''}</span>
          </a>`).join('')}
        </div>
      </div>` : ''}
    </div>
  `;

  // Open external links via Electron shell
  panel.querySelectorAll('.cve-ref-link').forEach(a => {
    a.addEventListener('click', e => {
      e.preventDefault();
      const url = a.dataset.url;
      if (url) window.api.openInFinder && window.api.openExternal ? window.api.openExternal(url) : window.open(url);
    });
  });

  document.body.appendChild(overlay);
  document.body.appendChild(panel);
  requestAnimationFrame(() => { overlay.classList.add('visible'); panel.classList.add('visible'); });
}

function closeCvePanel() {
  const panel = document.getElementById('cve-panel');
  const overlay = document.getElementById('cve-overlay');
  if (panel) { panel.classList.remove('visible'); setTimeout(() => panel.remove(), 250); }
  if (overlay) { overlay.classList.remove('visible'); setTimeout(() => overlay.remove(), 250); }
}
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeCvePanel(); });

// ─── Helpers ──────────────────────────────────────────────────────────────────
function getSeverity(vuln) {
  const s = vuln.database_specific?.severity || vuln.severity?.[0]?.score || '';
  if (typeof s === 'string' && ['CRITICAL','HIGH','MEDIUM','LOW'].includes(s.toUpperCase())) return s.toUpperCase();
  if (typeof s === 'number' || (typeof s === 'string' && /^[0-9]/.test(s))) {
    const n = parseFloat(s);
    if (n >= 9) return 'CRITICAL'; if (n >= 7) return 'HIGH';
    if (n >= 4) return 'MEDIUM';   return 'LOW';
  }
  return 'UNKNOWN';
}
function severityOrder(s) { return { CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3, UNKNOWN:4 }[s] ?? 4; }
function isEol(rt) {
  if (!rt.eolData) return false;
  if (rt.eolData.eol === true || rt.eolData.eol === 'true') return true;
  if (typeof rt.eolData.eol === 'string') { const d = new Date(rt.eolData.eol); return !isNaN(d) && d < new Date(); }
  return false;
}
function eolStatus(rt) {
  if (!rt.eolData) return 'unknown';
  if (isEol(rt)) return 'eol';
  if (typeof rt.eolData.eol === 'string') {
    const months = (new Date(rt.eolData.eol) - new Date()) / (1000*60*60*24*30);
    if (months < 6) return 'warn';
  }
  return 'ok';
}
function setLoading(msg) { loadingMsg.textContent = msg; }

// ─── Git helpers ──────────────────────────────────────────────────────────────
function findRepoForPath(filePath, repos) {
  let best = null;
  for (const repo of repos) {
    if (filePath.startsWith(repo.absPath)) {
      if (!best || repo.absPath.length > best.absPath.length) best = repo;
    }
  }
  return best;
}
function formatGitRemote(remote) {
  if (!remote) return null;
  const ssh = remote.match(/^git@([^:]+):(.+?)(?:\.git)?$/);
  if (ssh) return { display: `${ssh[1]}/${ssh[2]}`, url: `https://${ssh[1]}/${ssh[2]}` };
  const https = remote.match(/^https?:\/\/(.+?)(?:\.git)?$/);
  if (https) return { display: https[1], url: remote.replace(/\.git$/, '') };
  return { display: remote, url: null };
}

// ─── Add app ──────────────────────────────────────────────────────────────────
async function openAddDialog() {
  const dirs = await window.api.openDirectory();
  for (const dir of dirs) addAppDir(dir);
}
async function addAppDir(dirPath) {
  const label = dirPath.split('/').pop();
  if (state.apps[dirPath]) { selectApp(dirPath); return; }
  state.apps[dirPath] = { label, dirPath, data: null };
  renderSidebar();
  await analyzeApp(dirPath);
}

// ─── Analyse ──────────────────────────────────────────────────────────────────
async function analyzeApp(key) {
  selectApp(key);
  const app = state.apps[key];
  welcome.classList.add('hidden');
  appView.classList.remove('hidden');
  appTitle.textContent = app.label;
  appPathEl.textContent = app.dirPath;
  appSummary.innerHTML = '';
  runtimesSec.classList.add('hidden');
  packagesSec.classList.add('hidden');
  loadingBar.classList.remove('hidden');
  setLoading('Scan des fichiers…');

  const { depFiles, runtimeFiles } = await window.api.scanAppDir(app.dirPath);

  if (depFiles.length === 0 && runtimeFiles.length === 0) {
    loadingBar.classList.add('hidden');
    packagesTable.innerHTML = `<div style="padding:32px;text-align:center;color:var(--text-dim)">Aucun fichier de dépendances trouvé.</div>`;
    packagesSec.classList.remove('hidden');
    return;
  }

  setLoading('Détection des dépôts Git…');
  const gitRepos = await window.api.scanGitInfo(app.dirPath);

  setLoading('Détection des runtimes…');
  const runtimes = await window.RuntimeDetectors.detectFromFiles(runtimeFiles, depFiles);
  setLoading('Vérification EOL…');
  for (const rt of runtimes) {
    rt.eolData   = await window.api.fetchEol(rt.product, rt.version);
    rt.eolStatus = eolStatus(rt);
  }

  setLoading('Lecture des dépendances…');
  let allPackages = [];
  for (const f of depFiles) {
    const parser = window.Parsers[f.name];
    if (!parser) continue;
    const content = await window.api.readFile(f.path);
    if (!content) continue;
    const pkgs = parser(content);
    const repo = findRepoForPath(f.path, gitRepos);
    const gitInfo = repo ? formatGitRemote(repo.remote) : null;
    pkgs.forEach(p => {
      p.sourceFile = f.rel || f.name;
      p.sourceDir  = f.path.replace(/\/[^/]+$/, '').replace(app.dirPath, '').replace(/^\//, '') || '.';
      p.gitRemote  = gitInfo ? gitInfo.display : null;
      p.gitUrl     = gitInfo ? gitInfo.url     : null;
      p.gitBranch  = repo    ? repo.branch     : null;
    });
    allPackages.push(...pkgs);
  }

  const seen = new Set();
  allPackages = allPackages.filter(p => {
    const k = `${p.ecosystem}:${p.name}@${p.version}`;
    if (seen.has(k)) return false; seen.add(k); return true;
  });

  setLoading(`Vérification CVE (${allPackages.length} paquets)…`);
  const cveResults = await window.api.fetchCvesBatch(allPackages.filter(p => p.version !== 'unknown'));

  const pkgMap = {};
  for (const pkg of allPackages) pkgMap[`${pkg.ecosystem}:${pkg.name}`] = { ...pkg, vulns: [] };
  for (const { pkg, vulns } of cveResults) {
    const k = `${pkg.ecosystem}:${pkg.name}`;
    if (pkgMap[k]) pkgMap[k].vulns = vulns;
  }
  for (const pkg of Object.values(pkgMap))
    for (const v of pkg.vulns) v._sev = getSeverity(v);

  app.data = { runtimes, packages: Object.values(pkgMap), gitRepos };
  loadingBar.classList.add('hidden');
  renderRuntimes(runtimes);
  renderPackages(app.data.packages);
  renderSummary(app.data);
  renderSidebar();

  const nokCount  = app.data.packages.filter(p => p.vulns.length > 0).length;
  const critCount = app.data.packages.flatMap(p => p.vulns).filter(v => v._sev === 'CRITICAL').length;
  const eolCount  = app.data.runtimes.filter(r => r.eolStatus === 'eol').length;
  if (critCount > 0) {
    window.api.notify({ title: `🔴 ${app.label} — ${critCount} CVE Critique(s)`, body: `${nokCount} paquet(s) vulnérable(s). Action immédiate recommandée.` });
  } else if (nokCount > 0 || eolCount > 0) {
    window.api.notify({ title: `⚠️ ${app.label} — Attention requise`, body: [nokCount ? `${nokCount} CVE` : '', eolCount ? `${eolCount} EOL` : ''].filter(Boolean).join(' · ') });
  } else {
    window.api.notify({ title: `✅ ${app.label} — Clean`, body: `${app.data.packages.length} paquets OK.` });
  }
} // ← FIN analyzeApp

// ─── Render summary ───────────────────────────────────────────────────────────
function renderSummary(data) {
  const nok = data.packages.filter(p => p.vulns.length > 0).length;
  const ok  = data.packages.filter(p => p.vulns.length === 0).length;
  const eol = data.runtimes.filter(r => isEol(r)).length;
  const git = data.gitRepos?.length || 0;
  appSummary.innerHTML = [
    ok  ? `<span class="sum-chip ok">✅ ${ok} OK</span>`    : '',
    nok ? `<span class="sum-chip nok">🔴 ${nok} NOK</span>` : '',
    eol ? `<span class="sum-chip eol">⚠️ ${eol} EOL</span>` : '',
    git ? `<span class="sum-chip git">⎇ ${git} repo${git > 1 ? 's' : ''}</span>` : '',
    `<button class="btn-export" id="btn-export-current">📄 Export MkDocs</button>`
  ].join('');
  document.getElementById('btn-export-current').addEventListener('click', exportCurrentApp);
}

// ─── Render runtimes ──────────────────────────────────────────────────────────
function renderRuntimes(runtimes) {
  if (!runtimes.length) return;
  runtimesGrid.innerHTML = '';
  const labels = { ok:'✅ Supporté', eol:'🔴 EOL', warn:'⚠️ Fin proche', unknown:'❓ Inconnu' };
  for (const rt of runtimes) {
    const st = rt.eolStatus || eolStatus(rt);
    const eolDate = rt.eolData?.eol && typeof rt.eolData.eol === 'string' ? `Fin : ${rt.eolData.eol}` : rt.eolData?.eol === false ? 'Support actif' : '';
    const card = document.createElement('div');
    card.className = `runtime-card ${st}`;
    card.innerHTML = `
      <div class="runtime-name">${rt.label}${rt.source ? `<span class="runtime-source"> via ${rt.source}</span>` : ''}</div>
      <div class="runtime-version">${rt.version}</div>
      <span class="runtime-status ${st}">${labels[st]}</span>
      ${eolDate ? `<div class="runtime-date">${eolDate}</div>` : ''}
      ${rt.eolData?.lts ? `<div class="runtime-date">LTS : ${rt.eolData.lts}</div>` : ''}
    `;
    runtimesGrid.appendChild(card);
  }
  runtimesSec.classList.remove('hidden');
}

// ─── Render packages ──────────────────────────────────────────────────────────
function renderPackages(packages) {
  packagesTable.innerHTML = '';
  const sorted = [...packages].sort((a, b) => {
    const wa = a.vulns.length ? Math.min(...a.vulns.map(v => severityOrder(v._sev || getSeverity(v)))) : 99;
    const wb = b.vulns.length ? Math.min(...b.vulns.map(v => severityOrder(v._sev || getSeverity(v)))) : 99;
    return wa !== wb ? wa - wb : a.name.localeCompare(b.name);
  });

  const table = document.createElement('div');
  table.className = 'pkg-table';
  const header = document.createElement('div');
  header.className = 'pkg-table-header';
  header.innerHTML = `<div></div><div>Paquet</div><div>Éco</div><div>Version</div><div>Source / Git</div><div>Fix dispo</div><div>CVEs</div>`;
  table.appendChild(header);

  for (const pkg of sorted) {
    const nok = pkg.vulns.length > 0;
    const fix = pkg.vulns.flatMap(v => v.affected?.[0]?.ranges?.[0]?.events?.filter(e => e.fixed).map(e => e.fixed) || [])[0];

    const row = document.createElement('div');
    row.className = `pkg-row ${nok ? 'nok-row' : 'ok-row'}`;
    row.dataset.status = nok ? 'nok' : 'ok';

    const srcIcon = pkg.sourceFile === 'Jenkinsfile' ? '🔧' : pkg.sourceFile === 'Dockerfile' ? '🐳' : pkg.ecosystem === 'Ansible-Galaxy' ? '⚙️' : '📄';
    const folderDisplay = pkg.sourceFile ? `<span class="pkg-source-file ${pkg.sourceFile === 'Jenkinsfile' || pkg.sourceFile === 'Dockerfile' ? 'source-special' : ''}" title="${pkg.sourceFile}">${srcIcon} ${pkg.sourceFile}</span>` : '';
    const gitDisplay = pkg.gitRemote
      ? `<span class="pkg-git-text" title="Branche : ${pkg.gitBranch || '?'}" data-url="${pkg.gitUrl || ''}">⎇ ${pkg.gitRemote.split('/').slice(-2).join('/')}</span>`
      : '';

    // CVE pills — now clickable
    const pills = pkg.vulns.map(v => {
      const sev = v._sev || getSeverity(v);
      return `<span class="cve-pill ${sev}" data-vuln-idx="${pkg.vulns.indexOf(v)}" data-pkg="${encodeURIComponent(pkg.name)}" data-ver="${pkg.version}">${v.id}</span>`;
    }).join('');

    row.innerHTML = `
      <div class="pkg-status-icon">${nok ? '🔴' : '🟢'}</div>
      <div class="pkg-name-col" title="${pkg.name}">${pkg.name}</div>
      <div class="pkg-eco-col">${pkg.ecosystem}</div>
      <div class="pkg-ver-col">${pkg.version}</div>
      <div class="pkg-source-col">${folderDisplay}${gitDisplay}</div>
      <div class="pkg-fix-col">${fix ? `v${fix}` : (nok ? '—' : '')}</div>
      <div class="pkg-cves-col">${pills || '<span style="color:var(--ok);font-size:11px">✓ OK</span>'}</div>
    `;

    // CVE pill click → open panel
    row.querySelectorAll('.cve-pill').forEach(pill => {
      const idx  = parseInt(pill.dataset.vulnIdx);
      const vuln = pkg.vulns[idx];
      if (vuln) {
        pill.addEventListener('click', e => {
          e.stopPropagation();
          openCvePanel(vuln, pkg.name, pkg.version);
        });
      }
    });

    // Git link click
    row.querySelectorAll('.pkg-git-text[data-url]').forEach(el => {
      if (el.dataset.url) {
        el.style.cursor = 'pointer';
        el.classList.add('pkg-git-link');
        el.addEventListener('click', () => window.api.openInFinder(el.dataset.url));
      }
    });

    table.appendChild(row);
  }

  packagesTable.appendChild(table);
  packagesSec.classList.remove('hidden');

  document.querySelectorAll('.filter-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      const f = btn.dataset.filter;
      document.querySelectorAll('.pkg-row').forEach(row => {
        if (f === 'all') row.classList.remove('hidden');
        else row.classList.toggle('hidden', row.dataset.status !== f);
      });
    });
  });
}

// ─── Sidebar ──────────────────────────────────────────────────────────────────
function renderSidebar() {
  appList.innerHTML = '';
  for (const [key, app] of Object.entries(state.apps)) {
    const nokPkgs = app.data?.packages.filter(p => p.vulns.length > 0).length || 0;
    const hasEol  = app.data?.runtimes.some(r => isEol(r)) || false;
    const hasData = !!app.data;
    const item = document.createElement('div');
    item.className = 'app-item' + (key === state.current ? ' active' : '');
    item.innerHTML = `
      <span class="app-item-icon">📦</span>
      <div class="app-item-info">
        <div class="app-item-name">${app.label}</div>
        <div class="app-item-meta">${hasData ? `${app.data.packages.length} paquets · ${app.data.gitRepos?.length || 0} repo(s)` : 'Analyse…'}</div>
      </div>
      <div class="app-status-dots">
        <div class="sdot ${hasData ? (nokPkgs === 0 ? 'ok' : 'nok') : ''}" title="${nokPkgs} CVE(s)"></div>
        <div class="sdot ${hasEol ? 'eol' : ''}" title="EOL"></div>
      </div>
    `;
    item.onclick = () => { if (app.data) { selectApp(key); renderView(key); } else selectApp(key); };
    appList.appendChild(item);
  }
}
function selectApp(key) {
  state.current = key;
  document.querySelectorAll('.app-item').forEach((el, i) => {
    el.classList.toggle('active', Object.keys(state.apps)[i] === key);
  });
}
function renderView(key) {
  const app = state.apps[key];
  welcome.classList.add('hidden');
  appView.classList.remove('hidden');
  appTitle.textContent = app.label;
  appPathEl.textContent = app.dirPath;
  loadingBar.classList.add('hidden');
  runtimesGrid.innerHTML = '';
  packagesTable.innerHTML = '';
  renderRuntimes(app.data.runtimes);
  renderPackages(app.data.packages);
  renderSummary(app.data);
}

// ─── Export current app ───────────────────────────────────────────────────────
async function exportCurrentApp() {
  const app = state.apps[state.current];
  if (!app?.data) return;
  const outputDir = await window.api.chooseExportDir();
  if (!outputDir) return;
  const btn = document.getElementById('btn-export-current');
  btn.textContent = '⏳ Export…'; btn.disabled = true;
  try {
    await window.api.exportMkdocs({ apps: [{ label: app.label, dirPath: app.dirPath, data: app.data }], outputDir });
    btn.textContent = '✅ Exporté !';
    setTimeout(() => { btn.textContent = '📄 Export MkDocs'; btn.disabled = false; }, 2500);
    window.api.notify({ title: '📄 Export terminé', body: `Rapport de "${app.label}" exporté.` });
    window.api.openInFinder(outputDir);
  } catch(e) { console.error(e); btn.textContent = '❌ Erreur'; btn.disabled = false; }
}

// ─── Export ALL apps ──────────────────────────────────────────────────────────
async function exportAllApps() {
  const ready = Object.values(state.apps).filter(a => a.data);
  if (!ready.length) { alert('Aucune application analysée.'); return; }
  const outputDir = await window.api.chooseExportDir();
  if (!outputDir) return;
  const btn = document.getElementById('btn-export-all');
  btn.textContent = '⏳ Export…'; btn.disabled = true;
  try {
    await window.api.exportMkdocs({ apps: ready.map(a => ({ label: a.label, dirPath: a.dirPath, data: a.data })), outputDir });
    btn.textContent = '✅ Exporté !';
    setTimeout(() => { btn.textContent = '📄 Exporter tout'; btn.disabled = false; }, 2500);
    window.api.notify({ title: '📄 Export MkDocs global', body: `${ready.length} app(s) exportée(s).` });
    window.api.openInFinder(outputDir);
  } catch(e) { console.error(e); btn.textContent = '❌ Erreur'; btn.disabled = false; }
}

// ─── Event listeners ──────────────────────────────────────────────────────────
document.getElementById('btn-add').addEventListener('click', openAddDialog);
document.getElementById('btn-welcome-add').addEventListener('click', openAddDialog);
document.getElementById('btn-export-all').addEventListener('click', exportAllApps);

const pathForm = document.getElementById('path-form');
document.getElementById('btn-add').addEventListener('dblclick', () => pathForm.classList.toggle('hidden'));
document.getElementById('btn-path-go').addEventListener('click', () => {
  const p = document.getElementById('path-input').value.trim();
  if (p) { addAppDir(p); pathForm.classList.add('hidden'); }
});
document.getElementById('path-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') document.getElementById('btn-path-go').click();
});
document.addEventListener('dragover', e => e.preventDefault());
document.addEventListener('drop', e => {
  e.preventDefault();
  for (const item of e.dataTransfer.items) {
    if (item.kind === 'file') { const f = item.getAsFile(); if (f) addAppDir(f.path); }
  }
});
