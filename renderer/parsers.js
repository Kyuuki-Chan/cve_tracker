window.Parsers = {
  // ── npm ────────────────────────────────────────────────────────────────────
  'package.json': (content) => {
    try {
      const j = JSON.parse(content);
      const deps = { ...j.dependencies, ...j.devDependencies };
      return Object.entries(deps).map(([name, ver]) => ({
        name, ecosystem: 'npm',
        version: ver.replace(/[\^~>=< ]/g,'').split(/[|,\s]/)[0] || 'unknown'
      }));
    } catch { return []; }
  },

  // ── Python ─────────────────────────────────────────────────────────────────
  'requirements.txt': (content) => {
    return content.split('\n').map(l => l.trim().split('#')[0].trim())
      .filter(l => l && !l.startsWith('-') && !l.startsWith('http'))
      .map(l => {
        const m = l.match(/^([a-zA-Z0-9_\-\.]+)\s*[>=<!~]+\s*([0-9][0-9a-zA-Z\.\-]*)/);
        if (m) return { name: m[1], version: m[2], ecosystem: 'PyPI' };
        return { name: l.split(/[>=<!~\s\[]/)[0], version: 'unknown', ecosystem: 'PyPI' };
      }).filter(p => p.name);
  },
  'Pipfile': (content) => {
    const pkgs = []; let inPkg = false;
    for (const line of content.split('\n')) {
      const t = line.trim();
      if (t === '[packages]' || t === '[dev-packages]') { inPkg = true; continue; }
      if (t.startsWith('[')) { inPkg = false; continue; }
      if (!inPkg) continue;
      const m = t.match(/^([a-zA-Z0-9_\-\.]+)\s*=\s*"([^"]+)"/);
      if (m) pkgs.push({ name: m[1], version: m[2].replace(/[\^~>=< ]/g,'').split(/[,|]/)[0] || 'unknown', ecosystem: 'PyPI' });
    }
    return pkgs;
  },

  // ── Java ───────────────────────────────────────────────────────────────────
  'pom.xml': (content) => {
    const pkgs = [];
    // Extract each <dependency> block, then pick tags independently (order-agnostic)
    const blockRe = /<dependency>([\s\S]*?)<\/dependency>/g;
    let block;
    while ((block = blockRe.exec(content)) !== null) {
      const inner = block[1];
      const gid = inner.match(/<groupId>\s*(.*?)\s*<\/groupId>/)?.[1];
      const aid = inner.match(/<artifactId>\s*(.*?)\s*<\/artifactId>/)?.[1];
      const ver = inner.match(/<version>\s*(.*?)\s*<\/version>/)?.[1];
      if (!gid || !aid) continue;
      if (ver && ver.startsWith('${')) continue;
      pkgs.push({ name: `${gid.trim()}:${aid.trim()}`, version: (ver || '').trim() || 'unknown', ecosystem: 'Maven' });
    }
    return pkgs;
  },
  'build.gradle': (content) => {
    const pkgs = [];
    const re = /['"]([a-zA-Z0-9_\-\.]+):([a-zA-Z0-9_\-\.]+):([0-9][a-zA-Z0-9\.\-]*)['"]/g;
    let m;
    while ((m = re.exec(content)) !== null)
      pkgs.push({ name: `${m[1]}:${m[2]}`, version: m[3], ecosystem: 'Maven' });
    return pkgs;
  },

  // ── PHP ────────────────────────────────────────────────────────────────────
  'composer.json': (content) => {
    try {
      const j = JSON.parse(content);
      const deps = { ...j.require, ...(j['require-dev'] || {}) };
      return Object.entries(deps).filter(([n]) => n.includes('/'))
        .map(([name, ver]) => ({ name, ecosystem: 'Packagist', version: ver.replace(/[\^~>=< ]/g,'').split(/[|,]/)[0] || 'unknown' }));
    } catch { return []; }
  },

  // ── Ruby ───────────────────────────────────────────────────────────────────
  'Gemfile': (content) => {
    const pkgs = [];
    const re = /gem\s+['"]([a-zA-Z0-9_\-]+)['"](?:\s*,\s*['"]([~>=<! 0-9\.]+)['"])?/g;
    let m;
    while ((m = re.exec(content)) !== null)
      pkgs.push({ name: m[1], version: m[2] ? m[2].replace(/[~>=<! ]/g,'').trim() : 'unknown', ecosystem: 'RubyGems' });
    return pkgs;
  },

  // ── Go ─────────────────────────────────────────────────────────────────────
  'go.mod': (content) => {
    const pkgs = [];
    const re = /^\s*([a-zA-Z0-9_\-\.\/]+)\s+v([0-9][a-zA-Z0-9\.\-]*)/gm;
    let m;
    while ((m = re.exec(content)) !== null)
      pkgs.push({ name: m[1], version: m[2], ecosystem: 'Go' });
    return pkgs;
  },

  // ── Rust ───────────────────────────────────────────────────────────────────
  'Cargo.toml': (content) => {
    const pkgs = [];
    const re = /^([a-zA-Z0-9_\-]+)\s*=\s*(?:"([0-9][^"]*)"|\{[^}]*version\s*=\s*"([0-9][^"]*)")/gm;
    let m;
    while ((m = re.exec(content)) !== null)
      pkgs.push({ name: m[1], version: m[2] || m[3] || 'unknown', ecosystem: 'crates.io' });
    return pkgs;
  },

  // ── Ansible ────────────────────────────────────────────────────────────────
  // ansible/requirements.yml OR collections/requirements.yml OR roles/requirements.yml
  'requirements.yml': (content) => {
    // Line-by-line parser: associate each name/src with its immediately following version
    const pkgs = [];
    const lines = content.split('\n');
    let currentName = null, currentVersion = null, inItem = false;
    for (const line of lines) {
      const t = line.trim();
      const nameM = t.match(/^-\s+name:\s*(.+)/);
      const srcM  = t.match(/^-\s+src:\s*(.+)/);
      if (nameM || srcM) {
        if (currentName) pkgs.push({ name: currentName, version: currentVersion || 'unknown', ecosystem: 'Ansible-Galaxy' });
        currentName    = (nameM || srcM)[1].trim().replace(/['"]/g, '');
        currentVersion = null;
        inItem = true;
      } else if (inItem) {
        const verM = t.match(/^version:\s*(.+)/);
        if (verM) currentVersion = verM[1].trim().replace(/['"]/g, '');
        else if (t.startsWith('- ') && !t.match(/^-\s+(?:name|src|version|scm|path):/)) inItem = false;
      }
    }
    if (currentName) pkgs.push({ name: currentName, version: currentVersion || 'unknown', ecosystem: 'Ansible-Galaxy' });
    return pkgs;
  },

  // ── Jenkinsfile — dépendances inline + runtimes ─────────────────────────────
  'Jenkinsfile': (content) => {
    const pkgs = [];
    let m;

    // sh 'npm install pkg@version'
    const npmRe = /sh\s+['"\`](?:[^'"\`]*\s)?npm\s+(?:install|i)\s+([^'"\`\n]+)/g;
    while ((m = npmRe.exec(content)) !== null) {
      for (const arg of m[1].trim().split(/\s+/)) {
        if (arg.startsWith('-') || ['--save','--save-dev','--no-save'].includes(arg)) continue;
        const pm = arg.match(/^(@?[a-zA-Z0-9_\-\.\/]+)@([0-9][a-zA-Z0-9\.\-]*)/);
        if (pm) pkgs.push({ name: pm[1], version: pm[2], ecosystem: 'npm', sourceHint: 'Jenkinsfile' });
      }
    }

    // sh 'pip install pkg==version'
    const pipRe = /sh\s+['"\`](?:[^'"\`]*\s)?pip[23]?\s+install\s+([^'"\`\n]+)/g;
    while ((m = pipRe.exec(content)) !== null) {
      for (const arg of m[1].trim().split(/\s+/)) {
        if (arg.startsWith('-')) continue;
        const pm = arg.match(/^([a-zA-Z0-9_\-\.]+)[>=!~]+([0-9][a-zA-Z0-9\.\-]*)/);
        if (pm) pkgs.push({ name: pm[1], version: pm[2], ecosystem: 'PyPI', sourceHint: 'Jenkinsfile' });
      }
    }

    // sh 'mvn dependency:get -Dartifact=g:a:v'
    const mvnRe = /sh\s+['"\`][^'"\`]*-Dartifact=([a-zA-Z0-9_\-\.]+):([a-zA-Z0-9_\-\.]+):([0-9][a-zA-Z0-9\.\-]*)/g;
    while ((m = mvnRe.exec(content)) !== null)
      pkgs.push({ name: `${m[1]}:${m[2]}`, version: m[3], ecosystem: 'Maven', sourceHint: 'Jenkinsfile' });

    // sh 'gem install rails -v 7.0.4'
    const gemRe = /sh\s+['"\`][^'"\`]*gem\s+install\s+([a-zA-Z0-9_\-]+)(?:\s+-v\s+([0-9][a-zA-Z0-9\.\-]*))?/g;
    while ((m = gemRe.exec(content)) !== null)
      if (m[2]) pkgs.push({ name: m[1], version: m[2], ecosystem: 'RubyGems', sourceHint: 'Jenkinsfile' });

    // sh 'composer require vendor/pkg:^1.2.3'
    const composerRe = /sh\s+['"\`][^'"\`]*composer\s+require\s+([a-zA-Z0-9_\-\.]+\/[a-zA-Z0-9_\-\.]+)[:\s]+\^?([0-9][a-zA-Z0-9\.\-]*)/g;
    while ((m = composerRe.exec(content)) !== null)
      pkgs.push({ name: m[1], version: m[2], ecosystem: 'Packagist', sourceHint: 'Jenkinsfile' });

    return pkgs;
  },

  // ── Dockerfile — FROM runtime + RUN install ───────────────────────────────
  'Dockerfile': (content) => {
    const pkgs = [];
    let m;

    // RUN npm install pkg@ver
    const npmRe = /RUN\s+(?:[^\n]*&&\s*)?npm\s+(?:install|i)\s+([^\\\n]+)/g;
    while ((m = npmRe.exec(content)) !== null) {
      for (const arg of m[1].trim().split(/\s+/)) {
        if (arg.startsWith('-')) continue;
        const pm = arg.match(/^(@?[a-zA-Z0-9_\-\.\/]+)@([0-9][a-zA-Z0-9\.\-]*)/);
        if (pm) pkgs.push({ name: pm[1], version: pm[2], ecosystem: 'npm', sourceHint: 'Dockerfile' });
      }
    }

    // RUN pip install pkg==ver
    const pipRe = /RUN\s+[^\n]*pip[23]?\s+install\s+([^\\\n]+)/g;
    while ((m = pipRe.exec(content)) !== null) {
      for (const arg of m[1].trim().split(/\s+/)) {
        if (arg.startsWith('-') || arg === '\\') continue;
        const pm = arg.match(/^([a-zA-Z0-9_\-\.]+)[>=!~]+([0-9][a-zA-Z0-9\.\-]*)/);
        if (pm) pkgs.push({ name: pm[1], version: pm[2], ecosystem: 'PyPI', sourceHint: 'Dockerfile' });
      }
    }

    // RUN apt-get install -y pkg=version
    const aptRe = /RUN\s+[^\n]*apt(?:-get)?\s+install\s+[^\n]*?([\w\-\.]+)=([0-9][a-zA-Z0-9\.\-\+~:]+)/g;
    while ((m = aptRe.exec(content)) !== null)
      pkgs.push({ name: m[1], version: m[2], ecosystem: 'Debian', sourceHint: 'Dockerfile' });

    // RUN gem install rails -v 7.0.4
    const gemRe = /RUN\s+[^\n]*gem\s+install\s+([a-zA-Z0-9_\-]+)(?:\s+-v\s+([0-9][a-zA-Z0-9\.\-]*))?/g;
    while ((m = gemRe.exec(content)) !== null)
      if (m[2]) pkgs.push({ name: m[1], version: m[2], ecosystem: 'RubyGems', sourceHint: 'Dockerfile' });

    // RUN go get pkg@v1.x.x
    const goRe = /RUN\s+[^\n]*go\s+get\s+([a-zA-Z0-9_\-\.\/]+)@v([0-9][a-zA-Z0-9\.\-]*)/g;
    while ((m = goRe.exec(content)) !== null)
      pkgs.push({ name: m[1], version: m[2], ecosystem: 'Go', sourceHint: 'Dockerfile' });

    return pkgs;
  },
};

// ─── Runtime hints from extra files ──────────────────────────────────────────
window.RuntimeHints = {
  // Parse Jenkinsfile for docker images and tool declarations
  'Jenkinsfile': (content) => {
    const runtimes = [];
    // docker image references: image 'node:18-alpine', image "python:3.11"
    const imgRe = /image\s+['"]([a-zA-Z0-9\-\.\/]+):([a-zA-Z0-9\.\-]+)['"]/g;
    let m;
    while ((m = imgRe.exec(content)) !== null) {
      const img = m[1].split('/').pop(); // strip registry prefix
      const tag = m[2];
      const versionNum = tag.match(/^([0-9][0-9a-zA-Z\.]*)/)?.[1];
      if (!versionNum) continue;
      const map = {
        'node': { product: 'nodejs', label: 'Node.js (Jenkins)' },
        'nodejs': { product: 'nodejs', label: 'Node.js (Jenkins)' },
        'python': { product: 'python', label: 'Python (Jenkins)' },
        'openjdk': { product: 'java', label: 'Java (Jenkins)' },
        'eclipse-temurin': { product: 'java', label: 'Java (Jenkins)' },
        'maven': { product: 'java', label: 'Java (Jenkins)' },
        'php': { product: 'php', label: 'PHP (Jenkins)' },
        'ruby': { product: 'ruby', label: 'Ruby (Jenkins)' },
        'golang': { product: 'go', label: 'Go (Jenkins)' },
      };
      const info = map[img.toLowerCase()];
      if (info && !runtimes.find(r => r.product === info.product))
        runtimes.push({ ...info, version: versionNum, source: 'Jenkinsfile' });
    }
    // tools { nodejs 'NodeJS_18' } / tool name: 'jdk17'
    const toolRe = /(?:nodejs|jdk|python|php|ruby|golang)\s+['"]?([^\s'"}\)]+)/gi;
    while ((m = toolRe.exec(content)) !== null) {
      const raw = m[0].split(/\s+/)[0].toLowerCase();
      const ver = m[1].replace(/[^0-9\.]/g,'');
      if (!ver) continue;
      const map2 = { nodejs:'nodejs', jdk:'java', python:'python', php:'php', ruby:'ruby', golang:'go' };
      const prod = map2[raw];
      if (prod && ver && !runtimes.find(r => r.product === prod))
        runtimes.push({ product: prod, label: `${raw} (Jenkins tools)`, version: ver, source: 'Jenkinsfile' });
    }
    return runtimes;
  },

  // Parse Dockerfile FROM for runtimes
  'Dockerfile': (content) => {
    const runtimes = [];
    const fromRe = /^FROM\s+([a-zA-Z0-9\-\.\/]+):([a-zA-Z0-9\.\-]+)/gm;
    const map = {
      'node': { product: 'nodejs', label: 'Node.js' },
      'nodejs': { product: 'nodejs', label: 'Node.js' },
      'python': { product: 'python', label: 'Python' },
      'openjdk': { product: 'java', label: 'Java' },
      'eclipse-temurin': { product: 'java', label: 'Java' },
      'amazoncorretto': { product: 'java', label: 'Java' },
      'maven': { product: 'java', label: 'Java' },
      'gradle': { product: 'java', label: 'Java' },
      'php': { product: 'php', label: 'PHP' },
      'ruby': { product: 'ruby', label: 'Ruby' },
      'golang': { product: 'go', label: 'Go' },
      'rust': { product: 'rust', label: 'Rust' },
    };
    let m;
    while ((m = fromRe.exec(content)) !== null) {
      const img = m[1].split('/').pop().toLowerCase();
      const tag = m[2];
      const ver = tag.match(/^([0-9][0-9a-zA-Z\.]*)/)?.[1];
      const info = map[img];
      if (info && ver && !runtimes.find(r => r.product === info.product))
        runtimes.push({ ...info, version: ver, source: 'Dockerfile FROM' });
    }
    // ARG NODE_VERSION=18
    const argRe = /ARG\s+([A-Z_]+_VERSION)\s*=\s*([0-9][0-9a-zA-Z\.]*)/gm;
    const argMap = { NODE_VERSION:'nodejs', PYTHON_VERSION:'python', JAVA_VERSION:'java', PHP_VERSION:'php', RUBY_VERSION:'ruby', GO_VERSION:'go' };
    while ((m = argRe.exec(content)) !== null) {
      const prod = argMap[m[1]];
      if (prod && !runtimes.find(r => r.product === prod))
        runtimes.push({ product: prod, label: m[1].replace('_VERSION',''), version: m[2], source: 'Dockerfile ARG' });
    }
    return runtimes;
  },

  // Parse .npmrc for registry info (no CVE check, but visible in UI)
  '.npmrc': (content) => {
    const registries = [];
    const re = /(?:^|^@[^=]+=)registry\s*=\s*(.+)/gm;
    let m;
    while ((m = re.exec(content)) !== null) {
      const url = m[1].trim();
      if (!url.includes('registry.npmjs.org'))
        registries.push({ type: 'npm-registry', url, label: 'NPM Registry privé' });
    }
    return registries; // handled separately in UI
  }
};

window.RuntimeDetectors = {
  detectFromFiles: async (runtimeFiles, depFiles) => {
    const runtimes = [];
    const has = (p) => runtimes.find(r => r.product === p);
    const allFiles = [...runtimeFiles, ...depFiles];

    // ── Fichiers runtime classiques ──────────────────────────────────────────
    for (const f of runtimeFiles) {
      const content = await window.api.readFile(f.path);
      if (!content) continue;
      const ver = content.trim().replace(/^v/, '');
      if ((f.name === '.nvmrc' || f.name === '.node-version') && !has('nodejs'))
        runtimes.push({ product: 'nodejs', label: 'Node.js', version: ver });
      else if (f.name === '.python-version' && !has('python'))
        runtimes.push({ product: 'python', label: 'Python', version: ver });
      else if (f.name === 'runtime.txt' && ver.startsWith('python') && !has('python'))
        runtimes.push({ product: 'python', label: 'Python', version: ver.replace('python-','') });
      else if (f.name === '.ruby-version' && !has('ruby'))
        runtimes.push({ product: 'ruby', label: 'Ruby', version: ver });
      else if (f.name === '.php-version' && !has('php'))
        runtimes.push({ product: 'php', label: 'PHP', version: ver });
      else if (f.name === '.java-version' && !has('java'))
        runtimes.push({ product: 'java', label: 'Java', version: ver });
      else if (f.name === '.tool-versions') {
        const map = { nodejs:'nodejs', node:'nodejs', python:'python', ruby:'ruby', java:'java', php:'php', golang:'go' };
        for (const line of content.split('\n')) {
          const [k, v] = line.trim().split(/\s+/);
          const prod = k && map[k.toLowerCase()];
          if (prod && v && !has(prod)) runtimes.push({ product: prod, label: k, version: v.replace(/^v/,'') });
        }
      }
    }

    // ── Jenkinsfile ──────────────────────────────────────────────────────────
    const jenkinsFiles = allFiles.filter(f => f.name === 'Jenkinsfile');
    for (const f of jenkinsFiles) {
      const content = await window.api.readFile(f.path);
      if (!content) continue;
      const hints = window.RuntimeHints['Jenkinsfile'](content);
      for (const rt of hints) {
        if (!has(rt.product)) runtimes.push(rt);
      }
    }

    // ── Dockerfile FROM ──────────────────────────────────────────────────────
    const dockerFiles = allFiles.filter(f => f.name === 'Dockerfile');
    for (const f of dockerFiles) {
      const content2 = await window.api.readFile(f.path);
      if (!content2) continue;
      const hints = window.RuntimeHints['Dockerfile'](content2);
      for (const rt of hints) {
        if (!has(rt.product)) runtimes.push(rt);
      }
    }

    // ── Fallback depuis les manifestes de dépendances ────────────────────────
    for (const f of depFiles) {
      const content = await window.api.readFile(f.path);
      if (!content) continue;
      if (f.name === 'package.json' && !has('nodejs')) {
        try {
          const eng = JSON.parse(content).engines?.node;
          if (eng) { const ver = eng.replace(/[\^~>=< ]/g,'').split(/[|,]/)[0]; if (ver) runtimes.push({ product:'nodejs', label:'Node.js', version: ver, source:'engines' }); }
        } catch {}
      }
      if (f.name === 'pom.xml' && !has('java')) {
        const m = content.match(/<java\.version>([0-9.]+)</) || content.match(/<maven\.compiler\.source>([0-9.]+)/);
        if (m) runtimes.push({ product:'java', label:'Java', version: m[1] });
      }
      if (f.name === 'composer.json' && !has('php')) {
        try {
          const phpVer = JSON.parse(content).require?.php;
          if (phpVer) { const ver = phpVer.replace(/[\^~>=< ]/g,'').split(/[|,]/)[0]; if (ver) runtimes.push({ product:'php', label:'PHP', version: ver }); }
        } catch {}
      }
    }
    return runtimes;
  }
};
