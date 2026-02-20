const fs = require('fs');

function parseEnvLine(rawLine) {
  let line = String(rawLine || '').trim();
  if (!line || line.startsWith('#')) return null;

  if (line.startsWith('export ')) {
    line = line.slice(7).trim();
  }

  const equalsIdx = line.indexOf('=');
  if (equalsIdx <= 0) return null;

  const key = line.slice(0, equalsIdx).trim();
  if (!key) return null;

  let value = line.slice(equalsIdx + 1).trim();
  if (
    (value.startsWith('"') && value.endsWith('"')) ||
    (value.startsWith("'") && value.endsWith("'"))
  ) {
    value = value.slice(1, -1);
  }

  return { key, value };
}

function loadEnvFiles(filePaths, options = {}) {
  const loaded = [];
  const override = Boolean(options.override);

  for (const filePath of filePaths) {
    if (!filePath || !fs.existsSync(filePath)) continue;

    const raw = fs.readFileSync(filePath, 'utf8');
    for (const rawLine of raw.split(/\r?\n/)) {
      const entry = parseEnvLine(rawLine);
      if (!entry) continue;
      if (override || process.env[entry.key] == null || process.env[entry.key] === '') {
        process.env[entry.key] = entry.value;
      }
    }

    loaded.push(filePath);
  }

  return loaded;
}

module.exports = {
  parseEnvLine,
  loadEnvFiles,
};
