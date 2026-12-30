// FOXY BOT loader v2.3.2 (067 / peace channel)
//
// Downloads the current production FOXY BOT build from the FOXY gateway
// and runs it in-process. Command files inside the build are sealed
// (AES-256-GCM) by the gateway and decrypted in memory only, so the
// extracted build on a deployer panel shows ciphertext, not readable
// command source. Deployers only set SESSION_ID (+ OWNER_NUMBER).
import { createHash, hkdfSync } from 'node:crypto';
import { register } from 'node:module';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import AdmZip from 'adm-zip';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const NEST = ['.foxy', 'a1', 'b2', 'c3', 'd4', 'e5', 'f6', 'g7', 'h8', 'i9', 'j0',
  'k1', 'l2', 'm3', 'n4', 'o5', 'p6', 'q7', 'r8', 's9', 't0', 'u1', 'v2', 'w3',
  'x4', 'y5', 'z6', 'a7', 'b8', 'c9', 'main'];
const BUILD = path.join(ROOT, ...NEST);
const DATA = path.join(ROOT, '.foxy-data');
const PRESERVE = [
  '.env', 'mysettings.json', 'config.json', 'owner.json',
  'blocked_users.json', 'group.json', 'baileys_store.json', 'bot_name.json',
  'bot_settings.json', 'bot_mode.json', 'bot_button_mode.json',
  'bot_channel_mode.json', 'bot_owner_contact.json', 'prefix_config.json',
  'anticall.json', 'antiaudio.json', 'antigrouplink.json', 'antiimage.json',
  'antilink.json', 'antimention.json', 'antisticker.json', 'antivideo.json',
  'autoread_settings.json', 'disp_settings.json', 'sticker_config.json',
  'stickers_packs.json', 'collected_stickers.json', 'lid_mappings.json',
  'last_bot_id.json', '.update-state.json', 'prefix_confi',
  'data', 'session', 'sessions', 'auth', 'database.db', 'bot.db',
];
// Runtime data lives at the panel ROOT (visible/editable/persistent);
// the downloaded code stays nested in BUILD and BUILD runtime entries
// are symlinks to root. Code/source names are never mirrored to root.
const RUNTIME_DIRS = new Set(['data', 'session', 'sessions', 'auth',
  'downloads', 'logs', 'temp', 'tmp', 'temp_url_uploads', 'uploads',
  'stickers', 'sticker', 'media', 'cache']);
const SESSION_DIRS = new Set(['session', 'sessions', 'auth']);
const RUNTIME_FILES = new Set(PRESERVE.filter((n) => !RUNTIME_DIRS.has(n)));
// Preserved across updates but kept nested/hidden, never put at root.
const NESTED_PRESERVE = ['.session_id_hash', 'settings.js'];
const CODE_EXCLUDE = new Set(['index.js', 'package.json', 'package-lock.json',
  'lib', 'commands', 'bin', 'docs', 'scripts', 'node_modules', '.agents',
  '.base44', '.git', '.github', '.gitignore', '.npmrc', '.replit',
  '.slugignore', '.env.base44-defaults', '.session_id_hash', 'AGENTS.md',
  'README.md', 'READme.md', 'replit.md', 'app.json', 'Procfile',
  'heroku.yml', 'railway.json', 'fly.toml', 'cx-platform.json',
  'nixpacks.toml', 'Aptfile', 'docker-compose.base44.yml',
  'egg-nodejs-wolfbot.json', 'deploy.html', 'supabase_setup.sql',
  'replit.nix', 'settings.js', 'tostatus.txt', '.foxy', '.foxy-data', '.cache', '.npm', '.foxy-npm-cache',
  'src', 'source', 'core', 'plugins', 'modules']);
const fail = (m) => { console.error('[foxy-loader] ' + m); process.exit(1); };

// --- Root log file ---------------------------------------------------------
// Tee stdout/stderr to ROOT/logs/foxy-bot.log (console/pairing input are
// untouched) with secrets redacted before anything is written to disk.
const LOG_FILE = path.join(ROOT, 'logs', 'foxy-bot.log');
const LOG_MAX_BYTES = 1024 * 1024; // 1 MB x 5 files (current + .1-.4) <= 5 MB total
const LOG_KEEP = 4;
function redactLog(line) {
  let s = String(line).replace(/\x1b\[[0-9;]*m/g, '');
  s = s.replace(/([A-Za-z_]*(?:SESSION|TOKEN|KEY|SECRET|PASSWORD|AUTH)[A-Za-z_]*\s*[:=]\s*)\S+/gi, '$1[redacted]');
  s = s.replace(/FOXY-BOT:\S+/g, 'FOXY-BOT:[redacted]');
  s = s.replace(/Bearer\s+\S+/gi, 'Bearer [redacted]');
  s = s.replace(/chat\.whatsapp\.com\/\S+/gi, 'chat.whatsapp.com/[redacted]');
  s = s.replace(/discord\.gg\/\S+/gi, 'discord.gg/[redacted]');
  s = s.replace(/([?&](?:token|key|session|auth|code|secret)=)[^&\s]+/gi, '$1[redacted]');
  s = s.replace(/\b\d{5,}@(s\.whatsapp\.net|lid|g\.us|c\.us)\b/g, '[redacted-jid]');
  s = s.replace(/\b(?=[A-Z0-9-]*\d)[A-Z0-9]{4}-[A-Z0-9]{4}\b/g, '[redacted-code]');
  if (/pairing|otp|verification code/i.test(s)) {
    s = s.replace(/\b[A-Za-z0-9]{8}\b/g, '[redacted-code]');
  }
  s = s.replace(/\+\d[\d\s-]{8,}\d/g, '[redacted-phone]');
  s = s.replace(/\b\d{10,15}\b/g, '[redacted-phone]');
  s = s.replace(/\b[A-Za-z0-9+/=_-]{48,}\b/g, '[redacted]');
  return s;
}
let logBytes = 0;
try {
  fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
  logBytes = fs.statSync(LOG_FILE).size;
} catch {}
function writeLog(text) {
  try {
    const out = redactLog(text);
    if (logBytes + Buffer.byteLength(out) > LOG_MAX_BYTES) {
      try { fs.rmSync(LOG_FILE + '.' + LOG_KEEP, { force: true }); } catch {}
      for (let i = LOG_KEEP - 1; i >= 1; i--) {
        try { fs.renameSync(LOG_FILE + '.' + i, LOG_FILE + '.' + (i + 1)); } catch {}
      }
      try { fs.renameSync(LOG_FILE, LOG_FILE + '.1'); } catch {}
      logBytes = 0;
    }
    fs.appendFileSync(LOG_FILE, out);
    logBytes += Buffer.byteLength(out);
  } catch {}
}
for (const stream of [process.stdout, process.stderr]) {
  const origWrite = stream.write.bind(stream);
  let buf = '';
  let timer = null;
  const flush = () => { if (buf) { writeLog(buf); buf = ''; } };
  stream.write = (chunk, enc, cb) => {
    try {
      buf += Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
      let at;
      while ((at = buf.indexOf('\n')) >= 0) {
        writeLog(buf.slice(0, at + 1));
        buf = buf.slice(at + 1);
      }
      if (buf.length > 8192) flush();
      else if (buf) {
        clearTimeout(timer);
        timer = setTimeout(flush, 1000);
        if (timer.unref) timer.unref();
      }
    } catch {}
    return origWrite(chunk, enc, cb);
  };
}

// Load only loader-specific vars from root .env. Bot vars (SESSION_ID
// etc.) are left for the bot's own dotenv, so its startup sees the same
// injected-env behaviour as a plain deploy.
const LOADER_ENV = new Set(['FOXY_GATEWAY_URL', 'FOXY_DOWNLOAD_KEY',
  'UPDATE_ZIP_URL', 'UPDATE_REPO', 'UPDATE_TOKEN', 'FOXY_RUNTIME_NO_SYMLINK']);
function loadRootEnv() {
  try {
    for (const line of fs.readFileSync(path.join(ROOT, '.env'), 'utf8').split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
      if (m && LOADER_ENV.has(m[1]) && !(m[1] in process.env)) {
        process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
      }
    }
  } catch {}
}
loadRootEnv();
// No SESSION_ID is fine: the bot's own startup menu handles pairing
// (connect now / clear session / input session in .env).

// Download key for the peace channel, baked in encoded (same scheme as
// the fork loader). It only gates distribution of the sealed build.
const _p = ["NCIUEWtZClEyBC1O", "HEYMJk8adwgdFjI/", "C28kcxU6GRNgIgst", "CxJEHUMGFQ=="];
const _k = 'foxy-loader-v2';
const bakedKey = () => [...Buffer.from(_p.join(''), 'base64')]
  .map((c, i) => String.fromCharCode(c ^ _k.charCodeAt(i % _k.length))).join('');
const GATEWAY = (process.env.FOXY_GATEWAY_URL || 'https://deploy.litfoxy.space').replace(/\/+$/, '');
const KEY = process.env.FOXY_DOWNLOAD_KEY || bakedKey();
const DOWNLOAD_URL = GATEWAY + '/download?channel=peace';

// --- Sealed commands ------------------------------------------------------
// ESM load hook: decrypts FOXYSEAL1 command files in memory (key derived
// from the download key, matching the gateway). Plaintext command files
// a deployer adds on top still load normally.
const SEAL_HOOK = `
import fs from 'node:fs';
import { createDecipheriv } from 'node:crypto';
import { fileURLToPath } from 'node:url';
let KEY = null;
export function initialize(data) { KEY = Buffer.from(data.k, 'hex'); }
export async function load(url, context, nextLoad) {
  if (KEY && url.startsWith('file:')) {
    let p;
    try { p = fileURLToPath(url); } catch { p = ''; }
    const norm = p.replace(/\\\\/g, '/');
    const at = norm.indexOf('/commands/');
    if (at >= 0 && norm.endsWith('.js')) {
      let raw;
      try { raw = fs.readFileSync(p); } catch { raw = null; }
      if (raw && raw.subarray(0, 9).toString() === 'FOXYSEAL1') {
        const iv = raw.subarray(9, 21);
        const cipher = raw.subarray(21);
        const d = createDecipheriv('aes-256-gcm', KEY, iv);
        d.setAAD(Buffer.from(norm.slice(at + 1)));
        d.setAuthTag(cipher.subarray(cipher.length - 16));
        const plain = Buffer.concat([
          d.update(cipher.subarray(0, cipher.length - 16)), d.final(),
        ]);
        return { format: 'module', source: plain.toString('utf8'), shortCircuit: true };
      }
    }
  }
  return nextLoad(url, context);
}`;
function registerSealHook() {
  try {
    fs.mkdirSync(DATA, { recursive: true });
    const hookPath = path.join(DATA, 'seal-hook.mjs');
    fs.writeFileSync(hookPath, SEAL_HOOK);
    const derived = hkdfSync('sha256', KEY, 'foxy-seal-v1', 'commands', 32);
    register(pathToFileURL(hookPath).href, { data: { k: Buffer.from(derived).toString('hex') } });
  } catch (e) {
    console.error('[foxy-loader] Seal hook failed: ' + e.message);
  }
}

// --- Runtime-at-root -------------------------------------------------------
// Canonical runtime data is at ROOT; BUILD/<runtime> is a symlink to it
// (copy-sync fallback where symlinks are unavailable). A watcher mirrors
// runtime entries the bot creates later, including atomic-rename writes
// that replace a file symlink. Shipped code is never mirrored.
let shippedNames = new Set();
const linkedRuntime = new Map(); // name -> { dir, mode: 'link'|'copy', sig }
const noSymlink = () => process.env.FOXY_RUNTIME_NO_SYMLINK === '1';
const lstatSafe = (p) => { try { return fs.lstatSync(p); } catch { return null; } };
const isLinkTo = (p, target) => {
  try {
    return fs.lstatSync(p).isSymbolicLink() &&
      path.resolve(path.dirname(p), fs.readlinkSync(p)) === path.resolve(target);
  } catch { return false; }
};
const SAFE_RUNTIME_EXT = /\.(json|db|sqlite|sqlite3|log|bin|dat|webp|png|jpe?g|gif|mp3|mp4|ogg|opus|wav|m4a)$/i;
const CODE_LIKE_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|md|html?|sql|ya?ml|toml|nix|sh|py|php|css)$/i;
function isRuntimeName(name, fullPath) {
  if (CODE_EXCLUDE.has(name) || name.startsWith('.foxy-sync-')) return false;
  if (RUNTIME_DIRS.has(name) || RUNTIME_FILES.has(name)) return true;
  if (shippedNames.has(name)) return false; // shipped template/code stays nested
  // Unknown entries: mirror only clearly-runtime data, never code/docs.
  const st = fullPath ? lstatSafe(fullPath) : null;
  if (st && st.isDirectory()) {
    try {
      return !fs.readdirSync(fullPath).some((n) => CODE_LIKE_EXT.test(n));
    } catch { return false; }
  }
  return SAFE_RUNTIME_EXT.test(name);
}
function copyFileAtomic(src, dest) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = path.join(path.dirname(dest),
    '.foxy-sync-' + process.pid + '-' + Math.random().toString(36).slice(2));
  fs.copyFileSync(src, tmp);
  fs.renameSync(tmp, dest);
}
// Merge src dir into dest dir; existing dest files win unless src is newer.
// Symlinks inside are skipped so runtime data cannot pull in outside files.
function mergeDir(src, dest, maxFileBytes = Infinity) {
  fs.mkdirSync(dest, { recursive: true });
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, e.name);
    const d = path.join(dest, e.name);
    if (e.isSymbolicLink()) continue;
    if (e.isDirectory()) mergeDir(s, d, maxFileBytes);
    else if (e.isFile()) {
      const ss = fs.statSync(s);
      if (ss.size > maxFileBytes) continue; // avoid duplicating large files
      const ds = lstatSafe(d);
      if (!ds || ss.mtimeMs > ds.mtimeMs) copyFileAtomic(s, d);
    }
  }
}
function dirHasFiles(p) {
  try {
    return fs.readdirSync(p, { withFileTypes: true })
      .some((e) => e.isFile() || (e.isDirectory() && dirHasFiles(path.join(p, e.name))));
  } catch { return false; }
}
function newestMtime(p) {
  let newest = 0;
  try {
    for (const e of fs.readdirSync(p, { withFileTypes: true })) {
      const c = path.join(p, e.name);
      if (e.isDirectory()) newest = Math.max(newest, newestMtime(c));
      else if (e.isFile()) newest = Math.max(newest, fs.statSync(c).mtimeMs);
    }
  } catch {}
  return newest;
}
function stashConflict(p, name) {
  // Losing copy of a conflicting runtime entry: hidden, never at root.
  try {
    const dir = path.join(DATA, 'runtime-conflicts');
    fs.mkdirSync(dir, { recursive: true });
    // Keep only the latest conflict per entry so backups cannot pile up.
    for (const old of fs.readdirSync(dir)) {
      if (old.startsWith(name + '.')) {
        fs.rmSync(path.join(dir, old), { recursive: true, force: true });
      }
    }
    fs.renameSync(p, path.join(dir, name + '.' + Date.now()));
  } catch { try { fs.rmSync(p, { recursive: true, force: true }); } catch {} }
}
// Move/merge BUILD/<name> into ROOT/<name>. phase: 'prestart' (newer file
// wins, so root edits and unsynced bot writes both survive), 'runtime'
// (bot write wins), 'defaults' (shipped defaults only fill gaps).
function migrateToRoot(name, phase) {
  const buildPath = path.join(BUILD, name);
  const rootPath = path.join(ROOT, name);
  const bs = lstatSafe(buildPath);
  if (!bs || bs.isSymbolicLink()) return;
  const rs = lstatSafe(rootPath);
  if (bs.isDirectory()) {
    if (!rs) {
      try { fs.renameSync(buildPath, rootPath); }
      catch { mergeDir(buildPath, rootPath); fs.rmSync(buildPath, { recursive: true, force: true }); }
    } else if (SESSION_DIRS.has(name) && dirHasFiles(rootPath) && dirHasFiles(buildPath) &&
        phase !== 'defaults') {
      // Two live sessions must never merge: newer wins whole, loser hidden.
      if (newestMtime(buildPath) > newestMtime(rootPath)) {
        stashConflict(rootPath, name);
        fs.renameSync(buildPath, rootPath);
      } else stashConflict(buildPath, name);
    } else {
      mergeDir(buildPath, rootPath);
      fs.rmSync(buildPath, { recursive: true, force: true });
    }
  } else if (bs.isFile()) {
    if (!rs) {
      try { fs.renameSync(buildPath, rootPath); }
      catch { copyFileAtomic(buildPath, rootPath); fs.rmSync(buildPath, { force: true }); }
    } else if (phase === 'runtime' ||
        (phase === 'prestart' && bs.mtimeMs > rs.mtimeMs)) {
      copyFileAtomic(buildPath, rootPath);
      fs.rmSync(buildPath, { force: true });
    } else {
      // Root copy wins (root edit / shipped default): keep nested as hidden
      // backup only pre-start; shipped defaults are simply dropped.
      if (phase === 'prestart') stashConflict(buildPath, name);
      else fs.rmSync(buildPath, { force: true });
    }
  }
  if (name === '.env') { try { fs.chmodSync(rootPath, 0o600); } catch {} }
  if (SESSION_DIRS.has(name)) { try { fs.chmodSync(rootPath, 0o700); } catch {} }
}
const fileSig = (p) => {
  const s = lstatSafe(p);
  return s && s.isFile() ? s.size + ':' + Math.round(s.mtimeMs) : '';
};
function linkRuntime(name, phase) {
  const buildPath = path.join(BUILD, name);
  const rootPath = path.join(ROOT, name);
  if (isLinkTo(buildPath, rootPath)) {
    linkedRuntime.set(name, { dir: RUNTIME_DIRS.has(name), mode: 'link' });
    return;
  }
  const bs = lstatSafe(buildPath);
  if (bs && bs.isSymbolicLink()) fs.rmSync(buildPath, { force: true }); // stale link
  else if (bs) migrateToRoot(name, phase);
  const rs = lstatSafe(rootPath);
  if (!rs) {
    if (!RUNTIME_DIRS.has(name)) { linkedRuntime.delete(name); return; }
    fs.mkdirSync(rootPath, { recursive: true }); // known runtime dir
  }
  const isDir = lstatSafe(rootPath).isDirectory();
  if (!noSymlink()) {
    try {
      const target = isDir && process.platform === 'win32'
        ? rootPath : path.relative(BUILD, rootPath);
      fs.symlinkSync(target, buildPath, isDir ? 'junction' : 'file');
      linkedRuntime.set(name, { dir: isDir, mode: 'link' });
      return;
    } catch {}
  }
  // Copy-sync fallback (symlinks unavailable): duplicate only small
  // files (<=1 MB: session/settings/data); large downloads/temp media
  // stay nested rather than doubling disk use.
  if (isDir) mergeDir(rootPath, buildPath, 1024 * 1024);
  else copyFileAtomic(rootPath, buildPath);
  linkedRuntime.set(name, { dir: isDir, mode: 'copy', sig: fileSig(buildPath) });
}
function syncCopyRuntime(name, state) {
  const buildPath = path.join(BUILD, name);
  const rootPath = path.join(ROOT, name);
  if (state.dir) {
    mergeDir(buildPath, rootPath, 1024 * 1024);
    mergeDir(rootPath, buildPath, 1024 * 1024);
    return;
  }
  const bs = fileSig(buildPath);
  const rs = fileSig(rootPath);
  if (bs && bs !== state.sig) { copyFileAtomic(buildPath, rootPath); state.sig = fileSig(rootPath); }
  else if (rs && rs !== state.sig) { copyFileAtomic(rootPath, buildPath); state.sig = fileSig(buildPath); }
}
let syncing = false;
function syncRuntime() {
  if (syncing) return;
  syncing = true;
  try {
    const names = new Set(linkedRuntime.keys());
    try { for (const n of fs.readdirSync(BUILD)) names.add(n); } catch {}
    for (const name of names) {
      if (!isRuntimeName(name, path.join(BUILD, name))) continue;
      const buildPath = path.join(BUILD, name);
      const rootPath = path.join(ROOT, name);
      const state = linkedRuntime.get(name);
      const bs = lstatSafe(buildPath);
      try {
        if (!bs) {
          if (!state) continue;
          // Bot deleted the runtime entry (e.g. clear session): propagate
          // to root, then recreate known dirs empty so the bot can reuse.
          fs.rmSync(rootPath, { recursive: true, force: true });
          linkedRuntime.delete(name);
          if (RUNTIME_DIRS.has(name)) linkRuntime(name, 'runtime');
        } else if (state && state.mode === 'copy' && !bs.isSymbolicLink()) {
          syncCopyRuntime(name, state);
        } else if (!isLinkTo(buildPath, rootPath)) {
          // New runtime entry, or atomic-rename write replaced the link.
          if (state && state.dir && SESSION_DIRS.has(name) && bs.isDirectory() &&
              dirHasFiles(rootPath)) {
            stashConflict(rootPath, name); // session reset: old creds hidden
          }
          linkRuntime(name, 'runtime');
        }
      } catch {}
    }
  } finally { syncing = false; }
}
function startRuntimeWatcher() {
  const t = setInterval(syncRuntime, 1500);
  if (t.unref) t.unref();
}

async function download() {
  let r;
  try {
    r = await fetch(DOWNLOAD_URL, {
      headers: {
        authorization: 'Bearer ' + KEY,
        accept: 'application/zip',
        'user-agent': 'foxy-bot-loader/2.3.2',
      },
      redirect: 'follow',
    });
  } catch {
    fail('Could not reach the FOXY gateway at ' + GATEWAY + '. Try again shortly.');
  }
  if (r.status === 401 || r.status === 403) {
    fail('Gateway rejected the download key. Redeploy the latest loader from https://github.com/foxy067/foxy');
  }
  if (!r.ok) fail('Gateway returned HTTP ' + r.status + '. The bot was not downloaded; try again shortly.');
  const buf = Buffer.from(await r.arrayBuffer());
  const exp = r.headers.get('x-foxy-sha256');
  if (exp && createHash('sha256').update(buf).digest('hex') !== exp.toLowerCase()) {
    fail('Downloaded file failed its integrity check (sha256 mismatch). Not running it; try redeploying.');
  }
  return buf;
}

function extract(buf) {
  let zip;
  try { zip = new AdmZip(buf); } catch { fail('Downloaded file is not a valid zip. Try redeploying.'); }
  const entries = zip.getEntries().filter((e) => !e.isDirectory);
  if (!entries.length) fail('Downloaded zip was empty. Try redeploying.');
  const first = entries[0].entryName;
  const slash = first.indexOf('/');
  const prefix = slash > 0 && entries.every((e) => e.entryName.startsWith(first.slice(0, slash + 1)))
    ? first.slice(0, slash + 1) : '';
  // Migrate existing nested runtime data to root before replacing the
  // build, so session/settings/downloads survive and become visible.
  // Root edits made while stopped win by mtime; nothing is deleted here.
  try {
    for (const n of fs.readdirSync(BUILD)) {
      if (isRuntimeName(n, path.join(BUILD, n))) {
        try { migrateToRoot(n, 'prestart'); } catch {}
      }
    }
  } catch {}
  // Nested-only preserved files (never mirrored to root).
  fs.mkdirSync(DATA, { recursive: true });
  for (const n of NESTED_PRESERVE) {
    const s = path.join(BUILD, n);
    if (fs.existsSync(s)) fs.cpSync(s, path.join(DATA, n), { recursive: true, force: true });
  }
  // Unlink any runtime symlinks first so removing BUILD can never follow
  // them into the root runtime data.
  try {
    for (const n of fs.readdirSync(BUILD)) {
      const p = path.join(BUILD, n);
      if (lstatSafe(p)?.isSymbolicLink()) fs.rmSync(p, { force: true });
    }
  } catch {}
  fs.rmSync(BUILD, { recursive: true, force: true });
  fs.mkdirSync(BUILD, { recursive: true });
  for (const e of entries) {
    const rel = e.entryName.slice(prefix.length);
    if (!rel) continue;
    const dest = path.resolve(BUILD, rel);
    if (!dest.startsWith(BUILD + path.sep)) continue; // zip-slip guard
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, e.getData());
  }
  if (!fs.existsSync(path.join(BUILD, 'index.js'))) fail('Downloaded build has no index.js. Contact FOXY tech.');
  shippedNames = new Set(fs.readdirSync(BUILD));
  for (const n of NESTED_PRESERVE) {
    const s = path.join(DATA, n);
    if (fs.existsSync(s)) {
      fs.cpSync(s, path.join(BUILD, n), { recursive: true, force: true });
      fs.rmSync(s, { recursive: true, force: true });
    }
  }
  // Link root runtime into the fresh build; shipped defaults only fill
  // gaps at root, root data is never overwritten by an update.
  for (const n of [...RUNTIME_DIRS, ...RUNTIME_FILES]) {
    try { linkRuntime(n, 'defaults'); } catch {}
  }
  // Relink unknown runtime entries already at root from previous runs.
  try {
    for (const n of fs.readdirSync(ROOT)) {
      if (!linkedRuntime.has(n) && isRuntimeName(n, path.join(ROOT, n)) &&
          !shippedNames.has(n)) {
        try { linkRuntime(n, 'defaults'); } catch {}
      }
    }
  } catch {}
  loadRootEnv();
}

// --- Missing-dependency install -------------------------------------------
// Panels install the LOADER's package.json; the bot resolves node_modules
// upward from the extracted build. Install only bot dependencies the
// loader does not already provide, with low-memory flags. Failure never
// blocks startup.
const NATIVE_PKGS = new Set(['better-sqlite3', 'canvas', 'sharp', 'ffmpeg-static',
  'protobufjs', 'wolfsocket', 'node-webpmux', '@discordjs/opus', 'sodium-native',
  'bufferutil', 'utf-8-validate']);
function installedVersion(name) {
  let dir = BUILD;
  while (true) {
    const p = path.join(dir, 'node_modules', ...name.split('/'), 'package.json');
    try { return JSON.parse(fs.readFileSync(p, 'utf8')).version || '0.0.0'; } catch {}
    if (dir === ROOT) break;
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return null;
}
function missingDeps() {
  let pkg;
  try { pkg = JSON.parse(fs.readFileSync(path.join(BUILD, 'package.json'), 'utf8')); }
  catch { return []; }
  const want = { ...(pkg.dependencies || {}), ...(pkg.optionalDependencies || {}) };
  const out = [];
  for (const [name, spec] of Object.entries(want)) {
    if (!/^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/.test(name)) continue;
    if (typeof spec !== 'string' || /^(file:|link:|workspace:|git\+|github:|https?:)/.test(spec)) continue;
    const have = installedVersion(name);
    if (have && (!/^\d+\.\d+\.\d+/.test(spec) || have === spec)) continue;
    out.push({ name, spec });
  }
  return out;
}
function installMissing(missing) {
  return new Promise((resolve) => {
    const targets = missing.map((d) => d.name + '@' + d.spec);
    const cacheDir = path.join(ROOT, '.foxy-npm-cache');
    try { fs.rmSync(cacheDir, { recursive: true, force: true }); } catch {}
    const args = ['install', '--cache', cacheDir, '--no-save', '--package-lock=false',
      '--omit=dev', '--no-audit', '--no-fund', '--prefer-offline', '--progress=false',
      '--maxsockets=' + (missing.length > 3 ? '8' : '2'), '--loglevel=error'];
    if (!missing.some((d) => NATIVE_PKGS.has(d.name))) args.push('--ignore-scripts');
    args.push(...targets);
    console.log('[foxy-loader] Installing missing bot dependencies: ' + targets.join(', '));
    const env = {
      ...process.env,
      FOXY_LOADER: '1',
      NODE_OPTIONS: ((process.env.NODE_OPTIONS || '') + ' --max-old-space-size=256').trim(),
    };
    const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    execFile(npm, args, { cwd: BUILD, env, timeout: 5 * 60 * 1000, maxBuffer: 4 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) {
          const detail = String(stderr || stdout || err.message || '').trim()
            .split(/\r?\n/).slice(-5).join('\n');
          console.error('[foxy-loader] Dependency install failed (' +
            (err.killed ? 'timed out/killed, likely low memory' : err.message) +
            '). Starting FOXY BOT anyway; optional features may fall back.' +
            (detail ? '\n' + detail : ''));
        } else {
          console.log('[foxy-loader] Missing dependencies installed.');
        }
        try { fs.rmSync(cacheDir, { recursive: true, force: true }); } catch {}
        resolve();
      });
  });
}

console.log('[foxy-loader] Downloading the latest FOXY BOT build...');
extract(await download());
process.env.FOXY_LOADER = '1';
// Point the bot's own .update at the sealed peace build (not the fork
// test build) unless the deployer configured their own update source.
if (!process.env.UPDATE_ZIP_URL && !process.env.UPDATE_REPO) {
  process.env.UPDATE_ZIP_URL = DOWNLOAD_URL;
  if (!process.env.UPDATE_TOKEN) process.env.UPDATE_TOKEN = KEY;
}
const missing = missingDeps();
if (missing.length) await installMissing(missing);
registerSealHook();
startRuntimeWatcher();
console.log('[foxy-loader] Starting FOXY BOT...');
process.chdir(BUILD);
const mod = await import(pathToFileURL(path.join(BUILD, 'index.js')).href);
if (typeof mod.default === 'function') await mod.default();
