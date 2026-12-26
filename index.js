// FOXY BOT loader v2.3.0 (067 / peace channel)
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
  '.env', 'mysettings.json', 'settings.js', 'config.json', 'owner.json',
  'blocked_users.json', 'group.json', 'baileys_store.json', 'bot_name.json',
  'bot_settings.json', 'bot_mode.json', 'bot_button_mode.json',
  'bot_channel_mode.json', 'bot_owner_contact.json', 'prefix_config.json',
  'anticall.json', 'antiaudio.json', 'antigrouplink.json', 'antiimage.json',
  'antilink.json', 'antimention.json', 'antisticker.json', 'antivideo.json',
  'autoread_settings.json', 'disp_settings.json', 'sticker_config.json',
  'stickers_packs.json', 'collected_stickers.json', 'lid_mappings.json',
  'last_bot_id.json', '.update-state.json',
  'data', 'session', 'sessions', 'auth', 'database.db', 'bot.db',
];
const fail = (m) => { console.error('[foxy-loader] ' + m); process.exit(1); };

// Load a local .env (if any) without overriding real environment variables.
try {
  for (const line of fs.readFileSync(path.join(ROOT, '.env'), 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
} catch {}
if (!process.env.SESSION_ID) {
  fail('SESSION_ID is not set. Pair your number at https://foxy.pairsite.space, ' +
    'then set SESSION_ID (and OWNER_NUMBER) in your host environment/config vars and redeploy.');
}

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

async function download() {
  let r;
  try {
    r = await fetch(DOWNLOAD_URL, {
      headers: {
        authorization: 'Bearer ' + KEY,
        accept: 'application/zip',
        'user-agent': 'foxy-bot-loader/2.3',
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
  // Preserve runtime data from the previous install across updates.
  fs.mkdirSync(DATA, { recursive: true });
  for (const n of PRESERVE) {
    const s = path.join(BUILD, n);
    if (fs.existsSync(s)) fs.cpSync(s, path.join(DATA, n), { recursive: true, force: true });
  }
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
  let hadEnv = false;
  for (const n of PRESERVE) {
    const s = path.join(DATA, n);
    if (fs.existsSync(s)) {
      fs.cpSync(s, path.join(BUILD, n), { recursive: true, force: true });
      if (n === '.env') hadEnv = true;
    }
  }
  const rootEnv = path.join(ROOT, '.env');
  if (!hadEnv && fs.existsSync(rootEnv)) fs.copyFileSync(rootEnv, path.join(BUILD, '.env'));
  if (!fs.existsSync(path.join(BUILD, 'index.js'))) fail('Downloaded build has no index.js. Contact FOXY tech.');
  try {
    for (const n of PRESERVE) fs.rmSync(path.join(DATA, n), { recursive: true, force: true });
  } catch {}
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
console.log('[foxy-loader] Starting FOXY BOT...');
process.chdir(BUILD);
const mod = await import(pathToFileURL(path.join(BUILD, 'index.js')).href);
if (typeof mod.default === 'function') await mod.default();
