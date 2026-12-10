#!/usr/bin/env node
// test-nodes.js: parse public node URIs into a sing-box config, measure each
// node's delay through the Clash API, keep the fastest N.
//
// Used by aggregate.js --test, and standalone:
//   node test-nodes.js --in sub.txt --out sub-top.txt --top 500 \
//        [--limit 200] [--concurrency 80] [--timeout 5000] \
//        [--sing-box /path/to/sing-box] [--stats-out test-stats.json]
//
// Only delay probes (generate_204) are sent through nodes; no user data.
// Node URIs are never logged, only aggregate counts.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const crypto = require('crypto');

const DEFAULT_TEST_URL = 'http://www.gstatic.com/generate_204';

// ---------- helpers ----------

function b64decode(s) {
  const compact = String(s).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = compact + '='.repeat((4 - (compact.length % 4)) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

function isTruthy(v) {
  return v === '1' || v === 'true' || v === 'yes';
}

function validPort(p) {
  const n = Number(p);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

function cleanHost(h) {
  if (!h) return null;
  let host = decodeURIComponent(String(h)).trim();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  return host || null;
}

// V2Ray-style transport params -> sing-box transport object (or undefined).
// Throws Error('unsupported-transport:<type>') for xhttp etc.
function buildTransport(type, opts) {
  const t = (type || 'tcp').toLowerCase();
  const { host, path: p, serviceName, headerType } = opts;
  if (t === 'tcp' || t === 'raw' || t === 'none' || t === '') {
    if ((headerType || '').toLowerCase() === 'http') {
      return { type: 'http', ...(host ? { host: [host] } : {}), ...(p ? { path: p } : {}) };
    }
    return undefined;
  }
  if (t === 'ws' || t === 'websocket') {
    return {
      type: 'ws',
      ...(p ? { path: p } : {}),
      ...(host ? { headers: { Host: host } } : {}),
    };
  }
  if (t === 'grpc') {
    return { type: 'grpc', ...(serviceName ? { service_name: serviceName } : {}) };
  }
  if (t === 'http' || t === 'h2') {
    return { type: 'http', ...(host ? { host: [host] } : {}), ...(p ? { path: p } : {}) };
  }
  if (t === 'httpupgrade') {
    return { type: 'httpupgrade', ...(host ? { host } : {}), ...(p ? { path: p } : {}) };
  }
  throw new Error('unsupported-transport:' + t);
}

function tlsOptions({ sni, insecure, alpn, fingerprint }) {
  const tls = { enabled: true };
  if (sni) tls.server_name = sni;
  if (insecure) tls.insecure = true;
  if (alpn) tls.alpn = String(alpn).split(',').map((s) => s.trim()).filter(Boolean);
  if (fingerprint) tls.utls = { enabled: true, fingerprint };
  return tls;
}

// ---------- per-protocol URI parsers ----------
// Each returns a sing-box outbound (without tag) or throws Error(reason).

function parseShadowsocks(uri) {
  // Forms:
  //  ss://base64(method:password)@host:port?plugin=...#name   (SIP002)
  //  ss://method:password@host:port#name                      (plain / 2022)
  //  ss://base64(method:password@host:port)#name              (legacy)
  const rest = uri.slice('ss://'.length);
  const hashIdx = rest.indexOf('#');
  const main = hashIdx >= 0 ? rest.slice(0, hashIdx) : rest;
  let method, password, host, port, pluginStr = '';

  if (!main.includes('@')) {
    const decoded = b64decode(main.split('?')[0]);
    const m = decoded.match(/^([^:]+):(.*)@(.+):(\d+)$/s);
    if (!m) throw new Error('ss-legacy-format');
    [, method, password, host, port] = m;
  } else {
    const url = new URL(uri);
    host = cleanHost(url.hostname);
    port = url.port;
    pluginStr = url.searchParams.get('plugin') || '';
    if (url.password) {
      method = decodeURIComponent(url.username);
      password = decodeURIComponent(url.password);
    } else {
      const decoded = b64decode(decodeURIComponent(url.username));
      const idx = decoded.indexOf(':');
      if (idx < 0) throw new Error('ss-userinfo-format');
      method = decoded.slice(0, idx);
      password = decoded.slice(idx + 1);
    }
  }
  port = validPort(port);
  host = cleanHost(host);
  if (!method || password === undefined || !host || !port) throw new Error('ss-missing-fields');

  const out = { type: 'shadowsocks', server: host, server_port: port, method, password };
  if (pluginStr) {
    const [pluginName, ...optParts] = pluginStr.split(';');
    const name = pluginName.trim();
    if (name === 'obfs-local' || name === 'v2ray-plugin') {
      out.plugin = name;
      if (optParts.length) out.plugin_opts = optParts.join(';');
    } else {
      throw new Error('ss-unsupported-plugin:' + name);
    }
  }
  return out;
}

function parseVmess(uri) {
  const payload = uri.slice('vmess://'.length).split('#')[0].split('?')[0];
  let j;
  try { j = JSON.parse(b64decode(payload)); } catch (_) { throw new Error('vmess-not-base64-json'); }
  const host = cleanHost(j.add);
  const port = validPort(j.port);
  if (!host || !port || !j.id) throw new Error('vmess-missing-fields');
  const security = (j.scy || 'auto').toLowerCase();
  const out = {
    type: 'vmess',
    server: host,
    server_port: port,
    uuid: j.id,
    security: ['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero'].includes(security) ? security : 'auto',
    alter_id: Number(j.aid) || 0,
  };
  const transport = buildTransport(j.net, {
    host: j.host, path: j.path, serviceName: j.path, headerType: j.type,
  });
  if (transport) out.transport = transport;
  if ((j.tls || '').toLowerCase() === 'tls') {
    out.tls = tlsOptions({ sni: j.sni || j.host, alpn: j.alpn, fingerprint: j.fp });
  }
  return out;
}

function parseVless(uri) {
  const url = new URL(uri);
  const q = url.searchParams;
  const host = cleanHost(url.hostname);
  const port = validPort(url.port);
  const uuid = decodeURIComponent(url.username);
  if (!host || !port || !uuid) throw new Error('vless-missing-fields');
  const encryption = (q.get('encryption') || 'none').toLowerCase();
  if (encryption !== 'none') throw new Error('vless-encryption-unsupported');
  const out = { type: 'vless', server: host, server_port: port, uuid };
  const flow = q.get('flow');
  // sing-box only knows xtls-rprx-vision; -udp443 is an Xray variant spelling.
  if (flow) out.flow = flow.replace(/-udp443$/, '');
  const transport = buildTransport(q.get('type'), {
    host: q.get('host'), path: q.get('path'),
    serviceName: q.get('serviceName'), headerType: q.get('headerType'),
  });
  if (transport) out.transport = transport;
  const security = (q.get('security') || 'none').toLowerCase();
  if (security === 'tls' || security === 'reality') {
    out.tls = tlsOptions({
      sni: q.get('sni') || q.get('host'),
      insecure: isTruthy(q.get('allowInsecure')) || isTruthy(q.get('insecure')),
      alpn: q.get('alpn'),
      fingerprint: q.get('fp') || (security === 'reality' ? 'chrome' : undefined),
    });
    if (security === 'reality') {
      const pbk = q.get('pbk');
      if (!pbk) throw new Error('vless-reality-missing-pbk');
      out.tls.reality = { enabled: true, public_key: pbk, short_id: q.get('sid') || '' };
    }
  } else if (security !== 'none' && security !== '' && security !== 'false') {
    throw new Error('vless-security-unsupported:' + security);
  }
  return out;
}

function parseTrojan(uri) {
  const url = new URL(uri);
  const q = url.searchParams;
  const host = cleanHost(url.hostname);
  const port = validPort(url.port);
  const password = decodeURIComponent(url.username);
  if (!host || !port || !password) throw new Error('trojan-missing-fields');
  const out = { type: 'trojan', server: host, server_port: port, password };
  const transport = buildTransport(q.get('type'), {
    host: q.get('host'), path: q.get('path'),
    serviceName: q.get('serviceName'), headerType: q.get('headerType'),
  });
  if (transport) out.transport = transport;
  const security = (q.get('security') || 'tls').toLowerCase();
  if (security !== 'none') {
    out.tls = tlsOptions({
      sni: q.get('sni') || q.get('host'),
      insecure: isTruthy(q.get('allowInsecure')) || isTruthy(q.get('insecure')),
      alpn: q.get('alpn'),
      fingerprint: q.get('fp'),
    });
  }
  return out;
}

function parseHysteria2(uri) {
  // hy2://password@host:port?insecure=1&sni=..&obfs=salamander&obfs-password=..
  // Port may be a range/list in authority (host:443,8443 or host:20000-30000)
  // or via mport/ports param; URL() rejects those, so parse manually.
  const rest = uri.replace(/^(hy2|hysteria2):\/\//i, '');
  const hashIdx = rest.indexOf('#');
  const main = hashIdx >= 0 ? rest.slice(0, hashIdx) : rest;
  const qIdx = main.indexOf('?');
  const authority = qIdx >= 0 ? main.slice(0, qIdx) : main;
  const q = new URLSearchParams(qIdx >= 0 ? main.slice(qIdx + 1) : '');
  const atIdx = authority.lastIndexOf('@');
  if (atIdx < 0) throw new Error('hy2-missing-auth');
  const password = decodeURIComponent(authority.slice(0, atIdx));
  let hostPort = authority.slice(atIdx + 1);
  let host, portPart;
  if (hostPort.startsWith('[')) {
    const close = hostPort.indexOf(']');
    host = hostPort.slice(1, close);
    portPart = hostPort.slice(close + 1).replace(/^:/, '');
  } else {
    const colon = hostPort.lastIndexOf(':');
    if (colon < 0) throw new Error('hy2-missing-port');
    host = hostPort.slice(0, colon);
    portPart = hostPort.slice(colon + 1);
  }
  host = cleanHost(host);
  const ranges = [];
  const addRange = (s) => {
    for (const part of String(s).split(',')) {
      const p = part.trim();
      if (/^\d+$/.test(p)) ranges.push(p + ':' + p);
      else if (/^\d+-\d+$/.test(p)) ranges.push(p.replace('-', ':'));
    }
  };
  addRange(portPart);
  if (q.get('mport')) addRange(q.get('mport'));
  if (q.get('ports')) addRange(q.get('ports'));
  const firstPort = validPort(portPart.split(/[,-]/)[0]);
  if (!host || !password || !firstPort) throw new Error('hy2-missing-fields');
  const out = { type: 'hysteria2', server: host, server_port: firstPort, password };
  if (ranges.length > 1 || (ranges.length === 1 && ranges[0] !== firstPort + ':' + firstPort)) {
    out.server_ports = [...new Set(ranges)];
    delete out.server_port;
  }
  const obfs = q.get('obfs');
  if (obfs) {
    if (obfs.toLowerCase() !== 'salamander') throw new Error('hy2-obfs-unsupported:' + obfs);
    out.obfs = { type: 'salamander', password: q.get('obfs-password') || '' };
  }
  out.tls = tlsOptions({
    sni: q.get('sni'),
    insecure: isTruthy(q.get('insecure')) || isTruthy(q.get('allowInsecure')),
    alpn: q.get('alpn') || 'h3',
  });
  return out;
}

function parseHttpProxy(uri, proto) {
  const url = new URL(uri);
  const q = url.searchParams;
  const host = cleanHost(url.hostname);
  const port = validPort(url.port || (proto === 'https' ? 443 : 80));
  if (!host || !port) throw new Error('http-missing-fields');
  const out = { type: 'http', server: host, server_port: port };
  if (url.username) out.username = decodeURIComponent(url.username);
  if (url.password) out.password = decodeURIComponent(url.password);
  if (proto === 'https') {
    out.tls = tlsOptions({
      sni: q.get('sni'),
      insecure: isTruthy(q.get('allowInsecure')) || isTruthy(q.get('insecure')),
    });
  }
  return out;
}

function parseSocks(uri) {
  const url = new URL(uri);
  const host = cleanHost(url.hostname);
  const port = validPort(url.port);
  if (!host || !port) throw new Error('socks-missing-fields');
  let username = decodeURIComponent(url.username || '');
  let password = decodeURIComponent(url.password || '');
  // Some feeds base64-encode "user:pass" into the userinfo.
  if (username && !password) {
    try {
      const dec = b64decode(username);
      if (dec.includes(':')) { [username, password] = [dec.slice(0, dec.indexOf(':')), dec.slice(dec.indexOf(':') + 1)]; }
    } catch (_) { /* keep as-is */ }
  }
  const out = { type: 'socks', server: host, server_port: port, version: '5' };
  if (username) out.username = username;
  if (password) out.password = password;
  return out;
}

const PARSERS = {
  ss: parseShadowsocks,
  vmess: parseVmess,
  vless: parseVless,
  trojan: parseTrojan,
  hy2: parseHysteria2,
  hysteria2: parseHysteria2,
  http: (u) => parseHttpProxy(u, 'http'),
  https: (u) => parseHttpProxy(u, 'https'),
  socks: parseSocks,
  socks5: parseSocks,
  // ssr / tuic / wireguard / hysteria(v1): not parsed, counted as skipped.
};

function parseUri(uri) {
  const m = uri.match(/^([a-z0-9]+):\/\//i);
  if (!m) throw new Error('no-scheme');
  const proto = m[1].toLowerCase();
  const parser = PARSERS[proto];
  if (!parser) throw new Error('unsupported-protocol:' + proto);
  return { proto, outbound: parser(uri) };
}

// ---------- sing-box config + delay testing ----------

function buildConfig(entries, controller, secret, detourOutbound) {
  // DoH DNS: avoids runner/system resolver quirks and IPv6 stalls.
  const doh = {
    type: 'https', tag: 'doh', server: '8.8.8.8', server_port: 443,
    path: '/dns-query', tls: { enabled: true, server_name: 'dns.google' },
  };
  if (detourOutbound) doh.detour = 'egress';
  return {
    log: { level: 'error', timestamp: true },
    dns: {
      servers: [doh, { type: 'local', tag: 'local' }],
      final: 'doh', strategy: 'ipv4_only',
    },
    experimental: {
      clash_api: { external_controller: controller, secret },
    },
    outbounds: [
      ...entries.map((e) => ({
        ...e.outbound, tag: e.tag,
        ...(detourOutbound ? { detour: 'egress' } : {}),
      })),
      ...(detourOutbound ? [{ ...detourOutbound, tag: 'egress', domain_resolver: 'local' }] : []),
      { type: 'direct', tag: 'direct' },
    ],
    route: { final: 'direct', default_domain_resolver: 'doh' },
  };
}

function singBoxCheck(bin, entries, tmpDir, detourOutbound) {
  const cfgPath = path.join(tmpDir, 'check-' + crypto.randomBytes(4).toString('hex') + '.json');
  fs.writeFileSync(cfgPath, JSON.stringify(buildConfig(entries, '127.0.0.1:0', '', detourOutbound)));
  const r = spawnSync(bin, ['check', '-c', cfgPath], { encoding: 'utf8', timeout: 60000 });
  fs.unlinkSync(cfgPath);
  return r.status === 0;
}

// If the whole config fails `sing-box check`, bisect to drop invalid
// outbounds instead of losing the entire run.
function pruneInvalid(bin, entries, tmpDir, detourOutbound, depth = 0) {
  if (entries.length === 0) return { kept: [], dropped: 0 };
  if (singBoxCheck(bin, entries, tmpDir, detourOutbound)) return { kept: entries, dropped: 0 };
  if (entries.length === 1 || depth > 20) return { kept: [], dropped: entries.length };
  const mid = Math.floor(entries.length / 2);
  const a = pruneInvalid(bin, entries.slice(0, mid), tmpDir, detourOutbound, depth + 1);
  const b = pruneInvalid(bin, entries.slice(mid), tmpDir, detourOutbound, depth + 1);
  return { kept: [...a.kept, ...b.kept], dropped: a.dropped + b.dropped };
}

async function waitForApi(controller, secret, proc, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) throw new Error('sing-box exited early with code ' + proc.exitCode);
    try {
      const res = await fetch(`http://${controller}/version`, {
        headers: { Authorization: 'Bearer ' + secret },
        signal: AbortSignal.timeout(2000),
      });
      if (res.ok) return;
      lastErr = new Error('HTTP ' + res.status);
    } catch (e) { lastErr = e; }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error('clash API not ready: ' + (lastErr && lastErr.message));
}

async function testDelay(controller, secret, tag, testUrl, timeoutMs) {
  const url = `http://${controller}/proxies/${encodeURIComponent(tag)}/delay`
    + `?url=${encodeURIComponent(testUrl)}&timeout=${timeoutMs}`;
  try {
    const res = await fetch(url, {
      headers: { Authorization: 'Bearer ' + secret },
      signal: AbortSignal.timeout(timeoutMs + 5000),
    });
    if (!res.ok) return null;
    const body = await res.json();
    return typeof body.delay === 'number' && body.delay > 0 ? body.delay : null;
  } catch (_) {
    return null;
  }
}

/**
 * Parse + delay-test a list of node URIs.
 * Returns { ranked: [{uri, proto, delay}] alive sorted by delay asc,
 *           stats: {...} }
 */
async function testNodes(uris, opts = {}) {
  const bin = opts.singBox || process.env.SING_BOX || 'sing-box';
  const concurrency = opts.concurrency || 80;
  const timeoutMs = opts.timeoutMs || 5000;
  const testUrl = opts.testUrl || DEFAULT_TEST_URL;
  // Local-validation only: chain node connections through an HTTP proxy
  // (opts.detourProxyUrl) when direct egress is unavailable. Never set in
  // GitHub Actions, where nodes are dialed directly. UDP protocols (hy2)
  // cannot traverse an HTTP CONNECT proxy and will read as dead locally.
  let detourOutbound = null;
  if (opts.detourProxyUrl) {
    const u = new URL(opts.detourProxyUrl);
    detourOutbound = {
      type: 'http', server: u.hostname, server_port: Number(u.port) || 80,
      ...(u.username ? { username: decodeURIComponent(u.username) } : {}),
      ...(u.password ? { password: decodeURIComponent(u.password) } : {}),
    };
    console.log('detour: chaining via local HTTP proxy (validation only)');
  }
  const started = Date.now();

  const entries = [];
  const parseFailByProto = {};
  const parseFailReasons = {};
  let parseOk = 0;
  uris.forEach((uri, i) => {
    const proto = (uri.match(/^([a-z0-9]+):\/\//i) || [])[1]?.toLowerCase() || 'unknown';
    try {
      const parsed = parseUri(uri);
      entries.push({ uri, proto: parsed.proto, outbound: parsed.outbound, tag: 'n' + i });
      parseOk++;
    } catch (e) {
      parseFailByProto[proto] = (parseFailByProto[proto] || 0) + 1;
      const reason = String(e.message || e).split(':')[0];
      parseFailReasons[reason] = (parseFailReasons[reason] || 0) + 1;
    }
  });
  console.log(`parse: ok=${parseOk} fail=${uris.length - parseOk} `
    + `failByProto=${JSON.stringify(parseFailByProto)} reasons=${JSON.stringify(parseFailReasons)}`);
  if (entries.length === 0) throw new Error('no parseable nodes');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'node-test-'));
  let proc = null;
  try {
    const ver = spawnSync(bin, ['version'], { encoding: 'utf8', timeout: 15000 });
    if (ver.error || ver.status !== 0) {
      throw new Error('sing-box binary not runnable: ' + (ver.error ? ver.error.message : 'exit ' + ver.status));
    }
    const { kept, dropped } = pruneInvalid(bin, entries, tmpDir, detourOutbound);
    if (dropped) console.log(`sing-box check: dropped ${dropped} invalid outbounds, kept ${kept.length}`);
    if (kept.length === 0) throw new Error('all outbounds invalid per sing-box check');

    const port = 19090 + Math.floor(Math.random() * 500);
    const controller = '127.0.0.1:' + port;
    const secret = crypto.randomBytes(16).toString('hex');
    const cfgPath = path.join(tmpDir, 'config.json');
    fs.writeFileSync(cfgPath, JSON.stringify(buildConfig(kept, controller, secret, detourOutbound)));
    proc = spawn(bin, ['run', '-c', cfgPath], { stdio: ['ignore', 'ignore', 'pipe'] });
    let stderrTail = '';
    proc.stderr.on('data', (d) => { stderrTail = (stderrTail + d).slice(-2000); });
    await waitForApi(controller, secret, proc).catch((e) => {
      throw new Error(e.message + (stderrTail ? ' | sing-box stderr tail: ' + stderrTail.trim().split('\n').slice(-3).join(' / ') : ''));
    });

    const results = new Array(kept.length).fill(null);
    const runPass = async (indices) => {
      let next = 0;
      let done = 0;
      const workers = Array.from({ length: Math.min(concurrency, indices.length) }, async () => {
        while (next < indices.length) {
          const idx = indices[next++];
          const delay = await testDelay(controller, secret, kept[idx].tag, testUrl, timeoutMs);
          if (delay !== null && (results[idx] === null || delay < results[idx])) results[idx] = delay;
          if (++done % 500 === 0) console.log(`delay test progress: ${done}/${indices.length}`);
        }
      });
      await Promise.all(workers);
    };
    await runPass(kept.map((_, i) => i));
    const retries = opts.retries || 0;
    for (let r = 0; r < retries; r++) {
      const failed = kept.map((_, i) => i).filter((i) => results[i] === null);
      if (failed.length === 0) break;
      console.log(`retry pass ${r + 1}: retesting ${failed.length} failed nodes`);
      await runPass(failed);
    }

    const ranked = kept
      .map((e, i) => ({ uri: e.uri, proto: e.proto, delay: results[i] }))
      .filter((r) => r.delay !== null)
      .sort((a, b) => a.delay - b.delay);
    const durationMs = Date.now() - started;
    const delays = ranked.map((r) => r.delay);
    const median = delays.length ? delays[Math.floor(delays.length / 2)] : null;
    const stats = {
      tested: kept.length,
      parse_ok: parseOk,
      parse_fail: uris.length - parseOk,
      parse_fail_by_proto: parseFailByProto,
      invalid_dropped: dropped,
      alive: ranked.length,
      median_delay_ms: median,
      min_delay_ms: delays.length ? delays[0] : null,
      duration_ms: durationMs,
      concurrency,
      retries,
      timeout_ms: timeoutMs,
      test_url: testUrl,
    };
    console.log(`delay test: tested=${stats.tested} alive=${stats.alive} `
      + `median=${median}ms min=${stats.min_delay_ms}ms duration=${(durationMs / 1000).toFixed(1)}s`);
    return { ranked, stats };
  } finally {
    if (proc && proc.exitCode === null) proc.kill('SIGTERM');
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

// ---------- standalone CLI ----------

function readSubscription(file) {
  const raw = fs.readFileSync(file, 'utf8').trim();
  let text = raw;
  if (!/^[a-z0-9]+:\/\//im.test(raw)) {
    try { text = b64decode(raw); } catch (_) { /* keep raw */ }
  }
  return text.split(/\r?\n/).map((s) => s.trim()).filter((s) => /^[a-z0-9]+:\/\//i.test(s));
}

async function cli() {
  const args = process.argv.slice(2);
  const get = (name, dflt) => (args.includes(name) ? args[args.indexOf(name) + 1] : dflt);
  const inPath = get('--in', path.join(__dirname, 'sub.txt'));
  const outPath = get('--out', path.join(__dirname, 'sub-top.txt'));
  const top = Number(get('--top', '500'));
  const limit = Number(get('--limit', '0'));
  const concurrency = Number(get('--concurrency', '80'));
  const timeoutMs = Number(get('--timeout', '5000'));
  const retries = Number(get('--retries', '0'));
  const singBox = get('--sing-box', process.env.SING_BOX || 'sing-box');
  const statsOut = get('--stats-out', null);

  let uris = readSubscription(inPath);
  console.log(`input nodes=${uris.length}${limit ? ` (limiting to first ${limit})` : ''}`);
  if (limit > 0) uris = uris.slice(0, limit);

  const { ranked, stats } = await testNodes(uris, {
    singBox, concurrency, timeoutMs, retries,
    detourProxyUrl: args.includes('--detour-from-env')
      ? (process.env.https_proxy || process.env.HTTPS_PROXY) : undefined,
  });
  const selected = ranked.slice(0, top);
  stats.selected = selected.length;
  if (selected.length === 0) {
    console.error('no alive nodes; not writing output');
    process.exitCode = 1;
  } else {
    fs.writeFileSync(outPath, Buffer.from(selected.map((r) => r.uri).join('\n'), 'utf8').toString('base64') + '\n');
    console.log(`wrote ${outPath} with ${selected.length} nodes`);
  }
  if (statsOut) fs.writeFileSync(statsOut, JSON.stringify(stats, null, 2) + '\n');
  console.log('stats=' + JSON.stringify(stats));
}

if (require.main === module) {
  cli().catch((e) => { console.error('fatal:', e.message || e); process.exitCode = 1; });
}

module.exports = { parseUri, testNodes, readSubscription, buildConfig, DEFAULT_TEST_URL };
