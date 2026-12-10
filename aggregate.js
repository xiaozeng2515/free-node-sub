#!/usr/bin/env node
// node-aggregator: aggregate public free-node subscriptions into one
// Shadowrocket-compatible base64 subscription. Zero dependencies (Node >= 18).
// Usage: node aggregate.js [--out sub.txt] [--stats stats.json]
//        node aggregate.js --test --top 500 [--sing-box ./sing-box]
//          [--concurrency 50] [--timeout 5000] [--retries 1]
//          Delay-test every node via sing-box and keep only the fastest
//          --top alive nodes. If testing fails entirely, the previous
//          output file is kept untouched (never an empty subscription).
// Idempotent; a failing source is skipped, never crashes the run.
'use strict';
const fs = require('fs');
const path = require('path');

const SOURCES = [
  { name: 'Pawdroid/Free-servers',        url: 'https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub' },
  { name: 'ermaozi/get_subscribe',        url: 'https://blog.ermao.net/sub/v2ray/ermao.net' },
  { name: 'free18/v2ray',                 url: 'https://raw.githubusercontent.com/free18/v2ray/main/v.txt' },
  { name: 'ripaojiedian/freenode',        url: 'https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub' },
  { name: 'snakem982/proxypool',          url: 'https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt' },
  { name: 'zhuhaiuk/free-nodes',          url: 'https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt' },
  { name: 'haiwanai/free-nodes',          url: 'https://raw.githubusercontent.com/haiwanai/free-nodes/main/sub.txt' },
  { name: 'passionsu-su/free-nodes',      url: 'https://raw.githubusercontent.com/passionsu-su/free-nodes/main/shadowrocket/sub.txt' },
  { name: 'Au1rxx/free-vpn-subscriptions',url: 'https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt' },
  // sunmiao4458/free-proxy-airport: Clash yaml only, no URI/base64 feed -> excluded.
];

// Protocols Shadowrocket supports. Anything else is dropped.
const SUPPORTED = new Set([
  'ss', 'ssr', 'vmess', 'vless', 'trojan',
  'hysteria', 'hysteria2', 'hy2', 'tuic',
  'socks', 'socks5', 'http', 'https', 'wireguard',
]);

function decodeBody(text) {
  const t = text.trim();
  if (/^[a-z0-9]+:\/\//im.test(t)) return { format: 'plain-uri', text: t };
  // base64 (standard or urlsafe, possibly line-wrapped)
  const compact = t.replace(/\s+/g, '');
  if (/^[A-Za-z0-9+/=_-]+$/.test(compact) && compact.length > 40) {
    try {
      const decoded = Buffer.from(compact.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
      if (/^[a-z0-9]+:\/\//im.test(decoded)) return { format: 'base64', text: decoded };
    } catch (_) { /* fall through */ }
  }
  return { format: 'unknown', text: t };
}

function parseNodes(text) {
  const nodes = [];
  for (const line of text.split(/\r?\n/)) {
    const uri = line.trim();
    const m = uri.match(/^([a-z0-9]+):\/\//i);
    if (!m) continue;
    const proto = m[1].toLowerCase();
    if (!SUPPORTED.has(proto)) continue;
    nodes.push({ proto, uri });
  }
  return nodes;
}

async function fetchSource(src) {
  const res = await fetch(src.url, {
    headers: { 'User-Agent': 'node-aggregator/1.0' },
    signal: AbortSignal.timeout(30000),
    redirect: 'follow',
  });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  const body = await res.text();
  const { format, text } = decodeBody(body);
  const nodes = parseNodes(text);
  const protos = {};
  for (const n of nodes) protos[n.proto] = (protos[n.proto] || 0) + 1;
  return { ...src, ok: true, format, bytes: body.length, count: nodes.length, protos, nodes };
}

async function main() {
  const args = process.argv.slice(2);
  const get = (name, dflt) => (args.includes(name) ? args[args.indexOf(name) + 1] : dflt);
  const outPath = path.resolve(get('--out', path.join(__dirname, 'sub.txt')));
  const statsPath = path.resolve(get('--stats', path.join(__dirname, 'stats.json')));
  const doTest = args.includes('--test');
  const top = Number(get('--top', '500'));

  const results = await Promise.all(SOURCES.map(async (src) => {
    try { return await fetchSource(src); }
    catch (e) { return { ...src, ok: false, error: String(e && e.message || e), count: 0, protos: {}, nodes: [] }; }
  }));

  const seen = new Set();
  const merged = [];
  const mergedProtos = {};
  let rawTotal = 0;
  for (const r of results) {
    rawTotal += r.count;
    for (const n of r.nodes) {
      if (seen.has(n.uri)) continue;
      seen.add(n.uri);
      merged.push(n.uri);
      mergedProtos[n.proto] = (mergedProtos[n.proto] || 0) + 1;
    }
    console.log(`${r.ok ? 'OK  ' : 'FAIL'} ${r.name}  format=${r.format || '-'} nodes=${r.count} ${JSON.stringify(r.protos)}${r.ok ? '' : ' error=' + r.error}`);
  }
  console.log(`raw total=${rawTotal}  deduped=${merged.length}  protos=${JSON.stringify(mergedProtos)}`);

  if (merged.length === 0) {
    console.error('No nodes collected; keeping previous output untouched.');
    process.exitCode = 1;
    return;
  }

  let output = merged;
  let testStats = null;
  if (doTest) {
    try {
      const { testNodes } = require('./test-nodes.js');
      const { ranked, stats } = await testNodes(merged, {
        singBox: get('--sing-box', process.env.SING_BOX || 'sing-box'),
        concurrency: Number(get('--concurrency', '50')),
        timeoutMs: Number(get('--timeout', '5000')),
        retries: Number(get('--retries', '1')),
        detourProxyUrl: args.includes('--detour-from-env')
          ? (process.env.https_proxy || process.env.HTTPS_PROXY) : undefined,
      });
      testStats = { ...stats, selected: Math.min(top, ranked.length) };
      if (ranked.length === 0) throw new Error('delay test found no alive nodes');
      output = ranked.slice(0, top).map((r) => r.uri);
      console.log(`selected fastest ${output.length} of ${ranked.length} alive nodes`);
    } catch (e) {
      // Never replace a good subscription with an empty/untested one.
      testStats = { error: String(e && e.message || e), selected: 0 };
      if (fs.existsSync(outPath) && fs.statSync(outPath).size > 0) {
        console.error(`delay test failed (${testStats.error}); keeping previous ${outPath} untouched`);
        const stats = {
          updated_at: new Date().toISOString(),
          raw_total: rawTotal,
          deduped_total: merged.length,
          protos: mergedProtos,
          test: testStats,
          sources: results.map(({ nodes, ...rest }) => rest),
        };
        fs.writeFileSync(statsPath, JSON.stringify(stats, null, 2) + '\n');
        process.exitCode = 1;
        return;
      }
      console.error(`delay test failed (${testStats.error}); no previous output, writing first ${top} untested`);
      output = merged.slice(0, top);
    }
  }

  const b64 = Buffer.from(output.join('\n'), 'utf8').toString('base64');
  fs.writeFileSync(outPath, b64 + '\n');
  const stats = {
    updated_at: new Date().toISOString(),
    raw_total: rawTotal,
    deduped_total: merged.length,
    output_total: output.length,
    protos: mergedProtos,
    ...(testStats ? { test: testStats } : {}),
    sources: results.map(({ nodes, ...rest }) => rest),
  };
  fs.writeFileSync(statsPath, JSON.stringify(stats, null, 2) + '\n');
  console.log(`wrote ${outPath} (${b64.length} bytes base64) and ${statsPath}`);
}

main().catch((e) => { console.error('fatal:', e); process.exitCode = 1; });
