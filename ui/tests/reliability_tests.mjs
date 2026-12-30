// Executable JS tests run under macOS JavaScriptCore (`jsc -m ui/tests/reliability_tests.mjs`)
// or Node.js (`node ui/tests/reliability_tests.mjs`).
// Loads tests/shared_rule_cases.json directly (zero duplicated rule tables).
import { evaluateRuleMatch, matchHostPattern, matchPatternList } from '../src/utils.js';
import enDict from '../src/i18n/en.js';
import zhDict from '../src/i18n/zh-CN.js';

let passed = 0;
let failed = 0;

function check(name, cond, detail = '') {
  if (!cond) {
    failed++;
    const msg = `FAIL ${name}${detail ? ` (${detail})` : ''}`;
    if (typeof print === 'function') print(msg); else console.error(msg);
  } else {
    passed++;
  }
}

async function loadJson(relPath) {
  if (typeof readFile === 'function') {
    return JSON.parse(readFile(relPath));
  }
  const fs = await import('node:fs');
  return JSON.parse(fs.readFileSync(relPath, 'utf8'));
}

const suite = await loadJson('tests/shared_rule_cases.json');

for (const tc of suite.matchCases) {
  const hostOk = matchHostPattern(tc.domains[0] ?? tc.ip, tc.pattern);
  const portOk = matchPatternList(String(tc.port), tc.ports);
  check(`shared/${tc.id}`, (hostOk && portOk) === tc.expect, `got ${hostOk && portOk}, expected ${tc.expect}`);
}

const proxies = [{ id: 'p1', name: 'Local', type: 'socks5', host: '127.0.0.1', port: 1080 }];
for (const pc of suite.priorityCases) {
  const rules = pc.rules.map((r, i) => ({
    id: `r${i + 1}`,
    processNames: '*',
    targetHosts: r.hosts,
    targetPorts: r.ports,
    protocol: r.proto,
    action: r.action,
    enabled: r.enabled,
  }));
  const hit = evaluateRuleMatch(rules, proxies, 'p1', {
    process: 'test',
    host: pc.sample.domains[0] ?? pc.sample.ip,
    port: String(pc.sample.port),
    protocol: pc.sample.proto,
  });
  check(`priority/${pc.id}`, hit.matched && hit.index + 1 === pc.expectRule && hit.rule.action === pc.expectAction);
}

// Desktop simulator replay of raw fallbackCases from tests/shared_rule_cases.json.
// Preserves each desktop platform's documented policy (no mobile fallbackPolicy knob:
// Linux missing-proxy=BLOCK, macOS/Windows missing-proxy=DIRECT, desktop HTTP-UDP=DIRECT).
check('shared/fallbackCases_non_empty', Array.isArray(suite.fallbackCases) && suite.fallbackCases.length > 0);
for (const fc of suite.fallbackCases || []) {
  const simProxies = fc.proxies.map((id, idx) => ({
    id,
    name: id,
    type: id.toLowerCase().startsWith('http') ? 'http' : 'socks5',
    host: '127.0.0.1',
    port: id.toLowerCase().startsWith('http') ? 8080 + idx : 1080 + idx,
  }));
  const ruleAction = fc.ruleAction === 'PROXY' ? (fc.proxyId ?? 'DEFAULT') : fc.ruleAction;
  const simRule = {
    id: 'r1',
    processNames: '*',
    targetHosts: '*',
    targetPorts: '*',
    protocol: fc.proto,
    action: ruleAction,
    enabled: true,
  };
  const sample = {
    process: 'curl',
    host: '8.8.8.8',
    port: fc.proto === 'UDP' ? '53' : '443',
    protocol: fc.proto,
  };
  const missingProxy = fc.ruleAction === 'PROXY' && (
    simProxies.length === 0 || (fc.proxyId !== null && !fc.proxies.includes(fc.proxyId))
  );
  const httpUdp = fc.ruleAction === 'PROXY' && !missingProxy && fc.proto === 'UDP' &&
    (simProxies.find((p) => p.id === (fc.proxyId ?? simProxies[0]?.id))?.type !== 'socks5');

  for (const platform of ['macOS', 'Windows', 'Linux']) {
    const res = evaluateRuleMatch([simRule], simProxies, simProxies[0]?.id ?? null, sample, platform);
    if (fc.ruleAction === 'DIRECT') {
      check(`fallback/${platform}/${fc.id}`, res.matched && res.route.kind === 'direct' && fc.expectRoute === 'DIRECT');
    } else if (missingProxy) {
      const expectKind = platform === 'Linux' ? 'block' : 'direct';
      check(`fallback/${platform}/${fc.id}`, res.matched && res.reason === 'missingProxy' && res.route.kind === expectKind);
    } else if (httpUdp) {
      check(`fallback/${platform}/${fc.id}`, res.matched && res.reason === 'udpUnsupported' && res.route.kind === 'direct');
    } else {
      check(`fallback/${platform}/${fc.id}`, false, 'unexpected fallbackCase shape');
    }
  }
}

// UDP rule honors host & port filters
const udpRules = [
  { id: 'r1', processNames: '*', targetHosts: '8.8.8.8', targetPorts: '53', protocol: 'UDP', action: 'BLOCK', enabled: true },
];
check('udp_host_port_hit', evaluateRuleMatch(udpRules, proxies, 'p1', { process: 'dns', host: '8.8.8.8', port: '53', protocol: 'UDP' }).route.kind === 'block');
check('udp_host_port_miss', evaluateRuleMatch(udpRules, proxies, 'p1', { process: 'dns', host: '1.1.1.1', port: '53', protocol: 'UDP' }).route.kind === 'direct');

// Missing proxy action in simulator does not silently substitute another proxy
const missingProxyRules = [
  { id: 'r1', processNames: '*', targetHosts: '*', targetPorts: '*', protocol: 'TCP', action: 'deleted_proxy', enabled: true },
];
const resMissing = evaluateRuleMatch(missingProxyRules, proxies, 'p1', { process: 'curl', host: 'example.com', port: '443', protocol: 'TCP' });
check('missing_proxy_does_not_substitute_p1', resMissing.route.proxy === null);

const globalBlock = { enabled:true, processNames:'*', targetHosts:'*', targetPorts:'*', protocol:'BOTH', action:'BLOCK' };
const specific = { ...globalBlock, processNames:'browser.exe', action:'DIRECT' };
const flow = { process:'browser.exe', host:'example.com', port:443, protocol:'TCP' };
const viaDefault = { ...globalBlock, action:'DEFAULT' };
for (const platform of ['macOS','Windows','Linux']) {
  const simulate = (rules, sample = flow, list = proxies) => evaluateRuleMatch(rules, list, null, sample, platform);
  check(platform+'_wildcard_precedence', simulate([globalBlock, specific]).index === (platform === 'Linux' ? 0 : 1));
  check(platform+'_filtered_wildcard_first', simulate([{...globalBlock,targetPorts:'443'},specific]).index === 0);
  for (const type of ['http', 'chain']) {
    const result = simulate([viaDefault], {...flow,protocol:'UDP'}, [{id:'p',type}]);
    check(platform+'_udp_'+type, result.route.kind === 'direct' && result.reason === 'udpUnsupported');
  }
  check(platform+'_udp_socks5', simulate([viaDefault],{...flow,protocol:'UDP'}).route.kind === 'proxy');
  check(platform+'_no_default', simulate([viaDefault],flow,[]).route.kind === (platform === 'Linux' ? 'block':'direct'));
  check(platform+'_localhost', simulate([viaDefault], {...flow,host:'127.0.0.1'}).route.kind === 'direct');
  check(platform+'_localhost_opt_in', simulate([{...viaDefault,includeLocalhost:true}], {...flow,host:'127.0.0.1'}).route.kind === 'proxy');
}
check('linux_apex', !evaluateRuleMatch([{...globalBlock,targetHosts:'*.example.com'}],[],null,flow,'Linux').matched);
check('mac_full_path', evaluateRuleMatch([{...specific,processNames:'/bin/browser.exe'}],[],null,{...flow,process:'/bin/browser.exe'},'macOS').matched);

// i18n dictionary key parity (en vs zh-CN)
const enKeys = Object.keys(enDict).sort();
const zhKeys = Object.keys(zhDict).sort();
const missingInZh = enKeys.filter((k) => !(k in zhDict));
const missingInEn = zhKeys.filter((k) => !(k in enDict));
check('i18n_en_zh_key_parity', missingInZh.length === 0 && missingInEn.length === 0, `missingInZh=[${missingInZh.join(',')}] missingInEn=[${missingInEn.join(',')}]`);

const summary = failed === 0
  ? `ui reliability tests: ALL PASS (${passed} checks)`
  : `ui reliability tests: ${failed} FAILED`;
if (typeof print === 'function') print(summary); else console.log(summary);
if (failed > 0) throw new Error(`${failed} test(s) failed`);
