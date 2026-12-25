// tools/lint/lint.mjs
//
// Semantic lint for the catalogs: the checks JSON Schema (scripts/validate.js) cannot express. It reads the
// catalogs and never modifies them.
//
//   node tools/lint/lint.mjs [threats|controls|assets|all] [--json] [--strict] [--domain <Domain>] [--share <0-100>]
//                         [--rule S1a,S4a] [--limit <n|all>]
//
//   --strict   exit 1 when an `error` or `warn` rule has findings (CI runs it this way)
//   --json     machine-readable output, stable enough to diff before/after a change
//   --domain   analysis domain for the single-root reach rule S5 (default Powertrain)
//   --share    S5 lists roots that make at least this percent of the other threats fire (default 25)
//   --rule     run only these rule ids
//   --limit    findings printed per rule in text mode (default 10)
//
// Severity is about intent, not about how unusual something looks. A solid control, a threat that needs a foothold of
// its own kind, an asset that is not bound to one domain: none of these is wrong by itself.
//   error  a contradiction or impossibility whatever the author meant (duplicate id, dangling `refines`, a requirement
//          nothing can ever grant)
//   warn   what an entry declares and what it does disagree; fix the entry
//   info   a fact or a measurement, never a verdict; a relation that can be right or wrong (a control bound to one domain,
//          a child narrower than its parent) belongs here
// There is no list of exceptions: a rule that valid entries keep breaking is an `info` rule.
//
// Rules live in lib/rules.mjs, the capability calculus in lib/closure.mjs (mirrors the openasc.org engine),
// the draft property rubric in lib/rubric.mjs, and the tag text patterns in lib/tagPatterns.mjs.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DOMAINS, rawClosure, umbrellaIds } from './lib/closure.mjs';
import { RULES } from './lib/rules.mjs';
import { TAG_PATTERNS } from './lib/tagPatterns.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const readJson = (rel, fallback) => {
    const file = path.join(root, rel);
    if (!fs.existsSync(file)) {
        if (fallback !== undefined) return fallback;
        throw new Error(`missing file: ${rel}`);
    }
    return JSON.parse(fs.readFileSync(file, 'utf-8'));
};

// ---- arguments
const args = process.argv.slice(2);
const flag = (name) => args.includes(`--${name}`);
const option = (name, fallback) => {
    const at = args.indexOf(`--${name}`);
    return at >= 0 && args[at + 1] !== undefined ? args[at + 1] : fallback;
};
const VALUE_OPTIONS = ['--domain', '--share', '--rule', '--limit'];
const FLAGS = ['--strict', '--json'];
const fail = (message) => {
    console.error(message);
    process.exit(2);
};
args.forEach((a, i) => {
    if (VALUE_OPTIONS.includes(a) && (args[i + 1] === undefined || args[i + 1].startsWith('--'))) fail(`${a} needs a value.`);
    if (a.startsWith('--') && !VALUE_OPTIONS.includes(a) && !FLAGS.includes(a)) fail(`Unknown option "${a}". Use ${[...FLAGS, ...VALUE_OPTIONS].join(', ')}.`);
});
const positional = args.filter((a, i) => !a.startsWith('--') && !VALUE_OPTIONS.includes(args[i - 1]));
const target = positional[0] ?? 'all';
if (!['all', 'threats', 'controls', 'assets'].includes(target)) {
    fail(`Unknown target "${target}". Use threats, controls, assets or all.`);
}
const kinds = target === 'all' ? ['threats', 'controls', 'assets'] : [target];
const domain = option('domain', 'Powertrain');
if (!DOMAINS.includes(domain)) {
    fail(`Unknown domain "${domain}". Use one of ${DOMAINS.join(', ')}.`);
}
const reachShare = Number(option('share', 25));
if (!(reachShare >= 0 && reachShare <= 100)) fail('--share takes a number from 0 to 100.');
const onlyRules = option('rule', '').split(',').filter(Boolean);
const unknownRules = onlyRules.filter((id) => !RULES.some((r) => r.id === id));
if (unknownRules.length) fail(`Unknown rule ${unknownRules.join(', ')}. Rules: ${RULES.map((r) => r.id).join(', ')}.`);
const limitArg = option('limit', '10');
const limit = limitArg === 'all' ? Infinity : Number(limitArg);
if (!(limit >= 0)) fail('--limit takes a number or "all".');

// ---- context
const threats = readJson('catalogs/threats.json').threats;
const controls = readJson('catalogs/controls.json').controls;
const assets = readJson('catalogs/assets.json').assets;
const schemas = {
    threats: readJson('schemas/threat.schema.json'),
    controls: readJson('schemas/control.schema.json'),
    assets: readJson('schemas/asset.schema.json'),
};

const umbrellaT = umbrellaIds(threats);
const concrete = threats.filter((t) => !umbrellaT.has(t.id));
const closures = new Map();
const catalogClosure = (d) => {
    if (!closures.has(d)) closures.set(d, rawClosure(concrete, d));
    return closures.get(d);
};
const reach = new Map(concrete.map((t) => [t.id, DOMAINS.filter((d) => catalogClosure(d).fired.has(t.id))]));

const ctx = {
    threats, controls, assets, schemas, kinds,
    umbrellaT,
    umbrellaC: umbrellaIds(controls),
    concrete,
    roots: concrete.filter((t) => !t.requires),
    nonRoot: concrete.filter((t) => t.requires),
    threatById: new Map(threats.map((t) => [t.id, t])),
    controlById: new Map(controls.map((c) => [c.id, c])),
    assetById: new Map(assets.map((a) => [a.id, a])),
    opts: { domain, reachShare },
    catalogClosure,
    reach,
};

// the tag patterns must use tags that exist in the dictionary the schema enforces
const dictionary = new Set(schemas.threats.properties.metadata.items.enum);
const stray = TAG_PATTERNS.map(([tag]) => tag).filter((tag) => !dictionary.has(tag));
if (stray.length) console.error(`lint: tagPatterns.mjs uses tags that are not in the schema dictionary: ${stray.join(', ')}`);

// ---- run
const selected = RULES.filter((r) => r.scope.some((s) => kinds.includes(s)) && (onlyRules.length === 0 || onlyRules.includes(r.id)));
const results = selected.map((rule) => {
    const { findings, metrics } = rule.run(ctx);
    return { id: rule.id, severity: rule.severity, scope: rule.scope, title: rule.title, count: findings.length, findings, ...(metrics ? { metrics } : {}) };
});

if (flag('json')) {
    console.log(JSON.stringify({
        catalogs: { threats: threats.length, concreteThreats: concrete.length, umbrellaThreats: umbrellaT.size, controls: controls.length, assets: assets.length },
        rules: results,
    }, null, 2));
} else {
    console.log(`OpenASC semantic lint: ${threats.length} threats (${concrete.length} concrete, ${umbrellaT.size} umbrella), ${controls.length} controls, ${assets.length} assets`);
    console.log(`Target: ${target}. Analysis domains for reachability: ${DOMAINS.length}. Single-root reach domain: ${domain}.`);
    const label = { error: 'ERROR', warn: 'WARN ', info: 'INFO ' };
    for (const r of results) {
        console.log(`\n[${r.id} ${label[r.severity]}] ${r.title}: ${r.count} finding${r.count === 1 ? '' : 's'}`);
        for (const f of r.findings.slice(0, limit)) {
            const ids = f.ids.length > 6 ? `${f.ids.slice(0, 6).join(' ')} +${f.ids.length - 6}` : f.ids.join(' ');
            console.log(`    ${ids ? `${ids.padEnd(8)}  ` : ''}${f.message}`);
        }
        if (r.findings.length > limit) console.log(`    ... ${r.findings.length - limit} more (use --limit all)`);
    }
    const bySeverity = (s) => results.filter((r) => r.severity === s && r.count > 0);
    console.log('\nSummary');
    for (const s of ['error', 'warn', 'info']) {
        const rs = bySeverity(s);
        console.log(`  ${label[s]} ${rs.length} rule(s) with findings: ${rs.map((r) => `${r.id}=${r.count}`).join(' ') || '-'}`);
    }
}

const failing = results.filter((r) => r.severity !== 'info' && r.count > 0);
if (flag('strict') && failing.length) {
    console.error(`\nStrict: ${failing.map((r) => `${r.id} (${r.count})`).join(', ')} must be fixed.`);
    process.exitCode = 1;
}
