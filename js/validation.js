// === JS: Validation ===
// Everything pasted, imported, or read from localStorage goes through here. Cleaners copy known keys only.
const SCHEMA_VERSION = 1;
const LIMITS = { backup: 1000000, paste: 100000, value: 2048, values: 1000, warnValues: 200, recipes: 500, line: 2000, lines: 100, text: 2000, short: 120 };
const ACCENTS = ['blue', 'teal', 'violet', 'amber', 'rose', 'green']; // colors are in the CSS
const SUITE_VALUES = { theme: ['dark', 'light'], accent: ACCENTS, defang: [true, false] };
const BUILTIN_ID = /^[a-z]+\.[a-z0-9-]+\.[a-z0-9-]+$/;
const CUSTOM_ID = /^custom\.[a-z0-9.-]{1,57}$/;
const isRecipeId = id => typeof id === 'string' && (CUSTOM_ID.test(id) || (id.length <= 64 && BUILTIN_ID.test(id) && !id.startsWith('custom.')));

// === SHARED: isObject (TotalOSINT b804b65) ===
const isObject = v => typeof v === 'object' && v !== null && !Array.isArray(v);
// === END SHARED ===

// --- Characters that are rejected, never repaired ---
const BAD_CHARS = [
    [/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/, 'a control character or line break'],
    [/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/, 'a bidirectional character'],
    [/[\u00ad\u180e\u200b-\u200d\u2060-\u2064\ufeff]/, 'a zero-width or invisible character']
];
const badChar = s => BAD_CHARS.find(([rx]) => rx.test(s))?.[1] || '';
// Shows those characters as visible codes, so text cannot look like something else.
const showCodes = s => s.replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
    c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

// --- Plain lists ---
// Reads newline, comma, "or" and "and" lists, with or without quotes and bullets. Only spaces and tabs are trimmed,
// because trim() would also remove some of the characters that must be rejected.
const trimSpaces = s => s.replace(/^[ \t]+|[ \t]+$/g, '');
function splitList(text) {
    return String(text).split(/\r\n|\n|\r|,|(?<![^ \r\n,])(?:or|and)(?![^ \r\n,])/i).map(part => {
        let s = trimSpaces(trimSpaces(part).replace(/^[-*][ \t]+/, ''));
        if(s.length > 1 && s[0] === s[s.length - 1] && '\'"`'.includes(s[0])) s = trimSpaces(s.slice(1, -1));
        return s;
    }).filter(Boolean);
}

function refang(s) {
    return cleanInput(s).replace(/\(@\)/g, '@').replace(/^h(?:tt|xx)p(s?)(?=:)/i, (x, secure) => secure ? 'https' : 'http');
}

const IPV4_ONLY = new RegExp(`^(?:${OCTET}\\.){3}${OCTET}$`);
const isIp = v => IPV4_ONLY.test(v) || (v.includes(':') && !!parseIPv6(v));
const isUrl = v => /^https?:\/\/[^\s]+$/i.test(v) && !!urlHost(v);
const isHash = v => /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(v);
const isEmail = v => /^[\p{L}\p{N}._%+'#*-]{1,128}@[\p{L}\p{N}.*-]{1,253}$/u.test(v) && v.slice(v.indexOf('@')).includes('.');
const isDomainName = v => /^[a-z0-9_.*-]{1,253}$/i.test(v) && isDomain(v.toLowerCase().replace(/\*/g, 'a'));

// What a value looks like, to say why it does not fit.
function looksLike(v) {
    if(isIp(v)) return 'ip';
    if(isUrl(v)) return 'url';
    if(isHash(v)) return 'hash';
    if(v.includes('@') && isEmail(v)) return 'user';
    if(isDomainName(v)) return 'domain';
    return '';
}
const LOOKS = { ip: 'an IP address', url: 'a URL', hash: 'a file hash', user: 'an email address', domain: 'a domain' };

const TYPE_CHECKS = {
    ip: isIp,
    url: isUrl,
    domain: isDomainName,
    hash: isHash,
    email: isEmail,
    // Names, UPNs, and domain\user. A bare name can look like a domain (john.smith), so domains pass.
    user: v => /^[\p{L}\p{N}._%+'#$@\\*-]{1,256}$/u.test(v) && !['ip', 'url', 'hash'].includes(looksLike(v)) && !/^cve-\d{4}-\d+$/i.test(v),
    host: v => /^[\p{L}\p{N}._*-]{1,253}$/u.test(v) && !isIp(v),
    file: () => true,
    process: () => true,
    text: () => true,
    regex: () => true
};
const REFANGED = ['user', 'ip', 'domain', 'url', 'hash', 'email', 'host'];
const TYPE_NAMES = { user: 'a user name', ip: 'an IP address', domain: 'a domain', url: 'an http(s) URL', hash: 'an MD5, SHA-1 or SHA-256 hash', email: 'an email address', host: 'a host name' };

// One pasted value: { value } if it fits the type, or { raw, reason, type } if it does not.
function checkValue(raw, type) {
    const reject = (reason, looks = '') => ({ raw: raw.slice(0, 200), reason, looks });
    const bad = badChar(raw);
    if(bad) return reject(`contains ${bad}`);
    if(raw.length > LIMITS.value) return reject(`longer than ${LIMITS.value} characters`);
    const value = REFANGED.includes(type) ? refang(raw) : raw;
    if(TYPE_CHECKS[type]?.(value)) return { value };
    if(type === 'ip' && /\/\d{1,3}$/.test(value) && isIp(value.replace(/\/\d+$/, ''))) return reject('IP ranges are not supported yet');
    const looks = looksLike(value);
    return reject(looks ? `is ${LOOKS[looks]}, not ${TYPE_NAMES[type]}` : `is not ${TYPE_NAMES[type]}`, looks);
}

// The values in a pasted text for one parameter. Nothing is dropped without being listed.
function parseValues(text, type) {
    const res = { values: [], rejected: [] };
    if(text.length > LIMITS.paste) {
        res.rejected.push({ raw: `${text.length} characters`, reason: `the paste is too large (limit ${LIMITS.paste})`, looks: '' });
        return res;
    }
    // Command lines and patterns hold commas and "or", so only lines separate them.
    const parts = ['text', 'regex', 'process', 'file'].includes(type) ? text.split(/\r\n|\n|\r/).filter(s => trimSpaces(s)).map(trimSpaces) : splitList(text);
    const seen = new Set();
    parts.forEach(part => {
        const r = checkValue(part, type);
        if(!r.value) res.rejected.push(r);
        else if(!seen.has(r.value)) { seen.add(r.value); res.values.push(r.value); }
    });
    return res;
}

// --- Recipe records ---
const TIME_IDS = ['time', 'window'];
const HASH_LENGTHS = { md5: 32, sha1: 40, sha256: 64 };
const MARK = '\u0001'; // stands for a placeholder while a template is checked
const PLACEHOLDER = /\{\{([^{}]*)\}\}/g;

function cleanText(v, max, fail, field, required = false) {
    if(v === undefined || v === null || v === '') { if(required) fail(`${field} is missing`); return ''; }
    if(typeof v !== 'string') fail(`${field} must be text`);
    if(v.length > max) fail(`${field} is longer than ${max} characters`);
    if(badChar(v)) fail(`${field} contains ${badChar(v)}`);
    return v;
}
function cleanList(v, fail, field, max = 30, len = LIMITS.text) {
    if(v === undefined) return [];
    if(!Array.isArray(v) || v.length > max) fail(`${field} must be a list of at most ${max}`);
    return v.map((x, i) => cleanText(x, len, fail, `${field} ${i + 1}`, true));
}
function cleanUrls(v, fail, field) {
    return cleanList(v === undefined || Array.isArray(v) ? v : [v], fail, field, 8, 500).map(u => {
        if(!/^https:\/\//i.test(u) || !urlHost(u)) fail(`${field} must be https addresses`);
        return u;
    });
}

function cleanParams(list, fail) {
    if(!Array.isArray(list) || list.length > 20) fail('params must be a list of at most 20');
    const seen = new Set();
    return list.map((p, i) => {
        if(!isObject(p)) fail(`params ${i + 1} must be an object`);
        const { id, type } = p;
        if(typeof id !== 'string' || !/^[a-z][A-Za-z0-9]{0,30}$/.test(id) || id === 'table' || (TIME_IDS.includes(id) && type !== 'timerange')) fail(`params ${i + 1}: id is not valid`);
        if(seen.has(id)) fail(`params "${id}" is repeated`);
        seen.add(id);
        if(!PARAM_TYPES.includes(type)) fail(`params "${id}": type must be one of ${PARAM_TYPES.join(', ')}`);
        if(type === 'timerange' && !TIME_IDS.includes(id)) fail(`params "${id}": a timerange must have the id "time" or "window"`);
        const res = { id, type };
        if(type !== 'timerange' || id !== 'time') res.label = cleanText(p.label, LIMITS.short, fail, `params "${id}" label`, true);
        if(p.wildcard === true && type !== 'toggle' && type !== 'timerange') res.wildcard = true; // * widens a match here, in every language
        if(p.hint !== undefined) res.hint = cleanText(p.hint, 300, fail, `params "${id}" hint`);
        if(p.list === true && type !== 'toggle' && type !== 'timerange') res.list = true;
        if(type === 'timerange') {
            res.default = p.default === undefined ? '7d' : p.default;
            if(!Object.hasOwn(TIME_PRESETS, res.default) || res.default === 'custom') fail(`params "${id}": default is not a listed range`);
        }
        if(p.platforms !== undefined) {
            if(!Array.isArray(p.platforms) || !p.platforms.length || !p.platforms.every(x => Object.hasOwn(PLATFORMS, x))) fail(`params "${id}": unknown platform`);
            res.platforms = [...p.platforms];
        }
        return res;
    });
}

function cleanCondition(v, params, fail, field) {
    if(v === undefined) return undefined;
    const ids = Array.isArray(v) ? v : [v];
    if(!ids.length || !ids.every(id => params.some(p => p.id === id))) fail(`${field} names a parameter that does not exist`);
    return Array.isArray(v) ? [...v] : v;
}

// The placeholders of one piece of template text must stand where code stands, never inside a string or a comment,
// because a value's quoting would then be read as part of the query. each names the parameter that a clause repeats over.
function cleanTemplate(t, params, lang, fail, field) {
    const marked = t.replace(PLACEHOLDER, (all, inner, at) => {
        const [name, arg, ...rest] = inner.split(':');
        const ident = arg !== undefined && /^[A-Za-z_][A-Za-z0-9_]*$/.test(arg) && !rest.length;
        const param = params.find(p => p.id === name);
        if(name === 'table') { if(!ident) fail(`${field}: ${all} needs a table name of letters, digits, and _`); }
        else if(TIME_IDS.includes(name)) {
            if(param?.type !== 'timerange') fail(`${field}: ${all} needs a "${name}" parameter`);
            // XQL sets the whole query's range with config {{time}}. A second window is a condition on a column.
            const column = lang === 'kql' || name === 'window';
            if(column ? !ident : arg !== undefined) fail(`${field}: write ${column ? `{{${name}:ColumnName}}` : `{{${name}}}`}`);
        } else if(!param || param.type === 'toggle' || param.type === 'timerange') fail(`${field}: ${all} is not a value parameter`);
        // SPL has no "contains" operator for a search, so {{name:contains}} wraps the value in *.
        else if(arg === 'contains' && ADAPTERS[lang].contains && param.type !== 'regex' && !rest.length) {}
        else if(arg !== undefined && !(param.type === 'hash' && Object.hasOwn(HASH_LENGTHS, arg) && !rest.length)) fail(`${field}: ${all} is not a value parameter (a hash takes :md5, :sha1 or :sha256)`);
        if(at > 0 && !/[\s(,=]/.test(t[at - 1])) fail(`${field}: put a space, "(", "," or "=" before ${all}`);
        return MARK;
    });
    if(/\{\{|\}\}/.test(marked)) fail(`${field} has braces that are not a placeholder`);
    const scan = lexQuery(lang, marked);
    if(scan.error) fail(`${field}: ${scan.error}`);
    if(scan.markInLiteral) fail(`${field}: a placeholder is inside a string or comment`);
}

function cleanConditions(source, res, params, fail, field) {
    const when = cleanCondition(source.when, params, fail, `${field} when`);
    const unless = cleanCondition(source.unless, params, fail, `${field} unless`);
    if(when) res.when = when;
    if(unless) res.unless = unless;
    return res;
}

// One of the clauses of a line with "any" or "all". A comment in it would swallow the clauses that follow.
function cleanClause(clause, params, lang, fail, field) {
    if(!isObject(clause)) fail(`${field} must be an object`);
    const t = cleanText(clause.t, LIMITS.line, fail, `${field} text (t)`, true);
    cleanTemplate(t, params, lang, fail, field);
    if(!lexQuery(lang, `${t.replace(PLACEHOLDER, ' 0 ')} \u0002`).code.includes('\u0002')) fail(`${field} must not hold a comment`);
    const res = { t };
    if(clause.each !== undefined) {
        if(!params.some(p => p.id === clause.each && p.type !== 'toggle' && p.type !== 'timerange')) fail(`${field} each names a value parameter that does not exist`);
        if(!t.includes(`{{${clause.each}}}`) && !t.includes(`{{${clause.each}:contains}}`)) fail(`${field} must use {{${clause.each}}}`);
        res.each = clause.each;
    }
    return cleanConditions(clause, res, params, fail, field);
}

// A line of a query template. With "any" or "all", the clauses that have values are joined with or / and between
// t and end, and the line is left out when there are none.
function cleanLine(line, params, lang, fail, field) {
    if(!isObject(line)) fail(`${field} must be an object`);
    const res = { t: cleanText(line.t, LIMITS.line, fail, `${field} text (t)`, true) };
    cleanTemplate(res.t, params, lang, fail, field);
    const join = ['any', 'all'].find(k => line[k] !== undefined);
    if(join) {
        if(!Array.isArray(line[join]) || !line[join].length || line[join].length > 30 || (line.any && line.all)) fail(`${field}.${join} must be a list of 1 to 30 clauses, and only one of any and all`);
        res[join] = line[join].map((c, i) => cleanClause(c, params, lang, fail, `${field} ${join} ${i + 1}`));
        if(line.end !== undefined) {
            res.end = cleanText(line.end, LIMITS.line, fail, `${field} end`, true);
            cleanTemplate(res.end, params, lang, fail, `${field} end`);
        }
    }
    return cleanConditions(line, res, params, fail, field);
}

// Every piece of template text in a line, for the read-only scan.
const lineText = l => [l.t, ...(l.any || l.all || []).map(c => c.t), l.end || ''].join(' ');

function cleanVariant(v, platform, params, custom, fail) {
    const field = `variants.${platform}`;
    if(!isObject(v)) fail(`${field} must be an object`);
    const { lang } = PLATFORMS[platform];
    if(!Array.isArray(v.lines) || !v.lines.length || v.lines.length > LIMITS.lines) fail(`${field}.lines must be a list of 1 to ${LIMITS.lines} lines`);
    const lines = v.lines.map((line, i) => cleanLine(line, params, lang, fail, `${field} line ${i + 1}`));
    // The template as a whole, so nothing banned hides between lines.
    const banned = bannedIn(lang, lines.map(l => lineText(l).replace(PLACEHOLDER, ' 0 ')).join('\n'));
    if(banned) fail(`${field} is not read-only: ${banned}`);
    const res = { lines, limits: cleanList(v.limits, fail, `${field}.limits`), docs: cleanUrls(v.docs, fail, `${field}.docs`) };
    if(!custom) {
        res.checked = cleanText(v.checked, 10, fail, `${field}.checked`, true);
        if(!/^\d{4}-\d{2}-\d{2}$/.test(res.checked)) fail(`${field}.checked must be a date`);
        res.ranInTenant = v.ranInTenant === true;
    }
    return res;
}

// Returns a clean copy of a recipe, or throws an Error that names the recipe and the field.
function cleanRecipe(raw) {
    const name = isObject(raw) && typeof raw.id === 'string' ? showCodes(raw.id.slice(0, 64)) : '(no id)';
    const fail = msg => { throw new Error(`Recipe "${name}": ${msg}`); };
    if(!isObject(raw)) fail('it must be an object');
    if(!isRecipeId(raw.id)) fail('id must be area.subject.question, or custom. followed by lowercase letters, digits, dots, and hyphens (64 at most)');
    const custom = raw.id.startsWith('custom.');
    const params = cleanParams(raw.params ?? [], fail);
    if(!isObject(raw.variants) || !Object.keys(raw.variants).length) fail('variants is missing');
    const variants = {};
    Object.keys(raw.variants).forEach(platform => {
        if(!Object.hasOwn(PLATFORMS, platform)) fail(`variants: unknown platform "${showCodes(platform.slice(0, 40))}"`);
        variants[platform] = cleanVariant(raw.variants[platform], platform, params, custom, fail);
    });
    // Why a platform has no query for this recipe.
    const gaps = {};
    if(raw.gaps !== undefined) {
        if(!isObject(raw.gaps)) fail('gaps must be an object');
        Object.keys(raw.gaps).forEach(platform => {
            if(!Object.hasOwn(PLATFORMS, platform) || Object.hasOwn(variants, platform)) fail(`gaps: "${showCodes(platform.slice(0, 40))}" is not a platform without a query`);
            gaps[platform] = cleanText(raw.gaps[platform], 300, fail, `gaps.${platform}`, true);
        });
    }
    const area = custom ? (raw.area ?? 'custom') : raw.id.split('.')[0];
    if(!Object.hasOwn(AREAS, area)) fail('unknown area');
    const next = cleanList(raw.next, fail, 'next', 10, 64);
    if(!next.every(isRecipeId)) fail('next holds an ID that is not valid');
    return {
        id: raw.id,
        ...(custom && { area }),
        title: cleanText(raw.title, LIMITS.short, fail, 'title', true),
        keywords: cleanList(raw.keywords, fail, 'keywords', 30, 60),
        attack: cleanList(raw.attack, fail, 'attack', 10, 12),
        shows: cleanText(raw.shows, LIMITS.text, fail, 'shows'),
        lookFor: cleanList(raw.lookFor, fail, 'lookFor'),
        falsePositives: cleanList(raw.falsePositives, fail, 'falsePositives'),
        params, variants, next,
        ...(Object.keys(gaps).length && { gaps })
    };
}

// --- Other backup keys ---
// Each reports problems to fail(message): an import shows them, loading skips the bad value.
function cleanFavorites(v, fail) {
    if(v === undefined || v === null) return undefined;
    if(!Array.isArray(v)) { fail('favorites must be a list'); return undefined; }
    if(!v.every(isRecipeId)) fail('favorites holds an ID that is not valid');
    return [...new Set(v.filter(isRecipeId))].slice(0, LIMITS.recipes);
}
// The names a platform's built-in queries use, which are the ones My environment can change.
function environmentNames(platform) {
    const names = new Set(platform === 'splunk' ? Object.keys(SPL_NAMES) : []);
    if(platform !== 'splunk') Object.entries(dataFiles).filter(([file]) => file.startsWith('recipes-')).forEach(([, data]) => {
        (Array.isArray(data?.recipes) ? data.recipes : []).forEach(r => (r?.variants?.[platform]?.lines || []).forEach(line => {
            for(const m of JSON.stringify(line).matchAll(/\{\{table:([A-Za-z0-9_]+)\}\}/g)) names.add(m[1]);
        }));
    });
    return [...names].sort();
}
// { platforms: [ids to show], names: { platform: { name: replacement } } }. Every replacement is an identifier of
// that platform's language, so it cannot hold anything that would add to a query.
function cleanEnvironment(v, fail) {
    if(v === undefined || v === null) return undefined;
    if(!isObject(v)) { fail('environment must be an object'); return undefined; }
    const res = {};
    Object.keys(v).filter(k => k !== 'platforms' && k !== 'names').forEach(k => fail(`environment "${showCodes(k.slice(0, 40))}" is not a known key`));
    if(v.platforms !== undefined) {
        if(!Array.isArray(v.platforms)) fail('environment.platforms must be a list');
        else {
            if(!v.platforms.every(p => Object.hasOwn(PLATFORMS, p))) fail('environment.platforms holds an unknown platform');
            const known = Object.keys(PLATFORMS).filter(p => v.platforms.includes(p));
            if(known.length) res.platforms = known;
        }
    }
    if(v.names !== undefined) {
        if(!isObject(v.names)) fail('environment.names must be an object');
        else Object.keys(v.names).forEach(platform => {
            if(!Object.hasOwn(PLATFORMS, platform) || !isObject(v.names[platform])) return fail(`environment.names: "${showCodes(platform.slice(0, 40))}" is not a platform with names`);
            const known = environmentNames(platform), names = {};
            Object.entries(v.names[platform]).forEach(([key, value]) => {
                const where = `environment.names.${platform}: "${showCodes(key.slice(0, 40))}"`;
                if(!known.includes(key)) return fail(`${where} is not a name the queries use`);
                try { names[key] = ADAPTERS[PLATFORMS[platform].lang].identifier(value); }
                catch(e) { fail(`${where} is ${e.message}`); }
            });
            if(Object.keys(names).length) (res.names || (res.names = {}))[platform] = names;
        });
    }
    return res;
}
function pickAllowed(v, allowed, label, fail) {
    if(v === undefined || v === null) return {};
    if(!isObject(v)) { fail(`${label} must be an object`); return {}; }
    const res = {};
    Object.keys(allowed).forEach(key => {
        if(v[key] === undefined) return;
        if(allowed[key].includes(v[key])) res[key] = v[key];
        else fail(`${label} "${key}" has an invalid value`);
    });
    return res;
}
function cleanSettings(v, fail) {
    const res = pickAllowed(v, { platform: Object.keys(PLATFORMS), unbackedCustom: [true, false] }, 'settings', fail);
    // Where TotalOSINT is, if not next to this app. It is checked again each time it is opened.
    const url = isObject(v) ? v.osintUrl : undefined;
    if(url !== undefined && url !== '') {
        if(typeof url === 'string' && url.length <= 500 && !badChar(url)) res.osintUrl = url;
        else fail('settings "osintUrl" has an invalid value');
    }
    return res;
}
const cleanSuite = (v, fail) => pickAllowed(v, SUITE_VALUES, 'suite', fail);
