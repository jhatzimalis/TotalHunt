// === JS: Query Rendering ===
const paramsFor = (recipe, platform) => recipe.params.filter(p => !p.platforms || p.platforms.includes(platform));
// Whether * in a value of this parameter matches anything, so that it is only used when marked as a pattern.
const isWild = (p, platform) => p.type !== 'regex' && (p.wildcard === true || ADAPTERS[PLATFORMS[platform].lang].wildcard);
const hashKind = v => Object.keys(HASH_LENGTHS).find(k => HASH_LENGTHS[k] === v.length);

// values[paramId]: a list of { v, pattern } for value parameters, a boolean for toggles, and a preset name or
// { preset: 'custom', from, to } for a time range. Returns the query and what the user should know about it.
// The index, table, or dataset name to use: the one in My environment, or the default.
function tableName(platform, key, environment) {
    const own = environment?.names?.[platform];
    if(own && Object.hasOwn(own, key)) return own[key];
    return platform === 'splunk' && Object.hasOwn(SPL_NAMES, key) ? SPL_NAMES[key] : key;
}

function renderQuery(recipe, platform, values = {}, environment = app.environment) {
    const variant = recipe.variants[platform];
    const adapter = ADAPTERS[PLATFORMS[platform].lang];
    const warnings = [], notes = [], active = new Set();
    const filled = new Map(); // by parameter ID: [{ text, kind }], one for each value that is used
    const times = {};

    paramsFor(recipe, platform).forEach(p => {
        const value = values[p.id];
        if(p.type === 'toggle') { if(value === true) active.add(p.id); return; }
        if(p.type === 'timerange') {
            times[p.id] = p.default;
            const chosen = isObject(value) ? { from: value.from, to: value.to } : value;
            if(chosen === undefined) return;
            if(parseRange(chosen)) times[p.id] = chosen;
            else warnings.push(`Enter a start and an end time${p.label ? ` for ${p.label.toLowerCase()}` : ''}, start first. The query uses ${TIME_PRESETS[p.default].toLowerCase()} until then.`);
            return;
        }
        const items = p.list ? (value || []) : (value || []).slice(0, 1);
        if(!items.length) return;
        const out = [];
        let wild = 0;
        items.forEach(({ v, pattern }) => {
            if(v.includes('*') && isWild(p, platform) && !pattern) { wild++; return; }
            try { out.push({ raw: v, text: p.type === 'regex' ? adapter.regex(v) : adapter.string(v), kind: p.type === 'hash' ? hashKind(v) : '' }); }
            catch(e) { warnings.push(`${p.label}: ${showCodes(v)} is left out. ${e.message}.`); }
        });
        if(wild) warnings.push(`${p.label}: ${wild === 1 ? 'a value with * is' : `${wild} values with * are`} left out, because * matches anything here. Mark it as a pattern to use it.`);
        if(!isWild(p, platform) && p.type !== 'regex' && items.some(x => x.v.includes('*'))) warnings.push(`${p.label}: * is matched as an ordinary character here, not as a wildcard.`);
        if(out.length) { filled.set(p.id, out); active.add(p.id); }
        else notes.push(`NOT filtered by ${p.label}: every value was left out`);
        if(out.length > LIMITS.warnValues) warnings.push(`${p.label}: ${out.length} values. A watchlist or lookup table works better for long lists.`);
        if(p.type === 'url' && items.some(x => mayHoldSecret(x.v))) warnings.push(`${p.label}: a URL holds a query or login part that may be a secret. Your SIEM keeps query history.`);
        if(p.type === 'process') warnings.push(`${p.label}: command lines can hold passwords or tokens. Your SIEM keeps query history.`);
    });

    const met = x => (x.when === undefined || [].concat(x.when).every(id => active.has(id)))
        && !(x.unless !== undefined && [].concat(x.unless).some(id => active.has(id)));
    const used = new Set(); // "id" or "id:kind", for every value that reached the query
    // The text with its placeholders filled in, or null if one of them has no value. one holds a clause's current value.
    const fill = (template, one) => {
        let empty = false;
        const keys = [];
        const out = template.replace(PLACEHOLDER, (all, inner) => {
            const [name, arg] = inner.split(':');
            if(name === 'table') return adapter.identifier(tableName(platform, arg, environment));
            if(name === 'time') return adapter.timeRange(times.time ?? '7d', arg);
            if(name === 'window') return adapter.window(times.window ?? '24h', arg);
            const wrap = arg === 'contains';
            const list = one?.id === name ? [one.item] : (filled.get(name) || []).filter(x => !arg || wrap || x.kind === arg);
            if(!list.length) { empty = true; return ''; }
            keys.push(...list.map(x => x.kind ? `${name}:${x.kind}` : name));
            return list.map(x => wrap ? adapter.contains(x.raw) : x.text).join(', ');
        });
        if(empty) return null;
        keys.forEach(k => used.add(k));
        return out;
    };

    const lines = [];
    variant.lines.forEach(line => {
        if(!met(line)) return;
        const clauses = line.any || line.all;
        if(!clauses) {
            const out = fill(line.t);
            if(out !== null) lines.push(out);
            return;
        }
        const parts = clauses.filter(met).flatMap(c => c.each ? (filled.get(c.each) || []).map(item => fill(c.t, { id: c.each, item })) : [fill(c.t)])
            .filter(x => x !== null);
        if(!parts.length) return;
        const head = fill(line.t), end = line.end ? fill(line.end) : '';
        if(head === null || end === null) return;
        const join = (adapter.join || { any: ' or ', all: ' and ' })[line.any ? 'any' : 'all'];
        lines.push([head, parts.join(join), end].filter(Boolean).join(' '));
    });

    // A value that no line used must not look as if it narrowed the query.
    paramsFor(recipe, platform).forEach(p => {
        const list = filled.get(p.id);
        if(!list) return;
        const missed = [...new Set(list.map(x => x.kind ? `${p.id}:${x.kind}` : p.id))].filter(k => !used.has(k));
        missed.forEach(k => {
            const kind = k.split(':')[1];
            const what = kind ? `the ${kind.toUpperCase()} values of ${p.label}` : p.label;
            notes.push(`NOT filtered by ${what}: this query has no place for it`);
            warnings.push(`${p.label}: ${kind ? `${kind.toUpperCase()} values are` : 'these values are'} not searched by this query.`);
        });
    });
    lines.splice(adapter.notesAfterFirstLine ? 1 : 0, 0, ...notes.map(n => adapter.comment(n)));

    const banned = bannedIn(PLATFORMS[platform].lang, lines.join('\n'));
    if(banned) return { lines: [], text: '', warnings: [`This query is not shown because it is not read-only: ${banned}.`] };
    return { lines, text: lines.join('\n'), warnings };
}
