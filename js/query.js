// === JS: Query Rendering ===
const paramsFor = (recipe, platform) => recipe.params.filter(p => !p.platforms || p.platforms.includes(platform));

// values[paramId]: a list of { v, pattern } for value parameters, a boolean for toggles, and a preset name or
// { preset: 'custom', from, to } for time. Returns the query and what the user should know about it.
function renderQuery(recipe, platform, values = {}) {
    const variant = recipe.variants[platform];
    const adapter = ADAPTERS[PLATFORMS[platform].lang];
    const warnings = [], notes = [], filled = new Map(), active = new Set();
    let time = '7d';

    paramsFor(recipe, platform).forEach(p => {
        const value = values[p.id];
        if(p.type === 'toggle') { if(value === true) active.add(p.id); return; }
        if(p.type === 'timerange') {
            time = p.default;
            const chosen = isObject(value) ? { from: value.from, to: value.to } : value;
            if(chosen === undefined) return;
            if(parseRange(chosen)) time = chosen;
            else warnings.push(`Enter a start and an end time, start first. The query uses ${TIME_PRESETS[p.default].toLowerCase()} until then.`);
            return;
        }
        const items = p.list ? (value || []) : (value || []).slice(0, 1);
        if(!items.length) return;
        const out = [];
        let wild = 0;
        items.forEach(({ v, pattern }) => {
            if(v.includes('*') && adapter.wildcard && !pattern) { wild++; return; }
            try { out.push(p.type === 'regex' ? adapter.regex(v) : adapter.string(v)); }
            catch(e) { warnings.push(`${p.label}: ${showCodes(v)} is left out. ${e.message}.`); }
        });
        if(wild) warnings.push(`${p.label}: ${wild === 1 ? 'a value with * is' : `${wild} values with * are`} left out, because * matches anything here. Mark it as a pattern to use it.`);
        if(!adapter.wildcard && items.some(x => x.v.includes('*'))) warnings.push(`${p.label}: * is matched as an ordinary character here, not as a wildcard.`);
        if(out.length) { filled.set(p.id, out.join(', ')); active.add(p.id); }
        else notes.push(`NOT filtered by ${p.label}: every value was left out`);
        if(out.length > LIMITS.warnValues) warnings.push(`${p.label}: ${out.length} values. A watchlist or lookup table works better for long lists.`);
        if(p.type === 'url' && items.some(x => mayHoldSecret(x.v))) warnings.push(`${p.label}: a URL holds a query or login part that may be a secret. Your SIEM keeps query history.`);
        if(p.type === 'process') warnings.push(`${p.label}: command lines can hold passwords or tokens. Your SIEM keeps query history.`);
    });

    const met = c => c === undefined || [].concat(c).every(id => active.has(id));
    const lines = [];
    variant.lines.forEach(line => {
        if(!met(line.when) || (line.unless !== undefined && [].concat(line.unless).some(id => active.has(id)))) return;
        let empty = false;
        const out = line.t.replace(PLACEHOLDER, (all, inner) => {
            const [name, arg] = inner.split(':');
            if(name === 'table') return adapter.identifier(arg);
            if(name === 'time') return adapter.timeRange(time, arg);
            if(!filled.has(name)) { empty = true; return ''; }
            return filled.get(name);
        });
        if(!empty) lines.push(out);
    });
    lines.unshift(...notes.map(n => adapter.comment(n)));

    const banned = bannedIn(PLATFORMS[platform].lang, lines.join('\n'));
    if(banned) return { lines: [], text: '', warnings: [`This query is not shown because it is not read-only: ${banned}.`] };
    return { lines, text: lines.join('\n'), warnings };
}
