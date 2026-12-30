// === JS: Language Adapters ===
// All escaping is here. Every value that enters a query goes through one of these functions.
// KQL strings: https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/string
// XQL strings: https://cortex-docs.paloaltonetworks.com/cortex-xdr/reference-and-developer-docs/cortex-xdr-xql/get-started-with-xql/understanding-string-manipulation-in-xql
// Both checked 2026-12-30.
const LINE_BREAKS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;

// A range from a listed preset such as '7d', or { from, to } as 'YYYY-MM-DDTHH:MM' in UTC. null if it is neither.
// The result is rebuilt from parsed numbers, never from the typed text.
function parseRange(value) {
    if(typeof value === 'string') {
        const m = value.match(/^([1-9]\d{0,3})(m|h|d)$/);
        return m ? { amount: Number(m[1]), unit: m[2] } : null;
    }
    const date = s => {
        const m = String(s ?? '').match(/^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::\d\d)?$/);
        if(!m) return null;
        const [y, mo, d, h, mi] = m.slice(1).map(Number);
        const t = new Date(Date.UTC(y, mo - 1, d, h, mi));
        return y >= 1970 && t.getUTCMonth() === mo - 1 && t.getUTCDate() === d && h < 24 && mi < 60 ? t : null;
    };
    const from = date(value?.from), to = date(value?.to);
    return from && to && from < to ? { from: from.toISOString().slice(0, 19), to: to.toISOString().slice(0, 19) } : null;
}

function identifier(name) {
    if(typeof name !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(name)) throw new Error('not a valid table or dataset name');
    return name;
}
const comment = text => '// ' + String(text).replace(LINE_BREAKS, ' ');

const KQL_ESCAPES = { '\\': '\\\\', '"': '\\"', '\n': '\\n', '\r': '\\r', '\t': '\\t' };
const XQL_ESCAPES = { ...KQL_ESCAPES, '\b': '\\b', '\f': '\\f' };

const ADAPTERS = {
    kql: {
        wildcard: false, // * in a string is an ordinary character
        string(value) {
            // Anything that could break the line or hide itself is written as \uXXXX.
            return '"' + String(value).replace(/[\\"\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
                c => KQL_ESCAPES[c] || `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`) + '"';
        },
        list(values) { return values.map(v => this.string(v)).join(', '); },
        regex(value) { return this.string(value); },
        timeRange(value, column) {
            const r = parseRange(value);
            if(!r) throw new Error('not a valid time range');
            const col = identifier(column);
            return r.unit ? `${col} > ago(${r.amount}${r.unit})` : `${col} between (datetime(${r.from}Z) .. datetime(${r.to}Z))`;
        },
        window(value, column) { return this.timeRange(value, column); }, // a condition, as the range already is
        identifier, comment
    },
    xql: {
        wildcard: true, // * in a string matches anything, also inside in (...)
        // In "..." a backslash is a plain character, but \" is a quote. So a value with a quote, or one that ends in a
        // backslash, is written in """...""", where escapes are processed.
        string(value) {
            const s = String(value);
            if(!s.includes('"') && !s.endsWith('\\') && !badChar(s)) return `"${s}"`;
            const body = s.replace(/[\\"\b\f\n\r\t]/g, c => XQL_ESCAPES[c]);
            if(badChar(body)) throw new Error('XQL has no escape for a character in this value');
            return `"""${body}"""`;
        },
        list(values) { return values.map(v => this.string(v)).join(', '); },
        regex(value) { return this.string(value); },
        timeRange(value) {
            const r = parseRange(value);
            if(!r) throw new Error('not a valid time range');
            if(r.unit) return `timeframe = ${r.amount}${r.unit}`;
            const stamp = s => `"${s.replace('T', ' ')} UTC"`;
            return `timeframe between ${stamp(r.from)} and ${stamp(r.to)}`;
        },
        // A condition on a column, for a window inside the query's range.
        // https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/timestamp_diff (and parse_timestamp)
        window(value, column) {
            const r = parseRange(value);
            if(!r) throw new Error('not a valid time range');
            const col = identifier(column);
            if(r.unit) return `timestamp_diff(current_time(), ${col}, "${{ m: 'MINUTE', h: 'HOUR', d: 'DAY' }[r.unit]}") < ${r.amount}`;
            const stamp = s => `parse_timestamp("%Y-%m-%d %H:%M:%S", "${s.replace('T', ' ')}")`;
            return `${col} >= ${stamp(r.from)} and ${col} <= ${stamp(r.to)}`;
        },
        identifier, comment
    }
};

// === JS: Read-only Scan ===
// Splits a query into code and literals. code is the query with every string as "" and comments removed.
function lexQuery(lang, text) {
    let code = '', i = 0, markInLiteral = false;
    const literal = (end, repl) => {
        if(text.slice(i, end).includes(MARK)) markInLiteral = true;
        code += repl; i = end;
    };
    const fail = error => ({ code, error, markInLiteral });
    // The index after the closing quote, or -1. escapes(j) gives how many characters an escape at j takes.
    const close = (j, quote, escapes) => {
        while(j < text.length) {
            const skip = escapes(j);
            if(skip) { j += skip; continue; }
            if(text.startsWith(quote, j)) return j + quote.length;
            if(quote.length === 1 && text[j] === '\n') return -1;
            j++;
        }
        return -1;
    };
    const backslash = j => text[j] === '\\' ? 2 : 0;
    while(i < text.length) {
        const c = text[i];
        let end = null, repl = '""';
        if(text.startsWith('//', i)) { const nl = text.indexOf('\n', i); end = nl < 0 ? text.length : nl; repl = ' '; }
        else if(lang === 'xql') {
            if(text.startsWith('/*', i)) { const at = text.indexOf('*/', i + 2); end = at < 0 ? -1 : at + 2; repl = ' '; }
            else if(text.startsWith('"""', i)) end = close(i + 3, '"""', backslash);
            else if(c === '"') end = close(i + 1, '"', j => text.startsWith('\\"', j) ? 2 : 0);
        } else {
            if(text.startsWith('```', i)) end = close(i + 3, '```', () => 0);
            else if(c === '@' && (text[i + 1] === '"' || text[i + 1] === "'")) { const q = text[i + 1]; end = close(i + 2, q, j => text.startsWith(q + q, j) ? 2 : 0); }
            else if(c === '"' || c === "'") end = close(i + 1, c, backslash);
        }
        if(end === null) { code += c; i++; continue; }
        if(end < 0) return fail('a string or comment is not closed');
        literal(end, repl);
    }
    return { code, error: '', markInLiteral };
}

// Plugins that only reshape or group the rows they are given. Others can send or fetch data.
// https://learn.microsoft.com/en-us/kusto/query/evaluate-operator
const SAFE_PLUGINS = ['autocluster', 'bag_unpack', 'basket', 'dcount_intersect', 'diffpatterns', 'diffpatterns_text', 'ipv4_lookup', 'ipv6_lookup', 'narrow', 'pivot', 'preview', 'rolling_percentile', 'rows_near', 'schema_merge', 'sequence_detect'];
const BANNED = {
    kql: [
        // https://learn.microsoft.com/en-us/kusto/management/ : management commands start with a dot.
        [/(^|[\n;|])\s*\.(?!\.)/, 'a management command (a statement that starts with a dot)'],
        [/<\|/, 'a management command (<|)'],
        [/\bexternal(data|_table)\b/i, 'externaldata or external_table (reads from an outside address)'],
        [/\b(cluster|database|workspace|app|adx|arg)\s*\(/i, 'a query of another cluster, workspace, or resource']
    ],
    // https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/stages/stages-list
    xql: [
        [/\btarget\b/i, 'the target stage (writes a dataset or lookup)'],
        [/\bcall\b/i, 'the call stage (runs a saved query that cannot be checked)'],
        [/\btag\b/i, 'the tag stage (adds tags)']
    ]
};

// Why the query is not read-only, or '' if nothing banned was found. A best effort, not a proof.
function bannedIn(lang, text) {
    const { code, error } = lexQuery(lang, String(text));
    if(error) return error;
    const found = BANNED[lang].find(([rx]) => rx.test(code));
    if(found) return found[1];
    if(lang === 'kql') {
        for(const m of code.matchAll(/\bevaluate\b((?:\s+hint\.[\w.]+\s*=\s*\w+)*)\s*(\w*)/gi)) {
            if(!SAFE_PLUGINS.includes(m[2].toLowerCase())) return `the plugin "${m[2]}" (only plugins that reshape results are allowed)`;
        }
    }
    return '';
}
