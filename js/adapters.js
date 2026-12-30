// === JS: Language Adapters ===
// All escaping is here. Every value that enters a query goes through one of these functions.
// KQL strings: https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/string
// XQL strings: https://cortex-docs.paloaltonetworks.com/cortex-xdr/reference-and-developer-docs/cortex-xdr-xql/get-started-with-xql/understanding-string-manipulation-in-xql
// SPL quoting and backslashes: https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.0/search-commands/search
// SPL comments: https://help.splunk.com/en/splunk-enterprise/search/search-manual/9.4/using-the-search-app/add-comments-to-searches
// All checked 2026-12-30.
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

// Seconds since 1970 of a UTC time such as 2026-12-01T00:00:00.
const epoch = s => Date.parse(`${s}Z`) / 1000;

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
    },
    spl: {
        wildcard: true, // * in a searched string matches anything and cannot be escaped
        join: { any: ' OR ', all: ' AND ' }, // the search command reads lowercase "or" as a word to look for
        notesAfterFirstLine: true, // a comment before a generating command fails the search
        // Inside quotes, \" is a quote and \\ a backslash. Everything else, backticks and pipes included, is plain.
        string(value) {
            const s = String(value);
            if(badChar(s)) throw new Error('SPL has no escape for a character in this value');
            return `"${s.replace(/[\\"]/g, '\\$&')}"`;
        },
        list(values) { return values.map(v => this.string(v)).join(', '); },
        regex(value) { return this.string(value); }, // \\ becomes \ again before the regex is read
        contains(value) { return this.string(`*${value}*`); },
        timeRange(value) {
            const r = parseRange(value);
            if(!r) throw new Error('not a valid time range');
            return r.unit ? `earliest=-${r.amount}${r.unit}` : `earliest=${epoch(r.from)} latest=${epoch(r.to)}`;
        },
        window(value, column) {
            const r = parseRange(value);
            if(!r) throw new Error('not a valid time range');
            const col = identifier(column);
            return r.unit ? `${col}>=relative_time(now(), "-${r.amount}${r.unit}")` : `${col}>=${epoch(r.from)} AND ${col}<=${epoch(r.to)}`;
        },
        // An index or source type, unquoted, so only characters that cannot end it. A trailing * is a wildcard.
        identifier(name) {
            if(typeof name !== 'string' || !/^(?:\*|[A-Za-z0-9_][A-Za-z0-9_:.-]{0,127}\*?)$/.test(name)) throw new Error('not a valid index or source type name');
            return name;
        },
        comment: text => '```' + String(text).replace(LINE_BREAKS, ' ').replace(/`/g, "'") + '```'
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
        // Outside a string, a backslash in SPL escapes the next character, a quote included.
        if(lang === 'spl' && c === '\\') { code += text.slice(i, i + 2); i += 2; continue; }
        if(lang === 'spl') {
            if(text.startsWith('```', i)) { end = close(i + 3, '```', () => 0); repl = ' '; }
            else if(c === '"') end = close(i + 1, '"', backslash);
        }
        else if(text.startsWith('//', i)) { const nl = text.indexOf('\n', i); end = nl < 0 ? text.length : nl; repl = ' '; }
        else if(lang === 'xql') {
            if(text.startsWith('/*', i)) { const at = text.indexOf('*/', i + 2); end = at < 0 ? -1 : at + 2; repl = ' '; }
            else if(text.startsWith('"""', i)) end = close(i + 3, '"""', backslash);
            else if(c === '"') end = close(i + 1, '"', j => text.startsWith('\\"', j) ? 2 : 0);
        } else {
            // ~~~ is not on the docs page, but is read as a second multi-line delimiter, so the scan cannot be misled by it.
            if(text.startsWith('```', i) || text.startsWith('~~~', i)) end = close(i + 3, text.slice(i, i + 3), () => 0);
            else if(c === '@' && (text[i + 1] === '"' || text[i + 1] === "'")) { const q = text[i + 1]; end = close(i + 2, q, j => text.startsWith(q + q, j) ? 2 : 0); }
            else if(c === '"' || c === "'") end = close(i + 1, c, backslash);
        }
        // SPL and XQL quote field names with ' or `. A double quote or a pipe between such marks could be read either
        // way, hiding a command from the scan, so it is refused.
        if(end === null && lang !== 'kql' && (c === "'" || c === '`')) {
            const at = text.indexOf(c, i + 1);
            if(at > 0 && /["|]/.test(text.slice(i + 1, at).split('\n')[0])) return fail("a quote or pipe between ' or ` marks cannot be checked");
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

// SPL commands that only read and reshape results. Anything else is refused, so a command that writes, sends, or
// runs code cannot slip through a list of banned words. Risky commands:
// https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/9.4/best-practices-for-splunk-platform-security/spl-safeguards-for-risky-commands
const SAFE_COMMANDS = ['bin', 'chart', 'convert', 'dedup', 'eval', 'eventstats', 'fields', 'fillnull', 'head', 'iplocation', 'mvexpand', 'rare', 'regex', 'rename', 'reverse', 'rex', 'search', 'sort', 'spath', 'stats', 'streamstats', 'table', 'tail', 'timechart', 'top', 'transaction', 'where'];
function bannedInSpl(code) {
    if(code.includes('`')) return 'a macro (backticks), which cannot be checked';
    if(/[[\]]/.test(code)) return 'a subsearch ([ ]), which can run any command';
    // What comes before the first pipe is a search, unless the query starts with a pipe.
    const other = code.split('|').slice(1).map(s => s.trim().split(/[\s(]/)[0]).find(name => !SAFE_COMMANDS.includes(name.toLowerCase()));
    return other === undefined ? '' : `the command "${other}" (only commands that read and reshape results are allowed)`;
}

// Why the query is not read-only, or '' if nothing banned was found. A best effort, not a proof.
function bannedIn(lang, text) {
    const { code, error } = lexQuery(lang, String(text));
    if(error) return error;
    if(lang === 'spl') return bannedInSpl(code);
    const found = BANNED[lang].find(([rx]) => rx.test(code));
    if(found) return found[1];
    if(lang === 'kql') {
        for(const m of code.matchAll(/\bevaluate\b((?:\s+hint\.[\w.]+\s*=\s*\w+)*)\s*(\w*)/gi)) {
            if(!SAFE_PLUGINS.includes(m[2].toLowerCase())) return `the plugin "${m[2]}" (only plugins that reshape results are allowed)`;
        }
    }
    return '';
}
