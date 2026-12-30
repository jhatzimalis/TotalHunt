// === JS: Handoff & Deep Links ===
// The contract is ECOSYSTEM.md section 2. A packet, from a window or the clipboard, is hostile until cleaned, and
// nothing in it is applied before the user chooses Use. Packets hold case data: they stay in memory.
const PACKET_FROM = new Set(['totalosint', 'totaltriage', 'totalhunt']);
const VERDICTS = new Set(['Untriaged', 'Malicious', 'Suspicious', 'Low-Suspicion', 'Clean', 'Unknown']);
const ENTITY_SUBS = {
    ip: ['IPv4', 'IPv6'], domain: ['Domain', 'URL'], hash: ['MD5', 'SHA-1', 'SHA-256'], email: ['Email'], cve: ['CVE'],
    user: [], host: [], process: [], file: []
};
const PACKET_LIMITS = { size: 1000000, entities: 1000, note: 10000 };

// Whether a value is exactly one entity of its declared type.
function fitsEntity(type, sub, v) {
    if(type === 'ip') return isIp(v) && (!sub || (sub === 'IPv4') === IPV4_ONLY.test(v));
    if(type === 'domain') {
        const url = isUrl(v), domain = isDomainName(v) && !v.includes('*');
        return sub === 'URL' ? url : sub === 'Domain' ? domain : url || domain;
    }
    if(type === 'hash') return isHash(v) && (!sub || { 'MD5': 32, 'SHA-1': 40, 'SHA-256': 64 }[sub] === v.length);
    if(type === 'email') return isEmail(v);
    if(type === 'cve') return /^CVE-\d{4}-\d{4,19}$/i.test(v);
    if(type === 'user' || type === 'host') return TYPE_CHECKS[type](v);
    return v === trimSpaces(v); // process and file: any one line
}

// A clean copy of a packet (an object, or its JSON text), or an Error that says why it is refused. Known keys only.
function cleanPacket(data) {
    const fail = msg => { throw new Error(`The handoff was refused: ${msg}.`); };
    let text, j;
    try { text = typeof data === 'string' ? data : JSON.stringify(data); } catch(e) { fail('it cannot be read'); }
    if(typeof text !== 'string') fail('it cannot be read');
    if(text.length > PACKET_LIMITS.size) fail('it is too large (limit 1 MB)');
    try { j = JSON.parse(text); } catch(e) { fail('it is not valid JSON'); }
    if(!isObject(j) || j.app !== 'total' || j.kind !== 'handoff') fail('it is not a handoff packet');
    if(j.v !== 1) fail('its version is not one this copy of TotalHunt knows');
    if(!PACKET_FROM.has(j.from)) fail('the sender is not a known app');
    const isNote = n => n === undefined || (typeof n === 'string' && n.length <= PACKET_LIMITS.note);
    if(!isNote(j.note)) fail('its note is not valid');
    if(!Array.isArray(j.entities) || j.entities.length > PACKET_LIMITS.entities) fail(`entities must be a list of at most ${PACKET_LIMITS.entities}`);

    const res = { from: j.from, note: j.note || '', entities: [], target: {}, skipped: 0, rejected: 0 };
    // Only IDs this copy has are kept. An ID of the right shape is kept apart, to say which recipe to add.
    const target = isObject(j.target) ? j.target : {};
    if(typeof target.recipe === 'string') {
        if(app.recipes.has(target.recipe)) res.target.recipe = target.recipe;
        else if(isRecipeId(target.recipe)) res.target.missing = target.recipe;
    }
    if(typeof target.platform === 'string' && Object.hasOwn(PLATFORMS, target.platform)) res.target.platform = target.platform;

    const seen = new Set();
    j.entities.forEach(e => {
        if(!isObject(e) || typeof e.type !== 'string') return res.rejected++;
        if(!Object.hasOwn(ENTITY_SUBS, e.type)) return res.skipped++;
        const sub = e.sub === undefined || e.sub === '' ? '' : e.sub;
        const verdict = e.verdict === undefined || e.verdict === '' ? '' : e.verdict;
        const v = e.value;
        if((sub !== '' && !ENTITY_SUBS[e.type].includes(sub)) || (verdict !== '' && !VERDICTS.has(verdict)) || !isNote(e.note)
            || typeof v !== 'string' || !v || v.length > LIMITS.value || badChar(v) || !fitsEntity(e.type, sub, v)) return res.rejected++;
        const key = `${e.type}\n${v}`;
        if(seen.has(key)) return;
        seen.add(key);
        res.entities.push({ type: e.type, sub, value: v, verdict, note: e.note || '' });
    });
    return res;
}

// --- Entities to inputs ---
// The parameters of a recipe that an entity could go into, best first.
function paramsForEntity(params, { type, sub, value }) {
    const of = t => params.filter(p => p.type === t);
    const email = of('email');
    let found = [];
    if(type === 'ip' || type === 'host' || type === 'hash') found = of(type);
    else if(type === 'domain') found = of(sub === 'URL' || isUrl(value) ? 'url' : 'domain');
    else if(type === 'email') found = [...of('user'), ...email];
    // A user is one of ours, so it is a recipient before it is a sender.
    else if(type === 'user') found = [...of('user'), ...email.filter(p => p.id === 'recipients'), ...email];
    else if(type === 'process') found = [...of('process'), ...of('file')];
    else if(type === 'file') found = [...of('file'), ...of('process')];
    // "accounts" hold bare names, so a user principal name would match nothing.
    found = found.filter(p => !(p.id === 'accounts' && value.includes('@')));
    // The search recipe takes anything.
    return [...found, ...params.filter(p => p.id === 'terms' && p.type === 'text')];
}

function mapEntities(recipe, platform, entities) {
    const params = paramsFor(recipe, platform).filter(p => p.type !== 'toggle' && p.type !== 'timerange');
    const fills = new Map(), unplaced = [];
    entities.forEach(entity => {
        const placed = paramsForEntity(params, entity).some(p => {
            const list = fills.get(p.id) || [];
            if(list.length >= (p.list ? LIMITS.values : 1)) return false;
            const { value } = checkValue(entity.value, p.type);
            if(!value) return false;
            if(!list.includes(value)) fills.set(p.id, [...list, value]);
            return true;
        });
        if(!placed) unplaced.push(entity);
    });
    return { fills, unplaced, placed: entities.length - unplaced.length };
}

// --- Receiving ---
let packet = null; // the one waiting for Use or Ignore

const APP_NAMES = { totalosint: 'TotalOSINT', totaltriage: 'TotalTriage', totalhunt: 'TotalHunt' };
const platformFor = recipe => packet.target.platform && recipe.variants[packet.target.platform] ? packet.target.platform : platformOf(recipe);

function receivePacket(data) {
    let clean;
    try { clean = cleanPacket(data); } catch(e) { return showToast(e.message, 'error'); }
    if(!clean.entities.length && !clean.target.recipe && !clean.target.missing) return showToast('The handoff held nothing TotalHunt can use.', 'warning');
    packet = clean;
    renderPacket();
    openDialog('packet-modal');
}

function renderPacket() {
    const fit = recipe => mapEntities(recipe, platformFor(recipe), packet.entities).placed;
    const entries = [...app.recipes.values()].map(x => ({ recipe: x.recipe, n: fit(x.recipe) }));
    // The recipe asked for, else the one on screen if anything fits it, else the one that takes the most.
    let chosen = packet.target.recipe;
    if(!chosen) {
        const best = [...entries].sort((a, b) => b.n - a.n)[0];
        chosen = current() && fit(current().recipe) ? app.recipeId : best?.n ? best.recipe.id : app.recipeId;
    }
    byId('packet-from').textContent = `It says it is from ${APP_NAMES[packet.from]}. Nothing is filled in until you choose Use.`;
    const problems = [];
    if(packet.target.missing) problems.push(`It asks for the recipe ${packet.target.missing}, which this copy does not have. Add it in Settings, or pick another below.`);
    if(packet.rejected) problems.push(`Values refused because they are not valid: ${packet.rejected}`);
    if(packet.skipped) problems.push(`Values skipped because TotalHunt does not know their type: ${packet.skipped}`);
    byId('packet-problems').replaceChildren(...problems.map(t => h('li', {}, t)));
    const shown = packet.entities.slice(0, 200);
    byId('packet-entities').replaceChildren(...shown.map(e => h('li', {},
        h('span', { class: 'tag' }, e.sub || e.type), ' ', h('code', {}, showCodes(app.suite.defang && ['ip', 'domain', 'email', 'user'].includes(e.type) ? defang(e.value) : e.value)),
        e.verdict && h('span', { class: 'text-muted' }, ` ${e.verdict}`),
        e.note && h('div', { class: 'text-muted' }, showCodes(app.suite.defang ? defang(e.note) : e.note)))),
        ...(packet.entities.length > shown.length ? [h('li', {}, `and ${packet.entities.length - shown.length} more`)] : []));
    byId('packet-note').textContent = packet.note && showCodes(app.suite.defang ? defang(packet.note) : packet.note);
    const select = byId('packet-recipe');
    select.replaceChildren(...entries.map(({ recipe, n }) => h('option', { value: recipe.id }, packet.entities.length ? `${recipe.title} (${n} of ${packet.entities.length} fit)` : recipe.title)));
    select.value = chosen;
}

function usePacket() {
    const id = byId('packet-recipe').value;
    if(!packet || !app.recipes.has(id)) return;
    const { recipe } = app.recipes.get(id), platform = platformFor(recipe);
    const { fills, unplaced } = mapEntities(recipe, platform, packet.entities);
    packet = null;
    closeDialog('packet-modal');
    app.settings.platform = platform;
    const values = valuesOf(id);
    fills.forEach((list, paramId) => {
        values[paramId] = list.map(v => ({ v, pattern: false }));
        delete rejectedOf(id)[paramId];
    });
    byId('inputs').replaceChildren(); // text typed for the old values must not be carried over
    openRecipe(id);
    if(unplaced.length) showToast(`${unplaced.length} value${unplaced.length === 1 ? ' has' : 's have'} no field in this recipe and ${unplaced.length === 1 ? 'was' : 'were'} left out.`, 'warning');
}

function ignorePacket() {
    packet = null;
    closeDialog('packet-modal');
}

const looksLikePacket = text => /^\s*\{/.test(text) && /"app"\s*:\s*"total"/.test(text);

// Over http(s) both sides must be this origin. From disk the origin is "null", and messages are posted to "*".
const fromDisk = () => location.protocol === 'file:';
const originOk = origin => fromDisk() ? origin === 'null' || origin === 'file://' : origin === location.origin;
const targetOrigin = () => fromDisk() ? '*' : location.origin;

// Listens for one packet from the window that opened this one, for a short time.
function startReceiving() {
    const opener = window.opener;
    if(!opener) return;
    let timer = 0;
    const stop = () => {
        window.removeEventListener('message', receive);
        clearTimeout(timer);
        window.opener = null;
    };
    const receive = e => {
        if(e.source !== opener || !originOk(e.origin) || !isObject(e.data) || e.data.kind !== 'handoff') return;
        stop();
        receivePacket(e.data);
    };
    window.addEventListener('message', receive);
    timer = setTimeout(stop, HANDOFF.timeout);
    opener.postMessage({ app: 'total', v: 1, kind: 'ready' }, targetOrigin());
}

// --- Sending to TotalOSINT ---
// Where TotalOSINT is, or null if the address in Settings must not be opened. It is checked every time.
function siblingUrl(setting, base = location.href) {
    const page = new URL(base);
    const disk = page.protocol === 'file:';
    let url;
    try { url = new URL(setting || (disk ? '../TotalOSINT/index.html' : '../TotalOSINT/'), page); } catch(e) { return null; }
    // From disk the packet is posted to "*", so never a web address, and not a network share either.
    if(disk) return url.protocol === 'file:' && !url.host ? url.href : null;
    return url.origin === page.origin ? url.href : null;
}

// The values on screen that TotalOSINT can look up.
function lookupEntities() {
    const entry = current();
    if(!entry) return [];
    const found = new Map();
    paramsFor(entry.recipe, platformOf(entry.recipe)).forEach(p => {
        if(!['ip', 'domain', 'url', 'hash', 'email', 'user'].includes(p.type)) return;
        (valuesOf(entry.recipe.id)[p.id] || []).forEach(({ v }) => {
            if(v.includes('*')) return;
            const e = p.type === 'ip' ? { type: 'ip', sub: IPV4_ONLY.test(v) ? 'IPv4' : 'IPv6' }
                : p.type === 'domain' ? { type: 'domain', sub: 'Domain' }
                : p.type === 'url' ? { type: 'domain', sub: 'URL' }
                : p.type === 'hash' ? { type: 'hash', sub: { 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256' }[v.length] }
                : isEmail(v) ? { type: 'email', sub: 'Email' } : null;
            if(e) found.set(`${e.type}\n${v}`, { ...e, value: v });
        });
    });
    return [...found.values()].slice(0, PACKET_LIMITS.entities);
}

let stopSending = () => {};

function clearHandoffNote() {
    stopSending();
    byId('handoff-note').replaceChildren();
    byId('handoff-note').classList.add('hidden');
}
function offerCopy(message, data) {
    const note = byId('handoff-note');
    note.classList.remove('hidden');
    note.replaceChildren(h('span', {}, message), h('button', { class: 'chip-btn', onclick: async () => {
        const copied = await writeClipboard(JSON.stringify(data));
        showToast(copied ? 'Copied. Paste it into TotalOSINT.' : 'Copy failed', copied ? 'success' : 'error');
    } }, 'Copy instead'));
}

function sendToOsint() {
    commitDrafts();
    clearHandoffNote();
    const entities = lookupEntities();
    if(!entities.length) return showToast('There are no IP addresses, domains, URLs, hashes, or email addresses to look up.', 'warning');
    const data = { app: 'total', v: 1, kind: 'handoff', from: 'totalhunt', entities, note: '' };
    const url = siblingUrl(app.settings.osintUrl);
    if(!url) return offerCopy('The TotalOSINT address in Settings cannot be opened from this page.', data);
    // The one window.open without noopener: the two apps talk through it.
    const child = window.open(url, '_blank');
    if(!child) return offerCopy('The browser did not open TotalOSINT.', data);
    let timer = 0;
    const receive = e => {
        if(e.source !== child || !originOk(e.origin) || e.data?.app !== 'total' || e.data.v !== 1 || e.data.kind !== 'ready') return;
        stopSending();
        child.postMessage(data, targetOrigin());
        showToast(`Sent to TotalOSINT: ${entities.length} value${entities.length === 1 ? '' : 's'}.`, 'success');
    };
    stopSending = () => { window.removeEventListener('message', receive); clearTimeout(timer); };
    window.addEventListener('message', receive);
    timer = setTimeout(() => { stopSending(); offerCopy('TotalOSINT did not answer.', data); }, HANDOFF.timeout);
}

// --- Deep links ---
// #r=<recipe-id>&p=<platform-id>. Links carry public IDs only, never values.
function applyDeepLink() {
    const link = new URLSearchParams(location.hash.slice(1));
    const id = link.get('r'), platform = link.get('p');
    if(id === null && platform === null) return;
    // An ID that is not shaped like one is never put on the page.
    if(id !== null && !app.recipes.has(id)) return showToast(isRecipeId(id) ? `This copy has no recipe "${id}". Add it in Settings.` : 'The link does not name a recipe.', 'warning');
    const known = platform !== null && Object.hasOwn(PLATFORMS, platform);
    if(known) app.settings.platform = platform;
    else if(platform !== null) showToast('The link names a platform TotalHunt does not have.', 'warning');
    openRecipe(id || app.recipeId);
    const recipe = current()?.recipe;
    if(known && recipe && !recipe.variants[platform]) showToast(`This recipe has no ${PLATFORMS[platform].short} query.`, 'warning');
}
