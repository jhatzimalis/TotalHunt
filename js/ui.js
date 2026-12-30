// === JS: UI Rendering ===
// === SHARED: openExternal, mayHoldSecret (TotalOSINT b804b65) ===
// Without noopener, the opened site could send this tab to a fake copy of the app.
function openExternal(url) { window.open(url, '_blank', 'noopener,noreferrer'); }
// A URL whose query, fragment or user part may hold a token or password.
function mayHoldSecret(val) {
    try { const u = new URL(val); return !!(u.username || u.password || u.search || u.hash.includes('=')); } catch(e) { return false; }
}
// === END SHARED ===

// === SHARED: writeClipboard, showToast (TotalOSINT b804b65) ===
// Resolves to true if the text was copied. The fallback covers http pages and denied permission.
async function writeClipboard(txt) {
    try { await navigator.clipboard.writeText(txt); return true; } catch(e) {}
    const focused = document.activeElement;
    const ta = document.createElement('textarea');
    ta.value = txt;
    ta.readOnly = true;
    ta.style.cssText = 'position:fixed; top:0; left:-9999px;';
    document.body.appendChild(ta);
    ta.select();
    let copied = false;
    try { copied = document.execCommand('copy'); } catch(e) {}
    ta.remove();
    if(focused) focused.focus({ preventScroll: true });
    return copied;
}

function showToast(msg, type) {
    const container = document.getElementById('toast-container');
    const t = document.createElement('div');
    t.className = `toast ${type}`;
    t.innerHTML = `<span aria-hidden="true">${type==='success'?'✅':type==='warning'?'⚠️':'❌'}</span> <span>${escapeHTML(msg)}</span>`;
    container.appendChild(t);
    
    requestAnimationFrame(() => {
        requestAnimationFrame(() => { t.classList.add('visible'); });
    });
    
    setTimeout(() => {
        t.classList.remove('visible');
        setTimeout(() => t.remove(), 300);
    }, 3000);
}

// === END SHARED ===

// === JS: DOM Helper ===
// Builds elements with textContent, so no data is ever read as markup.
function h(tag, attrs = {}, ...children) {
    const el = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => {
        if(v === false || v === undefined || v === null) return;
        if(k.startsWith('on')) el.addEventListener(k.slice(2), v);
        else if(k === 'checked' || k === 'value') el[k] = v;
        else el.setAttribute(k, v === true ? '' : v);
    });
    el.append(...children.filter(c => c !== false && c !== null && c !== undefined));
    return el;
}
const byId = id => document.getElementById(id);
// Fields that can hold case data: no spell checker, form restore, or writing assistant.
const PRIVATE_FIELD = { spellcheck: 'false', autocomplete: 'off', autocorrect: 'off', autocapitalize: 'off', 'data-gramm': 'false' };

const current = () => app.recipes.get(app.recipeId);
// For screen readers: changes that are only visible otherwise. The region stays on the page, so it is read out.
const announce = text => { byId('announce').textContent = text; };
// The platforms My environment shows. The one in use stays listed, so a link to a hidden platform still works.
const shownPlatforms = () => Object.keys(PLATFORMS).filter(id => !app.environment.platforms || app.environment.platforms.includes(id) || id === app.settings.platform);
function platformOf(recipe) {
    if(recipe.variants[app.settings.platform]) return app.settings.platform;
    return shownPlatforms().find(id => recipe.variants[id]) || Object.keys(recipe.variants)[0];
}
const valuesOf = id => app.values[id] || (app.values[id] = {});
const rejectedOf = id => app.rejected[id] || (app.rejected[id] = {});

// Keeps the focus where it was when a list is rebuilt. Controls carry a data-key.
function keepFocus(container, build) {
    const key = container.contains(document.activeElement) ? document.activeElement.dataset.key : null;
    build();
    if(key) focusKey(container, key);
}
function focusKey(container, key) {
    const el = [...container.querySelectorAll('[data-key]')].find(x => x.dataset.key === key);
    if(el) el.focus({ preventScroll: true });
    return !!el;
}

// === JS: Recipe List ===
function renderRecipeList() {
    const list = byId('recipe-list');
    keepFocus(list, () => {
        const found = searchRecipes(app.filter.text, app.filter.have);
        const item = r => {
            const fav = app.favorites.includes(r.id), custom = app.recipes.get(r.id).custom;
            return h('li', { class: `recipe-item${r.id === app.recipeId ? ' active' : ''}` },
                h('button', { class: 'recipe-open', 'data-key': `open:${r.id}`, 'aria-current': r.id === app.recipeId ? 'true' : false, onclick: () => pickRecipe(r.id) },
                    h('span', {}, r.title), custom && h('span', { class: 'tag' }, 'Custom')),
                h('button', { class: `icon-btn fav${fav ? ' on' : ''}`, 'data-key': `fav:${r.id}`, 'aria-pressed': String(fav), 'aria-label': `Favorite: ${r.title}`, title: 'Favorite', onclick: () => toggleFavorite(r.id) }, fav ? '★' : '☆'));
        };
        const groups = [];
        const favorites = found.filter(r => app.favorites.includes(r.id));
        if(favorites.length && !app.filter.text) groups.push(['Favorites', favorites]);
        Object.entries(AREAS).forEach(([area, label]) => {
            const items = found.filter(r => areaOf(r) === area && !(groups[0]?.[0] === 'Favorites' && app.favorites.includes(r.id)));
            if(items.length) groups.push([label, items]);
        });
        // A search shows one ranked list.
        const shown = app.filter.text ? (found.length ? [['Matches', found]] : []) : groups;
        list.replaceChildren(...(shown.length ? shown.map(([label, items]) => h('section', {}, h('h3', {}, label), h('ul', {}, ...items.map(item))))
            : [h('p', { class: 'empty-hint' }, 'No recipe matches. Try other words, or choose All.'),
                app.recipes.has(SEARCH_RECIPE) && h('button', { class: 'chip-btn empty-action', onclick: () => pickRecipe(SEARCH_RECIPE) }, 'Search every table instead')].filter(Boolean)));
    });
    document.querySelectorAll('#have-filter button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.have === app.filter.have)));
}

function toggleFavorite(id) {
    app.favorites = app.favorites.includes(id) ? app.favorites.filter(x => x !== id) : [...app.favorites, id];
    save('favorites');
    renderRecipeList();
}

function openRecipe(id, carry = false) {
    if(!app.recipes.has(id)) return showToast(`This copy has no recipe "${showCodes(id)}". Add it in Settings.`, 'warning');
    // Following "next" keeps what was filled in, for parameters with the same name and type.
    const from = current();
    if(carry && from) {
        const to = valuesOf(id);
        app.recipes.get(id).recipe.params.forEach(p => {
            if(from.recipe.params.some(q => q.id === p.id && q.type === p.type) && to[p.id] === undefined && valuesOf(app.recipeId)[p.id] !== undefined) to[p.id] = valuesOf(app.recipeId)[p.id];
        });
    }
    if(id !== app.recipeId) clearHandoffNote();
    app.recipeId = id;
    renderRecipeList(); renderRecipe();
}

// In one column the query is below the list, so it is brought into view and takes the focus. next: from "Run next",
// whose link is gone after the redraw.
function pickRecipe(id, next = false) {
    openRecipe(id, next);
    const narrow = window.matchMedia('(max-width: 900px)').matches;
    document.querySelector('.pane-center').scrollTop = 0;
    if(!narrow && !next) return;
    byId('recipe-title').focus({ preventScroll: true });
    if(narrow) byId('recipe-title').scrollIntoView({ block: 'start' });
}

// === JS: Recipe Page ===
function renderAll() {
    if(!app.recipes.has(app.recipeId)) app.recipeId = app.recipes.has(START_RECIPE) ? START_RECIPE : app.recipes.keys().next().value || '';
    renderRecipeList(); renderRecipe();
}

function renderRecipe() {
    const entry = current();
    byId('recipe-title').textContent = entry ? entry.recipe.title : 'No recipes';
    byId('recipe-shows').textContent = entry ? entry.recipe.shows : 'Check that the data files are next to index.html.';
    byId('custom-badge').classList.toggle('hidden', !entry?.custom);
    ['copy-query', 'copy-custom', 'look-up'].forEach(id => byId(id).disabled = !entry);
    if(!entry) return;
    renderPlatforms(); renderInputs(); renderOutput(false); renderAbout();
}

function renderPlatforms() {
    const { recipe } = current(), chosen = platformOf(recipe), box = byId('platform-tabs');
    const shown = new Set([...shownPlatforms(), chosen]);
    keepFocus(box, () => box.replaceChildren(...Object.entries(PLATFORMS).filter(([id]) => shown.has(id)).map(([id, p]) => h('button', {
        class: 'platform-tab', 'data-key': `platform:${id}`, 'aria-pressed': String(id === chosen), disabled: !recipe.variants[id],
        title: recipe.variants[id] ? p.label : `${p.label}: ${recipe.gaps?.[id] || 'this recipe has no query for it'}`, 'aria-label': p.label, onclick: () => setPlatform(id)
    }, p.short))));
}
function setPlatform(id) {
    if(!Object.hasOwn(PLATFORMS, id)) return;
    app.settings.platform = id;
    save('settings');
    renderPlatforms(); renderInputs(); renderOutput(false); renderAbout();
}

// --- Inputs ---
const DEFANGED_TYPES = ['ip', 'domain', 'url', 'email', 'user'];
const displayValue = (v, type) => showCodes(app.suite.defang && DEFANGED_TYPES.includes(type) && (type !== 'user' || v.includes('@')) ? defang(v) : v);
const PLACEHOLDERS = { user: 'name@company.com, or a list', ip: 'IP addresses, one per line or a pasted list', domain: 'example.com', url: 'https://…', hash: 'MD5, SHA-1 or SHA-256', host: 'Host names', email: 'name@company.com', file: 'File names, one per line', process: 'One term per line', text: 'One per line', regex: 'Regular expression' };

function renderInputs() {
    const entry = current();
    if(!entry) return;
    const { recipe } = entry, platform = platformOf(recipe), values = valuesOf(recipe.id), box = byId('inputs');
    // Text typed but not yet added must survive a redraw.
    const drafts = new Map([...box.querySelectorAll('textarea')].map(t => [t.dataset.key, t.value]));
    keepFocus(box, () => {
        box.replaceChildren(...paramsFor(recipe, platform).map(p => {
            if(p.type === 'toggle') return h('div', { class: 'field toggle-field' },
                h('label', { class: 'toggle-switch' },
                    h('input', { type: 'checkbox', role: 'switch', id: `p-${p.id}`, 'data-key': `p:${p.id}`, checked: values[p.id] === true, 'aria-describedby': p.hint ? `p-${p.id}-hint` : false, onchange: e => setValue(p.id, e.target.checked) }),
                    h('span', { class: 'toggle-slider' })),
                h('div', {}, h('label', { for: `p-${p.id}`, class: 'field-label' }, p.label), p.hint && h('div', { class: 'field-hint', id: `p-${p.id}-hint` }, p.hint)));
            if(p.type === 'timerange') return timeField(p, values[p.id]);
            return valueField(p, values[p.id] || [], rejectedOf(recipe.id)[p.id] || []);
        }));
        const hidden = recipe.params.filter(p => p.platforms && !p.platforms.includes(platform));
        if(hidden.length) box.append(h('p', { class: 'field-hint' }, `Not needed for ${PLATFORMS[platform].short}: ${hidden.map(p => p.label.toLowerCase()).join(', ')}.`));
    });
    box.querySelectorAll('textarea').forEach(t => { if(drafts.get(t.dataset.key)) t.value = drafts.get(t.dataset.key); });
}

function timeField(p, value) {
    const preset = isObject(value) ? 'custom' : value || p.default;
    const select = h('select', { class: 'form-select', id: `p-${p.id}`, 'data-key': `p:${p.id}`, 'aria-describedby': p.hint ? `p-${p.id}-hint` : false, onchange: e => {
        setValue(p.id, e.target.value === 'custom' ? { preset: 'custom', from: '', to: '' } : e.target.value);
        renderInputs();
    } }, ...Object.entries(TIME_PRESETS).map(([v, label]) => h('option', { value: v }, label)));
    select.value = preset;
    const when = (key, label) => h('label', { class: 'field-hint' }, label, h('input', { class: 'form-input', type: 'datetime-local', autocomplete: 'off', 'data-key': `p:${p.id}:${key}`, value: value?.[key] || '', onchange: e => setValue(p.id, { ...valuesOf(app.recipeId)[p.id], [key]: e.target.value }) }));
    return h('div', { class: 'field' }, h('label', { for: `p-${p.id}`, class: 'field-label' }, p.label || 'Time range'), p.hint && h('div', { class: 'field-hint', id: `p-${p.id}-hint` }, p.hint), select,
        preset === 'custom' && h('div', { class: 'range-row' }, when('from', 'From (UTC)'), when('to', 'To (UTC)')));
}

function valueField(p, items, rejected) {
    const wild = isWild(p, platformOf(current().recipe));
    const chips = items.map(({ v, pattern }, i) => h('li', { class: `chip${wild && v.includes('*') && !pattern ? ' off' : ''}` },
        h('span', { class: 'chip-text' }, displayValue(v, p.type)),
        wild && v.includes('*') && h('button', { class: 'chip-btn', 'aria-pressed': String(!!pattern), 'data-key': `pattern:${p.id}:${i}`, onclick: () => togglePattern(p.id, i) }, 'pattern'),
        h('button', { class: 'chip-x', 'aria-label': `Remove ${displayValue(v, p.type)}`, title: 'Remove', 'data-key': `remove:${p.id}:${i}`, onclick: () => removeValue(p.id, i) }, '×')));
    // Where a rejected value would fit.
    const target = looks => current().recipe.params.find(q => q.id !== p.id && q.type === looks);
    const movable = [...new Set(rejected.map(r => r.looks).filter(target))];
    const area = h('textarea', { class: 'form-input value-input', id: `p-${p.id}`, 'data-key': `p:${p.id}`, rows: '2', ...PRIVATE_FIELD,
        placeholder: PLACEHOLDERS[p.type] || '', 'aria-describedby': p.hint ? `p-${p.id}-hint` : false,
        onpaste: e => pasteValues(e, p.id), onchange: () => commitField(p.id),
        onkeydown: e => { if(e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); addTyped(e.target, p.id); } } });
    return h('div', { class: 'field' },
        h('div', { class: 'field-head' }, h('label', { for: `p-${p.id}`, class: 'field-label' }, p.label),
            items.length > 1 && h('button', { class: 'chip-btn', 'data-key': `clear:${p.id}`, 'aria-label': `Clear ${p.label}`, onclick: () => clearValues(p.id) }, `Clear ${items.length}`)),
        p.hint && h('div', { class: 'field-hint', id: `p-${p.id}-hint` }, p.hint),
        items.length > 0 && h('ul', { class: 'chips' }, ...chips),
        area,
        rejected.length > 0 && h('div', { class: 'rejected', role: 'status' },
            h('b', {}, `Left out: ${rejected.length}`),
            h('ul', {}, ...rejected.slice(0, 8).map(r => h('li', {}, h('code', {}, displayValue(r.looks ? refang(r.raw) : r.raw, r.looks || 'text')), ` ${r.reason}`))),
            rejected.length > 8 && h('div', {}, `and ${rejected.length - 8} more`),
            ...movable.map(looks => h('button', { class: 'chip-btn', 'data-key': `move:${p.id}:${looks}`, onclick: () => moveRejected(p.id, looks) }, `Add to ${target(looks).label}`)),
            h('button', { class: 'chip-btn', 'data-key': `dismiss:${p.id}`, onclick: () => { delete rejectedOf(app.recipeId)[p.id]; renderInputs(); byId(`p-${p.id}`).focus(); } }, 'Dismiss')));
}

function setValue(id, value) {
    valuesOf(app.recipeId)[id] = value;
    renderOutput(true);
}

// Adds the values in text to a parameter. A parameter that takes one value keeps the last one.
function addValues(paramId, text) {
    const { recipe } = current(), p = recipe.params.find(x => x.id === paramId);
    const { values, rejected } = parseValues(text, p.type);
    const have = p.list ? [...(valuesOf(recipe.id)[paramId] || [])] : [];
    (p.list ? values : values.slice(-1)).forEach(v => { if(!have.some(x => x.v === v)) have.push({ v, pattern: false }); });
    if(!p.list && values.length > 1) rejected.push(...values.slice(0, -1).map(v => ({ raw: v, reason: 'not used: this field takes one value', looks: '' })));
    if(have.length > LIMITS.values) rejected.push(...have.splice(LIMITS.values).map(x => ({ raw: x.v, reason: `over the limit of ${LIMITS.values} values`, looks: '' })));
    if(p.list || values.length) valuesOf(recipe.id)[paramId] = have;
    rejectedOf(recipe.id)[paramId] = rejected;
}
function addTyped(field, paramId) {
    if(!trimSpaces(field.value.replace(/\n/g, ''))) return;
    const text = field.value;
    field.value = '';
    addValues(paramId, text);
    renderInputs(); renderOutput(true);
    const left = (rejectedOf(app.recipeId)[paramId] || []).length;
    announce(`${(valuesOf(app.recipeId)[paramId] || []).length} in the list${left ? `, ${left} left out` : ''}.`);
}
// Leaving a field adds what was typed. A redraw while the mouse button is down would move or replace the control
// being clicked, and lose the click, so it waits for the button to come up.
let pointerDown = false;
function commitField(paramId) {
    const recipeId = app.recipeId;
    const commit = () => {
        const field = byId(`p-${paramId}`);
        if(field && app.recipeId === recipeId) addTyped(field, paramId);
    };
    if(pointerDown) document.addEventListener('pointerup', () => setTimeout(commit), { once: true });
    else commit();
}
// Before the query is used, so that nothing typed is missing from it.
function commitDrafts() {
    document.querySelectorAll('.value-input').forEach(f => addTyped(f, f.id.slice(2)));
}
function pasteValues(e, paramId) {
    const text = e.clipboardData?.getData('text/plain');
    if(!text) return;
    e.preventDefault();
    // A handoff packet copied from another app is read as one, and asks before it fills anything.
    if(looksLikePacket(text)) return receivePacket(text);
    // Whatever was already typed is read too, as its own entry.
    e.target.value = [e.target.value, text].filter(Boolean).join('\n');
    addTyped(e.target, paramId);
}
function removeValue(id, i) {
    valuesOf(app.recipeId)[id].splice(i, 1);
    renderInputs(); renderOutput(true);
    if(!focusKey(byId('inputs'), `remove:${id}:${Math.max(0, i - 1)}`)) byId(`p-${id}`).focus();
}
function clearValues(id) {
    delete valuesOf(app.recipeId)[id]; delete rejectedOf(app.recipeId)[id];
    renderInputs(); renderOutput(true);
    byId(`p-${id}`).focus();
}
function togglePattern(id, i) {
    const item = valuesOf(app.recipeId)[id][i];
    item.pattern = !item.pattern;
    renderInputs(); renderOutput(true);
}
function moveRejected(from, looks) {
    const { recipe } = current(), rejected = rejectedOf(recipe.id)[from];
    const to = recipe.params.find(q => q.id !== from && q.type === looks);
    const moving = rejected.filter(r => r.looks === looks);
    addValues(to.id, moving.map(r => r.raw).join('\n'));
    rejectedOf(recipe.id)[from] = rejected.filter(r => r.looks !== looks);
    renderInputs(); renderOutput(true);
    byId(`p-${to.id}`).focus();
}
function clearInputs() {
    clearHandoffNote();
    delete app.values[app.recipeId]; delete app.rejected[app.recipeId];
    byId('inputs').replaceChildren();
    renderInputs(); renderOutput(true);
}

// --- Query ---
const editKey = () => `${app.recipeId}|${platformOf(current().recipe)}`;

// Shows the generated query, or the user's edited text while there is one. An edit is never replaced without asking.
function renderOutput(highlight) {
    const { recipe } = current(), platform = platformOf(recipe), key = editKey();
    const result = renderQuery(recipe, platform, valuesOf(recipe.id));
    const old = app.shown.key === key ? app.shown.lines : null;
    app.shown = { key, lines: result.lines, text: result.text };

    const edit = app.edits[key];
    const area = byId('query-output');
    area.value = edit ? edit.text : result.text;
    byId('edit-bar').classList.toggle('hidden', !edit);
    const stale = !!edit && edit.base !== result.text;
    byId('edit-note').textContent = stale ? 'Your edited query is kept. The inputs have changed since.' : 'You edited this query.';
    byId('edit-replace').textContent = stale ? 'Replace with the new query' : 'Discard my edits';

    paintLines(!edit && highlight && old ? changedLines(old, result.lines) : new Set());
    byId('warnings').replaceChildren(...result.warnings.map(w => h('li', {}, w)));
    const v = recipe.variants[platform];
    byId('check-note').textContent = current().custom ? 'Custom, not checked. Read it before you run it.'
        : `Checked against vendor docs ${v.checked}. ${v.ranInTenant ? 'Run in a tenant.' : 'Not run in a tenant.'}`;
    const own = Object.entries(app.environment.names?.[platform] || {}).filter(([key]) => JSON.stringify(v.lines).includes(`{{table:${key}}}`));
    if(own.length) byId('check-note').textContent += ` Uses your names: ${own.map(([key, name]) => `${key} = ${name}`).join(', ')}.`;
    byId('look-up').disabled = !lookupEntities().length;
}

// Lines that were not in the previous query.
function changedLines(before, after) {
    const count = new Map();
    before.forEach(l => count.set(l, (count.get(l) || 0) + 1));
    return new Set(after.map((l, i) => {
        if(count.get(l)) { count.set(l, count.get(l) - 1); return -1; }
        return i;
    }).filter(i => i >= 0));
}

// The layer behind the text box, which marks changed lines.
function paintLines(changed) {
    const lines = byId('query-output').value.split('\n');
    byId('query-backdrop').replaceChildren(...lines.map((l, i) => h('div', { class: changed.has(i) ? 'changed' : false }, l || '\u200b')));
    syncScroll();
}
function syncScroll() { byId('query-backdrop').scrollTop = byId('query-output').scrollTop; }

function editQuery(text) {
    const key = editKey();
    if(text === app.shown.text) delete app.edits[key];
    else app.edits[key] = { text, base: app.edits[key]?.base ?? app.shown.text };
    byId('edit-bar').classList.toggle('hidden', !app.edits[key]);
    byId('edit-note').textContent = 'You edited this query.';
    byId('edit-replace').textContent = 'Discard my edits';
    paintLines(new Set());
}
function discardEdit() {
    delete app.edits[editKey()];
    renderOutput(false);
    byId('query-output').focus();
}

async function copyQuery() {
    commitDrafts();
    const text = byId('query-output').value;
    if(!text) return showToast('Nothing to copy.', 'warning');
    const copied = await writeClipboard(text);
    showToast(copied ? 'Query copied!' : 'Copy failed', copied ? 'success' : 'error');
}

// --- About the recipe ---
// An address with a query or login part may carry a secret to the other site, so it asks first.
function openLink(url) {
    if(!mayHoldSecret(url)) return openExternal(url);
    showWarningModal(`This address has a query or login part, which is sent to that site. Open it?\n\n${showCodes(url)}`, () => openExternal(url));
}
const docName = u => u.split(/[?#]/)[0].split('/').filter(Boolean).pop().replace(/\.md$/, '');
function renderAbout() {
    const { recipe } = current(), platform = platformOf(recipe), v = recipe.variants[platform];
    const section = (title, items) => items.length > 0 && h('section', {}, h('h3', {}, title), h('ul', {}, ...items.map(x => h('li', {}, x))));
    const next = recipe.next.filter(id => app.recipes.has(id)), later = recipe.next.filter(id => !app.recipes.has(id));
    byId('about').replaceChildren(...[
        section('Look for', recipe.lookFor),
        section('Common false positives', recipe.falsePositives),
        section(`Limits on ${PLATFORMS[platform].short}`, v.limits),
        section('No query for', Object.entries(recipe.gaps || {}).map(([id, why]) => `${PLATFORMS[id].short}: ${why}`)),
        // A custom recipe's links are someone's own, so the whole address is shown, not a name that could mislead.
        v.docs.length > 0 && h('section', {}, h('h3', {}, current().custom ? 'Links in this recipe' : 'Vendor docs'), h('ul', {}, ...v.docs.map(u =>
            h('li', {}, h('button', { class: 'link-btn', onclick: () => openLink(u) }, current().custom ? showCodes(u) : docName(u)))))),
        (next.length > 0 || later.length > 0) && h('section', {}, h('h3', {}, 'Run next'), h('ul', {},
            ...next.map(id => h('li', {}, h('button', { class: 'link-btn', onclick: () => pickRecipe(id, true) }, app.recipes.get(id).recipe.title))),
            ...later.map(id => h('li', { class: 'text-muted' }, `${id} (not available yet)`)))),
        recipe.attack.length > 0 && h('p', { class: 'text-muted' }, `MITRE ATT&CK: ${recipe.attack.join(', ')}`)
    ].filter(Boolean));
}
