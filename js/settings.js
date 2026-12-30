// === JS: Settings ===
function openSettings() {
    renderCustomList();
    renderEnvironment();
    byId('osint-url').value = app.settings.osintUrl || '';
    showOsintNote();
    document.getElementById('import-errors').replaceChildren();
    openDialog('settings-modal');
}

// Shows app.suite in the UI. Saving is setSuite's job.
function applySuite() {
    const { theme, accent, defang: on } = app.suite;
    document.body.classList.toggle('theme-light', theme === 'light');
    document.body.dataset.accent = accent;
    const mark = (id, active) => {
        const el = document.getElementById(id);
        el.classList.toggle('active', active);
        el.setAttribute('aria-pressed', active);
    };
    ['dark', 'light'].forEach(x => mark(`theme-card-${x}`, x === theme));
    ACCENTS.forEach(x => mark(`accent-${x}`, x === accent));
    document.getElementById('set-defang').checked = on;
    document.getElementById('in-defang').checked = on;
    if(app.recipeId) renderInputs();
}

// --- My environment ---
// The index, table, and dataset names of this environment, and which platforms to show. It goes into backups.
function renderEnvironment() {
    const env = app.environment;
    byId('env-platforms').replaceChildren(...Object.entries(PLATFORMS).map(([id, p]) => h('label', { class: 'check-label' },
        h('input', { type: 'checkbox', 'data-platform': id, checked: !env.platforms || env.platforms.includes(id), onchange: e => setShownPlatform(id, e.target) }), p.short)));
    renderEnvironmentNames();
}
function renderEnvironmentNames() {
    const platform = byId('env-platform').value;
    keepFocus(byId('env-names'), () => byId('env-names').replaceChildren(...environmentNames(platform).map(key => h('label', { class: 'env-row' },
        h('span', {}, key),
        h('input', { class: 'form-input', type: 'text', 'data-key': `env:${key}`, ...PRIVATE_FIELD, placeholder: tableName(platform, key, {}), value: app.environment.names?.[platform]?.[key] || '', onchange: e => setEnvironmentName(platform, key, e.target) })))));
}
function saveEnvironment(env) {
    app.environment = env;
    save('environment');
    renderRecipe();
}
function setShownPlatform(id, box) {
    const all = Object.keys(PLATFORMS);
    const shown = all.filter(p => p === id ? box.checked : !app.environment.platforms || app.environment.platforms.includes(p));
    if(!shown.length) { box.checked = true; return showToast('At least one platform stays shown.', 'warning'); }
    const env = { ...app.environment };
    if(shown.length === all.length) delete env.platforms; else env.platforms = shown;
    // A platform just hidden should not stay selected.
    if(!shown.includes(app.settings.platform)) { app.settings.platform = shown[0]; save('settings'); }
    saveEnvironment(env);
}
// An empty field goes back to the default. A name that is not an identifier is refused and nothing changes.
function setEnvironmentName(platform, key, input) {
    const value = trimSpaces(input.value);
    const names = { ...app.environment.names?.[platform] };
    const error = byId('env-error');
    error.textContent = '';
    if(value) {
        try { names[key] = ADAPTERS[PLATFORMS[platform].lang].identifier(value); }
        catch(e) {
            input.value = names[key] || '';
            error.textContent = `${key}: ${showCodes(value.slice(0, 60))} is ${e.message}.`;
            return;
        }
    } else delete names[key];
    const all = { ...app.environment.names, [platform]: names };
    if(!Object.keys(names).length) delete all[platform];
    const env = { ...app.environment, names: all };
    if(!Object.keys(all).length) delete env.names;
    saveEnvironment(env);
}

// --- Where TotalOSINT is ---
function showOsintNote() {
    byId('osint-note').textContent = siblingUrl(app.settings.osintUrl) ? '' : 'This address cannot be opened from this page. The copy button is offered instead.';
}
function setOsintUrl(value) {
    const url = trimSpaces(value).slice(0, 500);
    if(badChar(url)) return showToast('The address holds a hidden character.', 'error');
    if(url) app.settings.osintUrl = url; else delete app.settings.osintUrl;
    save('settings');
    showOsintNote();
}

// --- Backup, Restore, Add items ---
const backupArea = () => document.getElementById('backup-area');

async function generateBackup() {
    const text = JSON.stringify(makeBackup(), null, 2);
    backupArea().value = text;
    const copied = await writeClipboard(text);
    if(app.settings.unbackedCustom) { app.settings.unbackedCustom = false; save('settings'); renderCustomList(); }
    showToast(copied ? 'Backup Generated & Copied!' : 'Backup Generated. Copy failed.', copied ? 'success' : 'warning');
}

function showImportErrors(errors) {
    document.getElementById('import-errors').replaceChildren(...errors.slice(0, 20).map(e => h('li', {}, showCodes(e))),
        ...(errors.length > 20 ? [h('li', {}, `and ${errors.length - 20} more`)] : []));
}

function readImport() {
    showImportErrors([]);
    try {
        const data = parseImport(backupArea().value);
        showImportErrors(data.errors);
        return data;
    } catch(e) {
        showImportErrors([e.message]);
        showToast(e.message, 'error');
        return null;
    }
}

const importToast = (data, done) => showToast(data.errors.length ? `${done} ${data.errors.length} skipped: see the list in Settings.` : done, data.errors.length ? 'warning' : 'success');

// Restore replaces each key the text holds.
function restoreBackup() {
    const data = readImport();
    if(!data) return;
    const run = () => {
        // Restored recipes that came with a full backup are backed up already.
        const changed = data.customRecipes ? false : undefined;
        applyImport(data, changed);
        renderCustomList();
        importToast(data, 'Restored.');
    };
    const incoming = new Set((data.customRecipes || []).map(r => r.id));
    const removed = data.customRecipes ? app.customRecipes.filter(r => !incoming.has(r.id)) : [];
    if(!removed.length) return run();
    showWarningModal(`Restore replaces your custom recipes. These will be removed:\n\n${removed.map(r => r.id).join('\n')}`, run);
}

// Add items merges custom recipes and touches nothing else.
function addItems() {
    const data = readImport();
    if(!data) return;
    if(!data.customRecipes?.length) return showToast('No custom recipes to add.', 'warning');
    const mine = new Map(app.customRecipes.map(r => [r.id, r]));
    const same = data.customRecipes.filter(r => mine.has(r.id) && JSON.stringify(mine.get(r.id)) !== JSON.stringify(r));
    const run = replace => {
        data.customRecipes.forEach(r => { if(!mine.has(r.id) || replace) mine.set(r.id, r); });
        const list = [...mine.values()];
        if(list.length > LIMITS.recipes) return showToast(`Nothing was added: the limit is ${LIMITS.recipes} custom recipes.`, 'error');
        applyImport({ customRecipes: list }, true);
        renderCustomList();
        importToast(data, 'Added.');
    };
    if(!same.length) return run(false);
    showWarningModal(`These custom recipes exist already and differ. Replace them?\n\n${same.map(r => r.id).join('\n')}`, () => run(true));
}

// A built-in or custom recipe as text for Add items or a data file, with a custom. ID.
function copyAsCustomText(recipe) {
    const copy = JSON.parse(JSON.stringify(recipe));
    if(!copy.id.startsWith('custom.')) {
        copy.id = `custom.${copy.id}`.slice(0, 64);
        copy.area = recipe.id.split('.')[0];
        copy.title = `${copy.title} (copy)`.slice(0, LIMITS.short);
    }
    Object.values(copy.variants).forEach(v => { delete v.checked; delete v.ranInTenant; });
    return JSON.stringify({ customRecipes: [copy] }, null, 2);
}
async function copyAsCustom(id) {
    const entry = app.recipes.get(id);
    if(!entry) return;
    const copied = await writeClipboard(copyAsCustomText(entry.recipe));
    showToast(copied ? 'Copied. Edit it, then paste it in Settings and choose Add items.' : 'Copy failed', copied ? 'success' : 'error');
}

function removeCustom(id) {
    showWarningModal(`Remove the custom recipe ${id}?`, () => {
        delete app.values[id];
        applyImport({ customRecipes: app.customRecipes.filter(r => r.id !== id), favorites: app.favorites.filter(x => x !== id) }, true);
        renderCustomList();
    });
}

function renderCustomList() {
    const entries = [...app.recipes.values()].filter(x => x.custom);
    document.getElementById('custom-list').replaceChildren(...(entries.length ? entries.map(({ recipe, source }) => h('li', {},
        h('span', { class: 'custom-name' }, h('b', {}, recipe.title), h('span', { class: 'text-muted' }, ` ${recipe.id} · ${source ? `data/${source}.js` : 'this browser'}`)),
        ...(source ? [] : [
            h('button', { class: 'chip-btn', 'aria-label': `Copy ${recipe.id}`, onclick: () => copyAsCustom(recipe.id) }, 'Copy'),
            h('button', { class: 'chip-btn', 'aria-label': `Remove ${recipe.id}`, onclick: () => removeCustom(recipe.id) }, 'Remove')
        ]))) : [h('li', { class: 'text-muted' }, 'None yet.')]));
    document.getElementById('backup-reminder').classList.toggle('hidden', !app.settings.unbackedCustom);
}

// --- Reset ---
function confirmResetSite() {
    const tick = h('input', { type: 'checkbox', id: 'reset-suite' });
    showWarningModal('Reset TotalHunt? This deletes your custom recipes, favorites, and settings in this browser.', () => {
        resetSite(tick.checked);
        location.reload();
    }, h('label', { class: 'flex-gap', style: 'margin-top:14px;' }, tick, 'Also reset Suite settings (theme, accent, defang in every app)'));
}
// Removes this app's keys by name, never localStorage.clear().
function resetSite(alsoSuite) {
    Object.values(KEYS).forEach(k => localStorage.removeItem(k));
    if(alsoSuite) localStorage.removeItem(SUITE_KEY);
}
