// === JS: Storage ===
// One key for each backup key, written only once the user changes it, so newer values in data/ still reach everyone.
const KEYS = {
    customRecipes: 'totalhunt_custom_recipes', favorites: 'totalhunt_favorites',
    environment: 'totalhunt_environment', settings: 'totalhunt_settings'
};
const SUITE_KEY = 'totalsuite_settings';

function readStored(key) {
    try { return JSON.parse(localStorage.getItem(key)) ?? undefined; } catch(e) { return undefined; }
}
function writeStored(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); }
    catch(e) { showToast('Not saved: this browser refused to store it.', 'error'); }
}
function save(name) {
    writeStored(KEYS[name], name === 'settings' ? { ...app.settings, schemaVersion: SCHEMA_VERSION } : app[name]);
}

// The three shared settings. Until another app or this one has written the shared key, TotalOSINT's own are read.
function readSuite() {
    const skip = () => {};
    const shared = localStorage.getItem(SUITE_KEY) === null ? readStored('totalosint_settings') : readStored(SUITE_KEY);
    return { theme: 'dark', accent: 'blue', defang: true, ...cleanSuite(dataFiles.defaults?.suite, skip), ...cleanSuite(shared, skip) };
}
function setSuite(key, value) {
    if(!Object.hasOwn(SUITE_VALUES, key) || !SUITE_VALUES[key].includes(value)) return;
    app.suite[key] = value;
    writeStored(SUITE_KEY, { schemaVersion: 1, theme: app.suite.theme, accent: app.suite.accent, defang: app.suite.defang });
    applySuite();
}

function buildRecipes() {
    const { recipes, problems } = buildCatalog(dataFiles, app.customRecipes);
    app.recipes = recipes;
    return problems;
}

function loadState() {
    let bad = false;
    const fail = () => { bad = true; };
    const file = isObject(dataFiles.defaults) ? dataFiles.defaults : {};
    const pick = (name, clean) => readStored(KEYS[name]) === undefined ? clean(file[name], fail) : clean(readStored(KEYS[name]), fail);

    app.settings = { platform: 'sentinel', unbackedCustom: false, ...cleanSettings(file.settings, fail), ...cleanSettings(readStored(KEYS.settings), fail) };
    app.favorites = pick('favorites', cleanFavorites) || [];
    app.environment = pick('environment', cleanEnvironment) || {};
    app.suite = readSuite();

    const stored = readStored(KEYS.customRecipes);
    app.customRecipes = [];
    let badCustom = 0;
    (Array.isArray(stored) ? stored.slice(0, LIMITS.recipes) : []).forEach(raw => {
        try {
            const r = cleanRecipe(raw);
            if(!r.id.startsWith('custom.')) throw new Error('not custom');
            app.customRecipes.push(r);
        } catch(e) { badCustom++; }
    });

    const problems = buildRecipes();
    if(badCustom) showToast(`Saved custom recipes that are not valid were skipped: ${badCustom}`, 'warning');
    if(bad) showToast('Some saved or default settings were invalid and were skipped.', 'warning');
    if(problems.length) showToast(problems.length === 1 ? problems[0] : `${problems[0]} (and ${problems.length - 1} more problems)`, 'warning');
    // A typo stops the whole file from running.
    DATA_FILES.filter(name => !isObject(dataFiles[name])).forEach(name => showToast(`data/${name}.js did not load. Check it for a typo.`, 'error'));
}

// === JS: Backup, Restore & Reset ===
function makeBackup() {
    const { unbackedCustom, ...settings } = app.settings;
    return { app: 'totalhunt', schemaVersion: SCHEMA_VERSION, customRecipes: app.customRecipes, favorites: app.favorites, environment: app.environment, settings, suite: app.suite };
}

// Returns the clean parts of a backup, a data file, or hand-written JSON, plus one message for each skipped record
// or value. Throws an Error if nothing can be used. The text is parsed as JSON and never run.
function parseImport(text) {
    const fail = msg => { throw new Error(`Nothing was imported: ${msg}`); };
    if(text.length > LIMITS.backup) fail('the text is too large (limit 1 MB)');
    // A data file can be pasted as it is: its comments and wrapper are dropped.
    const wrapped = text.replace(/^(\s*\/\/.*(\r?\n|$))+/, '').match(/^\s*totalhuntData\(\s*'[\w-]+'\s*,([\s\S]*)\)\s*;?\s*$/);
    let j;
    try { j = JSON.parse(wrapped ? wrapped[1] : text); } catch(e) { fail('it is not valid JSON'); }
    if(!isObject(j)) fail('no TotalHunt data found');
    if(j.app !== undefined && j.app !== 'totalhunt' && j.kind !== 'handoff') fail('it was made by another app');
    if(j.case !== undefined) fail('this is a case file. Open it in TotalTriage');
    if(j.kind === 'handoff') fail('this is a handoff packet. Paste it into an input of a recipe');
    const version = j.schemaVersion === undefined ? 1 : j.schemaVersion;
    if(!Number.isInteger(version) || version < 1) fail('the schema version is not valid');
    if(version > SCHEMA_VERSION) fail('it was made by a newer version of TotalHunt');

    const res = { errors: [] };
    const note = msg => res.errors.push(msg);
    const lists = ['recipes', 'customRecipes'].filter(k => j[k] !== undefined);
    if(lists.length) {
        const found = new Map();
        lists.forEach(key => {
            if(!Array.isArray(j[key])) return note(`${key} must be a list`);
            if(j[key].length > LIMITS.recipes) return note(`${key} holds more than ${LIMITS.recipes} records`);
            j[key].forEach(raw => {
                try {
                    // Said first: a built-in record pasted here fails other checks for reasons that would only confuse.
                    if(isObject(raw) && isRecipeId(raw.id) && !raw.id.startsWith('custom.')) throw new Error(`Recipe "${raw.id}": this is a built-in ID. Use one that starts with "custom."`);
                    const r = cleanRecipe(raw);
                    if(found.has(r.id)) throw new Error(`Recipe "${r.id}": the ID is repeated`);
                    found.set(r.id, r);
                } catch(e) { note(e.message); }
            });
        });
        // A list in which every record is bad must not empty the saved list.
        const empty = lists.every(k => Array.isArray(j[k]) && !j[k].length);
        if(found.size || empty) res.customRecipes = [...found.values()];
    }
    const favorites = cleanFavorites(j.favorites, note);
    if(favorites) res.favorites = favorites;
    const environment = cleanEnvironment(j.environment, note);
    if(environment) res.environment = environment;
    const settings = cleanSettings(j.settings, note);
    if(Object.keys(settings).length) res.settings = settings;
    const suite = cleanSuite(j.suite, note);
    if(Object.keys(suite).length) res.suite = suite;

    if(!['customRecipes', 'favorites', 'environment', 'settings', 'suite'].some(k => res[k])) {
        fail(res.errors[0] || 'no TotalHunt data found');
    }
    return res;
}

// Saves what an import changed and redraws. Settings go last, because they carry the schema version.
function applyImport(data, changedCustom) {
    if(data.customRecipes) { app.customRecipes = data.customRecipes; save('customRecipes'); }
    if(data.favorites) { app.favorites = data.favorites; save('favorites'); }
    if(data.environment) { app.environment = data.environment; save('environment'); }
    if(data.settings || changedCustom !== undefined) {
        app.settings = { ...app.settings, ...data.settings };
        if(changedCustom !== undefined) app.settings.unbackedCustom = changedCustom;
        save('settings');
    }
    if(data.suite) Object.entries(data.suite).forEach(([k, v]) => setSuite(k, v));
    buildRecipes();
    app.edits = {};
    renderAll();
}
