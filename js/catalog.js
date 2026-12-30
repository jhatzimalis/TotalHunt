// === JS: Recipe Catalog ===
// Joins the recipes of every data file with the ones saved in this browser. Data files come first, and among them
// the built-in ones. A data file's custom recipe wins over a browser one with the same ID.
function buildCatalog(files, browser) {
    const recipes = new Map(), problems = [];
    const add = (raw, source, key) => {
        let recipe;
        try {
            recipe = cleanRecipe(raw);
            const custom = recipe.id.startsWith('custom.');
            // Only the shipped recipe files can define built-in recipes, so nothing else can claim to be checked.
            if(!custom && (key === 'customRecipes' || !source.startsWith('recipes-'))) throw new Error(`Recipe "${recipe.id}": only an ID that starts with "custom." can be added`);
        } catch(e) { problems.push(source ? `${e.message} (data/${source}.js)` : e.message); return; }
        const old = recipes.get(recipe.id);
        if(!old) return recipes.set(recipe.id, { recipe, source, custom: recipe.id.startsWith('custom.') });
        if(source) problems.push(`Recipe "${recipe.id}" is repeated (data/${source}.js). The first one is used.`);
        else if(JSON.stringify(old.recipe) !== JSON.stringify(recipe)) problems.push(`Recipe "${recipe.id}" differs from the one in data/${old.source}.js, which is used.`);
    };
    const names = Object.keys(files).sort((a, b) => b.startsWith('recipes-') - a.startsWith('recipes-') || a.localeCompare(b));
    names.forEach(name => ['recipes', 'customRecipes'].forEach(key => {
        const list = files[name]?.[key];
        if(Array.isArray(list)) list.forEach(raw => add(raw, name, key));
    }));
    browser.forEach(raw => add(raw, '', 'customRecipes'));
    return { recipes, problems };
}

const areaOf = r => r.area || r.id.split('.')[0];

// Search by plain words. Every word must appear; a title match ranks higher. Ties keep the order of the data files,
// which puts the most used recipe of an area first.
const SEARCH_STOPWORDS = new Set(['a', 'an', 'the', 'of', 'for', 'in', 'on', 'to', 'who', 'what', 'did', 'does', 'is', 'was', 'i', 'my', 'and', 'or', 'this', 'that', 'from', 'do']);
function searchRecipes(text, have) {
    const words = text.toLowerCase().replace(/[-_.]/g, ' ').split(/\s+/)
        .filter(w => w && !SEARCH_STOPWORDS.has(w)).map(w => w.length > 3 ? w.replace(/s$/, '') : w); // "logins" finds "login"
    const flat = s => s.toLowerCase().replace(/[-_.]/g, ' ');
    return [...app.recipes.values()].map(({ recipe }) => {
        if(have && !recipe.params.some(p => HAVE[have].includes(p.type))) return null;
        const title = flat(recipe.title), rest = flat([recipe.id, recipe.shows, ...recipe.keywords, ...recipe.attack].join(' '));
        const all = `${title} ${rest}`, joined = all.replace(/ /g, '');
        if(!words.every(w => all.includes(w) || joined.includes(w))) return null;
        return { recipe, score: words.filter(w => title.includes(w)).length };
    }).filter(Boolean).sort((a, b) => b.score - a.score).map(x => x.recipe);
}
