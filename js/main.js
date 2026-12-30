// === JS: Initialization ===
function init() {
    loadState();
    applySuite();
    setupListeners();
    renderAll();
    applyDeepLink();
    startReceiving();
}

// In one column the explanations follow the inputs. The element moves, so the Tab order matches what is on screen.
function placeAbout(narrow) {
    const about = byId('about');
    if(narrow) document.querySelector('main').append(about);
    else document.querySelector('.pane-center').append(about);
}

function setupListeners() {
    const narrow = window.matchMedia('(max-width: 900px)');
    narrow.addEventListener('change', e => placeAbout(e.matches));
    placeAbout(narrow.matches);
    document.addEventListener('pointerdown', () => { pointerDown = true; }, true);
    ['pointerup', 'pointercancel'].forEach(t => document.addEventListener(t, () => { pointerDown = false; }, true));
    byId('recipe-search').addEventListener('input', e => {
        app.filter.text = e.target.value.trim();
        renderRecipeList();
        const n = searchRecipes(app.filter.text, app.filter.have).length;
        announce(app.filter.text ? `${n} recipe${n === 1 ? ' matches' : 's match'}.` : '');
    });
    byId('recipe-search').addEventListener('keydown', e => {
        if(e.key !== 'Enter' || e.ctrlKey || e.metaKey || e.isComposing) return;
        const [first] = searchRecipes(app.filter.text, app.filter.have);
        if(app.filter.text && first) { e.preventDefault(); pickRecipe(first.id); }
    });
    byId('have-filter').addEventListener('click', e => {
        const btn = e.target.closest('button');
        if(btn) { app.filter.have = btn.dataset.have; renderRecipeList(); }
    });
    byId('query-output').addEventListener('input', e => editQuery(e.target.value));
    byId('query-output').addEventListener('scroll', syncScroll);
    document.addEventListener('keydown', handleGlobalKey);
    window.addEventListener('hashchange', applyDeepLink);
    // A shared setting changed in another tab or app.
    window.addEventListener('storage', e => {
        if(e.key !== SUITE_KEY && e.key !== null) return;
        app.suite = readSuite();
        applySuite();
    });

    let down = null;
    document.querySelectorAll('.modal-overlay').forEach(m => {
        m.addEventListener('mousedown', e => { down = e.target; });
        m.addEventListener('mouseup', e => {
            // A handoff is only dismissed on purpose.
            if(e.target === m && down === m && m.id !== 'packet-modal') closeDialog(m.id);
            down = null;
        });
    });
}
window.app = app;
document.addEventListener('DOMContentLoaded', init);
