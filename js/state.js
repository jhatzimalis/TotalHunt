// === JS: App State ===
// Every file in data/ that index.html loads. A file that did not load is reported by name.
const DATA_FILES = ['recipes-identity', 'recipes-email', 'recipes-endpoint', 'recipes-network', 'recipes-search', 'recipes-cloud', 'defaults'];

// Platforms are named by table family, not by portal.
const PLATFORMS = {
    sentinel: { label: 'Microsoft Sentinel', short: 'Sentinel', lang: 'kql' },
    defender: { label: 'Defender XDR', short: 'Defender', lang: 'kql' },
    cortex: { label: 'Cortex XDR / XSIAM', short: 'Cortex', lang: 'xql' },
    splunk: { label: 'Splunk', short: 'Splunk', lang: 'spl' }
};
// Splunk index and source type names differ everywhere, so queries use these keys and My environment can change them.
const SPL_NAMES = {
    auth_index: '*', endpoint_index: '*', network_index: '*', email_index: '*', web_index: '*', change_index: '*',
    windows_index: '*', o365_index: '*', search_index: '*', o365_sourcetype: 'o365:management:activity'
};
// How long a handoff waits for the other app.
const HANDOFF = { timeout: 10000 };
const START_RECIPE = 'identity.signin.overview'; // shown first
const SEARCH_RECIPE = 'search.any.keyword'; // offered when a search finds nothing
const PARAM_TYPES = ['user', 'ip', 'domain', 'url', 'hash', 'email', 'host', 'file', 'process', 'text', 'regex', 'timerange', 'toggle'];
const AREAS = { search: 'Search everywhere', identity: 'Identity', email: 'Email', endpoint: 'Endpoint', network: 'Network', cloud: 'Cloud', custom: 'Custom' };
// "I have a ..." filters, by the parameter types a recipe takes.
const HAVE = { user: ['user'], ip: ['ip'], host: ['host'], hash: ['hash'], url: ['url', 'domain'], email: ['email'] };
const TIME_PRESETS = { '1h': 'Last hour', '4h': 'Last 4 hours', '24h': 'Last 24 hours', '3d': 'Last 3 days', '7d': 'Last 7 days', '14d': 'Last 14 days', '30d': 'Last 30 days', '90d': 'Last 90 days', custom: 'Between two times (UTC)' };

const app = {
    recipes: new Map(),   // every recipe this copy has, by ID
    customRecipes: [],    // the ones saved in this browser
    favorites: [],
    environment: {},
    settings: { platform: 'sentinel', unbackedCustom: false },
    suite: { theme: 'dark', accent: 'blue', defang: true },
    recipeId: '',
    filter: { text: '', have: '' },
    // Case data. Held in memory only.
    values: {},           // values[recipeId][paramId]
    rejected: {},         // rejected[recipeId][paramId] = [{ raw, reason, type }]
    edits: {},            // edits['recipeId|platform'] = { text, base }
    shown: { key: '', lines: [], text: '' }
};
