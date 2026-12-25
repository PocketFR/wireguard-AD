'use strict';
// Page Postes : une ligne par poste, quelle que soit la clé mensuelle utilisée

const PERIODS = [['6 h', 6], ['12 h', 12], ['24 h', 24], ['7 jours', 168], ['30 jours', 720]];
const DAY = 864e5;

// Regrouper les clés mensuelles d'un même poste ; sessions : historique de 30 jours
// names : postes actifs dans l'AD, y compris ceux qui n'ont encore déposé aucune clé
function buildHosts({ peers, hosts: names, month: current }, sessions) {
  const lastSession = new Map();
  for (const s of sessions) if (!lastSession.has(s.client_name)) lastSession.set(s.client_name, s);
  const byName = new Map(names.map(name => [name, []]));
  for (const peer of peers) byName.set(peer.client_name, [...(byName.get(peer.client_name) || []), peer]);

  return [...byName].map(([name, keys]) => {
    // La clé en service d'abord, puis celles qu'elle remplace
    const inUse = k => k.key?.deposited_at && !k.key.replaced ? 1 : 0;
    keys.sort((a, b) => b.month.localeCompare(a.month) || inUse(b) - inUse(a));
    const active = keys.reduce((best, k) => k.last_handshake > best.last_handshake ? k : best, keys[0] || { last_handshake: 0 });
    const currentKey = keys.find(k => k.month === current && inUse(k)), title = keys.length ? label(keys[0]) : name;
    const fixed = keys.length > 0 && !isMonth(keys[0].month), session = lastSession.get(title);
    // wg oublie les contacts antérieurs à son démarrage : compléter avec l'historique
    const seen = active.last_handshake ? new Date(active.last_handshake * 1000) : session ? session.end || session.start : null;
    return {
      name, keys, label: title, fixed, current,
      online: keys.some(k => k.is_online), seen,
      key: active.last_handshake ? active.month : session?.month || null,
      ip: (active.last_handshake ? active : currentKey || active).client_ip,
      endpoint: active.last_handshake ? active.endpoint : session?.endpoint || null,
      config: fixed ? 'none' : currentKey ? 'ok' : 'missing',
      configAt: currentKey ? parseDate(currentKey.key.deposited_at) : null,
      rx: keys.reduce((sum, k) => sum + k.transfer_rx, 0), tx: keys.reduce((sum, k) => sum + k.transfer_tx, 0)
    };
  });
}

const FILTERS = {
  tous: { label: () => 'Tous les accès', test: () => true, sub: hosts => { const n = hosts.filter(x => x.fixed).length; return n ? `dont ${plural(n, 'accès fixe', 'accès fixes')}` : ''; } },
  enligne: { label: () => 'En ligne', test: x => x.online, sub: () => 'en ce moment' },
  jour: { label: () => 'Vus en 24 h', test: x => x.online || (x.seen && Date.now() - x.seen < DAY), sub: () => 'par le VPN' },
  config: { label: month => `Sans clé ${ofMonth(month)}`, test: x => x.config === 'missing', sub: () => 'à déposer par le poste' },
  absents: { label: () => 'Sans connexion', test: x => !x.online && !x.seen, sub: () => 'par le VPN en 30 jours' }
};
const ipKey = ip => (ip || '').split('.').map(n => n.padStart(3, '0')).join('.');
const COLUMNS = {
  etat: { label: 'État', value: x => x.online ? 1 : 0, first: 'desc' },
  poste: { label: 'Poste', value: x => x.label.toLowerCase(), first: 'asc' },
  vu: { label: 'Dernière activité', value: x => x.online ? Infinity : +(x.seen || 0), first: 'desc' },
  config: { label: 'Clé du mois', value: x => +(x.configAt || (x.config === 'missing' ? 1 : 0)), first: 'desc' },
  ip: { label: 'Adresse VPN', value: x => ipKey(x.ip), first: 'asc', cls: 'opt' },
  public: { label: 'Adresse publique', value: x => ipKey((x.endpoint || '').split(':')[0]), first: 'desc', cls: 'opt-s' },
  trafic: { label: 'Trafic', value: x => x.rx + x.tx, first: 'desc', cls: 'num opt-s' }
};
function selectHosts(hosts, { filter, search, sort, direction }) {
  const query = search.trim().toLowerCase(), value = COLUMNS[sort].value, sign = direction === 'asc' ? 1 : -1;
  const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
  return hosts
    .filter(x => FILTERS[filter].test(x))
    .filter(x => !query || x.label.toLowerCase().includes(query) || (x.endpoint || '').includes(query) || x.keys.some(k => k.client_ip.includes(query)))
    .sort((a, b) => sign * compare(value(a), value(b)) || compare(a.label, b.label));
}

const params = new URLSearchParams(location.search);
const view = {
  filter: Object.hasOwn(FILTERS, params.get('filtre') || '') ? params.get('filtre') : 'tous',
  search: params.get('q') || '', sort: 'vu', direction: 'desc'
};
let data = null, peers = [], sessions = [], hosts = [], opened = null;

function saveView() {
  const next = new URLSearchParams();
  if (view.filter !== 'tous') next.set('filtre', view.filter);
  if (view.search.trim()) next.set('q', view.search.trim());
  if (opened) next.set('poste', opened);
  history.replaceState(null, '', location.pathname + (next.size ? `?${next}` : ''));
}
const stateBadge = host => h('span', { class: host.online ? 'state on' : 'state' }, host.online ? 'En ligne' : 'Hors ligne');
const oldKey = host => !host.fixed && host.key && host.key !== host.current;
function configText(host) {
  if (host.config === 'ok') return h('span', { title: fullDate(host.configAt) }, `Déposée ${relative(host.configAt)}`);
  return host.config === 'missing' ? h('span', { class: 'tag warn', title: 'Le poste n’a pas encore créé sa clé du mois' }, 'Non déposée') : h('span', { class: 'muted' }, host.fixed ? 'Manuelle' : '—');
}
const seenText = host => host.seen ? h('span', { title: fullDate(host.seen) }, relative(host.seen)) : h('span', { class: 'muted' }, 'Aucune en 30 jours');

function renderTiles() {
  const month = hosts[0]?.current;
  $('tiles').replaceChildren(...Object.entries(FILTERS).map(([id, f]) => h('button', { type: 'button', class: 'tile', 'data-id': id, 'aria-pressed': String(view.filter === id), onclick: () => setFilter(id) },
    h('span', { class: 't-label' }, f.label(month)), h('span', { class: 't-value' }, hosts.filter(f.test).length.toLocaleString('fr-FR')), h('span', { class: 't-sub' }, f.sub(hosts)))));
}
function renderHead() {
  $('hosts-head').replaceChildren(...Object.entries(COLUMNS).map(([id, c]) => h('th', { class: c.cls, scope: 'col', 'aria-sort': view.sort === id ? (view.direction === 'asc' ? 'ascending' : 'descending') : 'none' },
    h('button', { type: 'button', 'data-id': `tri-${id}`, onclick: () => {
      view.direction = view.sort === id ? (view.direction === 'asc' ? 'desc' : 'asc') : c.first;
      view.sort = id;
      render();
    } }, id === 'config' && hosts.length ? `Clé ${ofMonth(hosts[0].current)}` : c.label))));
}
function renderRows() {
  const list = selectHosts(hosts, view);
  $('hosts').replaceChildren(...(list.length ? list.map(x => h('tr', { class: 'link', onclick: event => { if (!event.target.closest('button') && getSelection().isCollapsed) openSheet(x.name); } },
    h('td', {}, stateBadge(x)),
    h('td', {}, h('button', { type: 'button', class: 'name', 'data-id': `poste-${x.name}`, onclick: () => openSheet(x.name) }, x.label), oldKey(x) && h('span', { class: 'tag', title: 'Dernière connexion faite avec une clé d’un mois précédent' }, `clé ${ofMonth(x.key)}`)),
    h('td', {}, seenText(x)), h('td', {}, configText(x)),
    h('td', { class: 'mono opt' }, x.ip || '—'), h('td', { class: 'mono opt-s' }, x.endpoint || '—'),
    h('td', { class: 'num opt-s', title: `${bytes(x.tx)} vers le poste, ${bytes(x.rx)} depuis le poste` }, x.rx + x.tx ? bytes(x.rx + x.tx) : '—')
  )) : [h('tr', {}, h('td', { class: 'empty', colspan: 7 }, 'Aucun poste ne correspond à cette recherche.'))]));
  const narrowed = view.filter !== 'tous' || view.search.trim();
  $('count').textContent = narrowed ? `${list.length} sur ${hosts.length}` : `${hosts.length} au total`;
  $('reset').hidden = !narrowed;
}
// Reconstruire l'affichage en conservant l'élément actif
function render() {
  const active = document.activeElement?.dataset?.id;
  renderTiles(); renderHead(); renderRows();
  if (active) document.querySelector(`main [data-id="${CSS.escape(active)}"]`)?.focus({ preventScroll: true });
}
function setFilter(id) { view.filter = view.filter === id ? 'tous' : id; saveView(); render(); }

async function refreshPeers() {
  data = await getJson('/api/peers');
  peers = data.peers;
  hosts = buildHosts(data, sessions);
  reportSuccess();
  if (!getSelection().isCollapsed) return;   // ne pas défaire une sélection en cours de copie
  render();
  if (opened) renderSheet();
}
async function refreshSessions() {
  sessions = buildSessions((await getJson('/api/connection_logs?limit=20000')).logs);
  if (data) { hosts = buildHosts(data, sessions); render(); if (opened) renderSheet(); }
}

// Graphique général
const trafficChart = new TrafficChart($('traffic'), { online: true });
let trafficPeriod = PERIODS.find(p => p[0] === remember.get('periode', '24 h')) || PERIODS[2];
trafficPeriod = { preset: trafficPeriod[0], hours: trafficPeriod[1] };
async function loadChart(chart, fetchData, isCurrent) {
  chart.setLoading(true);
  try { const { data, range } = await fetchData(); if (isCurrent()) chart.setData(data, range); }
  catch (error) { reportFailure(error); }
  finally { if (isCurrent()) chart.setLoading(false); }
}
function loadTraffic() {
  const period = trafficPeriod;
  return loadChart(trafficChart, async () => { const range = toRange(period); return { range, data: (await getJson(`/api/global_stats?${rangeQuery(range)}`)).data }; }, () => period === trafficPeriod);
}
function showTraffic(visible) {
  for (const id of ['traffic', 'traffic-period', 'unit-label']) $(id).hidden = !visible;
  $('traffic-toggle').textContent = visible ? 'Masquer' : 'Afficher';
  $('traffic-toggle').setAttribute('aria-expanded', String(visible));
  remember.set('trafic', visible ? 'visible' : 'masque');
}

// Fiche d'un poste
const sheet = $('sheet');
let sheetChart = null, sheetPeriod = null;
function openSheet(name) {
  if (!hosts.some(x => x.name === name)) return;
  opened = name;
  saveView();
  sheetPeriod = { preset: '24 h', hours: 24 };
  periodControl($('sheet-period'), PERIODS, '24 h', period => { sheetPeriod = period; loadSheetChart(); });
  sheet.showModal();
  sheetChart = new TrafficChart($('sheet-chart'), { online: false });
  sheetChart.setUnit($('unit').value);
  renderSheet();
  loadSheetChart();
}
function loadSheetChart() {
  const host = hosts.find(x => x.name === opened), period = sheetPeriod, chart = sheetChart;
  if (!host) return;
  return loadChart(chart, async () => {
    const range = toRange(period);
    // Mêmes bornes pour toutes les clés du poste : les relevés s'additionnent point par point
    const series = await Promise.all(host.keys.map(k => getJson(`/api/stats/${encodeURIComponent(host.name)}/${encodeURIComponent(k.public_key)}?${rangeQuery(range)}`)));
    return { range, data: mergeSeries(series.map(s => s.data)) };
  }, () => period === sheetPeriod && chart === sheetChart);
}
function renderSheet() {
  const x = hosts.find(host => host.name === opened);
  if (!x) return sheet.close();
  $('sheet-title').textContent = x.label;
  $('sheet-state').replaceChildren(stateBadge(x));
  const fact = (name, ...value) => h('div', {}, h('dt', {}, name), h('dd', {}, ...value));
  $('sheet-facts').replaceChildren(
    fact('Dernière activité', seenText(x)), fact('Adresse publique', x.endpoint || '—'),
    fact('Clé utilisée', x.fixed ? 'permanente' : x.key ? monthName(x.key) : '—'),
    fact('Trafic depuis le démarrage du VPN', `${bytes(x.tx)} vers le poste, ${bytes(x.rx)} depuis le poste`));
  const recent = sessions.filter(s => s.client_name === x.label).slice(0, 8);
  $('sheet-sessions').replaceChildren(...(recent.length ? recent.map(s => h('tr', {}, ...sessionCells(s))) : [h('tr', {}, h('td', { class: 'empty', colspan: 4 }, 'Aucune connexion en 30 jours.'))]));
  $('sheet-keys').replaceChildren(...x.keys.map(k => h('tr', {},
    h('td', {}, isMonth(k.month) ? `${monthName(k.month)} ${k.month.slice(0, 4)}` : 'permanente', k.key?.replaced && h('span', { class: 'tag', title: 'Remplacée en cours de mois. Retirée dès que le poste s’est connecté avec la nouvelle' }, 'remplacée')), h('td', { class: 'mono' }, k.client_ip),
    h('td', {}, k.key?.deposited_at ? h('span', { title: fullDate(parseDate(k.key.deposited_at)) }, relative(parseDate(k.key.deposited_at))) : '—'),
    h('td', { class: 'opt-s' }, k.last_seen ? relative(parseDate(k.last_seen)) : '—'), h('td', { class: 'num opt-s' }, bytes(k.transfer_rx + k.transfer_tx)))));
}
function sessionCells(s) {
  const quiet = quietSince(s, peers);
  return [h('td', { class: 'mono' }, s.start ? dateTime(s.start) : 'plus de 30 jours'), h('td', { class: 'mono' }, s.end ? h('span', {}, dateTime(s.end), cutMark(s)) : isOpen(s) ? openState(quiet) : 'inconnue'),
    h('td', { class: 'mono' }, s.start && (s.end || isOpen(s)) ? sessionDuration(s, quiet) : '—'), h('td', { class: 'mono opt-s' }, s.endpoint || '—')];
}
sheet.addEventListener('close', () => { const name = opened; opened = null; sheetChart = null; saveView(); document.querySelector(`main [data-id="${CSS.escape('poste-' + name)}"]`)?.focus({ preventScroll: true }); });
sheet.addEventListener('click', event => { if (event.target === sheet) sheet.close(); });
$('sheet-close').addEventListener('click', () => sheet.close());

$('search').value = view.search;
$('search').addEventListener('input', event => { view.search = event.target.value; saveView(); renderRows(); });
$('reset').addEventListener('click', () => { view.filter = 'tous'; view.search = $('search').value = ''; saveView(); render(); $('search').focus(); });
document.addEventListener('keydown', event => {
  if (event.key === '/' && !sheet.open && !/^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName || '')) { event.preventDefault(); $('search').focus(); }
});
$('unit').value = remember.get('unite', 'auto');
trafficChart.setUnit($('unit').value);
$('unit').addEventListener('change', event => { remember.set('unite', event.target.value); trafficChart.setUnit(event.target.value); });
$('traffic-toggle').addEventListener('click', () => { showTraffic($('traffic').hidden); if (!$('traffic').hidden) loadTraffic(); });
periodControl($('traffic-period'), PERIODS, trafficPeriod.preset, period => { trafficPeriod = period; if (period.hours) remember.set('periode', period.preset); loadTraffic(); });
showTraffic(remember.get('trafic', 'visible') === 'visible');

const started = params.get('poste');
Promise.all([repeat(refreshPeers, 10000), repeat(refreshSessions, 300000)]).then(() => { if (started) openSheet(started); });
repeat(() => trafficPeriod.hours && !$('traffic').hidden || !trafficChart.range ? loadTraffic() : null, 60000);
