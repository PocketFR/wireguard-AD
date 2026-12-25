'use strict';
// Page Connexions : une ligne par session (connexion + déconnexion), sur 30 jours au plus

const PERIODS = [['24 h', 24], ['7 jours', 168], ['30 jours', 720]];
const PAGE = 200;
const params = new URLSearchParams(location.search);
let events = [], sessions = [], peers = [], shown = PAGE;
let period = { preset: '24 h', hours: 24 };

const eventKey = e => `${e.timestamp}|${e.client_name}|${e.client_ip}|${e.event_type}`;
// Ajouter les événements récents (du plus récent au plus ancien) sans doublon
function mergeEvents(known, recent) {
  const keys = new Set(known.slice(0, recent.length + 50).map(eventKey));
  return [...recent.filter(e => !keys.has(eventKey(e))), ...known];
}
// Garder les sessions ayant eu lieu, même en partie, pendant la période
function selectSessions(list, { from, to }, search, onlyOpen) {
  const query = search.trim().toLowerCase();
  return list.filter(s => (s.start || s.end) <= to && (s.end || (isOpen(s) ? to : s.start)) >= from)
    .filter(s => !onlyOpen || isOpen(s))
    .filter(s => !query || s.label.toLowerCase().includes(query) || s.ip.includes(query) || (s.endpoint || '').includes(query));
}

function render() {
  const list = selectSessions(sessions, toRange(period), $('search').value, $('only-open').checked), now = new Date(), rows = [];
  let day = null;
  for (const s of list.slice(0, shown)) {
    const at = s.start || s.end;
    if (at.toDateString() !== day) {
      day = at.toDateString();
      rows.push(h('tr', { class: 'day' }, h('td', { colspan: 6 }, sameDay(at, now) ? 'Aujourd’hui' : at.toLocaleDateString('fr-FR', { weekday: 'long', day: 'numeric', month: 'long' }))));
    }
    const clock = d => sameDay(d, at) ? hm(d) : dateTime(d), quiet = quietSince(s, peers);
    rows.push(h('tr', {}, h('td', {}, h('button', { type: 'button', class: 'name', title: 'N’afficher que ce poste', onclick: () => { $('search').value = s.label; changed(); } }, s.label)),
      h('td', { class: 'mono', title: fullDate(s.start) }, s.start ? clock(s.start) : 'plus de 30 jours'),
      h('td', { class: 'mono', title: fullDate(s.end) }, s.end ? h('span', {}, clock(s.end), cutMark(s)) : isOpen(s) ? openState(quiet) : 'inconnue'),
      h('td', { class: 'mono' }, s.start && (s.end || isOpen(s)) ? sessionDuration(s, quiet, now) : '—'),
      h('td', { class: 'mono opt-s' }, s.endpoint || '—'), h('td', { class: 'mono opt' }, s.ip)));
  }
  $('sessions').replaceChildren(...(rows.length ? rows : [h('tr', {}, h('td', { class: 'empty', colspan: 6 }, 'Aucune connexion ne correspond à ces critères.'))]));
  $('count').textContent = `${plural(list.length, 'connexion')}, ${plural(new Set(list.map(s => s.label)).size, 'poste')}`;
  const rest = list.length - shown;
  $('more-row').hidden = rest <= 0;
  $('more').textContent = `Afficher ${Math.min(rest, PAGE)} de plus (${rest} restantes)`;
}
function changed() {
  shown = PAGE;
  const query = $('search').value.trim();
  history.replaceState(null, '', location.pathname + (query ? `?q=${encodeURIComponent(query)}` : ''));
  render();
}
async function refresh() {
  const since = events.length ? `&start_date=${encodeURIComponent(parseDate(events[0].timestamp).toISOString())}` : '';
  const [recent, current] = await Promise.all([getJson(`/api/connection_logs?limit=20000${since}`), getJson('/api/peers')]);
  events = mergeEvents(events, recent.logs);
  peers = current.peers;
  sessions = buildSessions(events);
  reportSuccess();
  if (getSelection().isCollapsed && !document.activeElement?.closest?.('#sessions')) render();
}

$('search').value = params.get('q') || '';
$('search').addEventListener('input', changed);
$('only-open').addEventListener('change', changed);
$('more').addEventListener('click', () => { shown += PAGE; render(); });
document.addEventListener('keydown', event => {
  if (event.key === '/' && !/^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName || '')) { event.preventDefault(); $('search').focus(); }
});
periodControl($('period'), PERIODS, '24 h', next => { period = next; changed(); });
repeat(refresh, 30000);
