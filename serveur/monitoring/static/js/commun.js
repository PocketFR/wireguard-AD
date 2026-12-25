'use strict';
// Fonctions communes aux pages du monitoring

// Créer un élément ; les textes passent par des nœuds texte, jamais par innerHTML
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) el.addEventListener(name.slice(2), value);
    else el.setAttribute(name, value === true ? '' : value);
  }
  el.append(...children.flat().filter(c => c !== null && c !== undefined && c !== false).map(c => typeof c === 'number' ? String(c) : c));
  return el;
}
const $ = id => document.getElementById(id);

// Les dates du serveur sont en heure locale, sans fuseau
const parseDate = text => text ? new Date(text.replace(' ', 'T')) : null;
const two = n => String(n).padStart(2, '0');
const hm = d => `${two(d.getHours())}:${two(d.getMinutes())}`;
const dayMonth = d => `${two(d.getDate())}/${two(d.getMonth() + 1)}`;
const fullDate = d => d ? d.toLocaleString('fr-FR', { dateStyle: 'full', timeStyle: 'medium' }) : '';
const sameDay = (a, b) => a.toDateString() === b.toDateString();
const dateTime = d => `${dayMonth(d)} à ${hm(d)}`;

function relative(date, now = new Date()) {
  const minutes = Math.floor((now - date) / 60000);
  if (minutes < 1) return 'à l’instant';
  if (minutes < 60) return `il y a ${minutes} min`;
  if (sameDay(date, now)) return `aujourd’hui à ${hm(date)}`;
  const yesterday = new Date(now); yesterday.setDate(now.getDate() - 1);
  return sameDay(date, yesterday) ? `hier à ${hm(date)}` : dateTime(date);
}
function duration(ms) {
  const minutes = Math.round(ms / 60000);
  if (minutes < 1) return 'moins de 1 min';
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  return hours < 24 ? `${hours} h ${two(minutes % 60)}` : `${Math.floor(hours / 24)} j ${hours % 24} h`;
}
const MONTHS = ['janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre'];
const isMonth = text => /^\d{4}-\d{2}$/.test(text || '');
const monthName = text => isMonth(text) ? MONTHS[Number(text.slice(5)) - 1] : '—';
const ofMonth = text => (/^[ao]/.test(monthName(text)) ? 'd’' : 'de ') + monthName(text);

function decimal(value) {
  return value.toLocaleString('fr-FR', { maximumFractionDigits: value >= 100 ? 0 : value >= 10 ? 1 : 2 });
}
function bytes(value) {
  const units = ['o', 'Ko', 'Mo', 'Go', 'To'];
  let i = 0;
  while (value >= 1024 && i < units.length - 1) { value /= 1024; i++; }
  return `${i ? decimal(value) : value} ${units[i]}`;
}
const RATE_UNITS = { 'Gbit/s': 1e9, 'Mbit/s': 1e6, 'Kbit/s': 1e3, 'bit/s': 1 };
const autoUnit = bits => Object.keys(RATE_UNITS).find(unit => bits >= RATE_UNITS[unit]) || 'bit/s';
const rate = (bits, unit = autoUnit(bits)) => `${decimal(bits / RATE_UNITS[unit])} ${unit}`;

const plural = (n, one, many = one + 's') => `${n.toLocaleString('fr-FR')} ${n > 1 ? many : one}`;

// Nom affiché : les accès fixes n'ont pas de nom dans la liste des postes
function label(item) {
  if (item.display_name) return item.display_name;
  return /^Unknown/.test(item.client_name) ? `Accès sans nom (${item.client_ip})` : item.client_name;
}

async function getJson(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(30000), cache: 'no-store' });
  if (!response.ok) throw Object.assign(new Error(`HTTP ${response.status}`), { status: response.status });
  const data = await response.json();
  if (!data.success) throw new Error(data.error || 'Réponse invalide');
  return data;
}
const rangeQuery = ({ from, to }) => `start_time=${encodeURIComponent(from.toISOString())}&end_time=${encodeURIComponent(to.toISOString())}`;

// Indicateur de fraîcheur et bandeau de panne : les dernières données restent affichées
let lastSuccess = null;
function reportSuccess() {
  lastSuccess = new Date();
  $('fresh').replaceChildren(h('span', { class: 'long' }, 'Mis à jour à '), `${hm(lastSuccess)}:${two(lastSuccess.getSeconds())}`);
  $('banner').hidden = true;
}
function reportFailure(error) {
  console.error(error);
  const denied = error.status === 401 || error.status === 403;
  $('banner').textContent = denied ? 'Accès refusé : recharger la page pour se reconnecter.'
    : 'Le serveur ne répond pas. Nouvel essai automatique.' + (lastSuccess ? ` Données affichées : ${hm(lastSuccess)}.` : '');
  $('banner').hidden = false;
}

// Répéter une tâche, sans chevauchement et seulement quand l'onglet est visible
function repeat(task, delay) {
  let timer = null, running = false;
  async function run() {
    if (running) return;
    running = true;
    clearTimeout(timer);
    try { if (!document.hidden) await task(); } catch (error) { reportFailure(error); }
    running = false;
    timer = setTimeout(run, delay);
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden) run(); });
  return run();
}

// Connexions terminées par le serveur, et non par le poste
const CUTS = {
  REVOKED: { text: 'Révoqué', title: 'Accès supprimé pendant la connexion : poste désactivé dans l’AD, ou accès fixe supprimé.' },
  EXPIRED: { text: 'Clé expirée', title: 'Le poste utilisait encore une ancienne clé mensuelle, retirée du serveur.' }
};
const cutMark = session => session.cut && [' ', h('span', { class: 'tag warn', title: session.cut.title }, session.cut.text)];
// Regrouper les événements (du plus récent au plus ancien) en sessions, la plus récente d'abord
function buildSessions(events) {
  const open = new Map(), sessions = [];
  for (let i = events.length - 1; i >= 0; i--) {
    const event = events[i], key = `${event.client_name}|${event.client_ip}`, at = parseDate(event.timestamp);
    if (event.event_type === 'CONNECT') {
      const lost = open.get(key);
      if (lost) lost.lost = true;   // fin jamais enregistrée
      const session = { client_name: event.client_name, label: label(event), ip: event.client_ip, month: event.month, endpoint: event.endpoint, start: at, end: null, lost: false };
      open.set(key, session);
      sessions.push(session);
    } else if (open.has(key)) {
      Object.assign(open.get(key), { end: at, cut: CUTS[event.event_type] });
      open.delete(key);
    } else {
      sessions.push({ client_name: event.client_name, label: label(event), ip: event.client_ip, month: event.month, endpoint: event.endpoint, start: null, end: at, cut: CUTS[event.event_type], lost: false });
    }
  }
  return sessions.sort((a, b) => (b.start || b.end) - (a.start || a.end));
}
const isOpen = session => !session.end && !session.lost;
// Dernier contact d'une session en cours dont le poste ne répond plus (hors ligne dans la page Postes), sinon null
function quietSince(session, peers) {
  const peer = isOpen(session) && peers.find(p => p.client_ip === session.ip);
  return peer && peer.last_handshake && !peer.is_online ? new Date(peer.last_handshake * 1000) : null;
}
const openState = quiet => quiet
  ? h('span', { class: 'state', title: `Dernier contact : ${fullDate(quiet)}. La connexion est considérée comme terminée après 15 minutes de silence.` }, `Silencieux depuis ${hm(quiet)}`)
  : h('span', { class: 'state on' }, 'En cours');
// Durée jusqu'à la fin, au dernier contact ou à maintenant
const sessionDuration = (session, quiet, now = new Date()) => duration((session.end || (quiet ? Math.max(quiet, session.start) : now)) - session.start);

// Choix de période : raccourcis + dates libres. onChange reçoit { preset, hours } ou { preset: 'libre', from, to }
function periodControl(container, presets, value, onChange) {
  const start = h('input', { type: 'datetime-local', class: 'field', 'aria-label': 'Début' });
  const end = h('input', { type: 'datetime-local', class: 'field', 'aria-label': 'Fin' });
  const error = h('span', { class: 'error', role: 'alert' });
  const forInput = d => `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}T${hm(d)}`;
  const custom = h('form', { class: 'custom', hidden: true, onsubmit: event => {
    event.preventDefault();
    const from = new Date(start.value), to = new Date(end.value);
    if (!(from < to)) { error.textContent = 'La fin doit être après le début.'; return; }
    error.textContent = '';
    onChange({ preset: 'libre', from, to });
  } }, 'du', start, 'au', end, h('button', { class: 'btn', type: 'submit' }, 'Afficher'), error);
  const buttons = [...presets, ['Dates…', null]].map(([text, hours]) => h('button', { type: 'button', onclick: event => {
    press(event.currentTarget);
    custom.hidden = hours !== null;
    if (hours !== null) return onChange({ preset: text, hours });
    if (!start.value) { start.value = forInput(new Date(Date.now() - 864e5)); end.value = forInput(new Date()); }
    start.focus();
  } }, text));
  const press = button => buttons.forEach(b => b.setAttribute('aria-pressed', String(b === button)));
  press(buttons[Math.max(0, presets.findIndex(p => p[0] === value))]);
  container.replaceChildren(h('div', { class: 'segment', role: 'group', 'aria-label': 'Période' }, buttons), custom);
}
const toRange = period => period.hours ? { from: new Date(Date.now() - period.hours * 36e5), to: new Date() } : { from: period.from, to: period.to };

const remember = {
  get(key, fallback) { try { return localStorage.getItem('monitor.' + key) ?? fallback; } catch { return fallback; } },
  set(key, value) { try { localStorage.setItem('monitor.' + key, value); } catch { /* stockage refusé */ } }
};
