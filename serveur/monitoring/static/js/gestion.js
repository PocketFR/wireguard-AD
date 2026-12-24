'use strict';
// Page Gestion : accès fixes, clé du serveur, synchronisation avec l'AD

let state = null;

async function post(url, data) {
  const response = await fetch(url, { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
  const answer = await response.json().catch(() => null);
  if (answer?.success) return answer;
  throw new Error(answer?.error || `Réponse inattendue du serveur (HTTP ${response.status}). Vérifier la liste avant de recommencer.`);
}
function showError(id, error) {
  $(id).textContent = error ? error.message : '';
  $(id).hidden = !error;
}
async function copy(source, button) {
  const text = button.dataset.label ||= button.textContent;
  try { await navigator.clipboard.writeText(source.textContent); button.textContent = 'Copié'; }
  catch { getSelection().selectAllChildren(source); button.textContent = 'Sélectionné : faire Ctrl+C'; }
  setTimeout(() => { button.textContent = text; }, 2500);
}

// Demander une confirmation ; word : mot à taper
const confirmBox = $('confirm');
function confirmAction({ title, lines, button, word = '' }) {
  return new Promise(resolve => {
    $('confirm-title').textContent = title;
    $('confirm-text').replaceChildren(...lines.map(line => h('p', {}, line)));
    $('confirm-row').hidden = !word;
    $('confirm-expected').textContent = word;
    $('confirm-word').value = '';
    $('confirm-ok').textContent = button;
    $('confirm-ok').disabled = Boolean(word);
    confirmBox.returnValue = '';
    confirmBox.onclose = () => resolve(confirmBox.returnValue === 'ok');
    confirmBox.showModal();
  });
}
$('confirm-word').addEventListener('input', event => { $('confirm-ok').disabled = event.target.value.trim() !== $('confirm-expected').textContent; });
$('confirm-cancel').addEventListener('click', () => confirmBox.close());

// Configuration d'un nouvel accès, affichée une seule fois : seul le bouton ferme la fenêtre
const result = $('result');
function qrImage(rows) {
  const ns = 'http://www.w3.org/2000/svg', size = rows.length + 8;   // marge blanche de 4 modules
  const svg = document.createElementNS(ns, 'svg'), path = document.createElementNS(ns, 'path');
  svg.setAttribute('viewBox', `-4 -4 ${size} ${size}`);
  svg.setAttribute('width', size * 4);
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'QR code de la configuration');
  path.setAttribute('d', rows.flatMap((row, y) => [...row.matchAll(/1+/g)].map(m => `M${m.index} ${y}h${m[0].length}v1h-${m[0].length}z`)).join(''));
  svg.append(path);
  return svg;
}
function showResult(name, { conf, qr }) {
  $('result-title').textContent = `Accès « ${name} » créé`;
  $('conf').textContent = conf;
  $('qr').replaceChildren(qr ? qrImage(qr) : h('p', { class: 'muted' }, 'QR code indisponible.'));
  result.showModal();
}
const resultPending = () => $('conf').textContent !== '';
$('conf-copy').addEventListener('click', event => copy($('conf'), event.currentTarget));
$('result-close').addEventListener('click', () => { $('conf').textContent = ''; $('qr').replaceChildren(); result.close(); });
result.addEventListener('cancel', event => event.preventDefault());
result.addEventListener('close', () => { if (resultPending()) result.showModal(); });   // Échap deux fois
addEventListener('beforeunload', event => { if (resultPending()) event.preventDefault(); });

// Affichage
const stamp = text => { const date = /^\d{4}-\d\d-\d\d /.test(text) ? parseDate(text) : null; return date ? `${date.toLocaleDateString('fr-FR')} à ${hm(date)}` : text; };
const capital = text => text.charAt(0).toUpperCase() + text.slice(1);
function render() {
  const active = document.activeElement?.dataset?.id;
  $('access').replaceChildren(...(state.access.length ? state.access.map(x => h('tr', {},
    h('td', {}, h('b', {}, x.name)),
    h('td', {}, x.is_online ? h('span', { class: 'state on' }, 'En ligne') : x.last_seen ? h('span', { title: fullDate(parseDate(x.last_seen)) }, relative(parseDate(x.last_seen))) : h('span', { class: 'muted' }, 'Aucune en 30 jours')),
    h('td', { class: 'mono opt-s' }, x.client_ip), h('td', { class: 'mono opt-s' }, stamp(x.created_at) || '—'), h('td', { class: 'opt-s' }, x.created_by || '—'),
    h('td', { class: 'num' }, h('button', { type: 'button', class: 'btn btn-danger', 'data-id': x.public_key, 'aria-label': `Supprimer ${x.name}`, onclick: () => removeAccess(x) }, 'Supprimer'))
  )) : [h('tr', {}, h('td', { class: 'empty', colspan: 6 }, 'Aucun accès fixe.'))]));
  if (active) document.querySelector(`[data-id="${CSS.escape(active)}"]`)?.focus({ preventScroll: true });

  if ($('key').textContent !== state.public_key) $('key').textContent = state.public_key;
  $('key-since').textContent = `inchangée depuis le ${parseDate(state.public_key_since).toLocaleDateString('fr-FR')}`;

  const running = state.operation === 'running', last = state.last_sync;
  $('sync-state').textContent = running ? 'Opération en cours…' : last ? `Dernière : ${relative(parseDate(last.at))}, ${last.ok ? 'réussie' : 'en échec'}` : '';
  $('sync').disabled = $('newkey').disabled = running;
  showError('operation-error', state.operation === 'failed' && new Error('La dernière opération lancée depuis cette page a échoué. Détail dans /var/log/wireguard-ad/gestion.log.'));

  $('history').replaceChildren(...(state.history.length ? state.history.map(x => h('tr', {},
    h('td', { class: 'mono' }, stamp(x.at)), h('td', {}, capital(x.action)), h('td', {}, x.name === '-' ? '—' : x.name),
    h('td', { class: 'mono opt-s' }, x.client_ip === '-' ? '—' : x.client_ip), h('td', {}, x.author)
  )) : [h('tr', {}, h('td', { class: 'empty', colspan: 5 }, 'Aucune opération enregistrée.'))]));
}
async function refresh() {
  state = await getJson('/api/manage');
  reportSuccess();
  if (getSelection().isCollapsed) render();   // ne pas défaire une sélection en cours de copie
}

// Actions
$('create').addEventListener('submit', async event => {
  event.preventDefault();
  const name = $('name').value.trim(), button = $('create-button');
  if (button.disabled) return;
  button.disabled = true;
  button.textContent = 'Création…';
  try {
    const answer = await post('/api/manage/add', { name });
    showError('access-error', null);
    $('name').value = '';
    showResult(name, answer);
  } catch (error) { showError('access-error', error); }
  button.disabled = false;
  button.textContent = 'Créer';
  refresh().catch(reportFailure);
});
async function removeAccess(access) {
  if (!await confirmAction({ title: `Supprimer « ${access.name} » ?`, button: 'Supprimer', lines: ['L’accès est coupé immédiatement. Sa configuration ne pourra pas être rétablie : il faudra en créer une nouvelle.'] })) return;
  try { await post('/api/manage/remove', { name: access.name }); showError('access-error', null); }
  catch (error) { showError('access-error', error); }
  refresh().catch(reportFailure);
}
async function launch(url, data) {
  try {
    await post(url, data);
    // Suivre l'opération de près jusqu'à la fin
    do { await new Promise(done => setTimeout(done, 1500)); await refresh(); } while (state.operation === 'running');
  } catch (error) { showError('operation-error', error); }
}
$('sync').addEventListener('click', () => { $('sync').disabled = true; $('sync-state').textContent = 'Opération en cours…'; launch('/api/manage/sync', {}); });
$('newkey').addEventListener('click', async () => {
  const names = state.access.map(x => x.name).join(', ');
  if (await confirmAction({ title: 'Changer la clé du serveur ?', button: 'Changer la clé', word: 'CHANGER', lines: [
    'Tous les VPN en cours sont coupés.',
    state.public_key_url ? 'Les postes du domaine relisent la nouvelle clé et reprennent seuls, en moins de 10 minutes environ.'
      : 'Les postes éloignés restent coupés jusqu’à leur prochain passage sur site : aucune adresse publique n’a été indiquée pour la clé à l’installation.',
    names && `Les accès fixes (${names}) restent coupés tant que la nouvelle clé publique n’est pas reportée dans leur configuration.`
  ].filter(Boolean) })) launch('/api/manage/newkey', { confirm: 'CHANGER' });
});
$('key-copy').addEventListener('click', event => copy($('key'), event.currentTarget));
repeat(refresh, 10000);
