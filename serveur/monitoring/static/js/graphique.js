'use strict';
// Graphique de trafic en SVG, sans bibliothèque externe : débit, puis nombre de postes en ligne

function niceMax(max, count) {
  if (!(max > 0)) return { max: 1, step: 1 };
  const raw = max / count, power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].find(m => m * power >= raw * 0.999) * power;
  return { max: Math.ceil(max / step - 1e-9) * step, step };
}
function timeTicks(from, to, width) {
  const HOUR = 36e5, steps = [1, 2, 3, 6, 12, 24, 48, 120, 240].map(n => n * HOUR);
  const step = steps.find(s => (to - from) / s <= width / 76) || steps[steps.length - 1] * Math.ceil((to - from) / (steps[steps.length - 1] * width / 76));
  const ticks = [], at = new Date(from);
  at.setHours(0, 0, 0, 0);
  while (at <= to) {
    if (at >= from) ticks.push(new Date(at));
    if (step >= 24 * HOUR) at.setDate(at.getDate() + Math.round(step / (24 * HOUR)));
    else at.setHours(at.getHours() + step / HOUR);
  }
  return ticks;
}
const tickLabel = d => d.getHours() === 0 ? d.toLocaleDateString('fr-FR', { day: 'numeric', month: 'short' }) : `${d.getHours()} h`;

// Additionner plusieurs séries relevées aux mêmes instants (clés d'un même poste)
function mergeSeries(list) {
  const byTime = new Map();
  for (const point of list.flat()) {
    const sum = byTime.get(point.timestamp);
    if (!sum) byTime.set(point.timestamp, { ...point });
    else for (const field of ['rx_bitrate', 'tx_bitrate', 'rx_bytes', 'tx_bytes']) sum[field] += point[field];
  }
  return [...byTime.values()].sort((a, b) => a.timestamp < b.timestamp ? -1 : 1);
}
// Résumer en au plus `count` tranches pour le tableau de valeurs
function bucketize(points, count) {
  const size = Math.max(1, Math.ceil(points.length / count)), out = [];
  for (let i = 0; i < points.length; i += size) {
    const group = points.slice(i, i + size), sum = f => group.reduce((total, p) => total + p[f], 0), seconds = sum('time_diff') || 1;
    out.push({ from: group[0].at, to: group[group.length - 1].at, rx: sum('rx_bytes'), tx: sum('tx_bytes'), rxRate: sum('rx_bytes') * 8 / seconds, txRate: sum('tx_bytes') * 8 / seconds, online: Math.max(...group.map(p => p.online_count || 0)) });
  }
  return out;
}

class TrafficChart {
  // root : élément vide ; online : afficher aussi le nombre de postes en ligne
  constructor(root, { online }) {
    this.online = online; this.unit = 'auto'; this.points = []; this.range = null; this.index = null;
    this.legend = h('div', { class: 'legend' });
    this.plot = h('div', { class: 'chart' });
    this.tip = h('div', { class: 'tip', hidden: true });
    this.values = h('tbody');
    this.table = h('details', { class: 'values' }, h('summary', {}, 'Voir les valeurs'),
      h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Tranche'), h('th', { class: 'num' }, 'Vers les postes'), h('th', { class: 'num' }, 'Depuis les postes'), online && h('th', { class: 'num' }, 'En ligne (max.)'))), this.values));
    root.replaceChildren(this.legend, this.plot, this.table);
    new ResizeObserver(() => this.draw()).observe(this.plot);
  }
  setLoading(on) { this.plot.classList.toggle('loading', on); }
  setData(data, range) {
    this.points = data.map(p => ({ ...p, at: parseDate(p.timestamp) }));
    this.range = range; this.index = null;
    const total = field => this.points.reduce((sum, p) => sum + p[field], 0);
    this.legend.replaceChildren(
      h('span', {}, h('i', { class: 'key k-tx' }), 'Vers les postes : ', h('b', {}, bytes(total('tx_bytes')))),
      h('span', {}, h('i', { class: 'key k-rx' }), 'Depuis les postes : ', h('b', {}, bytes(total('rx_bytes')))));
    const first = this.points[0]?.at;
    if (first && first - range.from > 36e5) this.legend.append(h('span', { class: 'muted' }, `Historique disponible depuis le ${dateTime(first)}`));
    this.values.replaceChildren(...bucketize(this.points, 24).map(b => h('tr', {}, h('td', { class: 'mono' }, `${dateTime(b.from)} – ${sameDay(b.from, b.to) ? hm(b.to) : dateTime(b.to)}`),
      h('td', { class: 'num' }, `${bytes(b.tx)} (${rate(b.txRate)})`), h('td', { class: 'num' }, `${bytes(b.rx)} (${rate(b.rxRate)})`), this.online && h('td', { class: 'num' }, b.online))));
    this.draw();
  }
  setUnit(unit) { this.unit = unit; this.draw(); }

  draw() {
    const width = Math.floor(this.plot.clientWidth) - 32;
    if (width < 100 || !this.range) return;
    const svg = (tag, attrs, text) => {
      const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
      if (text !== undefined) el.textContent = text;
      return el;
    };
    const left = 64, right = 12, top = 24, main = 170, gap = 40, small = 54;
    const bottom = this.online ? top + main + gap + small : top + main;
    const { from, to } = this.range, points = this.points;
    const x = d => left + (d - from) / (to - from) * (width - left - right);
    const root = svg('svg', { viewBox: `0 0 ${width} ${bottom + 26}`, height: bottom + 26, tabindex: 0, role: 'img', 'aria-label': 'Trafic du VPN sur la période. Flèches gauche et droite pour lire les valeurs.' });

    const peak = points.reduce((max, p) => Math.max(max, p.rx_bitrate, p.tx_bitrate), 0);
    const unit = this.shownUnit = this.unit === 'auto' ? autoUnit(peak) : this.unit;
    const scale = niceMax(peak / RATE_UNITS[unit], 4), base = top + main;
    const y = bits => base - bits / RATE_UNITS[unit] / scale.max * main;
    const grid = (at, text, axis) => root.append(svg('line', { x1: left, x2: width - right, y1: at, y2: at, stroke: axis ? 'var(--axis)' : 'var(--grid)' }), svg('text', { x: left - 8, y: at + 4, 'text-anchor': 'end' }, text));
    for (let v = 0; v <= scale.max * 1.0001; v += scale.step) grid(base - v / scale.max * main, decimal(v), v === 0);
    root.append(svg('text', { x: 0, y: 12, class: 'panel-title' }, `Débit (${unit})`));

    for (const tick of timeTicks(from, to, width - left - right)) root.append(svg('text', { x: Math.min(Math.max(x(tick), left + 12), width - 22), y: bottom + 20, 'text-anchor': 'middle' }, tickLabel(tick)));

    // Couper le tracé quand des relevés manquent
    const steps = points.slice(1).map((p, i) => p.at - points[i].at).sort((a, b) => a - b);
    const maxGap = Math.max(10 * 6e4, 3 * (steps[steps.length >> 1] || 0));
    const runs = [];
    points.forEach((p, i) => { if (!i || p.at - points[i - 1].at > maxGap) runs.push([]); runs[runs.length - 1].push(p); });
    const line = (run, value) => run.map((p, i) => `${i ? 'L' : 'M'}${x(p.at).toFixed(1)} ${value(p).toFixed(1)}`).join('');
    const stroke = { fill: 'none', 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' };
    for (const [field, color] of [['rx_bitrate', 'var(--series-rx)'], ['tx_bitrate', 'var(--series-tx)']]) for (const run of runs) {
      const path = line(run, p => y(p[field]));
      root.append(svg('path', { d: `${path}L${x(run[run.length - 1].at).toFixed(1)} ${base}L${x(run[0].at).toFixed(1)} ${base}Z`, fill: color, 'fill-opacity': .1 }), svg('path', { d: path, stroke: color, ...stroke }));
    }
    let yOnline = null;
    if (this.online) {
      const most = points.reduce((max, p) => Math.max(max, p.online_count || 0), 0), counts = niceMax(Math.max(most, 2), 2);
      if (counts.step < 1) { counts.step = 1; counts.max = Math.ceil(counts.max); }
      yOnline = n => bottom - n / counts.max * small;
      for (let v = 0; v <= counts.max; v += counts.step) grid(yOnline(v), String(v), v === 0);
      root.append(svg('text', { x: 0, y: top + main + gap - 12, class: 'panel-title' }, 'En ligne'));
      for (const run of runs) root.append(svg('path', { d: line(run, p => yOnline(p.online_count || 0)), stroke: 'var(--series-online)', ...stroke }));
    }
    if (!points.length) root.append(svg('text', { x: (left + width) / 2, y: top + main / 2, 'text-anchor': 'middle' }, 'Aucun relevé sur cette période'));

    // Repère vertical et bulle, à la souris comme au clavier
    const cursor = svg('g', { visibility: 'hidden' });
    const rule = svg('line', { y1: top, y2: bottom, stroke: 'var(--axis)' });
    const dot = color => svg('circle', { r: 4, fill: color, stroke: 'var(--surface)', 'stroke-width': 2 });
    const dots = { rx: dot('var(--series-rx)'), tx: dot('var(--series-tx)'), online: dot('var(--series-online)') };
    cursor.append(rule, dots.rx, dots.tx, ...(this.online ? [dots.online] : []));
    root.append(cursor);
    const hide = () => { cursor.setAttribute('visibility', 'hidden'); this.tip.hidden = true; this.index = null; };
    const show = index => {
      if (!points.length) return;
      this.index = Math.min(Math.max(index, 0), points.length - 1);
      const p = points[this.index], px = x(p.at);
      cursor.setAttribute('visibility', 'visible');
      rule.setAttribute('x1', px); rule.setAttribute('x2', px);
      const place = (el, cy) => { el.setAttribute('cx', px); el.setAttribute('cy', cy); };
      place(dots.rx, y(p.rx_bitrate)); place(dots.tx, y(p.tx_bitrate));
      if (this.online) place(dots.online, yOnline(p.online_count || 0));
      this.tip.replaceChildren(h('p', {}, dateTime(p.at)),
        h('p', {}, h('i', { class: 'key k-tx' }), h('b', {}, rate(p.tx_bitrate)), 'vers les postes'),
        h('p', {}, h('i', { class: 'key k-rx' }), h('b', {}, rate(p.rx_bitrate)), 'depuis les postes'),
        this.online && h('p', {}, h('i', { class: 'key k-online' }), h('b', {}, p.online_count || 0), 'en ligne') || '');
      this.tip.hidden = false;
      const size = this.tip.offsetWidth, onLeft = px + 28 + size > width + 16;
      this.tip.style.left = `${onLeft ? Math.max(4, px + 4 - size) : px + 28}px`;
      this.tip.style.top = `${top}px`;
    };
    root.addEventListener('pointermove', event => {
      const at = +from + (event.clientX - root.getBoundingClientRect().left - left) / (width - left - right) * (to - from);
      let low = 0, high = points.length - 1;
      while (low < high) { const mid = (low + high) >> 1; if (points[mid].at < at) low = mid + 1; else high = mid; }
      show(low > 0 && at - points[low - 1].at < points[low].at - at ? low - 1 : low);
    });
    root.addEventListener('pointerleave', hide);
    root.addEventListener('blur', hide);
    root.addEventListener('keydown', event => {
      const move = { ArrowLeft: -1, ArrowRight: 1, PageUp: -20, PageDown: 20 }[event.key];
      if (!move) return;
      event.preventDefault();
      show((this.index ?? points.length) + move);
    });
    this.tip.hidden = true;
    this.plot.replaceChildren(root, this.tip);
  }
}
