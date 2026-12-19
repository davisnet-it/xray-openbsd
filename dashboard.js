'use strict';

const $ = id => document.getElementById(id);
const esc = value => String(value ?? '—').replace(/[&<>"']/g, ch => ({
  '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
}[ch]));
const num = value => value == null ? '—' : Number(value).toLocaleString();
const date = value => !value || value.startsWith('0001-') ? '—' : new Date(value).toLocaleString();
const mbps = value => value == null ? '—' : Number(value).toFixed(2);
const cap = value => value ? value[0].toUpperCase() + value.slice(1) : 'Unknown';
const empty = text => '<p class="empty">' + esc(text) + '</p>';
const badge = value => '<span class="badge ' + esc(String(value).toLowerCase()) + '">' + esc(cap(value)) + '</span>';
const green = '#54a565', blue = '#5083d0';
const icon = (name, style = '') => '<svg class="icon ' + esc(style) + '" aria-hidden="true"><use href="#i-' + name + '"/></svg>';
const rangeControl = $('range').parentElement;

const views = [...document.querySelectorAll('.view')].map(section => section.id);
let view = 'overview';
let socPage = 1;
let request;
let capture;
let captureCommand = false;
let selectedPCAP;
let pcapRequest;
let investigationEndpoint = '';

function range() {
  return $('range').value;
}

async function api(path, params = {}, options = {}) {
  const query = new URLSearchParams({range: range(), ...params});
  const response = await fetch('/api/' + path + '?' + query, {...options, cache: 'no-store'});
  if (!response.ok) {
    throw new Error((await response.text()).trim() || response.statusText);
  }
  return response.json();
}

function errorAt(id, error) {
  $(id).innerHTML = '<p class="error" role="status">' + esc(error.message) + '</p>';
}

function table(labels, rows, message = 'No observations in this range.') {
  if (!rows.length) return empty(message);
  return '<div class="table-wrap"><table><thead><tr>' + labels.map(x => '<th scope="col">' + esc(x) + '</th>').join('') +
    '</tr></thead><tbody>' + rows.map(row => '<tr>' + row.map(cell => '<td>' + cell + '</td>').join('') +
    '</tr>').join('') + '</tbody></table></div>';
}

function dateTick(value, isLong) {
  const options = isLong ? {month:'short', day:'numeric'} : {hour:'2-digit', minute:'2-digit'};
  return new Date(value).toLocaleString(undefined, options);
}

function lineChart(id, points, series, label) {
  const root = $(id);
  if (!points.length || !series.some(s => points.some(p => Number.isFinite(p[s.key])))) {
    root.innerHTML = empty('No samples for the selected time range.');
    return;
  }
  const maxValue = points.reduce((high, p) => Math.max(high, ...series.map(s => p[s.key] ?? 0)), 0);
  const tall = id === 'activity-chart';
  const baseline = tall ? 400 : 185;
  const top = 25;
  const intervals = tall ? 3 : 4;
  const power = 10 ** Math.floor(Math.log10(maxValue > 0 ? maxValue / intervals : 1));
  const increment = Math.ceil((maxValue / intervals) / power) * power || 1;
  const ceiling = increment * intervals;
  const x = i => 68 + i * 704 / Math.max(1, points.length - 1);
  const y = n => baseline - n * (baseline - top) / ceiling;
  const ticks = Array.from({length: intervals + 1}, (_, i) => {
    const value = i * increment;
    const pos = y(value);
    return '<line x1="54" x2="786" y1="' + pos + '" y2="' + pos + '"/><text x="44" y="' + (pos+5) +
      '" text-anchor="end">' + esc(Number(value.toPrecision(4))) + '</text>';
  });
  const marks = tall ? 6 : 4;
  const indexes = [...new Set(Array.from({length:marks + 1}, (_, i) => Math.round(i * (points.length - 1) / marks)))];
  const dates = indexes.map(i => '<text x="' + x(i) + '" y="' + (baseline + 22) + '" text-anchor="middle">' +
    esc(dateTick(points[i].start ?? points[i].time, range() === '7d')) + '</text>');
  const plots = series.map(s => {
    let drawing = false;
    const coords = [];
    const dots = [];
    points.forEach((point, i) => {
      const value = point[s.key];
      if (!Number.isFinite(value)) {
        drawing = false;
        return;
      }
      coords.push((drawing ? 'L' : 'M') + x(i) + ',' + y(value));
      dots.push('<circle cx="' + x(i) + '" cy="' + y(value) + '" r="' + (points.length > 80 ? 1.5 : tall ? 4 : 3) +
        '" fill="' + s.color + '"><title>' + esc(s.label + ' · ' + num(value) + ' · ' + date(point.start ?? point.time)) + '</title></circle>');
      drawing = true;
    });
    return '<path d="' + coords.join(' ') + '" stroke="' + s.color + '"/>' + dots.join('');
  });
  root.innerHTML = '<svg class="chart" role="img" aria-label="' + esc(label) + '" viewBox="0 0 800 ' + (baseline + 38) + '">' +
    ticks.join('') + dates.join('') + plots.join('') + '</svg><div class="legend">' +
    series.map(s => '<span><i style="background:' + s.color + '"></i>' + esc(s.label) + '</span>').join('') + '</div>';
}

function barChart(id, values) {
  const rows = Object.entries(values).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 8);
  $(id).innerHTML = rows.map(([label, count]) =>
    '<div class="bar-row"><span title="' + esc(label) + '">' + esc(label) + '</span><b>' + num(count) +
    '</b><div class="bar-track" aria-hidden="true"><div class="bar-fill" style="width:' +
    (100 * count / rows[0][1]) + '%"></div></div></div>').join('') || empty('No findings.');
}

function findingCard(item, link = true) {
  const signature = item.signature_id ? ' · SID ' + item.signature_id : '';
  const details = [
    ['Raw count', num(item.raw_count)],
    ['Endpoint', (item.source || '—') + ' → ' + (item.target || '—')],
    ['First seen', date(item.first)], ['Last seen', date(item.last)],
    ['Flow ID', item.flow_id || '—'], ['PF observations', num(item.pf_count)]
  ];
  if (item.recommend) details.push(['PF candidate', item.recommend + ' · operator review required']);
  const azure = item.title === 'Azure hosting domain (DNS + TLS)';
  const title = azure ? 'Azure hosting domain' : item.title;
  const context = azure ? 'DNS + TLS · ' + item.domain :
    item.domain || (item.severity === 'Diagnostic' && item.target ? item.target + ' · ' + item.category : item.category);
  const state = azure ? 'Review' : item.severity;
  return '<details class="finding finding-card" data-finding="' + item.id + '"><summary><span>' + esc(title) + '</span>' + badge(state) +
    '<small>' + esc(context) + esc(signature) + '</small><span class="finding-caption">Correlated event group</span></summary><dl>' +
    details.map(([key, value]) => '<dt>' + esc(key) + '</dt><dd>' + esc(value) + '</dd>').join('') + '</dl>' +
    (link ? '<a href="#investigations?finding=' + item.id + '">Open in Investigations →</a>' : '') + '</details>';
}

function renderFindings(id, items, message, link = true) {
  const opened = new Set([...$(id).querySelectorAll('[open]')].map(node => node.dataset.finding));
  $(id).innerHTML = items.map(item => findingCard(item, link)).join('') || empty(message);
  for (const node of $(id).querySelectorAll('[data-finding]')) node.open = opened.has(node.dataset.finding);
}

function renderOverview(data) {
  $('active').textContent = num(data.active);
  $('active-review').textContent = num(data.review) + ' require review';
  $('correlated').textContent = num(data.correlated);
  $('blocked').textContent = num(data.blocked_ips);
  lineChart('activity-chart', data.buckets, [
    {key:'raw', label:'Raw alerts', color:blue}, {key:'findings', label:'Correlated findings', color:green}
  ], 'Raw alerts versus correlated findings over time');
  renderFindings('priority', data.priority, 'No findings in the selected range.');
}

function renderSecurity(data) {
  const keys = ['soc-critical', 'soc-high', 'soc-medium', 'soc-low'];
  keys.forEach((key, index) => { $(key).textContent = num(data.kpi[index]); });
  socPage = data.page;
  $('soc-prev').disabled = data.page <= 1;
  $('soc-next').disabled = data.page >= data.pages;
  $('finding-count').textContent = num(data.total) + ' findings · Page ' + data.page + ' of ' + data.pages;
  $('soc-coverage').textContent = !data.web_available ? 'Web findings currently unavailable.' :
    data.web_truncated ? 'Web findings capped for this range. Use a shorter range for more coverage.' : '';
  const opened = new Set([...$('findings').querySelectorAll('details[open]')].map(node => node.dataset.socKey));
  $('findings').innerHTML = data.findings.map(item => {
    const key = esc(item.key);
    if (!item.web) return findingCard(item).replace('<details ', '<details data-soc-key="' + key + '" ');
    const f = item.web;
    return '<details class="finding finding-card" data-soc-key="' + key + '"><summary><span>' +
      esc(item.title) + '</span>' + badge(item.severity) + '<small>' + esc(f.client_ip) +
      '</small><span class="finding-caption">Web Intelligence</span></summary><dl>' +
      [['Rule', f.rule_id], ['Sources', f.sources?.join(', ')], ['Hosts', f.vhosts?.join(', ')],
       ['Observations', num(f.occurrences)], ['First seen', date(item.first)], ['Last seen', date(item.last)],
       ['Paths', f.paths?.slice(0, 10).join(', ')], ['Event IDs', f.event_ids?.slice(0, 20).join(', ')],
       ['Evidence', f.evidence_truncated ? 'Capped by detector' : '']].map(([label, value]) =>
      '<dt>' + esc(label) + '</dt><dd>' + esc(value) + '</dd>').join('') + '</dl></details>';
  }).join('') || empty('No findings match this filter and range.');
  for (const node of $('findings').querySelectorAll('details')) node.open = opened.has(node.dataset.socKey);
}

function bytesText(value) {
  if (!Number.isFinite(Number(value))) return '—';
  const n = Number(value);
  return (n / (1024 ** 3)).toFixed(2) + ' GiB';
}

function renderLiveTraffic(net) {
  const rx = net.current?.rx;
  const tx = net.current?.tx;

  $('live-rx').textContent = rx == null ? '—' : mbps(rx) + ' Mbps';
  $('live-tx').textContent = tx == null ? '—' : mbps(tx) + ' Mbps';

  const peak = Math.max(
    1,
    ...((net.series ?? []).flatMap(p => [p.rx || 0, p.tx || 0])),
    rx || 0,
    tx || 0
  );

  $('live-rx-bar').style.width =
    (rx == null ? 0 : 100 * Math.max(0, rx) / peak) + '%';

  $('live-tx-bar').style.width =
    (tx == null ? 0 : 100 * Math.max(0, tx) / peak) + '%';

  $('traffic-peak').textContent =
    'Chart-window peak: ' + mbps(peak) + ' Mbps · bars relative to peak';
}

function renderNetworkExtras(security, stats, scans) {
  $('cumulative-rx').textContent = bytesText(stats?.rx?.bytes);
  $('cumulative-tx').textContent = bytesText(stats?.tx?.bytes);

  $('spamhaus-count').textContent = num(security?.static_blocks);
  $('dynamic-count').textContent = num(security?.dynamic_blocks);

  $('spamhaus-update').textContent = security?.feed_updated
    ? 'Feed updated: ' + date(security.feed_updated)
    : 'Feed update time unavailable';

  const rows = Array.isArray(scans) ? scans : [];

  $('potential-scans').innerHTML = table(
    ['Source', 'Destination', 'Ports', 'Last seen'],
    rows.map(x => [
      esc(x.source),
      esc(x.destination),
      num(x.distinct_ports),
      esc(date(x.last_seen))
    ]),
    'No stored scan observations.'
  );
}

function renderNetworkLive(net) {
  renderLiveTraffic(net);

  $('pf-states').textContent = num(net.current?.pf_states);

  const rx = net.current?.rx;
  const tx = net.current?.tx;

  $('wan-rate').textContent =
    rx == null && tx == null
      ? '—'
      : mbps(rx) + ' / ' + mbps(tx) + ' Mbps';

  const interfaces = net.interfaces ?? [];

  $('if-errors').textContent = interfaces.length
    ? num(interfaces.reduce((n, x) =>
        n + x.rx_errors + x.tx_errors, 0))
    : '—';

  $('pf-counters').innerHTML = table(
    ['PF counter', 'Value', 'Δ'],
    (net.pf_counters ?? []).map(x => [
      esc(x.name), num(x.value), num(x.delta)
    ]),
    'No recent PF counters.'
  );

  $('interfaces').innerHTML = table(
    ['Interface', 'RX errors', 'TX errors', 'Δ RX / TX'],
    interfaces.map(x => [
      esc(x.label + ' (' + x.name + ')'),
      num(x.rx_errors),
      num(x.tx_errors),
      num(x.rx_delta) + ' / ' + num(x.tx_delta)
    ]),
    net.interface_error || 'No recent interface samples.'
  );
}

function renderNetwork(net) {
  lineChart('pf-chart', net.series,
    [{key:'pf_states', label:'PF states', color:green}],
    'PF state table entries over time');

  lineChart('wan-chart', net.series,
    [
      {key:'rx', label:'RX Mbps', color:green},
      {key:'tx', label:'TX Mbps', color:blue}
    ],
    'WAN throughput over time');

  $('endpoints').innerHTML = table(
    ['Endpoint', 'Context'],
    (net.endpoints ?? []).map(x => [
      '<a href="#investigations?q=' +
        encodeURIComponent(x.ip) + '">' +
        esc(x.ip) + '</a>',
      esc((x.context ? x.context + ' · ' : '') +
        num(x.bytes) + ' bytes · ' +
        num(x.flows) + ' flows')
    ])
  );

  $('flows').innerHTML = table(
    ['Timestamp', 'Source', 'Destination', 'Protocol', 'Flow ID'],
    (net.flows ?? []).map(x => [
      esc(date(x.timestamp)),
      esc(endpoint(x.src_ip, x.src_port)),
      esc(endpoint(x.dest_ip, x.dest_port)),
      esc(x.proto),
      x.flow_id
        ? '<a href="#investigations?q=' +
          encodeURIComponent(x.flow_id) + '">' +
          esc(x.flow_id) + '</a>'
        : '—'
    ])
  );
}

function endpoint(ip, port) {
  if (!ip) return '—';
  if (!port) return ip;
  return (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + port;
}

function renderSystemResources(h) {
  const temperature = value => Number.isFinite(value) ? value.toFixed(1) + ' °C' : '—';
  $('sys-cpu-temp').textContent = temperature(h.cpu_temp_c);
  $('sys-acpi-temp').textContent = temperature(h.acpi_temp_c);
  $('sys-cpu-freq').textContent = Array.isArray(h.cpu_mhz) && h.cpu_mhz.length ?
    h.cpu_mhz.map(v => Math.round(v)).join(' / ') + ' MHz' : '—';
  $('sys-load').textContent = h.load_average || '—';
  $('sys-memory').textContent =
    h.memory_real_active && h.memory_real_total && h.memory_cache
      ? "Real: " + h.memory_real_active + "/" + h.memory_real_total + " · Cache: " + h.memory_cache
      : "Unavailable";
  $('resource-status').textContent = h.error || '';
}

function renderSensors(data) {
  const sensor = $('sensor-badge');
  const degraded = [data.suricata.status, data.pf, data.sqlite, data.fritz, data.webintel?.status].some(v => v === 'offline' || v === 'degraded');
  sensor.className = 'badge ' + (degraded ? 'degraded' : data.ok ? 'ok' : '');
  sensor.innerHTML = icon(data.ok && !degraded ? 'check' : 'pending') +
    (degraded ? 'Sensors degraded' : data.ok ? 'Sensors OK' : 'Sensors incomplete');
  $('capture-health').textContent = cap(data.fritz);
  $('capture-caption').textContent = (data.fritz === 'online' || data.fritz === 'capturing') ? 'FRITZ HTTP reachable' : 'FRITZ capture sensor';
  const fritz = $('fritz-availability');
  fritz.className = 'badge ' + (data.fritz === 'capturing' ? 'online' : data.fritz);
  fritz.textContent = data.fritz === 'online' ? 'Available' : cap(data.fritz);
  const pf = $('pf-visibility');
  pf.className = 'badge ' + data.pf;
  pf.textContent = data.pf === 'online' ? 'Active' : cap(data.pf);
  $('health-table').innerHTML = [
    ['Suricata EVE importer', data.suricata.status, 'Primary IDS event source'],
    ['PF collector', data.pf, 'Firewall telemetry'],
    ['FRITZ capture', data.fritz, 'PCAP on demand and spike triggers'],
    ['SQLite persistence', data.sqlite, 'Events and capture metadata'],
    ['Web Intelligence', data.webintel?.status || 'pending', (data.webintel?.detail || 'Probe pending') +
      ' · Last import: ' + date(data.webintel?.last_import) + ' · AbuseIPDB reports: ' + (data.webintel?.reporting_mode === 'on-medium-single' ? 'HIGH + MEDIUM (WEB-001 from first probe)' : data.webintel?.reporting_mode === 'on-medium' ? 'HIGH + MEDIUM' : data.webintel?.reporting ? 'HIGH' : 'OFF')]
  ].map(([name, status, caption]) =>
    '<div class="sensor-row">' + icon(status === 'online' || status === 'capturing' ? 'check' : 'pending', status) +
    '<div>' + esc(name) + '<p>' + esc(caption) + '</p></div><span class="sensor-status">' + badge(status) + '</span></div>'
  ).join('');
  const s = data.suricata;
  $('suricata-detail').innerHTML = table(['Process', 'EVE freshness', 'Importer', 'Last EVE write', 'Last poll', 'Imported', 'Malformed'], [[
    esc(s.process), esc(s.eve), esc(s.importer), esc(date(s.last_write)), esc(date(s.last_poll)), num(s.imported_events), num(s.malformed_lines)
  ]]);
  $('suricata-detail').innerHTML += table(['Collector', 'Detail'], [
    ['PF', esc(data.pf_detail)],
    ['FRITZ', esc(data.fritz_detail || (cap(data.fritz)))],
    ['SQLite', esc(num(data.dropped) + ' native records dropped since start')]
  ]);
  const recommends = data.policy === 'Recommend PF blocks for approval';
  $('policy-observe').checked = !recommends;
  $('policy-recommend').checked = recommends;
  $('current-policy').textContent = 'Current policy · ' + data.policy + '. Edit /etc/xray.json and restart X-RAY to change it.';
}

function selectOptions(select, values, label) {
  const current = select.value;
  if ([...select.options].map(x => x.value).join(',') !== values.join(',')) {
    select.replaceChildren(...values.map(x => new Option(label(x), x)));
    if (values.includes(current)) select.value = current;
  }
}

function renderCapture(data) {
  capture = data;
  selectOptions($('capture-interface'), data.interfaces ?? [], x => x.toUpperCase());
  selectOptions($('capture-duration'), ['30', '60', '120'].filter(x => Number(x) <= data.max_duration), x => x + 's');
  $('capture-start').disabled = captureCommand || !data.enabled || data.running || !$('capture-interface').value || !$('capture-duration').value;
  $('capture-stop').disabled = captureCommand || !data.manual || !data.running || data.stopping;
  $('capture-live').textContent = data.enabled ? data.running ? 'Capture running · ' + data.active_id :
    (data.last_capture.startsWith('0001-') ? 'Ready' : 'Last capture · ' + date(data.last_capture)) : 'FRITZ capture disabled';
  if (data.results?.length) {
    $('capture-live').innerHTML += table(['Interface', 'Packets', 'Status'], data.results.map(x =>
      [esc(x.interface.toUpperCase()), num(x.packets), esc(x.error || (x.pcap ? 'Saved' : 'Unavailable'))]));
  }
}

function renderSpikes(data, config) {
  const c = data.config;
  const threshold = c.download_mbps === c.upload_mbps ? num(c.download_mbps) + ' Mbps' :
    num(c.download_mbps) + ' / ' + num(c.upload_mbps) + ' Mbps RX / TX';
  $('spike-settings').innerHTML = [
    ['Threshold', threshold], ['Duration', num(c.duration_seconds) + ' s'],
    ['Post-trigger', config?.post_trigger ? num(config.post_trigger) + ' s' : '—'], ['Mode', 'Passive']
  ].map(([label, value]) => '<div><dt>' + esc(label) + '</dt><dd>' + esc(value) + '</dd></div>').join('');
  $('spike-limits').textContent = config?.max_mib ?
    num(config.max_mib) + ' MiB per PCAP · ' + num(config.archive_mib) + ' MiB archive cap · ' + num(config.retention_days) + ' days retention' :
    'FRITZ retention and archive limits unavailable.';
  const cutoff = Date.now() - ({'1h': 1, '24h': 24, '7d': 168}[range()] * 3600000);
  const spikes = [data.active, ...(data.events ?? [])].filter(x => x && new Date(x.start).getTime() >= cutoff);
  $('spikes').innerHTML = table(['Start', 'Direction', 'Peak Mbps', 'Remote IP', 'Status'], spikes.map(x => [
    esc(date(x.start)), esc(x.direction), mbps(x.peak_mbps), esc(x.remote_ip),
    esc(x.error || (x.status + (x.capture_limit_hit ? ' · PCAP limit reached' : '')))
  ]));
}

function captureRows(entries, candidates = false) {
  const rows = entries.flatMap(entry => (entry.fritz_captures ?? []).map(c => {
    const target = (candidates ? investigationEndpoint : '') || entry.target || '';
    const query = new URLSearchParams({pcap: entry.id, interface: c.interface, target});
    return [esc(date(entry.start)), esc(entry.trigger || 'spike'), esc(c.interface.toUpperCase()), num(c.packets), esc(entry.target),
      candidates ? 'Time overlap' : c.bytes == null ? '—' : esc((c.bytes / 1048576).toFixed(2) + ' MiB'),
      esc(c.error || (c.pcap ? 'Saved' : 'Unavailable')),
      c.pcap ? '<a href="#fritz?' + esc(query.toString()) + '">Query</a>' : '—'];
  }));
  return table(['Started', 'Mode', 'Interface', 'Packets', 'Target', candidates ? 'Association' : 'Size', 'Status', 'PCAP'], rows,
    candidates ? 'No archived capture overlaps the matched evidence.' : 'No archived captures in this range.');
}

function rawEvents(events, source, message) {
  return events.map(x => {
    const title = x.data?.signature || x.summary || x.type;
    const raw = source === 'eve' && x.raw_eve ? x.raw_eve : JSON.stringify(x, null, 2);
    return '<details class="finding"><summary><span>' + esc(title) + '</span></summary><small>#' + esc(x.id) + ' · ' +
      esc(date(x.timestamp)) + ' · ' + esc(endpoint(x.src_ip, x.src_port)) + ' → ' + esc(endpoint(x.dest_ip, x.dest_port)) +
      (x.flow_id ? ' · Flow ' + esc(x.flow_id) : '') + '</small><pre>' + esc(raw) + '</pre></details>';
  }).join('') || empty(message);
}

function renderInvestigation(data) {
  if (!investigationEndpoint && data.findings[0]?.target) {
    const target = data.findings[0].target;
    investigationEndpoint = target.startsWith('[') ? target.slice(1, target.indexOf(']')) :
      target.includes('.') ? target.split(':')[0] : target;
  }
  $('investigation-status').textContent = 'Showing ' + data.findings.length + ' findings, ' + data.eve.length +
    ' EVE events and ' + data.pf.length + ' PF observations. Each result list displays up to 200 records.';
  renderFindings('investigation-findings', data.findings, 'No matching findings.', false);
  $('investigation-eve').innerHTML = rawEvents(data.eve.filter(x => x.type !== 'flow'), 'eve', 'No matching EVE events.');
  $('investigation-flow').innerHTML = '<h4>Flow evidence</h4>' + rawEvents(data.eve.filter(x => x.type === 'flow'), 'eve', 'No flow record in the selected range.');
  $('investigation-pf').innerHTML = rawEvents(data.pf, 'pf', 'No matching PF observations.');
  $('investigation-pcap').innerHTML = '<p class="hint">A time overlap identifies candidate captures. Open a PCAP query to check packet evidence.</p>' + captureRows(data.pcap, true);
}
// Show/hide blocked IP addresses.
$('net-blocked').addEventListener('click', () => {
  const list = $('net-blocked-list');
  list.hidden = !list.hidden;
});


function route() {
  const [name, search] = location.hash.slice(1).split('?');
  view = views.includes(name) ? name : 'overview';
  for (const id of views) $(id).hidden = id !== view;
  $(view).querySelector('.heading').append(rangeControl);
  for (const link of $('navigation').querySelectorAll('a')) {
    if (link.hash === '#' + view) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  const params = new URLSearchParams(search);
  if (view === 'investigations') {
    $('investigation-query').value = params.get('q') ?? '';
    for (const id of ['investigation-findings','investigation-eve','investigation-flow','investigation-pf','investigation-pcap']) $(id).replaceChildren();
  }
  if (view === 'fritz' && params.has('pcap')) {
    $('fritz-tabs').querySelector('[value="archive"]').checked = true;
    const next = {id:params.get('pcap'), interface:params.get('interface') || 'lan'};
    if (selectedPCAP?.id !== next.id || selectedPCAP?.interface !== next.interface) {
      if (pcapRequest) pcapRequest.abort();
      $('pcap-rows').replaceChildren();
    }
    selectedPCAP = next;
    $('pcap-query').hidden = false;
    $('pcap-title').textContent = 'Query ' + next.id + ' · ' + next.interface.toUpperCase();
    $('pcap-target').value = params.get('target') ?? '';
    $('pcap-note').textContent = 'Query Ethernet IPv4 TCP/UDP packets from the saved capture.';
  }
  setCaptureTab();
  refresh();
}

function setCaptureTab() {
  const mode = document.querySelector('#fritz-tabs input:checked').value;
  for (const tab of ['spike', 'manual', 'archive']) $('fritz-' + tab).hidden = tab !== mode;
  return mode;
}

let liveRequest = null;

async function refreshNetworkLive() {
  if (view !== 'network' || document.hidden) return;

  if (liveRequest) return;

  const controller = new AbortController();
  liveRequest = controller;

  try {
    const data = await api(
      'network-live',
      {},
      {signal: controller.signal}
    );

    if (!controller.signal.aborted &&
        view === 'network' &&
        !document.hidden) {
      renderNetworkLive(data);
    }
  } catch (error) {
    if (!controller.signal.aborted) {
      console.error('Network live refresh:', error);
    }
  } finally {
    if (liveRequest === controller) {
      liveRequest = null;
    }
  }
}
async function refresh() {
  if (request) request.abort();
  const controller = new AbortController();
  request = controller;
  const options = {signal: controller.signal};
  const load = async (endpoint, params, render, target, onError) => {
    try {
      const data = await api(endpoint, params, options);
      if (!controller.signal.aborted) render(data);
      return data;
    } catch (error) {
      if (!controller.signal.aborted) {
        if (onError) onError();
        errorAt(target, error);
      }
      return null;
    }
  };
  const sensorTarget = view === 'settings' ? 'health-table' : 'sensor-badge';
  const sensors = load('sensors', {}, renderSensors, sensorTarget);
  const resources = view === 'settings' ? load('health', {}, renderSystemResources, 'resource-status') : Promise.resolve();
  switch (view) {
    case 'webintel':
      $('web-status').textContent = 'Loading…';
      await load('web-intelligence', {source: $('web-source').value}, renderWebIntel, 'web-status', clearWebIntel);
      break;
    case 'overview':
      await load('findings', {}, renderOverview, 'activity-chart', () => {
        for (const id of ['active','correlated','blocked']) $(id).textContent = '—';
        $('active-review').textContent = 'Finding review count';
        $('priority').replaceChildren();
      });
      break;
    case 'security': {
      const mode = document.querySelector('#security-filter input:checked').value;
      await load('soc', {view: mode, source: $('soc-source').value, page: socPage}, renderSecurity, 'finding-count', () => {
        $('findings').replaceChildren();
        $('soc-coverage').textContent = '';
        for (const id of ['soc-critical','soc-high','soc-medium','soc-low']) $(id).textContent = '—';
        $('soc-prev').disabled = $('soc-next').disabled = true;
      });
      break;
    }
    case 'network': {
     void refreshNetworkLive();

  await Promise.all([
    load('network-series', {}, renderNetwork, 'wan-chart'),
    load('findings', {}, data => {
  // Filter invalid, unspecified and IPv6 addresses.
  const blockedIPs = [...new Set(
    (Array.isArray(data.blocked_ip_list) ? data.blocked_ip_list : [])
      .filter(ip => {
        if (typeof ip !== 'string') return false;

        const parts = ip.trim().split('.');
        return parts.length === 4 &&
          parts.every(p => /^\d{1,3}$/.test(p) && Number(p) <= 255) &&
          ip.trim() !== '0.0.0.0';
      })
      .map(ip => ip.trim())
  )];

  const blockedList = $('net-blocked-list');
  blockedList.replaceChildren();

  for (const ip of blockedIPs) {
    const entry = document.createElement('div');
    entry.textContent = ip;
    blockedList.appendChild(entry);
  }

  // Update counter with valid unique IPv4 addresses.
  $('net-blocked').textContent = num(blockedIPs.length);

  if (blockedIPs.length === 0) {
    blockedList.hidden = true;
  }
}, 'net-blocked'),

Promise.all([
  load('security', {}, () => {}, 'spamhaus-count'),
  load('stats', {}, () => {}, 'cumulative-rx'),
  load('potential-scans', {}, () => {}, 'potential-scans')
]).then(([security, stats, scans]) => {
  if (!controller.signal.aborted) {
    renderNetworkExtras(security, stats, scans);
  }
})
]);

  break;
}
    case 'fritz': {
      const mode = setCaptureTab();
      if (mode === 'archive') {
        await load('capture-archive', {}, data => {$('archive').innerHTML = captureRows(data);}, 'archive');
      } else if (mode === 'manual') {
        await load('fritz-capture', {}, renderCapture, 'capture-live', () => {
          $('capture-start').disabled = $('capture-stop').disabled = true;
        });
      } else {
        const [data, config] = await Promise.all([
          load('spikes', {}, () => {}, 'spikes'),
          load('fritz-capture', {}, () => {}, 'spike-settings')
        ]);
        if (data && !controller.signal.aborted) renderSpikes(data, config);
      }
      break;
    }
    case 'investigations': {
      const params = Object.fromEntries(new URLSearchParams(location.hash.split('?')[1]));
      if (params.q || params.finding) {
        const candidate = params.q || '';
        investigationEndpoint = /^[0-9.]+$/.test(candidate) && candidate.includes('.') || candidate.includes(':') ? candidate : '';
        $('investigation-status').textContent = 'Searching the selected range…';
        await load('investigations', params, renderInvestigation, 'investigation-status', () => {
          for (const id of ['investigation-findings','investigation-eve','investigation-flow','investigation-pf','investigation-pcap']) $(id).replaceChildren();
        });
      } else {
        $('investigation-status').textContent = '';
      }
      break;
    }
  }
  await Promise.all([sensors, resources]);
}

async function captureAction(action, body, id) {
  if (captureCommand) return;
  captureCommand = true;
  $('capture-start').disabled = $('capture-stop').disabled = true;
  try {
    const response = await fetch('/api/fritz-capture/' + action + (id ? '?id=' + encodeURIComponent(id) : ''), {
      method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)
    });
    if (!response.ok) throw new Error((await response.text()).trim() || response.statusText);
    $('capture-message').textContent = action === 'start' ? 'Capture requested. The result appears in PCAP archive.' : 'Stop requested.';
  } catch (error) {
    errorAt('capture-message', error);
  } finally {
    captureCommand = false;
    refresh();
  }
}

$('capture-form').addEventListener('submit', event => {
  event.preventDefault();
  captureAction('start', {interface:$('capture-interface').value, duration:Number($('capture-duration').value), target:$('capture-target').value.trim()});
});
$('capture-stop').addEventListener('click', () => captureAction('stop', {}, capture?.active_id));
$('pcap-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!selectedPCAP) return;
  if (pcapRequest) pcapRequest.abort();
  const controller = new AbortController();
  pcapRequest = controller;
  $('pcap-note').textContent = 'Reading archived packets…';
  $('pcap-rows').replaceChildren();
  try {
    const data = await api('fritz-flows', {spike_id:selectedPCAP.id, interface:selectedPCAP.interface, target:$('pcap-target').value.trim()}, {signal:controller.signal});
    $('pcap-note').textContent = data.note;
    $('pcap-rows').innerHTML = table(['Client / source', 'Remote / destination', 'Protocol', 'Direction', 'Payload bytes', 'Packets'],
      (data.flows ?? []).map(x => [esc(x.client), esc(x.remote), esc(x.protocol), esc(x.direction), num(x.bytes), num(x.packets)]), 'No matching packets.');
  } catch (error) {
    if (!controller.signal.aborted) errorAt('pcap-note', error);
  }
});
$('investigation-form').addEventListener('submit', event => {
  event.preventDefault();
  const q = $('investigation-query').value.trim();
  if (!q) return;
  const next = '#investigations?q=' + encodeURIComponent(q);
  if (location.hash === next) refresh();
  else location.hash = next;
});
$('investigations').querySelector('.chain').addEventListener('click', event => {
  const link = event.target.closest('a');
  if (!link) return;
  event.preventDefault();
  $(link.hash.slice(1)).scrollIntoView({block:'start'});
});
$('pf-load').addEventListener('click', async () => {
  $('pf-load').disabled = true;
  try {
    const data = await api('pf');
    $('pf-diagnostics').innerHTML = Object.entries(data).map(([key, value]) =>
      '<h4>' + esc(cap(key)) + '</h4><pre>' + esc(value) + '</pre>').join('');
  } catch (error) {
    errorAt('pf-diagnostics', error);
  } finally {
    $('pf-load').disabled = false;
  }
});
for (const id of ['range','security-filter','soc-source']) $(id).addEventListener('change', () => { socPage = 1; void refresh(); });
$('fritz-tabs').addEventListener('change', refresh);
$('soc-prev').addEventListener('click', () => { socPage = Math.max(1, socPage - 1); void refresh(); });
$('soc-next').addEventListener('click', () => { socPage++; void refresh(); });
$('web-source').addEventListener('change', refresh);
$('web-refresh').addEventListener('click', refresh);
window.addEventListener('hashchange', route);
setInterval(() => {
  if (!document.hidden && view === 'network') {
    void refreshNetworkLive();
  }
}, 3000);

// Slow polling: historical data and analysis.
setInterval(() => {
  if (!document.hidden && view !== 'investigations' && view !== 'webintel') {
    void refresh();
  }
}, 30000);
route();
function clearWebIntel(){
 for(const id of ['web-requests','web-clients','web-count','web-auth']) $(id).textContent='—';
 for(const id of ['web-chart','web-statuses','web-methods','web-findings','web-client-table','web-vhosts']) $(id).replaceChildren();
}
function renderWebIntel(data){
 const a=data.aggregate,t=a.traffic,d=data.detection;
 $('web-requests').textContent=num(t.requests);$('web-clients').textContent=num(t.unique_ips);$('web-count').textContent=d?num(d.total_findings):'—';$('web-auth').textContent=num(t.auth_failures);
 $('web-status').textContent='Updated '+new Date().toLocaleTimeString()+' · Imported logs';
 lineChart('web-chart',data.temporal.buckets.map(b=>({...b,start:new Date(b.timestamp*1000).toISOString()})),[{key:'requests',label:'Requests',color:blue},{key:'errors_4xx',label:'4xx',color:'#e4be7b'},{key:'errors_5xx',label:'5xx',color:'#f1999e'}],'HTTP requests and errors');
 $('web-statuses').innerHTML=table(['Source','Status','Requests'],a.status.map(x=>[esc(x.source),esc(x.status),num(x.requests)]));
 $('web-methods').innerHTML=table(['Source','Method','Requests'],a.methods.map(x=>[esc(x.source),esc(x.method),num(x.requests)]));
 $('web-vhosts').innerHTML=table(['Host','Source','Requests','Clients'],a.vhosts.map(x=>[esc(x.vhost),esc(x.source),num(x.requests),num(x.unique_ips)]));
 $('web-client-table').innerHTML=table(['Client','Requests','Paths','404','Auth failures'],data.clients.clients.map(x=>[esc(x.client_ip),num(x.requests),num(x.unique_paths),num(x.errors_404),num(x.auth_failures)]));
 $('web-findings').innerHTML=!d?empty('Detection unavailable: '+data.detection_error):(d.truncated?'<p class="hint">Showing '+num(d.findings.length)+' of '+num(d.total_findings)+' findings.</p>':'')+(d.findings.map(f=>'<details class="finding web-finding"><summary><span>'+esc(f.rule_id)+' · '+esc(f.description)+'<small>'+esc(f.client_ip)+' · '+num(f.occurrences)+' occurrences</small></span><span class="web-severity '+esc(f.severity)+'">'+esc(f.severity.toUpperCase())+'</span></summary><p class="hint">'+esc(new Date(f.first_seen*1000).toLocaleString())+' – '+esc(new Date(f.last_seen*1000).toLocaleString())+'</p><p>'+esc(f.sources.join(', '))+' · '+esc(f.vhosts.join(', '))+'</p><pre>'+esc(f.paths.join('\n'))+'</pre>'+(f.evidence_truncated?'<p class="hint">Evidence truncated</p>':'')+'</details>').join('')||empty('No findings in this range.'));
}
