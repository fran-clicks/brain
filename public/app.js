const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
// ---------- toast notifications (one consistent, dismissible banner for failures & confirmations) ----------
function toast(msg, kind = 'err', ms) {
  const wrap = document.getElementById('toasts');
  if (!wrap) return;
  const icon = kind === 'ok' ? '✅' : kind === 'info' ? 'ℹ️' : '⚠️';
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.innerHTML = `<span>${icon}</span><span>${esc(msg)}</span><span class="x" title="Dismiss">✕</span>`;
  el.querySelector('.x').onclick = () => el.remove();
  wrap.appendChild(el);
  const life = ms ?? (kind === 'err' ? 9000 : 4500);
  if (life) setTimeout(() => el.remove(), life);
  return el;
}
// catch the silent ones: uncaught errors and unhandled promise rejections become a visible toast
window.addEventListener('unhandledrejection', e => {
  const m = e?.reason?.message || String(e?.reason || 'Something went wrong');
  if (!/not signed in|abort/i.test(m)) toast(m);
});
window.addEventListener('error', e => { if (e?.message) toast(e.message); });
// money formatter: currency symbol + amount (falls back to $/USD if unknown)
const CCY_SYM = { USD:'$', GBP:'£', EUR:'€', AUD:'A$', CAD:'C$', NZD:'NZ$', JPY:'¥' };
const money = (v, ccy) => `${CCY_SYM[ccy] || (ccy ? ccy + ' ' : '$')}${Number(v || 0).toLocaleString()}`;
// axis date formatter: daily → "Jul 5"; weekly (label is week-start Mon) → "Dec 29–Jan 4"
function fmtAxisDate(iso, bucket) {
  const d = new Date(String(iso).slice(0,10) + 'T00:00:00');
  if (isNaN(d)) return iso;
  const f = dt => dt.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  if (bucket === 'week') { const e = new Date(d.getTime() + 6 * 864e5); return `${f(d)}–${f(e)}`; }
  return f(d);
}
const api = async (p, opts) => {
  const r = await fetch(p, opts ? {headers:{'Content-Type':'application/json'}, ...opts} : undefined);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
};

// tabs — reload the tab's data on activation (also fixes charts initialized while hidden)
document.querySelectorAll('nav button').forEach(b => b.onclick = () => {
  document.querySelectorAll('nav button').forEach(x => x.classList.remove('active'));
  document.querySelectorAll('.section').forEach(x => x.classList.remove('active'));
  b.classList.add('active');
  document.getElementById('s-' + b.dataset.s).classList.add('active');
  const s = b.dataset.s;
  if (s === 'gorgias') loadGorgias();
  if (s === 'sales') loadShopify();
  if (s === 'stock') loadStock();
  if (s === 'klaviyo') loadKlaviyo();
  if (s === 'redo') loadRedo();
  if (s === 'home') loadOverview();
  if (s === 'kb') { loadKbs(); loadKbAudit(); }
  if (s === 'fulfillment') loadFulfillment();
  if (s === 'freight') loadFreight();
  if (s === 'communicator') loadCommunicator();
  if (s === 'commorders') loadCommOrders();
  if (s === 'gigs') loadGigs();
  if (s === 'repairs') loadRepairs();
  if (s === 'conn') { loadConnectorTypes(); loadConnectors(); loadRequests(); loadMembers(); loadHealth(); }
  try { history.replaceState(null, '', '#' + s); } catch (e) {}
});
// deep-link support: open a tab directly via #freight etc (used by Slack links)
function openTabFromHash() {
  const parts = (location.hash || '').replace('#', '').split('/'); // e.g. "klaviyo/mail/ABC123"
  const s = parts[0];
  if (!s) return;
  const btn = document.querySelector(`nav button[data-s="${s}"]`);
  if (btn) btn.click();
  // deep-link straight to a specific Klaviyo email in the sandboxed viewer
  if (s === 'klaviyo' && parts[1] === 'mail' && parts[2]) setTimeout(() => openMail(decodeURIComponent(parts[2])), 400);
}
window.addEventListener('hashchange', openTabFromHash);

// ---------- Communicator Orders (searchable DB: order + Floship/ShipBob IDs) ----------
let coOffset = 0, coQuery = '', coAdminBase = '', coLoading = false, coSearchTimer = null;
function loadCommOrders() {
  document.getElementById('coAdminBar').style.display = window.isAdmin ? 'inline' : 'none';
  if (!document.getElementById('coList').children.length) coSearch(document.getElementById('coSearch').value || '');
}
document.getElementById('coSearch').oninput = (e) => {
  clearTimeout(coSearchTimer);
  coSearchTimer = setTimeout(() => coSearch(e.target.value), 300);
};
async function coSearch(q) {
  coQuery = (q || '').trim();
  coOffset = 0;
  document.getElementById('coList').innerHTML = '';
  await coFetch(true);
}
async function coLoadMore() { await coFetch(false); }
async function coFetch(reset) {
  if (coLoading) return;
  coLoading = true;
  document.getElementById('coUpdating').classList.add('on');
  if (reset) document.getElementById('coNote').textContent = 'Searching…';
  try {
    const r = await api(`/api/communicator/orders?q=${encodeURIComponent(coQuery)}&offset=${coOffset}&limit=25`);
    coAdminBase = r.admin_base || '';
    const list = document.getElementById('coList');
    if (reset && !r.rows.length) {
      document.getElementById('coNote').textContent = coQuery ? 'No Communicator orders match that search.' : 'No Communicator orders found.';
    } else {
      list.insertAdjacentHTML('beforeend', r.rows.map(coRow).join(''));
      const shown = list.querySelectorAll('.co-row').length;
      document.getElementById('coNote').textContent = `${shown} shown${r.hasMore ? ' · more available' : ''}`;
    }
    coOffset += r.rows.length;
    document.getElementById('coMoreBtn').style.display = r.hasMore ? 'inline-flex' : 'none';
  } catch (e) { document.getElementById('coNote').textContent = '⚠️ ' + e.message; }
  finally { coLoading = false; document.getElementById('coUpdating').classList.remove('on'); }
}
function coRow(o) {
  const addr = o.ship_address || {};
  const name = addr.name || '—';
  const date = o.created_at ? new Date(o.created_at).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }) : '';
  const ff = o.cancelled_at ? '<span style="color:var(--red)">cancelled</span>' : esc(o.fulfillment_status || '');
  const threepl = o.fsid ? `FS ${esc(o.fsid)}` : (o.sb_shipment_id ? `SB ${esc(o.sb_shipment_id)}` : '—');
  const key = String(o.shopify_id);
  const items = (o.items || []).map(it => `${esc(it.title || '')}${it.variant ? ` (${esc(it.variant)})` : ''} ×${it.qty || 1}`).join('<br>');
  const addrText = [addr.address1, addr.address2, [addr.city, addr.state, addr.zip].filter(Boolean).join(' '), addr.country].filter(Boolean).map(esc).join('<br>');
  const tags = (o.order_tags || []).map(t => `<span style="background:rgba(16,17,20,.06);border-radius:5px;padding:1px 6px;font-size:11px;margin:0 3px 3px 0;display:inline-block">${esc(t)}</span>`).join('');
  const adminLink = coAdminBase ? `${coAdminBase}${o.shopify_id}` : '';
  const flDigits = String(o.fsid || '').replace(/\D/g, '');
  const careWhere = o.care_here ? '' : (o.care_elsewhere ? ' (sep. order)' : null);
  const careBadge = careWhere !== null
    ? `<span title="Customer has Clicks Care coverage for their Communicator${o.care_here ? '' : ' — bought on a separate order'}" style="background:var(--green);color:#fff;font-size:11px;font-weight:700;padding:1px 7px;border-radius:5px">🛡 Clicks Care${careWhere}</span>`
    : '';
  return `<div class="co-row" style="border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin-bottom:8px">
    <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;cursor:pointer" onclick="coToggle('${key}')">
      <b style="min-width:130px">${esc(o.order_number || '')}</b>
      <span style="flex:1;min-width:140px">${esc(name)}</span>
      <span style="color:var(--muted);font-size:12px;min-width:90px">${date}</span>
      <span style="font-size:12px">${o.country ? esc(o.country) + ' · ' : ''}${ff}</span>
      <span style="font-size:12px;color:var(--muted)">${threepl}</span>
      ${careBadge}
      <span id="co-caret-${key}" style="color:var(--muted)">▾</span>
    </div>
    <div id="co-det-${key}" data-email="${esc(o.email || '')}" style="display:none;margin-top:10px;border-top:1px solid var(--line);padding-top:10px;font-size:13px">
      <div class="grid two" style="gap:14px">
        <div><div style="color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em">Customer</div>
          ${esc(name)}<br>${o.email ? `<a href="mailto:${esc(o.email)}">${esc(o.email)}</a><br>` : '<span style="color:var(--muted)">no email on file</span><br>'}${addr.phone ? esc(addr.phone) + '<br>' : ''}${addrText}</div>
        <div><div style="color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em">3PL</div>
          ${o.fsid ? `Floship: <a href="https://admin.floship.com/order/${esc(flDigits)}" target="_blank">${esc(o.fsid)}</a><br>` : ''}
          ${o.sb_order_id ? `ShipBob order: ${esc(o.sb_order_id)}<br>` : ''}
          ${o.sb_shipment_id ? `ShipBob shipment: ${esc(o.sb_shipment_id)}<br>` : ''}
          ${!o.fsid && !o.sb_shipment_id ? '<span style="color:var(--muted)">no 3PL ID yet</span>' : ''}</div>
      </div>
      <div style="margin-top:10px"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em">IMEIs</div>${(o.imeis && o.imeis.length) ? o.imeis.map(esc).join('<br>') : '<span style="color:var(--muted)">none uploaded yet</span>'}</div>
      <div style="margin-top:10px"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em">Gigs SIMs</div>${gigsSubsHtml(o.gigs)}</div>
      <div style="margin-top:10px"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em">Gorgias tickets</div><div id="co-tix-${key}"><span style="color:var(--muted)">—</span></div></div>
      <div style="margin-top:10px"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em">Clicks Care (Communicator)</div>${o.care_here ? '<span style="color:var(--green);font-weight:600">🛡 Covered — on this order</span>' : (o.care_elsewhere ? '<span style="color:var(--green);font-weight:600">🛡 Covered — bought on a separate order</span>' : '<span style="color:var(--muted)">Not purchased</span>')}</div>
      <div style="margin-top:10px"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em">Items</div>${items || '—'}</div>
      <div style="margin-top:10px"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em">Other orders from this customer</div><div id="co-other-${key}"><span style="color:var(--muted)">—</span></div></div>
      ${tags ? `<div style="margin-top:10px"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em">Tags</div>${tags}</div>` : ''}
      <div style="margin-top:10px"><div style="color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em">Shopify metafields</div>${mfHtml(o.metafields)}</div>
      ${adminLink ? `<div style="margin-top:10px"><a href="${adminLink}" target="_blank" style="font-weight:600">Open in Shopify →</a></div>` : ''}
    </div>
  </div>`;
}
// render all Shopify order metafields as "namespace.key: value" (url values become links)
function mfHtml(mfs) {
  if (!mfs || !mfs.length) return '<span style="color:var(--muted)">none on this order</span>';
  return mfs.map(m => {
    const label = `<span style="color:var(--muted)">${esc(m.namespace)}.${esc(m.key)}</span>`;
    const val = /^https?:\/\//.test(m.value || '') ? `<a href="${esc(m.value)}" target="_blank">${esc(m.value)}</a>` : esc(m.value || '');
    return `${label}: ${val}`;
  }).join('<br>');
}
function coToggle(key) {
  const d = document.getElementById('co-det-' + key);
  const c = document.getElementById('co-caret-' + key);
  const open = d.style.display === 'none';
  d.style.display = open ? 'block' : 'none';
  if (c) c.textContent = open ? '▴' : '▾';
  if (open && d.dataset.email) { coLoadTickets(key, d.dataset.email); coLoadOther(key, d.dataset.email); }
}
async function coLoadOther(key, email) {
  const box = document.getElementById('co-other-' + key);
  if (!box || box.dataset.loaded) return;
  box.dataset.loaded = '1';
  box.innerHTML = '<span style="color:var(--muted)">Loading…</span>';
  try {
    const r = await api(`/api/communicator/customer-orders?email=${encodeURIComponent(email)}&exclude=${encodeURIComponent(key)}`);
    if (!r.rows || !r.rows.length) { box.innerHTML = '<span style="color:var(--muted)">No other orders for this email.</span>'; return; }
    box.innerHTML = r.rows.map(o => {
      const d = o.created_at ? new Date(o.created_at).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }) : '';
      const ff = o.cancelled_at ? '<span style="color:var(--red)">cancelled</span>' : esc(o.fulfillment_status || '');
      const comm = o.is_communicator ? ' <span style="background:rgba(16,17,20,.06);border-radius:5px;padding:0 5px;font-size:10px">Communicator</span>' : '';
      const its = (o.items || []).map(it => `${esc(it.title || '')}${it.qty > 1 ? ' ×' + it.qty : ''}`).join(', ');
      const link = r.admin_base ? `<a href="${r.admin_base}${o.shopify_id}" target="_blank"><b>${esc(o.order_number || '')}</b></a>` : `<b>${esc(o.order_number || '')}</b>`;
      return `<div style="margin-bottom:4px">${link}${comm} <span style="color:var(--muted);font-size:12px">· ${d} · ${ff}</span>${its ? `<br><span style="color:var(--muted);font-size:12px">${its}</span>` : ''}</div>`;
    }).join('');
  } catch (e) { box.dataset.loaded = ''; box.innerHTML = '⚠️ ' + e.message; }
}
async function coLoadTickets(key, email) {
  const box = document.getElementById('co-tix-' + key);
  if (!box || box.dataset.loaded) return;
  box.dataset.loaded = '1';
  box.innerHTML = '<span style="color:var(--muted)">Loading…</span>';
  try {
    const r = await api('/api/communicator/tickets?email=' + encodeURIComponent(email));
    if (!r.tickets || !r.tickets.length) { box.innerHTML = '<span style="color:var(--muted)">No Gorgias tickets for this email.</span>'; return; }
    const base = r.gorgias_domain ? `https://${r.gorgias_domain}.gorgias.com/app/ticket/` : '';
    box.innerHTML = r.tickets.map(t => {
      const d = t.created_datetime ? new Date(t.created_datetime).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }) : '';
      const label = `#${t.gorgias_id}${t.subject ? ' · ' + esc(t.subject) : ''} <span style="color:var(--muted)">(${esc(t.status || '')}${d ? ' · ' + d : ''})</span>`;
      return base ? `<a href="${base}${t.gorgias_id}" target="_blank">${label}</a>` : label;
    }).join('<br>');
  } catch (e) { box.dataset.loaded = ''; box.innerHTML = '⚠️ ' + e.message; }
}
async function coUploadImei(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  const note = document.getElementById('coNote');
  note.textContent = 'Uploading IMEIs…';
  try {
    const csv = await file.text();
    const r = await api('/api/communicator/imei-upload', { method: 'POST', body: JSON.stringify({ csv }) });
    note.textContent = `📲 IMEIs: ${r.inserted} added · ${r.parsed} rows · ${r.shipments} shipments (${r.matched_orders} matched to orders, ${r.unmatched_shipments} unmatched) · columns used: ${r.shipment_col} / ${r.imei_col}`;
    coSearch(document.getElementById('coSearch').value || ''); // refresh so IMEIs show
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { input.value = ''; }
}
async function coBackfillEmails() {
  const btn = document.getElementById('coBackfillBtn');
  btn.disabled = true;
  const note = document.getElementById('coNote');
  try {
    let total = 0, done = false, guard = 0;
    while (!done && guard++ < 200) {
      const r = await api('/api/orders/backfill-email', { method: 'POST', body: '{}' });
      total += r.updated || 0;
      done = r.done;
      note.textContent = `Backfilling customer emails… ${total} filled so far${done ? '' : ' (still working…)'}`;
      if (!done) await new Promise(res => setTimeout(res, 400));
    }
    note.textContent = `✉️ Email backfill complete — ${total} orders updated. Email search now works across history.`;
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { btn.disabled = false; }
}

// ---------- Gigs SIMs (shared render helpers + tab) ----------
function gigsStatusChip(status) {
  const s = String(status || '').toLowerCase();
  const c = s === 'active' ? 'var(--green)' : s === 'ended' ? '#9ca3af'
    : (s === 'restricted') ? 'var(--red)' : '#b45309'; // pending/initiated → amber
  return `<span style="background:${c};color:#fff;font-weight:600;padding:1px 8px;border-radius:6px;font-size:11px">${esc(status || '—')}</span>`;
}
function gigsMoney(price, cur) {
  if (price == null) return '';
  const sym = cur === 'USD' ? '$' : cur === 'EUR' ? '€' : cur === 'GBP' ? '£' : '';
  return `${sym}${(price / 100).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}
// one subscription as a compact card. opts.showMatch adds the email/name match badge (used in order details)
function gigsSubCard(s, opts = {}) {
  const price = gigsMoney(s.plan_price, s.plan_currency);
  const matchBadge = opts.showMatch && s.match
    ? `<span title="matched by ${s.match}" style="background:${s.match === 'email' ? 'rgba(5,150,105,.14)' : 'rgba(180,83,9,.16)'};color:${s.match === 'email' ? 'var(--green)' : '#b45309'};font-size:10px;font-weight:700;padding:1px 6px;border-radius:5px;margin-left:6px">${s.match === 'email' ? 'email match' : 'name match'}</span>`
    : '';
  const ended = s.ended_at ? ` · ended ${new Date(s.ended_at).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' })}` : '';
  const act = s.activated_at ? `activated ${new Date(s.activated_at).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' })}` : 'not activated';
  return `<div style="border:1px solid var(--line);border-radius:8px;padding:8px 10px;margin-bottom:6px">
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      ${gigsStatusChip(s.status)}
      <b>${s.phone ? esc(s.phone) : '<span style="color:var(--muted);font-weight:400">no number</span>'}</b>
      ${matchBadge}
      <span style="margin-left:auto;color:var(--muted);font-size:12px">${esc(s.plan_name || '')}${price ? ' · ' + price : ''}${s.coverage ? ' · ' + esc(s.coverage) : ''}</span>
    </div>
    <div style="font-size:12px;color:var(--muted);margin-top:4px">
      ICCID ${s.iccid ? `<span style="font-family:monospace;color:var(--ink)">${esc(s.iccid)}</span>` : '—'}
      ${s.sim_type ? ' · ' + esc(s.sim_type) : ''}${s.sim_status ? ' · SIM ' + esc(s.sim_status) : ''} · ${act}${ended}
    </div>
  </div>`;
}
// list of subs for an order's details (o.gigs is an array, newest first)
function gigsSubsHtml(gigs) {
  if (!gigs || !gigs.length) return '<span style="color:var(--muted)">no matching Gigs SIM (customer may have used a different email/name)</span>';
  return gigs.map(s => gigsSubCard(s, { showMatch: true })).join('');
}

let ggOffset = 0, ggQuery = '', ggAdminBase = '', ggLoading = false, ggSearchTimer = null;
function loadGigs() {
  document.getElementById('ggAdminBar').style.display = window.isAdmin ? 'inline' : 'none';
  if (!document.getElementById('ggList').children.length) gigsReload();
}
document.getElementById('ggSearch').oninput = (e) => {
  clearTimeout(ggSearchTimer);
  ggSearchTimer = setTimeout(() => gigsReload(), 300);
};
function gigsReload() {
  ggQuery = (document.getElementById('ggSearch').value || '').trim();
  ggOffset = 0;
  document.getElementById('ggList').innerHTML = '';
  gigsFetch(true);
}
async function gigsLoadMore() { await gigsFetch(false); }
async function gigsFetch(reset) {
  if (ggLoading) return;
  ggLoading = true;
  document.getElementById('ggUpdating').classList.add('on');
  const filter = document.getElementById('ggFilter').value;
  if (reset) document.getElementById('ggNote').textContent = 'Loading…';
  try {
    const r = await api(`/api/gigs/list?q=${encodeURIComponent(ggQuery)}&filter=${filter}&offset=${ggOffset}&limit=25`);
    ggAdminBase = r.admin_base || '';
    if (!r.configured) {
      document.getElementById('ggCounts').innerHTML = '<span style="color:#b45309">⚠️ Gigs isn’t connected yet — add it on the ＋ (Connectors) page, then press “Sync from Gigs”.</span>';
    } else {
      const c = r.counts || {};
      const stat = (label, val, color) => `<span style="display:inline-block;background:rgba(16,17,20,.05);border-radius:8px;padding:5px 10px;margin:0 6px 6px 0"><b style="font-size:15px${color ? ';color:' + color : ''}">${(val ?? 0).toLocaleString()}</b> <span style="color:var(--muted);font-size:12px">${label}</span></span>`;
      const sync = r.sync ? `last sync ${r.sync.last_run ? new Date(r.sync.last_run).toLocaleString('en-GB') : '—'}${r.sync.done === false ? ' · more pending' : ''}` : 'not synced yet';
      document.getElementById('ggCounts').innerHTML =
        stat('customers', c.customers) +
        stat('subscriptions', c.subs ?? c.total) +
        stat('active subs', c.active, 'var(--green)') +
        stat('matched to CT order', c.matched_customers, 'var(--green)') +
        stat('unmatched (no CT order)', c.unmatched_customers, '#b45309') +
        `<div style="color:var(--muted);font-size:12px;margin-top:2px">${sync}</div>`;
    }
    const list = document.getElementById('ggList');
    if (reset && !r.rows.length) {
      document.getElementById('ggNote').textContent = r.configured ? 'No subscriptions match.' : 'Nothing cached yet.';
    } else {
      list.insertAdjacentHTML('beforeend', r.rows.map(gigsRow).join(''));
      const shown = list.querySelectorAll('.gg-row').length;
      document.getElementById('ggNote').textContent = `${shown} shown${r.hasMore ? ' · more available' : ''}`;
    }
    ggOffset += r.rows.length;
    document.getElementById('ggMoreBtn').style.display = r.hasMore ? 'inline-flex' : 'none';
  } catch (e) { document.getElementById('ggNote').textContent = '⚠️ ' + e.message; }
  finally { ggLoading = false; document.getElementById('ggUpdating').classList.remove('on'); }
}
function gigsRow(r) {
  const nums = [...(r.email_nums || []), ...(r.name_nums || [])];
  const tier = (r.email_nums && r.email_nums.length) ? 'email' : ((r.name_nums && r.name_nums.length) ? 'name' : null);
  const matchHtml = tier
    ? `<span style="background:${tier === 'email' ? 'rgba(5,150,105,.14)' : 'rgba(180,83,9,.16)'};color:${tier === 'email' ? 'var(--green)' : '#b45309'};font-size:11px;font-weight:700;padding:1px 7px;border-radius:5px">${tier === 'email' ? 'matched' : 'name only'}</span> ` + nums.map(n => `<a href="#" onclick="gigsOpenOrder('${esc(String(n)).replace(/'/g,'&#39;')}');return false" style="font-size:12px">${esc(String(n))}</a>`).join(', ')
    : '<span style="color:var(--muted);font-size:12px">no CT order</span>';
  const subN = r.sub_count || 0;
  // SIM status chip: the representative subscription's status, falling back to the customer's account status
  const chip = gigsStatusChip(r.sub_status || r.status);
  const simLine = subN
    ? `ICCID ${r.iccid ? `<span style="font-family:monospace;color:var(--ink)">${esc(r.iccid)}</span>` : '—'}${r.sim_type ? ' · ' + esc(r.sim_type) : ''} · ${esc(r.plan_name || 'no plan')}${r.coverage ? ' · ' + esc(r.coverage) : ''}${subN > 1 ? ` · <b>${subN} SIMs</b>` : ''}`
    : '<span style="color:#b45309">no SIM activated yet</span>';
  return `<div class="gg-row" style="border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin-bottom:8px">
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
      ${chip}
      <b style="min-width:150px">${r.full_name ? esc(r.full_name) : '<span style="font-weight:400;color:var(--muted)">no name</span>'}</b>
      <span style="flex:1;min-width:160px">${r.email ? `<a href="mailto:${esc(r.email)}">${esc(r.email)}</a>` : '<span style="color:var(--muted)">no email</span>'}</span>
      <span style="font-size:13px">${r.phone ? esc(r.phone) : ''}</span>
    </div>
    <div style="font-size:12px;color:var(--muted);margin-top:5px">${simLine}</div>
    <div style="margin-top:6px">${matchHtml}</div>
  </div>`;
}
// jump to the Communicator Orders tab and search this order number
function gigsOpenOrder(num) {
  const btn = document.querySelector('nav button[data-s="commorders"]');
  if (btn) btn.click();
  const box = document.getElementById('coSearch');
  if (box) { box.value = num; coSearch(num); }
}
async function gigsSync() {
  const btn = document.getElementById('ggSyncBtn');
  btn.disabled = true;
  const note = document.getElementById('ggNote');
  note.textContent = 'Syncing from Gigs…';
  try {
    const r = await api('/api/gigs/sync', { method: 'POST', body: '{}' });
    if (r.configured === false) note.textContent = '⚠️ Gigs isn’t connected — add it on the ＋ (Connectors) page first.';
    else note.textContent = `📶 Synced ${r.upserts || 0} subscriptions · ${r.users || 0} customers${r.stoppedEarly ? ' (more pending — run again)' : ''}${r.error ? ' · ⚠️ ' + r.error : ''}`;
    gigsReload();
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { btn.disabled = false; }
}

// ---------- fulfillment (ShipBob) ----------
let sbItems = [];
function renderSbTable() {
  const q = (document.getElementById('sbSearch').value || '').toLowerCase();
  const rows = sbItems.filter(i => ((i.sku || '') + ' ' + (i.name || '')).toLowerCase().includes(q));
  const num = v => v == null ? '<span style="color:var(--muted)">—</span>' : Number(v).toLocaleString();
  document.querySelector('#sbTable tbody').innerHTML = rows.length ? rows.map(i => {
    const fc = (i.by_fc || []).map(f => `${esc(f.name || f.fulfillment_center?.name || '?')}: ${f.fulfillable_quantity ?? f.onhand_quantity ?? '?'}`).join(' · ');
    return `<tr><td>${i.sku ? `<span class="tag src">${esc(i.sku)}</span>` : '<span style="color:var(--muted)">—</span>'}</td>
      <td>${esc(i.name || '')}</td>
      <td style="text-align:center">${num(i.on_hand)}</td>
      <td style="text-align:center;font-weight:600">${num(i.fulfillable)}</td>
      <td style="text-align:center">${num(i.committed)}</td>
      <td style="font-size:12px;color:var(--muted)">${esc(fc) || '—'}</td></tr>`;
  }).join('') : '<tr><td colspan="6" class="empty">No matches</td></tr>';
}
// ---- combined grid (dynamic columns: ShipBob + Floship from API, plus imported sheet sources) ----
let fgData = { sources: [], rows: [] };
let fgSort = null; // {key} — click a column to sort by it (biggest first); click again for sheet order
function sortFg(key) { fgSort = (fgSort && fgSort.key === key) ? null : { key }; renderFgTable(); }
function renderFgTable() {
  const q = (document.getElementById('fgSearch').value || '').toLowerCase();
  const srcs = fgData.sources || [];
  const arrow = key => fgSort && fgSort.key === key ? ' ▼' : '';
  const delBtn = label => `<button title="Remove this source" onclick="event.stopPropagation();clearSource('${esc(label).replace(/'/g,'&#39;')}')" style="display:block;margin:0 auto 4px;width:20px;height:20px;line-height:1;font-weight:800;font-size:13px;color:#101114;background:var(--yellow);border:1px solid rgba(16,17,20,.3);border-radius:4px;cursor:pointer">✕</button>`;
  document.getElementById('fgHead').innerHTML = `<tr>
    <th style="cursor:pointer" onclick="sortFg('__sku')">SKU${arrow('__sku')}</th><th>Product name</th>${srcs.map(s =>
      `<th style="text-align:center;cursor:pointer;vertical-align:bottom" onclick="sortFg('${s.key}')">${!s.api && window.isAdmin ? delBtn(s.label) : ''}<span class="src-badge" style="background:${s.color}">${esc(s.label)}</span>${arrow(s.key)}</th>`).join('')}
    <th style="text-align:center;cursor:pointer" onclick="sortFg('__total')">Total${arrow('__total')}</th></tr>`;
  let rows = (fgData.rows || []).filter(r => ((r.sku || '') + ' ' + (r.name || '')).toLowerCase().includes(q));
  if (fgSort) {
    const k = fgSort.key;
    rows = rows.slice().sort((a, b) => k === '__sku' ? (a.sku || '').localeCompare(b.sku || '')
      : (k === '__total' ? (b.total || 0) - (a.total || 0) : (b.vals[k] || 0) - (a.vals[k] || 0)));
  }
  const cell = (r, s) => {
    const v = r.vals[s.key];
    const num = v ? `<span style="background:${s.color};color:#fff;font-weight:600;padding:1px 8px;border-radius:6px">${Number(v).toLocaleString()}</span>` : '<span style="color:var(--muted)">0</span>';
    const locs = (r.loc && r.loc[s.key]) || [];
    const detail = locs.length ? `<div style="font-size:10px;color:var(--muted);margin-top:2px;line-height:1.3">${locs.map(l => `${esc(l.name)}: ${l.qty.toLocaleString()}`).join('<br>')}</div>` : '';
    return num + detail;
  };
  document.querySelector('#fgTable tbody').innerHTML = rows.length ? rows.map(r =>
    `<tr><td style="white-space:nowrap">${r.sku ? `<span class="tag src">${esc(r.sku)}</span>` : '—'}</td><td>${esc(r.name || '')}</td>${srcs.map(s =>
      `<td style="text-align:center;vertical-align:top">${cell(r, s)}</td>`).join('')}<td style="text-align:center;font-weight:700;vertical-align:top">${(r.total || 0).toLocaleString()}</td></tr>`
  ).join('') : `<tr><td colspan="${srcs.length + 3}" class="empty">No matches</td></tr>`;
}
function exportGrid() {
  const srcs = fgData.sources || [], rows = fgData.rows || [];
  if (!rows.length) return;
  const q = v => { const s = String(v == null ? '' : v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
  const header = ['SKU', 'Product name', ...srcs.map(s => s.label), 'Total'];
  const lines = [header.map(q).join(',')];
  rows.forEach(r => lines.push([r.sku || '', r.name || '', ...srcs.map(s => r.vals[s.key] || 0), r.total || 0].map(q).join(',')));
  const blob = new Blob(['﻿' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'global-inventory-' + new Date().toISOString().slice(0, 10) + '.csv';
  document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(a.href);
}
async function loadFulfillmentGrid() {
  document.getElementById('fgUpdating').classList.add('on');
  try {
    const g = await api('/api/fulfillment/grid');
    fgData = g;
    const kpis = [{l:'SKUs', v: (g.rows || []).length.toLocaleString()}, {l:'Total available', v: (g.totals.total ?? 0).toLocaleString()}];
    (g.sources || []).forEach(s => kpis.push({ l: s.label + ' available', v: (g.totals[s.key] ?? 0).toLocaleString() }));
    document.getElementById('fgKpis').innerHTML = kpis.map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    renderFgTable();
    document.getElementById('fgNote').textContent = (g.sources || []).length
      ? `${g.sources.length} source${g.sources.length === 1 ? '' : 's'}: ${g.sources.map(s => s.label).join(', ')}`
      : 'No sources yet — connect ShipBob/Floship or import a sheet.';
  } catch (e) { document.getElementById('fgNote').textContent = '⚠️ ' + e.message; }
  finally { document.getElementById('fgUpdating').classList.remove('on'); }
}
// ---- sheet import ----
function openImport() { document.getElementById('importModal').style.display = 'flex'; document.getElementById('impErr').textContent = ''; document.getElementById('impResult').textContent = ''; loadManualSources(); }
function closeImport() { document.getElementById('importModal').style.display = 'none'; }
document.getElementById('impFile').addEventListener('change', e => {
  const f = e.target.files[0]; if (!f) return;
  const rd = new FileReader(); rd.onload = () => document.getElementById('impText').value = rd.result; rd.readAsText(f);
});
async function doImport() {
  const csv = document.getElementById('impText').value;
  const err = document.getElementById('impErr'), out = document.getElementById('impResult');
  err.textContent = '';
  if (!csv.trim()) { err.textContent = 'Paste CSV or choose a file first.'; return; }
  out.textContent = 'Importing…';
  try {
    const r = await api('/api/inventory/import', {method:'POST', body: JSON.stringify({ csv })});
    out.innerHTML = `✅ Imported ${r.imported} values across ${r.skus} SKUs. Sources: <b>${r.sources.map(esc).join(', ')}</b>.${r.skipped.length ? ` Ignored (API-owned): ${r.skipped.map(esc).join(', ')}.` : ''}`;
    loadFulfillmentGrid(); loadManualSources();
  } catch (e) { out.textContent = ''; err.textContent = e.message; }
}
async function loadManualSources() {
  try {
    const rows = await api('/api/inventory/manual-sources');
    document.getElementById('impSources').innerHTML = rows.length
      ? `<div style="font-weight:600;margin-bottom:6px">Imported sources</div>` + rows.map(s =>
        `<div style="display:flex;align-items:center;gap:8px;padding:3px 0"><b style="flex:1">${esc(s.source)}</b>
          <span style="color:var(--muted);font-size:12px">${s.rows} SKUs</span>
          <button class="btn" style="margin:0;padding:2px 9px;font-size:12px;background:#fff;color:var(--red);border:1px solid var(--line);box-shadow:none" onclick="clearSource('${esc(s.source).replace(/'/g,'&#39;')}')">Remove</button></div>`).join('')
      : '<div class="note" style="margin:0">No imported sources yet.</div>';
  } catch {}
}
async function clearSource(src) {
  if (!confirm(`Remove all imported data for "${src}"?`)) return;
  try { await api('/api/inventory/clear-source', {method:'POST', body: JSON.stringify({ source: src })}); loadManualSources(); loadFulfillmentGrid(); }
  catch (e) { toast(e.message); }
}
function toggleSrc(p) {
  const body = document.getElementById(p + 'Body'), chev = document.getElementById(p + 'Chev');
  const show = body.style.display === 'none';
  body.style.display = show ? 'block' : 'none';
  chev.textContent = show ? '▼' : '▶';
}
async function syncAllFulfillment() {
  const b = document.getElementById('fulSyncAllBtn');
  b.disabled = true; b.textContent = '⏳ Syncing…';
  ['sbUpdating', 'flUpdating', 'fgUpdating'].forEach(id => document.getElementById(id).classList.add('on'));
  try { await Promise.allSettled([api('/api/shipbob/sync', {method:'POST', body:'{}'}), api('/api/floship/sync', {method:'POST', body:'{}'})]); }
  finally { b.disabled = false; b.textContent = '🔄 Sync all'; loadFulfillment(); }
}
// ---------- stock forecast ----------
let fcRows = [], fcWindow = 90, fcHorizons = [7, 14, 30, 90], fcWh = 'combined';
// pick the active warehouse's numbers for a row (falls back to the combined top-level fields)
function fcView(r) { return (fcWh !== 'combined' && r.wh && r.wh[fcWh]) ? r.wh[fcWh] : r; }
const FC_METHOD = {
  combined: 'Daily sales rate is averaged over the chosen window and drawn against the combined stock of both warehouses. 🔴 = runs out inside 14 days · 🟠 = inside 30 days. Click a row for its depletion chart.',
  shipbob: 'ShipBob stock drawn down by <b>US</b> order demand only (ShipBob fulfils US orders). 🔴 = runs out inside 14 days · 🟠 = inside 30 days. Click a row for its depletion chart.',
  floship: 'Floship stock drawn down by <b>rest-of-world</b> demand only (every order not shipping to the US). 🔴 = runs out inside 14 days · 🟠 = inside 30 days. Click a row for its depletion chart.'
};
function fcFlag(cover) {
  if (cover == null) return '';
  if (cover <= 14) return '🔴';
  if (cover <= 30) return '🟠';
  return '';
}
function renderForecast() {
  const m = document.getElementById('fcMethod'); if (m) m.innerHTML = FC_METHOD[fcWh] || FC_METHOD.combined;
  const q = (document.getElementById('fcSearch').value || '').toLowerCase();
  const rows = fcRows.filter(r => (r.sku + ' ' + r.name).toLowerCase().includes(q));
  const stockLabel = fcWh === 'shipbob' ? 'ShipBob stock' : fcWh === 'floship' ? 'Floship stock' : 'In stock';
  document.getElementById('fcHead').innerHTML = `<tr>
    <th>SKU / product</th>
    <th style="text-align:right">${stockLabel}</th>
    <th style="text-align:right">Sold (${fcWindow}d)</th>
    <th style="text-align:right">Units/day</th>
    <th style="text-align:right">Days left</th>
    ${fcHorizons.map(h => `<th style="text-align:right">+${h}d</th>`).join('')}</tr>`;
  const cell = v => `<td style="text-align:right">${v < 0 ? `<span style="color:var(--red)">${v.toLocaleString()}</span>` : v.toLocaleString()}</td>`;
  document.querySelector('#fcTable tbody').innerHTML = rows.length ? rows.map(r => {
    const v = fcView(r);
    const flag = fcFlag(v.cover);
    const cover = v.cover == null ? '<span style="color:var(--muted)">no sales</span>'
      : `${flag ? flag + ' ' : ''}${v.cover.toLocaleString()}d`;
    return `<tr style="cursor:pointer" onclick="openForecastChart('${esc(r.sku).replace(/'/g, "\\'")}')">
      <td><b>${esc(r.sku)}</b>${r.name && r.name !== r.sku ? `<div style="font-size:12px;color:var(--muted)">${esc(r.name)}</div>` : ''}</td>
      <td style="text-align:right">${v.stock.toLocaleString()}</td>
      <td style="text-align:right">${v.sold.toLocaleString()}</td>
      <td style="text-align:right">${v.rate.toLocaleString()}</td>
      <td style="text-align:right;font-weight:600">${cover}</td>
      ${fcHorizons.map(h => cell(v.proj[h])).join('')}</tr>`;
  }).join('') : `<tr><td colspan="${5 + fcHorizons.length}" class="empty">No SKUs to forecast yet.</td></tr>`;
}
async function loadForecast() {
  document.getElementById('fcUpdating').classList.add('on');
  document.getElementById('fcNote').textContent = 'Loading…';
  document.getElementById('fcTable').style.opacity = '.4';
  try {
    const r = await api('/api/forecast?window=' + fcWindow);
    fcRows = r.rows || []; fcHorizons = r.horizons || fcHorizons;
    renderForecast();
    const atRisk = fcRows.filter(x => { const v = fcView(x); return v.cover != null && v.cover <= 30; }).length;
    document.getElementById('fcNote').textContent = r.hasSales
      ? `${fcRows.length} SKUs · ${atRisk} running low within 30 days`
      : 'No Shopify sales cached yet — sync Shopify to enable the forecast.';
  } catch (e) { document.getElementById('fcNote').textContent = '⚠️ ' + e.message; }
  finally { document.getElementById('fcUpdating').classList.remove('on'); document.getElementById('fcTable').style.opacity = '1'; }
}
document.getElementById('fcSearch').oninput = renderForecast;
document.querySelectorAll('#fcWindow button').forEach(b => b.onclick = () => {
  document.querySelectorAll('#fcWindow button').forEach(x => x.classList.remove('active'));
  b.classList.add('active'); fcWindow = parseInt(b.dataset.w); loadForecast();
});
document.querySelectorAll('#fcWh button').forEach(b => b.onclick = () => {
  document.querySelectorAll('#fcWh button').forEach(x => x.classList.remove('active'));
  b.classList.add('active'); fcWh = b.dataset.wh;
  renderForecast();
  const atRisk = fcRows.filter(x => { const v = fcView(x); return v.cover != null && v.cover <= 30; }).length;
  if (fcRows.length) document.getElementById('fcNote').textContent = `${fcRows.length} SKUs · ${atRisk} running low within 30 days`;
});
let fcChartObj = null;
function openForecastChart(sku) {
  const r = fcRows.find(x => x.sku === sku);
  if (!r) return;
  const v = fcView(r);
  const whLbl = fcWh === 'shipbob' ? ' · ShipBob (US)' : fcWh === 'floship' ? ' · Floship (ROW)' : '';
  document.getElementById('fcChartTitle').textContent = r.sku + (r.name && r.name !== r.sku ? ' — ' + r.name : '') + whLbl;
  const runsOut = v.cover != null ? `runs out in ~${v.cover} days at ${v.rate}/day` : 'no recent sales — not depleting';
  document.getElementById('fcChartSub').textContent = `${v.stock.toLocaleString()} in stock · ${runsOut}`;
  const maxDay = v.cover != null ? Math.min(120, Math.ceil(v.cover) + 10) : 90;
  const labels = [], data = [];
  for (let d = 0; d <= maxDay; d++) { labels.push(d + 'd'); data.push(Math.round(v.stock - v.rate * d)); }
  document.getElementById('fcModal').style.display = 'flex';
  if (fcChartObj) fcChartObj.destroy();
  fcChartObj = new Chart(document.getElementById('fcChart'), {
    type: 'line',
    data: { labels, datasets: [{ label: 'Projected stock', data, borderColor: '#2563eb', backgroundColor: 'rgba(37,99,235,.08)',
      fill: true, tension: .1, pointRadius: 0 }] },
    options: { responsive: true, plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: false, grid: { color: 'rgba(16,17,20,.06)' } }, x: { grid: { display: false } } } }
  });
}
// Floship FSID → Shopify (tag + metafields). modes: recent | fulfilled30 | single
async function fsidSync(mode) {
  const note = document.getElementById('fsidNote');
  const ref = (document.getElementById('fsidRef').value || '').trim();
  if (mode === 'single' && !ref) { note.textContent = '⚠️ Enter a CT order number first.'; return; }
  const winBtns = ['fsidRecentBtn', 'fsid30Btn'];
  document.getElementById('fsidUpdating').classList.add('on');
  winBtns.forEach(id => document.getElementById(id).disabled = true);
  note.textContent = 'Working…';
  try {
    const r = await api('/api/floship/fsid-sync', { method: 'POST', body: JSON.stringify({ mode, ref }) });
    let msg;
    if (mode === 'single') {
      msg = r.found
        ? `${r.written ? '✅' : (r.unmatched ? '⚠️' : 'ℹ️')} ${r.fsid} → ${r.ref}: ` +
          (r.written ? 'tag + metafields written' : (r.unmatched ? 'Floship order found, but no matching Shopify order in the cache' : 'already up to date'))
        : `❓ ${r.note || 'not found'}`;
    } else {
      const label = mode === 'fulfilled30' ? 'Last 30 days' : 'Last 7 days';
      msg = `✅ ${label}: ${r.written} written · ${r.matched} matched · ${r.skipped} already done · ${r.unmatched} no Shopify match (${r.pages} Floship pages)`;
      msg += r.more ? ' — more to go, click again ⏩' : ' — all caught up ✅';
    }
    if (r.hint) msg += `\n⚠️ ${r.hint}`;
    if (r.errors && r.errors.length) msg += `\nErrors: ${r.errors.slice(0, 5).join(' · ')}`;
    note.textContent = msg;
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally {
    document.getElementById('fsidUpdating').classList.remove('on');
    winBtns.forEach(id => document.getElementById(id).disabled = false);
  }
}
// ShipBob order/shipment IDs → Shopify (tag + metafields). modes: recent | completed30 | single
async function sbidSync(mode) {
  const note = document.getElementById('sbidNote');
  const ref = (document.getElementById('sbidRef').value || '').trim();
  if (mode === 'single' && !ref) { note.textContent = '⚠️ Enter a CT order number first.'; return; }
  const btns = ['sbidRecentBtn', 'sbid30Btn'];
  document.getElementById('sbidUpdating').classList.add('on');
  btns.forEach(id => document.getElementById(id).disabled = true);
  note.textContent = 'Working…';
  try {
    const r = await api('/api/shipbob/id-sync', { method: 'POST', body: JSON.stringify({ mode, ref }) });
    let msg;
    if (mode === 'single') {
      msg = r.found
        ? `${r.written ? '✅' : (r.unmatched ? '⚠️' : 'ℹ️')} ${r.ref} → order ${r.sb_order_id} · shipment ${r.shipment_id}: ` +
          (r.written ? 'tags + metafields written' : (r.unmatched ? 'ShipBob order found, but no matching Shopify order in the cache' : 'already up to date'))
        : `❓ ${r.note || 'not found'}`;
    } else {
      const label = mode === 'completed30' ? 'Last 30 days' : 'Last 7 days';
      msg = `✅ ${label}: ${r.written} written · ${r.matched} matched · ${r.skipped} already done · ${r.unmatched} no Shopify match (${r.pages} ShipBob pages)`;
      msg += r.more ? ' — more to go, click again ⏩' : ' — all caught up ✅';
    }
    if (r.hint) msg += `\n⚠️ ${r.hint}`;
    if (r.errors && r.errors.length) msg += `\nErrors: ${r.errors.slice(0, 5).join(' · ')}`;
    note.textContent = msg;
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally {
    document.getElementById('sbidUpdating').classList.remove('on');
    btns.forEach(id => document.getElementById(id).disabled = false);
  }
}
async function loadFulfillment() {
  loadFulfillmentGrid();
  loadForecast();
  const note = document.getElementById('sbNote');
  document.getElementById('fulSyncAllBtn').style.display = window.isAdmin ? 'inline-flex' : 'none';
  document.getElementById('fulImportBtn').style.display = window.isAdmin ? 'inline-flex' : 'none';
  document.getElementById('sbAdminBar').style.display = window.isAdmin ? 'inline' : 'none';
  const fsidCard = document.getElementById('fsidCard'); if (fsidCard) fsidCard.style.display = window.isAdmin ? 'block' : 'none';
  const sbidCard = document.getElementById('sbidCard'); if (sbidCard) sbidCard.style.display = window.isAdmin ? 'block' : 'none';
  document.getElementById('sbUpdating').classList.add('on');
  try {
    const s = await api('/api/shipbob/summary');
    if (!s.configured) {
      note.textContent = window.isAdmin
        ? 'ShipBob is not connected — add it on the ＋ page (Personal Access Token), then hit Sync now.'
        : 'ShipBob is not connected yet.';
      document.getElementById('sbKpis').innerHTML = ''; sbItems = []; renderSbTable();
      return;
    }
    const t = s.totals || {};
    document.getElementById('sbKpis').innerHTML = [
      {l:'SKUs', v: (t.items ?? 0).toLocaleString()},
      {l:'On hand', v: (t.on_hand ?? 0).toLocaleString()},
      {l:'Fulfillable', v: (t.fulfillable ?? 0).toLocaleString()},
      {l:'Committed', v: (t.committed ?? 0).toLocaleString()}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    sbItems = s.items || [];
    renderSbTable();
    note.textContent = s.sync
      ? `Synced ${s.sync.last_run ? new Date(s.sync.last_run).toLocaleString() : ''} · ${sbItems.length} items${s.sync.last_error ? ' · ⚠️ ' + s.sync.last_error : ''}`
      : (window.isAdmin ? 'Connected — hit Sync now to pull inventory.' : 'Waiting for first sync.');
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { document.getElementById('sbUpdating').classList.remove('on'); }
  loadFloship();
}
document.getElementById('sbSearch').oninput = renderSbTable;
// ---- Floship ----
let flItems = [];
function renderFlTable() {
  const q = (document.getElementById('flSearch').value || '').toLowerCase();
  const rows = flItems.filter(i => ((i.sku || '') + ' ' + (i.description || '')).toLowerCase().includes(q));
  const num = v => v == null ? '<span style="color:var(--muted)">—</span>' : Number(v).toLocaleString();
  document.querySelector('#flTable tbody').innerHTML = rows.length ? rows.map(i => {
    const wh = (i.by_wh || []).filter(w => (w.qty || 0) > 0 || (w.qty_on_hand || 0) > 0)
      .map(w => `${esc((w.warehouse_name || '').replace('Floship ', ''))}: ${w.qty ?? 0}`).join(' · ');
    return `<tr><td>${i.sku ? `<span class="tag src">${esc(i.sku)}</span>` : '—'}</td>
      <td>${esc(i.description || '')}</td>
      <td style="text-align:center;font-weight:600">${num(i.qty)}</td>
      <td style="text-align:center">${num(i.on_hand)}</td>
      <td style="font-size:12px;color:var(--muted)">${esc(wh) || '—'}</td></tr>`;
  }).join('') : '<tr><td colspan="5" class="empty">No matches</td></tr>';
}
async function loadFloship() {
  const note = document.getElementById('flNote');
  document.getElementById('flAdminBar').style.display = window.isAdmin ? 'inline' : 'none';
  document.getElementById('flUpdating').classList.add('on');
  try {
    const s = await api('/api/floship/summary');
    document.getElementById('flProbeForm').style.display = (window.isAdmin && !s.configured) ? 'block' : 'none';
    if (!s.configured) {
      note.textContent = window.isAdmin ? 'Floship is not connected — probe the endpoint below, then add it on the ＋ page.' : 'Floship is not connected yet.';
      document.getElementById('flKpis').innerHTML = ''; flItems = []; renderFlTable();
      return;
    }
    const t = s.totals || {};
    document.getElementById('flKpis').innerHTML = [
      {l:'SKUs', v: (t.items ?? 0).toLocaleString()},
      {l:'Available', v: (t.qty ?? 0).toLocaleString()},
      {l:'On hand', v: (t.on_hand ?? 0).toLocaleString()}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    flItems = s.items || [];
    renderFlTable();
    note.textContent = s.sync
      ? `Synced ${s.sync.last_run ? new Date(s.sync.last_run).toLocaleString() : ''} · ${flItems.length} SKUs${s.sync.last_error ? ' · ⚠️ ' + s.sync.last_error : ''}`
      : (window.isAdmin ? 'Connected — hit Sync now to pull inventory.' : 'Waiting for first sync.');
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { document.getElementById('flUpdating').classList.remove('on'); }
}
document.getElementById('flSearch').oninput = renderFlTable;
document.getElementById('fgSearch').oninput = renderFgTable;
async function flSync() {
  document.getElementById('flUpdating').classList.add('on');
  try { await api('/api/floship/sync', {method:'POST', body:'{}'}); loadFloship(); loadFulfillmentGrid(); }
  catch (e) { document.getElementById('flNote').textContent = '⚠️ ' + e.message; document.getElementById('flUpdating').classList.remove('on'); }
}
// ---------- freight tracker ----------
let frShipments = [], frDefaultStages = [], frStageDraft = [];
function frFlag(country) {
  const s = (country || '').trim().toUpperCase();
  const map = { 'CHINA':'🇨🇳','CN':'🇨🇳','UK':'🇬🇧','UNITED KINGDOM':'🇬🇧','GB':'🇬🇧','USA':'🇺🇸','US':'🇺🇸','UNITED STATES':'🇺🇸',
    'HONG KONG':'🇭🇰','HK':'🇭🇰','GERMANY':'🇩🇪','DE':'🇩🇪','NETHERLANDS':'🇳🇱','NL':'🇳🇱','FRANCE':'🇫🇷','CANADA':'🇨🇦','AUSTRALIA':'🇦🇺','VIETNAM':'🇻🇳','JAPAN':'🇯🇵' };
  return map[s] || '';
}
function stepperHtml(s, clickable) {
  const stages = Array.isArray(s.stages) ? s.stages : [];
  if (!stages.length) return '<div class="note" style="margin:8px 0">No stages set for this shipment.</div>';
  return `<div class="stepper">` + stages.map((st, i) => {
    const n = i + 1, done = n < s.step, cur = n === s.step;
    const cls = ['fstep', done ? 'done' : '', cur ? 'cur' : '', n <= s.step && i > 0 ? 'fillL' : '', n < s.step ? 'fillR' : '', clickable ? 'clk' : ''].filter(Boolean).join(' ');
    const label = (done || cur) ? `step ${n}` : '';
    const inner = done ? '✓' : n;
    const onclick = clickable ? ` onclick="setStep(${s.id}, ${cur ? 0 : n})"` : '';
    return `<div class="${cls}"${onclick} title="${esc(st)}"><div class="dot">${inner}</div>${esc(st)}${label ? `<div style="color:#2563eb;font-weight:700;margin-top:2px">${label}</div>` : ''}</div>`;
  }).join('') + `</div>`;
}
const frIsDone = s => (s.stages || []).length > 0 && s.step >= s.stages.length;
function renderFreight() {
  const q = (document.getElementById('frSearch').value || '').toLowerCase();
  const admin = window.isAdmin;
  const rows = frShipments.filter(s => {
    const hay = [s.name, s.from_country, s.to_country, s.carrier, ...(s.items || []).map(i => i.sku)].join(' ').toLowerCase();
    return hay.includes(q);
  });
  const active = rows.filter(s => !frIsDone(s));
  const archived = rows.filter(frIsDone);
  document.getElementById('frList').innerHTML = active.length
    ? active.map(s => freightCardHtml(s, admin)).join('')
    : `<div class="card" style="margin-top:16px"><div class="empty">${admin ? 'No active shipments — click ＋ Add shipment.' : 'No active shipments.'}</div></div>`;
  const wrap = document.getElementById('frArchivedWrap');
  if (archived.length) {
    wrap.style.display = 'block';
    document.getElementById('frArchivedCount').textContent = archived.length;
    document.getElementById('frArchived').innerHTML = archived.map(s => freightCardHtml(s, admin)).join('');
  } else {
    wrap.style.display = 'none';
    document.getElementById('frArchived').innerHTML = '';
  }
}
function freightCardHtml(s, admin) {
    const eta = s.eta ? new Date(s.eta + 'T00:00:00').toLocaleDateString(undefined, { day:'numeric', month:'short', year:'numeric' }) : '—';
    const done = s.step >= (s.stages || []).length && (s.stages || []).length > 0;
    const late = s.eta && !done && new Date(s.eta + 'T23:59:59') < new Date(); // overdue only once the ETA day has fully passed
    const route = `${frFlag(s.from_country)} ${esc(s.from_country || '?')} → ${frFlag(s.to_country)} ${esc(s.to_country || '?')}`;
    const lbl = t => `<span style="font-size:12px;font-weight:700;letter-spacing:.03em;text-transform:uppercase;color:var(--muted)">${t}</span>`;
    const items = (s.items || []).length
      ? `<div style="margin-top:12px">${lbl('Contents')}<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:5px">` + s.items.map(i =>
          `<span style="font-size:13px;background:#f3f4f6;border:1px solid var(--line);border-radius:7px;padding:3px 10px"><b>${esc(i.sku)}</b> &nbsp;×${(i.qty||0).toLocaleString()}</span>`).join('') + `</div></div>`
      : '';
    const docs = (s.docs || []).length
      ? `<div style="margin-top:12px">${lbl('Documents')}<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:5px">` + s.docs.map(d =>
          `<a href="/api/freight/doc/${d.id}" target="_blank" style="font-size:13px;font-weight:600;text-decoration:none;background:#eff6ff;border:1px solid #bfdbfe;color:#1d4ed8;border-radius:7px;padding:3px 10px">📎 ${esc(d.label)}</a>`).join('') + `</div></div>`
      : '';
    const status = done
      ? `<span style="font-size:12px;font-weight:700;padding:3px 11px;border-radius:999px;background:#ecfdf5;color:#059669;border:1px solid #a7f3d0">✅ Delivered</span>`
      : late
        ? `<span style="font-size:12px;font-weight:700;padding:3px 11px;border-radius:999px;background:#fef2f2;color:var(--red);border:1px solid #fecaca">⚠️ Overdue</span>`
        : `<span style="font-size:12px;font-weight:700;padding:3px 11px;border-radius:999px;background:#eff6ff;color:#2563eb;border:1px solid #bfdbfe">🚚 In transit</span>`;
    const actions = admin ? `<div style="display:flex;gap:6px;flex-wrap:wrap">
      <button class="btn" style="margin:0;padding:5px 12px;font-size:13px" onclick="editFreight(${s.id})">✎ Edit</button>
      <button class="btn" style="margin:0;padding:5px 12px;font-size:13px;background:#fff;color:#2563eb;border:1px solid #bfdbfe;box-shadow:none" onclick="postFreight(${s.id})">📣 Post to Slack</button>
      ${done ? '' : `<button class="btn" style="margin:0;padding:5px 12px;font-size:13px;background:#059669;border-color:#059669;color:#fff" onclick="completeFreight(${s.id})">✓ Complete</button>`}
      <button class="btn" style="margin:0;padding:5px 12px;font-size:13px;background:#fff;color:var(--red);border:1px solid var(--line);box-shadow:none" onclick="deleteFreight(${s.id})">✕</button></div>` : '';
    return `<div class="card" style="margin-top:16px;padding:20px">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:14px;flex-wrap:wrap">
        <div style="min-width:0">
          <div style="display:flex;align-items:center;gap:9px;flex-wrap:wrap">
            <span style="font-size:22px;line-height:1">🚢</span>
            <span style="font-weight:800;font-size:19px;letter-spacing:-.01em">${esc(s.name || 'Untitled shipment')}</span>
            ${status}
          </div>
          <div style="display:flex;flex-wrap:wrap;gap:18px;margin-top:10px">
            <div>${lbl('Route')}<div style="font-size:15px;font-weight:600;margin-top:2px">${route}</div></div>
            ${s.carrier ? `<div>${lbl('Carrier')}<div style="font-size:15px;font-weight:600;margin-top:2px">${esc(s.carrier)}</div></div>` : ''}
            <div>${lbl('ETA')}<div style="font-size:15px;font-weight:600;margin-top:2px;color:${late ? 'var(--red)' : 'var(--ink)'}">${eta}</div></div>
          </div>
        </div>
        ${actions}
      </div>
      ${stepperHtml(s, admin)}
      ${items}${docs}
      ${s.notes ? `<div style="margin-top:12px">${lbl('Notes')}<div style="font-size:14px;line-height:1.5;margin-top:3px">${esc(s.notes)}</div></div>` : ''}
    </div>`;
}
async function loadFreight() {
  document.getElementById('frAddBtn').style.display = window.isAdmin ? 'inline-flex' : 'none';
  document.getElementById('frUpdating').classList.add('on');
  try {
    const r = await api('/api/freight');
    frDefaultStages = r.default_stages || []; frShipments = r.shipments || [];
    const active = frShipments.filter(s => !((s.stages || []).length && s.step >= s.stages.length));
    const units = frShipments.reduce((n, s) => n + (s.items || []).reduce((m, i) => m + (i.qty || 0), 0), 0);
    const soon = active.filter(s => s.eta && (new Date(s.eta + 'T00:00:00') - new Date()) / 864e5 <= 14).length;
    document.getElementById('frKpis').innerHTML = [
      {l:'Active shipments', v: active.length},
      {l:'Units in transit', v: units.toLocaleString()},
      {l:'Arriving ≤14 days', v: soon},
      {l:'Delivered', v: frShipments.length - active.length}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    renderFreight();
    document.getElementById('frNote').textContent = `${frShipments.length} shipment${frShipments.length === 1 ? '' : 's'}`;
  } catch (e) { document.getElementById('frNote').textContent = '⚠️ ' + e.message; }
  finally { document.getElementById('frUpdating').classList.remove('on'); }
}
document.getElementById('frSearch').oninput = renderFreight;

async function setStep(id, n) {
  if (!window.isAdmin) return;
  const sh = frShipments.find(x => x.id === id);
  const stageName = n <= 0 ? 'Not started' : (sh && sh.stages && sh.stages[n - 1]) || ('step ' + n);
  if (!confirm(`Set the current stage to "${stageName}"?`)) return;
  try {
    await api('/api/freight/step', {method:'POST', body: JSON.stringify({ id, step: n })});
    if (confirm('Post this stage update to the Slack channel?\n\nOK = notify the team   ·   Cancel = update quietly'))
      await api('/api/freight/announce', {method:'POST', body: JSON.stringify({ id })});
    loadFreight();
  } catch (e) { document.getElementById('frNote').textContent = '⚠️ ' + e.message; }
}

// ---- builder modal ----
function frItemRow(sku, qty) {
  const div = document.createElement('div');
  div.className = 'frItemRow';
  div.style.cssText = 'display:flex;gap:8px;margin-bottom:6px';
  div.innerHTML = `<input class="frItemSku" placeholder="SKU" value="${esc(sku||'')}" style="flex:2;margin:0">
    <input class="frItemQty" type="number" min="0" placeholder="Qty" value="${qty!=null?qty:''}" style="flex:1;margin:0">
    <button class="btn" type="button" onclick="this.parentElement.remove()" style="margin:0;padding:0 12px;background:#fff;color:var(--red);border:1px solid var(--line);box-shadow:none">✕</button>`;
  return div;
}
function frAddItem(sku, qty) { document.getElementById('frItems').appendChild(frItemRow(sku, qty)); }
function frRenderStages() {
  const last = frStageDraft.length - 1;
  const list = frStageDraft.map((st, i) =>
    `<div style="display:flex;align-items:center;gap:8px;margin:4px 0;font-size:13px">
      <span style="display:inline-flex;align-items:center;justify-content:center;width:22px;height:22px;border-radius:50%;background:#2563eb;color:#fff;font-weight:700;font-size:12px;flex:0 0 auto">${i + 1}</span>
      <span style="flex:1;font-weight:500">${esc(st)}</span>
      <button class="btn" type="button" title="Move up" onclick="frMoveStage(${i},-1)" ${i === 0 ? 'disabled' : ''} style="margin:0;padding:2px 9px;background:#fff;border:1px solid var(--line);box-shadow:none${i === 0 ? ';opacity:.3' : ''}">↑</button>
      <button class="btn" type="button" title="Move down" onclick="frMoveStage(${i},1)" ${i === last ? 'disabled' : ''} style="margin:0;padding:2px 9px;background:#fff;border:1px solid var(--line);box-shadow:none${i === last ? ';opacity:.3' : ''}">↓</button>
      <button class="btn" type="button" title="Remove" onclick="frToggleStage(${i})" style="margin:0;padding:2px 9px;background:#fff;color:var(--red);border:1px solid var(--line);box-shadow:none">✕</button>
    </div>`).join('') || '<div class="note">No stages yet. Add defaults below or a custom one.</div>';
  const avail = frDefaultStages.filter(d => !frStageDraft.includes(d));
  const availHtml = avail.length
    ? `<div style="margin-top:8px;display:flex;flex-wrap:wrap;gap:6px">` + avail.map(d =>
        `<button class="btn" type="button" onclick="frAddDefault('${esc(d).replace(/'/g, "\\'")}')" style="margin:0;padding:3px 10px;font-size:12px;background:#fff;border:1px dashed var(--line);box-shadow:none;color:var(--muted)">＋ ${esc(d)}</button>`).join('') + `</div>`
    : '';
  document.getElementById('frStages').innerHTML = list + availHtml;
}
function frMoveStage(i, dir) {
  const j = i + dir;
  if (j < 0 || j >= frStageDraft.length) return;
  [frStageDraft[i], frStageDraft[j]] = [frStageDraft[j], frStageDraft[i]];
  frRenderStages();
}
function frToggleStage(i) { frStageDraft.splice(i, 1); frRenderStages(); }
function frAddDefault(st) { if (!frStageDraft.includes(st)) frStageDraft.push(st); frRenderStages(); }
function frAddStage() {
  const el = document.getElementById('frCustomStage');
  const v = el.value.trim(); if (!v) return;
  if (!frStageDraft.includes(v)) frStageDraft.push(v);
  el.value = ''; frRenderStages();
}
function openFreight(sh) {
  const el = id => document.getElementById(id);
  el('freightModalTitle').textContent = sh ? 'Edit shipment' : 'Add shipment';
  el('frId').value = sh ? sh.id : '';
  el('frName').value = sh?.name || ''; el('frFrom').value = sh?.from_country || ''; el('frTo').value = sh?.to_country || '';
  el('frCarrier').value = sh?.carrier || ''; el('frEta').value = sh?.eta || ''; el('frNotes').value = sh?.notes || '';
  el('frItems').innerHTML = '';
  const items = (sh?.items || []);
  if (items.length) items.forEach(i => frAddItem(i.sku, i.qty)); else frAddItem();
  frStageDraft = (sh?.stages && sh.stages.length) ? [...sh.stages] : [...frDefaultStages];
  frRenderStages();
  el('frNotify').checked = true;
  ['frDocPacking','frDocInvoice','frDocEntry','frDocCustoms','frDocOther'].forEach(id => el(id).value = '');
  el('frDocs').innerHTML = sh && (sh.docs || []).length
    ? 'Existing: ' + sh.docs.map(d => `<a href="/api/freight/doc/${d.id}" target="_blank">${esc(d.label)}</a>`).join(', ')
    : 'No documents uploaded yet.';
  el('frErr').textContent = '';
  el('freightModal').style.display = 'flex';
}
function editFreight(id) { const s = frShipments.find(x => x.id === id); if (s) openFreight(s); }
function closeFreight() { document.getElementById('freightModal').style.display = 'none'; }
function readFileB64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).split(',')[1] || '');
    r.onerror = reject; r.readAsDataURL(file);
  });
}
async function saveFreight() {
  const el = id => document.getElementById(id);
  el('frErr').textContent = '';
  try {
    const items = [...document.querySelectorAll('#frItems .frItemRow')].map(row => ({
      sku: row.querySelector('.frItemSku').value.trim(),
      qty: parseInt(row.querySelector('.frItemQty').value) || 0
    })).filter(i => i.sku);
    const cur = el('frId').value ? frShipments.find(x => x.id == el('frId').value) : null;
    const prevStep = cur ? Math.min(cur.step, frStageDraft.length) : 0;
    const r = await api('/api/freight', {method:'POST', body: JSON.stringify({
      id: el('frId').value || undefined, name: el('frName').value.trim(),
      from_country: el('frFrom').value.trim(), to_country: el('frTo').value.trim(),
      carrier: el('frCarrier').value.trim(), eta: el('frEta').value, notes: el('frNotes').value.trim(),
      items, stages: frStageDraft, step: prevStep, notify: el('frNotify').checked })});
    const sid = r.id;
    const uploads = [['Packing list','frDocPacking'],['Invoice','frDocInvoice'],['Entry document','frDocEntry'],['Customs invoice','frDocCustoms'],['Other','frDocOther']];
    for (const [label, inputId] of uploads) {
      const f = el(inputId).files[0];
      if (f) {
        const data = await readFileB64(f);
        await api('/api/freight/doc', {method:'POST', body: JSON.stringify({ shipment_id: sid, label, filename: f.name, mime: f.type, data })});
      }
    }
    closeFreight(); loadFreight();
  } catch (e) { el('frErr').textContent = e.message; }
}
async function postFreight(id) {
  try { await api('/api/freight/announce', {method:'POST', body: JSON.stringify({ id })});
    document.getElementById('frNote').textContent = '📣 Posted the current status to Slack.'; }
  catch (e) { document.getElementById('frNote').textContent = '⚠️ ' + e.message; }
}
async function completeFreight(id) {
  if (!confirm('Mark this shipment as completed? This fills all stages.')) return;
  const notify = confirm('Post the completion to the Slack channel?\n\nOK = notify the team   ·   Cancel = complete quietly');
  try { await api('/api/freight/complete', {method:'POST', body: JSON.stringify({ id, notify })}); loadFreight(); }
  catch (e) { document.getElementById('frNote').textContent = '⚠️ ' + e.message; }
}
async function deleteFreight(id) {
  if (!confirm('Delete this shipment?')) return;
  try { await api('/api/freight/delete', {method:'POST', body: JSON.stringify({ id })}); loadFreight(); }
  catch (e) { document.getElementById('frNote').textContent = '⚠️ ' + e.message; }
}
async function sbSync() {
  document.getElementById('sbUpdating').classList.add('on');
  try { await api('/api/shipbob/sync', {method:'POST', body:'{}'}); loadFulfillment(); }
  catch (e) { document.getElementById('sbNote').textContent = '⚠️ ' + e.message; document.getElementById('sbUpdating').classList.remove('on'); }
}
async function sbDebug() {
  const out = document.getElementById('sbDebugOut');
  out.style.display = 'block'; out.textContent = 'Calling ShipBob…';
  try { const r = await api('/api/shipbob/debug'); out.textContent = JSON.stringify(r, null, 2); }
  catch (e) { out.textContent = '⚠️ ' + e.message; }
}
async function flDebug() {
  const out = document.getElementById('flDebugOut');
  out.style.display = 'block'; out.textContent = 'Probing Floship (trying auth styles)…';
  try { const r = await api('/api/floship/debug'); out.textContent = JSON.stringify(r, null, 2); }
  catch (e) { out.textContent = '⚠️ ' + e.message; }
}
async function flProbe() {
  const out = document.getElementById('flDebugOut');
  out.style.display = 'block'; out.textContent = 'Probing (trying auth styles)…';
  try {
    const r = await api('/api/floship/probe', {method:'POST', body: JSON.stringify({
      base_url: document.getElementById('flUrl').value.trim(), token: document.getElementById('flTok').value })});
    out.textContent = JSON.stringify(r, null, 2);
  } catch (e) { out.textContent = '⚠️ ' + e.message; }
}

// ---------- overview ----------
let curDays = 7, curCustom = null, homeChart; // curCustom = {from, to} when a custom range is active
let ovReq = 0; // guards against overlapping timeframe switches — only the latest render wins
const ovCache = new Map(); // key → {t, v}
const ovKey = () => curCustom ? `c|${curCustom.from}|${curCustom.to}` : `d${curDays}`;
const ovQuery = () => curCustom ? `from=${curCustom.from}&to=${curCustom.to}` : `days=${curDays}`;
const ovCached = (key) => { const h = ovCache.get(key); return h && Date.now() - h.t < 5 * 60 * 1000 ? h.v : null; };
async function fetchOverview(silent = false) {
  const key = ovKey();
  const hit = ovCached(key);
  if (hit) return hit;
  const loading = document.getElementById('chartLoading');
  if (!silent) loading.classList.add('on');
  try {
    const v = await api('/api/stats/overview?' + ovQuery());
    ovCache.set(key, { t: Date.now(), v });
    return v;
  } finally { if (!silent) loading.classList.remove('on'); }
}
async function prefetchPeriods() { // warm the presets in the background so switching is instant
  for (const d of [7, 30, 90, 180, 365]) {
    if (!(d === curDays && !curCustom) && !ovCached(`d${d}`)) {
      try { const v = await api('/api/stats/overview?days=' + d); ovCache.set(`d${d}`, { t: Date.now(), v }); } catch {}
    }
  }
}
setInterval(prefetchPeriods, 4 * 60 * 1000); // re-warm before the cache expires
document.querySelectorAll('#periods button[data-d]').forEach(b => b.onclick = () => {
  if (b.dataset.d === 'custom') {
    const cp = document.getElementById('periodsCustom');
    cp.style.display = cp.style.display === 'none' ? 'inline-flex' : 'none';
    return;
  }
  document.getElementById('periodsCustom').style.display = 'none';
  document.querySelectorAll('#periods button[data-d]').forEach(x => x.classList.remove('active'));
  b.classList.add('active');
  curDays = +b.dataset.d; curCustom = null;
  loadOverview();
});
function applyOvCustom() {
  const from = document.getElementById('ovFrom').value, to = document.getElementById('ovTo').value;
  if (!from || !to || from >= to) { toast('Pick a valid start and end date.'); return; }
  curCustom = { from, to: to + 'T23:59:59' };
  document.querySelectorAll('#periods button[data-d]').forEach(x => x.classList.remove('active'));
  document.querySelector('#periods button[data-d="custom"]').classList.add('active');
  loadOverview();
}

// inline Chart.js plugin: markers grouped by (date, type). One badge per group with a count;
// click to unfold the list (handled outside the chart, so the plot is never occluded).
const eventMarkers = {
  id: 'eventMarkers',
  afterDatasetsDraw(chart, _a, opts) {
    const evts = opts.events || [];
    chart.$pins = [];
    if (!evts.length) return;
    const { ctx, chartArea: { top, bottom }, scales: { x } } = chart;
    const labels = chart.data.labels;
    // group by column index + kind
    const groups = {};
    evts.forEach(e => {
      const d = String(e.event_date).slice(0, 10);
      let idx = labels.findIndex(l => l >= d);
      if (idx === -1 && labels.length && d <= labels[labels.length - 1]) idx = labels.length - 1;
      if (idx === -1) return;
      const kind = e.kind === 'campaign' ? 'campaign' : 'event';
      const key = idx + '|' + kind;
      (groups[key] = groups[key] || { idx, kind, items: [] }).items.push(e);
    });
    const drawPin = (px, py, camp, count) => {
      ctx.beginPath(); ctx.arc(px, py, 11, 0, Math.PI * 2);
      ctx.fillStyle = '#ffc800'; ctx.fill();
      ctx.strokeStyle = 'rgba(16,17,20,.35)'; ctx.lineWidth = 1.5; ctx.stroke();
      ctx.strokeStyle = '#101114'; ctx.fillStyle = '#101114'; ctx.lineWidth = 1.6;
      ctx.lineJoin = 'round'; ctx.lineCap = 'round';
      if (camp) {
        ctx.strokeRect(px - 5.5, py - 4, 11, 8);
        ctx.beginPath(); ctx.moveTo(px - 5.5, py - 4); ctx.lineTo(px, py + 0.5); ctx.lineTo(px + 5.5, py - 4); ctx.stroke();
      } else {
        ctx.beginPath(); ctx.arc(px, py - 2, 3.4, 0, Math.PI * 2); ctx.fill();
        ctx.beginPath(); ctx.moveTo(px, py + 1); ctx.lineTo(px, py + 5.5); ctx.stroke();
      }
      if (count > 1) { // count badge, top-right corner
        ctx.beginPath(); ctx.arc(px + 9, py - 9, 7, 0, Math.PI * 2);
        ctx.fillStyle = '#dc2626'; ctx.fill();
        ctx.strokeStyle = '#fff'; ctx.lineWidth = 1.5; ctx.stroke();
        ctx.fillStyle = '#fff'; ctx.font = 'bold 10px sans-serif'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        ctx.fillText(String(count), px + 9, py - 8.5);
        ctx.textBaseline = 'alphabetic';
      }
    };
    // dynamic rows: only kinds actually present get a row (row 0 nearest the plot)
    const anyEvent = Object.values(groups).some(g => g.kind === 'event');
    const rowFor = (kind) => kind === 'event' ? 0 : (anyEvent ? 1 : 0);
    Object.values(groups).forEach(g => {
      const px = x.getPixelForValue(g.idx);
      const camp = g.kind === 'campaign';
      const py = top - 16 - rowFor(g.kind) * 26;
      chart.$pins.push({ x: px, py, kind: g.kind, items: g.items });
      ctx.save();
      ctx.strokeStyle = camp ? 'rgba(37,99,235,.45)' : 'rgba(220,38,38,.55)';
      ctx.setLineDash([4, 4]);
      ctx.beginPath(); ctx.moveTo(px, top); ctx.lineTo(px, bottom); ctx.stroke();
      ctx.setLineDash([]);
      drawPin(px, py, camp, g.items.length);
      ctx.restore();
    });
  }
};
Chart.register(eventMarkers);

// subtle divider + tint for the 3-day peek ahead
const futureZone = {
  id: 'futureZone',
  beforeDatasetsDraw(chart, _a, opts) {
    if (!opts.today) return;
    const idx = chart.data.labels.findIndex(l => l > opts.today);
    if (idx === -1) return;
    const { ctx, chartArea: { top, bottom, right } } = chart;
    const x = chart.scales.x.getPixelForValue(Math.max(idx - 0.5, 0));
    ctx.save();
    ctx.fillStyle = 'rgba(255,200,0,.05)';
    ctx.fillRect(x, top, right - x, bottom - top);
    ctx.strokeStyle = 'rgba(16,17,20,.3)';
    ctx.setLineDash([2, 3]);
    ctx.beginPath(); ctx.moveTo(x, top); ctx.lineTo(x, bottom); ctx.stroke();
    ctx.restore();
  }
};
Chart.register(futureZone);

// crosshair: subtle vertical guide following the hovered point
const crosshair = {
  id: 'crosshair',
  afterDatasetsDraw(chart) {
    const a = chart.getActiveElements?.()[0];
    if (!a) return;
    const { ctx, chartArea: { top, bottom } } = chart;
    const x = a.element.x;
    ctx.save();
    ctx.strokeStyle = 'rgba(16,17,20,.18)';
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(x, top); ctx.lineTo(x, bottom); ctx.stroke();
    ctx.restore();
  }
};
Chart.register(crosshair);

// vertical gradient fill helper (scriptable backgroundColor)
function vGradient(rgb, maxAlpha) {
  return (context) => {
    const { ctx, chartArea } = context.chart;
    if (!chartArea) return `rgba(${rgb},${maxAlpha})`;
    const g = ctx.createLinearGradient(0, chartArea.top, 0, chartArea.bottom);
    g.addColorStop(0, `rgba(${rgb},${maxAlpha})`);
    g.addColorStop(1, `rgba(${rgb},0)`);
    return g;
  };
}

// custom "focus" scale: values ≤ focusK get 70% of the height, everything above
// is compressed into the top 30%. focusK adapts to the bucket (≈300/day, 2100/week)
// so the split stays proportionate across timeframes. Ticks are nicely rounded and
// capped in count so labels never collide.
const FOCUS_SPLIT = 0.7;
const niceStep = x => { // round x up to a 1/2/5 × 10ⁿ step
  if (!(x > 0)) return 1;
  const mag = Math.pow(10, Math.floor(Math.log10(x))), f = x / mag;
  return (f > 5 ? 10 : f > 2 ? 5 : f > 1 ? 2 : 1) * mag;
};
class FocusScale extends Chart.registry.getScale('linear').prototype.constructor {
  get focusK() { return this.options.focusK || 300; }
  getPixelForValue(v) {
    const K = this.focusK;
    if (this.max <= K) return super.getPixelForValue(v);
    const { top, bottom } = this;
    const h = bottom - top;
    const val = Math.max(0, Math.min(v ?? 0, this.max));
    const t = val <= K
      ? (val / K) * FOCUS_SPLIT
      : FOCUS_SPLIT + ((val - K) / (this.max - K)) * (1 - FOCUS_SPLIT);
    return bottom - t * h;
  }
  getValueForPixel(px) {
    const K = this.focusK;
    if (this.max <= K) return super.getValueForPixel(px);
    const { top, bottom } = this;
    const t = (bottom - px) / (bottom - top);
    return t <= FOCUS_SPLIT
      ? (t / FOCUS_SPLIT) * K
      : K + ((t - FOCUS_SPLIT) / (1 - FOCUS_SPLIT)) * (this.max - K);
  }
  buildTicks() {
    const K = this.focusK;
    if (this.max <= K) return super.buildTicks();
    const lowStep = niceStep(K / 6);            // ~6 ticks in the roomy detail band
    const lower = [];
    for (let v = 0; v <= K; v += lowStep) lower.push(v);
    let upStep = niceStep((this.max - K) / 4);  // ~4 ticks in the compressed band
    upStep = Math.max(upStep, Math.ceil((this.max - K) / 6)); // never more than ~6
    const top = Math.ceil(this.max / upStep) * upStep;
    const upper = [];
    for (let v = upStep; v <= top; v += upStep) if (v > K) upper.push(v);
    this.min = 0;
    this.max = top;
    return [...lower, ...upper].map(value => ({ value }));
  }
}
FocusScale.id = 'focus';
FocusScale.defaults = Chart.registry.getScale('linear').defaults;
Chart.register(FocusScale);

// floating tooltip for event pins
function itemDetailHtml(ev) {
  return `<b>${ev.kind === 'campaign' ? '✉️' : '📌'} ${esc(ev.title)}</b><br>
    <span class="tag date">${esc(String(ev.event_date).slice(0,10))}</span> by <b>${esc(ev.added_by)}</b>
    ${ev.description ? `<br>${esc(ev.description)}` : ''}
    ${ev.attachment_name ? `<br>📎 <a href="/api/events/${ev.id}/attachment" target="_blank">${esc(ev.attachment_name)}</a>` : ''}
    ${ev.klaviyo_id ? `<br><a href="#" onclick="closeEvtPop();document.querySelector('nav button[data-s=klaviyo]').click();return false">open in Klaviyo tab →</a>` : ''}
    ${(window.isAdmin && ev.id != null && ev.kind !== 'campaign' && !ev.klaviyo_id) ? `<br><a href="#" onclick="delEventFromPop(${ev.id}, ${JSON.stringify(String(ev.title)).replace(/"/g,'&quot;')});return false" style="color:var(--red);font-weight:600">🗑️ Delete this event</a>` : ''}`;
}
function closeEvtPop() { document.getElementById('evtPop').style.display = 'none'; }
async function delEventFromPop(id, title) { closeEvtPop(); await delEvent(id, title); }
function bindEventHover(canvas, getChart) {
  if (canvas.$evtBound) return;
  canvas.$evtBound = true;
  const tip = document.getElementById('evtTip');
  const findHit = (e) => {
    const pins = (getChart ? getChart() : homeChart)?.$pins || [];
    const r = canvas.getBoundingClientRect();
    const mx = e.clientX - r.left, my = e.clientY - r.top;
    return pins.find(p => Math.abs(mx - p.x) < 13 && Math.abs(my - p.py) < 13);
  };
  canvas.addEventListener('mousemove', (e) => {
    if (document.getElementById('evtPop').style.display === 'block') return; // popover open: don't fight it
    const hit = findHit(e);
    if (hit) {
      tip.innerHTML = hit.items.length === 1
        ? itemDetailHtml(hit.items[0])
        : `<b>${hit.kind === 'campaign' ? '✉️' : '📌'} ${hit.items.length} ${hit.kind === 'campaign' ? 'campaigns' : 'events'}</b> on ${esc(String(hit.items[0].event_date).slice(0,10))}<br><span style="color:var(--muted)">click to see each one</span>`;
      tip.style.display = 'block';
      tip.style.left = Math.min(e.clientX + 14, innerWidth - 280) + 'px';
      tip.style.top = (e.clientY + 14) + 'px';
      canvas.style.cursor = 'pointer';
    } else { tip.style.display = 'none'; canvas.style.cursor = ''; }
  });
  canvas.addEventListener('mouseleave', () => { tip.style.display = 'none'; });
  canvas.addEventListener('click', (e) => {
    const hit = findHit(e);
    if (!hit) return;
    tip.style.display = 'none';
    const pop = document.getElementById('evtPop');
    if (hit.items.length === 1) {
      pop.innerHTML = `<div style="text-align:right"><span onclick="closeEvtPop()" style="cursor:pointer;color:var(--muted)">✕</span></div>${itemDetailHtml(hit.items[0])}`;
    } else {
      pop.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
          <b>${hit.kind === 'campaign' ? '✉️ Campaigns' : '📌 Events'} · ${esc(String(hit.items[0].event_date).slice(0,10))}</b>
          <span onclick="closeEvtPop()" style="cursor:pointer;color:var(--muted)">✕</span></div>`
        + hit.items.map(ev => `<div style="padding:7px 0;border-top:1px solid var(--line)">${itemDetailHtml(ev)}</div>`).join('');
    }
    pop.style.display = 'block';
    pop.style.left = Math.min(e.clientX + 10, innerWidth - 320) + 'px';
    pop.style.top = Math.max(e.clientY - 20, 12) + 'px';
    e.stopPropagation();
  });
}
document.addEventListener('click', (e) => {
  const pop = document.getElementById('evtPop');
  if (pop.style.display === 'block' && !pop.contains(e.target)) closeEvtPop();
});

function mergeSeries(series, bucket, peek = true) {
  const all = new Set();
  Object.values(series).forEach(rows => rows.forEach(r => all.add(String(r.d).slice(0,10))));
  const labels = [...all].sort();
  const today = new Date().toISOString().slice(0,10);
  if (peek && bucket === 'day') { // peek 3 days ahead so imminent events show on the chart
    for (let i = 1; i <= 3; i++) {
      const d = new Date(Date.now() + i * 864e5).toISOString().slice(0,10);
      if (!labels.includes(d)) labels.push(d);
    }
  }
  const line = rows => {
    const m = Object.fromEntries(rows.map(r => [String(r.d).slice(0,10), r.c]));
    return labels.map(l => l > today ? (m[l] ?? null) : (m[l] ?? 0));
  };
  return { labels, today, created: line(series.created), open: line(series.still_open), closed: line(series.closed) };
}

const CAT_LABELS = {
  cancel_refund: 'cancel/refund', troubleshoot: 'troubleshoot', shipping: 'shipping/delivery',
  returns_warranty: 'returns/warranty', product_question: 'product questions'
};
function buildBreakdownMap(bd) {
  const map = {};
  (bd?.cats || []).forEach(r => {
    const d = String(r.d).slice(0,10);
    map[d] = { cats: Object.entries(CAT_LABELS).map(([k, l]) => [l, r[k]]).filter(([, v]) => v > 0), tags: [] };
  });
  (bd?.tags || []).forEach(r => {
    const d = String(r.d).slice(0,10);
    map[d] = map[d] || { cats: [], tags: [] };
    if (map[d].tags.length < 3) map[d].tags.push([r.tag, r.c]);
  });
  return map;
}

let qualRows = [];
async function loadQuality() {
  const pill = document.getElementById('qualUpdating'); pill.classList.add('on');
  try {
    const r = await api('/api/quality/models?window=90');
    qualRows = r.rows || [];
    const sel = document.getElementById('qualModel'), prev = sel.value;
    sel.innerHTML = qualRows.length
      ? qualRows.map(m => `<option value="${esc(m.model)}">${esc(m.model)} — ${m.problems} issue${m.problems === 1 ? '' : 's'}</option>`).join('')
      : '<option value="">No data yet</option>';
    if (prev && qualRows.some(m => m.model === prev)) sel.value = prev;
    renderQualDetail();
    document.getElementById('qualNote').textContent = qualRows.length
      ? `${qualRows.length} models · ordered worst-first · 90 days` : '';
  } catch (e) { document.getElementById('qualNote').textContent = '⚠️ ' + e.message; }
  finally { pill.classList.remove('on'); }
}
function renderQualDetail() {
  const m = qualRows.find(x => x.model === document.getElementById('qualModel').value) || qualRows[0];
  const box = document.getElementById('qualDetail');
  if (!m) { box.innerHTML = ''; return; }
  const pct = v => m.sold > 0 ? ` <span style="color:var(--muted);font-size:12px">(${(v / m.sold * 100).toFixed(1)}%)</span>` : '';
  const row = (label, val, extra = '') => `<div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--line)"><span style="color:var(--muted)">${label}</span><span style="font-weight:600">${(val || 0).toLocaleString()}${extra}</span></div>`;
  const reasons = (m.reasons || []).length ? m.reasons.map(x => `<div style="display:flex;justify-content:space-between;padding:2px 0"><span>${esc(x.reason)}</span><span style="font-weight:600">${x.c}</span></div>`).join('') : '<div class="note" style="margin:2px 0">—</div>';
  const src = (title, body) => `<div class="card" style="margin:0;flex:1;min-width:230px"><div style="font-size:13px;font-weight:800;margin-bottom:6px">${title}</div>${body}</div>`;
  box.innerHTML = `<div style="display:flex;gap:12px;flex-wrap:wrap">
    ${src('🛒 Shopify', row('Units sold', m.sold) + row('Cancelled', m.cancels, pct(m.cancels)) + row('Refunded', m.refunds, pct(m.refunds)))}
    ${src('🎧 Gorgias tickets', row('Cancellation', m.cancel_t) + row('Defect / technical', m.defect_t) + row('Warranty / replacement', m.warranty_t))}
    ${src('↩️ Redo returns', row('Returns', m.returns, pct(m.returns)) + `<div style="font-size:12px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.03em;margin-top:8px">Top reasons</div>${reasons}`)}
  </div>`;
}
async function loadOverview() {
  loadQuality();
  const my = ++ovReq;
  try {
    const s = await fetchOverview();
    if (my !== ovReq) return; // a newer timeframe click superseded this load
    const t = s.tickets.totals;
    const sv = s.sales?.totals;
    const pl = s.custom
      ? `${new Date(s.from).toLocaleDateString(undefined,{month:'short',day:'numeric'})}–${new Date(s.to).toLocaleDateString(undefined,{month:'short',day:'numeric'})}`
      : `${curDays}d`;
    document.getElementById('homeKpis').innerHTML = [
      {l:`Tickets created (${pl})`, v:t.created},
      {l:`Tickets closed (${pl})`, v:t.closed},
      {l:'Open now (synced)', v:t.open},
      {l:`Sales (${pl})`, v: sv ? money(sv.revenue, sv.currency) : '—'},
      {l:`Orders (${pl})`, v: sv ? sv.orders : '—'},
      {l:`Cancelled / refunded (${pl})`, v: sv ? `${sv.cancelled} / ${sv.refunded}` : t.cancel_refund + ' tickets'},
      {l:`Events (${pl})`, v:s.events.length}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    const m = mergeSeries(s.tickets.series, s.bucket, !s.custom);
    const bdByDataset = [
      buildBreakdownMap(s.tickets.breakdowns?.created),
      buildBreakdownMap(s.tickets.breakdowns?.still_open),
      buildBreakdownMap(s.tickets.breakdowns?.closed)
    ];
    if (homeChart) homeChart.destroy();
    // Gorgias = solid lines + circles · Shopify = dashed lines + diamonds
    const base = { tension:.35, borderWidth:2.5, pointRadius:3.5, pointBackgroundColor:'#fff', pointBorderWidth:1.5,
                   pointHitRadius:14, pointHoverRadius:7, pointHoverBorderWidth:2, pointHoverBackgroundColor:'#fff' };
    const datasets = [
      {...base, label:'🎧 Tickets created', data:m.created, borderColor:'#dc2626', backgroundColor:vGradient('220,38,38',.10), fill:true, pointStyle:'circle', pointBorderColor:'#dc2626', pointHoverBorderColor:'#dc2626'},
      {...base, label:'🎧 Tickets to solve', data:m.open, borderColor:'#f0b400', pointStyle:'circle', pointBorderColor:'#f0b400', pointHoverBorderColor:'#f0b400'},
      {...base, label:'🎧 Tickets closed', data:m.closed, borderColor:'#101114', backgroundColor:vGradient('16,17,20',.10), fill:true, pointStyle:'circle', pointBorderColor:'#101114', pointHoverBorderColor:'#101114'}
    ];
    if (s.sales?.series?.length) {
      const ord = Object.fromEntries(s.sales.series.map(r => [String(r.d).slice(0,10), r.orders]));
      datasets.push({...base, label:'🛒 Orders', data:m.labels.map(l => ord[l] ?? 0), borderColor:'#2563eb',
        backgroundColor:vGradient('37,99,235',.16), fill:true, borderDash:[7,4], pointStyle:'rectRot', pointRadius:4.5, pointBorderColor:'#2563eb', pointHoverRadius:8, pointHoverBorderColor:'#2563eb'});
      const ful = Object.fromEntries((s.sales.fulfilled_series || []).map(r => [String(r.d).slice(0,10), r.units]));
      datasets.push({...base, label:'🛒 Units fulfilled', data:m.labels.map(l => ful[l] ?? 0), borderColor:'#059669',
        borderDash:[7,4], pointStyle:'rectRot', pointRadius:4.5, pointBorderColor:'#059669', pointHoverRadius:8, pointHoverBorderColor:'#059669'});
      const canc = Object.fromEntries((s.sales.cancel_series || []).map(r => [String(r.d).slice(0,10), r.c]));
      datasets.push({...base, label:'🛒 Cancelled orders', data:m.labels.map(l => canc[l] ?? 0), borderColor:'#7c3aed',
        borderDash:[7,4], pointStyle:'rectRot', pointRadius:4.5, pointBorderColor:'#7c3aed', pointHoverRadius:8, pointHoverBorderColor:'#7c3aed'});
    }
    const homeCanvas = document.getElementById('homeChart');
    bindEventHover(homeCanvas, () => homeChart);
    const markers = [
      ...s.events.map(e => ({ ...e, kind: 'event' })),
      ...(s.campaigns || []).map(c => ({
        id: 'kv' + c.klaviyo_id, klaviyo_id: c.klaviyo_id, kind: 'campaign', title: c.name, event_date: c.d,
        added_by: `Klaviyo (${c.channel})`,
        description: [
          c.recipients != null ? `${c.recipients.toLocaleString()} recipients` : null,
          c.open_rate != null ? `${Math.round(c.open_rate * 100)}% opens` : null,
          c.click_rate != null ? `${Math.round(c.click_rate * 100)}% clicks` : null,
          c.revenue ? `${money(Math.round(+c.revenue), s.sales?.totals?.currency)} attributed` : null
        ].filter(Boolean).join(' · ')
      }))
    ];
    // grouped pins: at most 2 rows per date (one event row, one campaign row)
    const hasEvent = markers.some(e => e.kind === 'event');
    const hasCampaign = markers.some(e => e.kind === 'campaign');
    const maxStack = (hasEvent ? 1 : 0) + (hasCampaign ? 1 : 0);
    homeChart = new Chart(homeCanvas, {
      type: 'line',
      data: { labels: m.labels, datasets },
      options: { responsive:true, maintainAspectRatio:false,
        layout: { padding: { top: maxStack ? 22 + maxStack * 26 : 8 } },
        interaction: { mode: 'nearest', intersect: true },
        animation: { duration: 700, easing: 'easeOutQuart',
          delay: (ctx) => ctx.type === 'data' ? ctx.dataIndex * 6 + ctx.datasetIndex * 90 : 0 },
        plugins:{
          legend:{position:'bottom', labels:{usePointStyle:true, padding:18, font:{size:12, weight:600}}},
          eventMarkers:{ events: markers },
          futureZone:{ today: m.today },
          tooltip: {
            displayColors: false,
            backgroundColor: 'rgba(16,17,20,.92)',
            titleColor: '#ffc800',
            bodyColor: '#fff',
            padding: 12,
            cornerRadius: 10,
            titleFont: { size: 13, weight: 700 },
            bodyFont: { size: 12 },
            caretSize: 6,
            callbacks: {
              title(items) {
                const it = items[0];
                let when = it.label;
                if (s.bucket === 'week') { // label is the week-start (Mon); show the full week it covers
                  const start = new Date(it.label + 'T00:00:00');
                  const end = new Date(start.getTime() + 6 * 864e5);
                  const f = d => d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
                  when = `week of ${f(start)} – ${f(end)}`;
                }
                return `${it.dataset.label} · ${when}`;
              },
              label(it) {
                const l = it.dataset.label;
                return `${it.formattedValue} ${l.startsWith('🛒') ? 'orders' : 'tickets'}`;
              },
              afterBody(items) {
                const it = items[0];
                if (it.dataset.label === '🛒 Orders') {
                  const o = (s.sales?.series || []).find(r => String(r.d).slice(0,10) === it.label);
                  return o ? [`revenue: ${money(o.revenue, s.sales?.totals?.currency)}`,
                              ...(o.refunded ? [`${o.refunded} refunded`] : [])] : '';
                }
                if (it.dataset.label === '🛒 Cancelled orders' || it.dataset.label === '🛒 Units fulfilled') return '';
                const b = bdByDataset[it.datasetIndex]?.[it.label];
                if (!b) return '';
                const lines = [];
                if (b.cats.length) b.cats.forEach(([l, v]) => lines.push(`${l}: ${v}`));
                if (b.tags.length) {
                  lines.push('top tags: ' + b.tags.map(([t, v]) => `${t} (${v})`).join(', '));
                }
                return lines;
              }
            }
          }
        },
        scales:{ y:{type:'focus', focusK: s.bucket === 'week' ? 2100 : 300, beginAtZero:true,
                    ticks:{precision:0, color:'#5f6368', font:{size:11}},
                    grid:{color:'rgba(16,17,20,.06)'}, border:{display:false},
                    title:{display:true, text:`Count per ${s.bucket === 'week' ? 'week' : 'day'} (detail band below ${(s.bucket === 'week' ? 2100 : 300).toLocaleString()})`, color:'#5f6368', font:{size:11}}},
                 x:{ticks:{color:'#5f6368', font:{size:11}, maxRotation:0, autoSkipPadding: s.bucket === 'week' ? 26 : 16,
                    callback: function(v){ return fmtAxisDate(this.getLabelForValue(v), s.bucket); }},
                    grid:{display:false}, border:{display:false}} } }
    });
    document.getElementById('syncInfo').textContent = s.last_sync
      ? `· synced ${new Date(s.last_sync).toLocaleString()} · ${s.sync?.cached ?? '?'} tickets cached` : '';
    const hint = '💡 Click any label in the legend below to hide or show that line · click a 📌 / ✉️ pin for details.';
    const status =
      s.sync?.last_error ? ` ⚠️ Last sync failed: ${s.sync.last_error}`
      : (s.sync && !s.sync.backfill_done) ? ` ⏳ Backfilling history (reached ${s.sync.backfill_oldest ? String(s.sync.backfill_oldest).slice(0,10) : 'starting…'}) — counts settle as it completes.`
      : !s.last_sync ? ' No ticket data yet — hit 🔄 Sync now.'
      : '';
    document.getElementById('homeNote').textContent = hint + status;
  } catch (e) {
    document.getElementById('homeNote').textContent = 'Overview error: ' + e.message;
  }
}
// ---------- impact analyzer ----------
let impEventsLoaded = false, impWindow = 3, impChart;
async function loadImpactEvents() {
  if (impEventsLoaded) return;
  try {
    const evs = await api('/api/impact/events');
    const sel = document.getElementById('impEvent');
    sel.innerHTML = '<option value="">Select an event…</option>' + evs.map(e =>
      `<option value="${esc(e.date)}" data-id="${esc(e.id)}" data-label="${esc(e.label)}">${e.kind === 'campaign' ? '✉️' : '📌'} ${esc(e.label)} — ${esc(e.date)}</option>`).join('');
    impEventsLoaded = true;
  } catch {}
}
document.querySelectorAll('#impWindow button').forEach(b => b.onclick = () => {
  document.querySelectorAll('#impWindow button').forEach(x => x.classList.remove('active'));
  b.classList.add('active'); impWindow = +b.dataset.w; runImpact();
});
['impMetric', 'impEvent'].forEach(id => document.getElementById(id).addEventListener('change', runImpact));
async function runImpact() {
  const metric = document.getElementById('impMetric').value;
  const evSel = document.getElementById('impEvent');
  const date = evSel.value;
  if (!date) { document.getElementById('impResult').style.display = 'none'; return; }
  const selLabel = evSel.selectedOptions[0]?.dataset.label || '';
  const selId = evSel.selectedOptions[0]?.dataset.id || '';
  const pill = document.getElementById('impUpdating'); pill.classList.add('on');
  try {
    const r = await api(`/api/impact?metric=${metric}&date=${date}&window=${impWindow}`);
    const fmt = v => r.money ? money(Math.round(v), r.currency) : Math.round(v).toLocaleString();
    const pct = p => p == null ? '—' : (p > 0 ? '+' : '') + p + '%';
    const arrow = p => p == null ? '' : p > 0 ? ' ▲' : p < 0 ? ' ▼' : '';
    document.getElementById('impKpis').innerHTML = [
      {l:`Before (${impWindow}d)`, v: fmt(r.before)},
      {l:`After (${impWindow}d)`, v: fmt(r.after)},
      {l:'Change', v: `${r.change_abs > 0 ? '+' : ''}${fmt(r.change_abs)} (${pct(r.change_pct)})${arrow(r.change_pct)}`},
      {l:'vs same days last week', v: `${pct(r.vs_prev_week_pct)}${arrow(r.vs_prev_week_pct)}`}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    if (impChart) impChart.destroy();
    const labels = r.series.map(p => p.d);
    const evIdx = labels.indexOf(r.date);
    // same event markers as the clicks graph (yellow pins + envelope/pin icons, hover + click popover)
    const seen = new Set(); const impMarkers = [];
    const addMarker = (kind, title, d) => { const k = kind + '|' + title + '|' + d; if (seen.has(k)) return; seen.add(k);
      impMarkers.push({ kind, title, event_date: d, added_by: kind === 'campaign' ? 'Klaviyo' : 'team event' }); };
    (r.confounders || []).forEach(c => addMarker(c.kind, c.label, c.d));
    addMarker(selId.startsWith('kv') ? 'campaign' : 'event', selLabel, r.date); // the selected event
    const impStack = (impMarkers.some(m => m.kind === 'event') ? 1 : 0) + (impMarkers.some(m => m.kind === 'campaign') ? 1 : 0);
    impChart = new Chart(document.getElementById('impChart'), {
      type: 'bar',
      data: { labels, datasets: [{ label: r.label, data: r.series.map(p => p.v),
        backgroundColor: labels.map((l, i) => i >= evIdx ? '#ffc800' : 'rgba(16,17,20,.22)') }] },
      options: { responsive: true, maintainAspectRatio: false,
        layout: { padding: { top: impStack ? 20 + impStack * 26 : 8 } },
        plugins: { legend: { display: false }, eventMarkers: { events: impMarkers },
          tooltip: { callbacks: { title: items => items[0].label + (labels[items[0].dataIndex] === r.date ? ' · event day' : '') } } },
        scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { ticks: { maxRotation: 0, autoSkipPadding: 12 }, grid: { display: false } } } }
    });
    bindEventHover(document.getElementById('impChart'), () => impChart);
    const others = (r.confounders || []).filter(c => !(c.label === selLabel && c.d === r.date))
      .sort((a, b) => a.d < b.d ? -1 : 1);
    document.getElementById('impNote').innerHTML = others.length
      ? `<div style="font-weight:600;color:var(--ink)">⚠️ ${others.length} other event${others.length > 1 ? 's' : ''} in this window</div>
         <div style="color:var(--muted);font-size:12px;margin:2px 0 8px">The change may not be from this event alone:</div>
         <div style="display:flex;flex-direction:column;gap:6px">${others.map(c =>
           `<div style="display:flex;align-items:center;gap:10px;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:#fff">
              <span style="font-size:15px">${c.kind === 'campaign' ? '✉️' : '📌'}</span>
              <b style="flex:1;min-width:0">${esc(c.label)}</b>
              <span class="tag src">${esc(c.d)}</span>
            </div>`).join('')}</div>`
      : '✅ No other events in this window. Yellow bars mark the event day onward.';
    document.getElementById('impResult').style.display = 'block';
  } catch (e) { document.getElementById('impNote').textContent = '⚠️ ' + e.message; document.getElementById('impResult').style.display = 'block'; }
  finally { pill.classList.remove('on'); }
}
async function syncNow() {
  const b = document.getElementById('syncBtn');
  b.disabled = true; b.textContent = '⏳ Syncing…';
  try {
    const r = await api('/api/gorgias/sync', {method:'POST', body: '{}'});
    document.getElementById('homeNote').textContent = r.configured === false
      ? 'Gorgias is not connected — add it via the ＋ page first.'
      : r.error ? `⚠️ Sync error: ${r.error}` : `Synced ${r.upserts} tickets across ${r.pages} pages.`;
    loadOverview();
  } catch (e) {
    document.getElementById('homeNote').textContent = '⚠️ Sync failed: ' + e.message;
  } finally { b.disabled = false; b.textContent = '🔄 Sync now'; }
}

// events
function toggleEvtForm() {
  const f = document.getElementById('evtForm');
  f.style.display = f.style.display === 'none' ? 'block' : 'none';
}
function evtRow(e, pin) {
  const del = (window.isAdmin && e.id != null && pin === '📌')
    ? `<button title="Delete event" onclick="delEvent(${e.id}, ${JSON.stringify(String(e.title)).replace(/"/g,'&quot;')})" style="border:none;background:none;cursor:pointer;color:var(--red);font-size:13px;float:right;padding:0 0 0 8px">🗑️</button>`
    : '';
  return `<div class="evt"><div class="pin">${pin}</div><div style="flex:1">
    <div class="t">${esc(e.title)} <span class="tag date">${esc(String(e.event_date).slice(0,10))}</span>${del}</div>
    <div>${esc(e.description)}</div>
    <div class="m">by ${esc(e.added_by)}${e.attachment_name ? ` · <a href="/api/events/${e.id}/attachment" target="_blank">📎 ${esc(e.attachment_name)}</a>` : ''}</div>
  </div></div>`;
}
async function delEvent(id, title) {
  if (!confirm(`Delete "${title}"? This removes it from the lists and its 📌 pin on the charts.`)) return;
  try {
    await api('/api/events/' + id + '/delete', { method: 'POST', body: '{}' });
    loadEvents();
    ovCache.clear(); loadOverview();
    impEventsLoaded = false; loadImpactEvents();
  } catch (e) { toast(e.message); }
}
async function loadEvents() {
  const evts = await api('/api/events');
  const today = new Date().toISOString().slice(0,10);
  const weekAgo = new Date(Date.now() - 7 * 864e5).toISOString().slice(0,10);
  const recent = evts.filter(e => { const d = String(e.event_date).slice(0,10); return d <= today && d >= weekAgo; })
    .map(e => ({ ...e, _pin: '📌' }));
  // recent Klaviyo sends join the box automatically
  try {
    const kv = await api('/api/klaviyo/summary');
    (kv.recent || []).forEach(c => {
      const d = String(c.send_time).slice(0,10);
      if (d <= today && d >= weekAgo) {
        recent.push({ _pin: '✉️', title: c.name, event_date: d, added_by: `Klaviyo (${c.channel})`,
          description: [
            c.recipients != null ? `${c.recipients.toLocaleString()} recipients` : null,
            c.open_rate != null ? `${Math.round(c.open_rate*100)}% opens` : null,
            c.revenue ? `${money(Math.round(+c.revenue), kv.currency)} attributed` : null
          ].filter(Boolean).join(' · ') });
      }
    });
  } catch {}
  recent.sort((a, b) => String(b.event_date).localeCompare(String(a.event_date)));
  const upcoming = evts.filter(e => String(e.event_date).slice(0,10) > today)
    .sort((a, b) => String(a.event_date).localeCompare(String(b.event_date)));
  document.getElementById('evtRecent').innerHTML = recent.length
    ? recent.map(e => evtRow(e, e._pin)).join('')
    : '<div class="empty">Nothing in the last 7 days.</div>';
  document.getElementById('evtUpcoming').innerHTML = upcoming.length
    ? upcoming.map(e => evtRow(e, '📅')).join('')
    : '<div class="empty">Nothing planned — add an event with a future date.</div>';
}
function readFile(f) {
  return new Promise((ok, err) => {
    const r = new FileReader();
    r.onload = () => ok({ name: f.name, type: f.type, data: r.result.split(',')[1] });
    r.onerror = err;
    r.readAsDataURL(f);
  });
}
async function addEvent() {
  const el = id => document.getElementById(id);
  el('eErr').textContent = '';
  try {
    const f = el('eFile').files[0];
    if (f && f.size > 5 * 1024 * 1024) throw new Error('attachment too large (max 5MB)');
    await api('/api/events', {method:'POST', body: JSON.stringify({
      title: el('eTitle').value.trim(), description: el('eDesc').value.trim(),
      event_date: el('eDate').value, added_by: el('eBy').value.trim() || 'anonymous',
      attachment: f ? await readFile(f) : undefined
    })});
    ['eTitle','eDesc','eDate','eBy'].forEach(id => el(id).value = '');
    el('eFile').value = '';
    toggleEvtForm(); loadEvents(); loadOverview();
  } catch (e) { el('eErr').textContent = e.message; }
}

// ---------- shopify tab ----------
let shDays = 30, shCustom = null, shFiltersInit = false;
const shPer = () => shCustom
  ? `${new Date(shCustom.from).toLocaleDateString(undefined,{month:'short',day:'numeric'})}–${new Date(shCustom.to).toLocaleDateString(undefined,{month:'short',day:'numeric'})}`
  : `${shDays}d`;
document.querySelectorAll('#shopPeriods button').forEach(b => b.onclick = () => {
  if (b.dataset.d === 'custom') {
    const cp = document.getElementById('shopPeriodsCustom');
    cp.style.display = cp.style.display === 'none' ? 'inline-flex' : 'none';
    return;
  }
  document.getElementById('shopPeriodsCustom').style.display = 'none';
  document.querySelectorAll('#shopPeriods button').forEach(x => x.classList.remove('active'));
  b.classList.add('active');
  shDays = +b.dataset.d; shCustom = null;
  loadShopify();
});
['shFrom','shTo'].forEach(id => document.getElementById(id).addEventListener('change', () => {
  const from = document.getElementById('shFrom').value, to = document.getElementById('shTo').value;
  if (!from || !to || from >= to) return;
  shCustom = { from, to: to + 'T23:59:59' };
  document.querySelectorAll('#shopPeriods button').forEach(x => x.classList.remove('active'));
  document.querySelector('#shopPeriods button[data-d="custom"]').classList.add('active');
  loadShopify();
}));
['shProduct','shCountry','shTag'].forEach(id => document.getElementById(id).addEventListener('change', loadShopify));
function clearShopFilters() {
  shDays = 30; shCustom = null;
  document.getElementById('shopPeriodsCustom').style.display = 'none';
  document.querySelectorAll('#shopPeriods button').forEach(x => x.classList.toggle('active', x.dataset.d === '30'));
  ['shProduct','shCountry','shTag','shFrom','shTo'].forEach(id => document.getElementById(id).value = '');
  loadShopify();
}
const consAddr = a => a
  ? [a.name, a.company, a.address1, a.address2, [a.city, a.state, a.zip].filter(Boolean).join(' '), a.country].filter(Boolean).map(esc).join('<br>')
  : '<span style="color:var(--muted)">— (no address)</span>';
async function runConsistency() {
  const btn = document.getElementById('consBtn'), box = document.getElementById('consResults'), sum = document.getElementById('consSummary');
  btn.disabled = true; btn.textContent = 'Checking…'; box.innerHTML = ''; sum.style.display = 'block';
  sum.textContent = 'Pulling ShipBob orders and comparing… this can take a few seconds.';
  try {
    const r = await api('/api/consistency/orders?refresh=1');
    sum.innerHTML = `Checked <b>${r.checked}</b> unfulfilled Shopify order${r.checked === 1 ? '' : 's'} since ${String(r.since).slice(0,10)} · matched <b>${r.matched}</b> in ShipBob · <b>${r.flagged.length}</b> flagged · ${r.not_in_shipbob} not found in ShipBob · scanned ${r.shipbob_orders_scanned} ShipBob orders.`;
    if (!r.flagged.length) { box.innerHTML = '<div class="empty" style="margin-top:10px">✅ No mismatches — every matched order lines up.</div>'; return; }
    box.innerHTML = `<table style="margin-top:10px"><thead><tr><th>Order</th><th>Issue</th><th>Shopify ship-to</th><th>ShipBob ship-to</th><th></th></tr></thead><tbody>` +
      r.flagged.map(f => {
        const badges = f.issues.map(i => i.type === 'address'
          ? `<span class="tag pending">📍 address: ${esc(i.fields.join(', '))}</span>`
          : `<span class="tag" style="background:#fef2f2;color:var(--red)">🚚 ${esc(i.detail || 'fulfillment mismatch')}</span>`).join(' ');
        return `<tr id="cons-${esc(f.order_number)}">
          <td><b>${esc(f.order_number)}</b><br><span style="color:var(--muted);font-size:12px">${esc(f.date)} · Shopify: ${esc(f.shopify_status)}${f.shipbob_status ? ' · ShipBob: ' + esc(f.shipbob_status) : ''}</span></td>
          <td>${badges}</td>
          <td style="font-size:12px;line-height:1.5">${consAddr(f.shopify_address)}</td>
          <td style="font-size:12px;line-height:1.5">${consAddr(f.shipbob_address)}</td>
          <td style="text-align:right"><button title="Remove — reviewed, not an issue" onclick="dismissOrder(${JSON.stringify(String(f.order_number)).replace(/"/g,'&quot;')})" style="border:none;background:none;cursor:pointer;color:var(--muted);font-size:16px">✕</button></td></tr>`;
      }).join('') + `</tbody></table>`;
  } catch (e) { sum.textContent = '⚠️ ' + e.message; }
  finally { btn.disabled = false; btn.textContent = 'Run check'; }
}
async function dismissOrder(orderNumber) {
  const row = document.getElementById('cons-' + orderNumber);
  try {
    await api('/api/consistency/dismiss', { method: 'POST', body: JSON.stringify({ order_number: orderNumber }) });
    if (row) row.remove();
  } catch (e) { toast(e.message); }
}
async function deepSyncOrders() {
  const btn = document.getElementById('consDeepBtn'), sum = document.getElementById('consSummary');
  btn.disabled = true; btn.textContent = 'Refreshing…'; sum.style.display = 'block';
  sum.textContent = 'Re-checking each open order directly against Shopify (fixes stale statuses & fills addresses)… up to a minute.';
  try {
    const r = await api('/api/consistency/refresh', { method: 'POST', body: '{}' });
    sum.innerHTML = r.error
      ? `⚠️ ${esc(r.error)} — but ${r.synced} orders refreshed; click <b>⏬ Deep sync</b> again to continue.`
      : r.done
        ? `✅ Done — refreshed ${r.synced} open orders${r.corrected ? `, cleared ${r.corrected} that were actually fulfilled/archived` : ''}. Now click <b>Run check</b>.`
        : `Still refreshing (${r.synced} open orders so far) — click <b>⏬ Deep sync</b> again until it says done, then <b>Run check</b>.`;
  } catch (e) { sum.textContent = '⚠️ ' + e.message; }
  finally { btn.disabled = false; btn.textContent = '⏬ Deep sync'; }
}
function fillSelect(id, values) { // preserve current selection, refresh options
  const el = document.getElementById(id), cur = el.value, first = el.options[0].outerHTML;
  el.innerHTML = first + values.map(v => `<option value="${esc(v)}"${v === cur ? ' selected' : ''}>${esc(v)}</option>`).join('');
}
async function loadShopify() {
  const note = document.getElementById('shopNote');
  commSnapshot();
  document.getElementById('consistencyCard').style.display = window.isAdmin ? 'block' : 'none';
  document.getElementById('shopUpdating').classList.add('on');
  try {
    const qs = new URLSearchParams();
    if (shCustom) { qs.set('from', shCustom.from); qs.set('to', shCustom.to); } else qs.set('days', shDays);
    ['shProduct','shCountry','shTag'].forEach((id, i) => {
      const v = document.getElementById(id).value;
      if (v) qs.set(['product','country','tag'][i], v);
    });
    const s = await api('/api/shopify/summary?' + qs.toString());
    if (s.empty || !s.configured) {
      document.getElementById('shopFilters').style.display = 'none';
      note.textContent = !s.configured
        ? 'Shopify is not connected yet — an admin can add it on the ＋ page.'
        : 'Connected — waiting for the first orders to sync' + (s.sync?.last_error ? ` (⚠️ ${s.sync.last_error})` : '…')
          + (s.granted_scopes != null ? ` · token scopes: [${s.granted_scopes || 'none'}]` : '');
      return;
    }
    document.getElementById('shopFilters').style.display = 'flex';
    if (s.filters) { // populate dropdowns once (options are stable across filter changes)
      if (!shFiltersInit) {
        // products carry a SKU — value stays the title (used for filtering), label shows "SKU — title"
        const psel = document.getElementById('shProduct'), pfirst = psel.options[0].outerHTML;
        psel.innerHTML = pfirst + (s.filters.products || []).map(p =>
          `<option value="${esc(p.product)}">${esc((p.sku ? p.sku + ' — ' : '') + p.product)}</option>`).join('');
        fillSelect('shCountry', s.filters.countries);
        fillSelect('shTag', s.filters.tags);
        shFiltersInit = true;
      }
    }
    const per = shPer();
    document.querySelectorAll('.shopPer').forEach(el => el.textContent = '· ' + per);
    const t = s.totals_30d;
    document.getElementById('shopKpis').innerHTML = [
      {l:`Revenue (${per})`, v: money(t.revenue, t.currency)},
      {l:`Orders (${per})`, v:t.orders},
      {l:'Fulfilled', v:t.fulfilled},
      {l:'Awaiting fulfillment', v:t.unfulfilled},
      {l:`Cancelled (${per})`, v:t.cancelled},
      {l:`Refunded (${per})`, v:t.refunded}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    document.querySelector('#shopCountries tbody').innerHTML = s.top_countries.map(c =>
      `<tr><td><b>${esc(c.country)}</b></td><td>${money(c.revenue, t.currency)}</td><td>${c.orders}</td></tr>`).join('') || '<tr><td colspan="3" class="empty">—</td></tr>';
    document.querySelector('#shopProducts tbody').innerHTML = s.top_products.map(p =>
      `<tr><td>${p.sku ? `<span class="tag src">${esc(p.sku)}</span> ` : ''}${esc(p.product)}</td><td>${p.qty}</td></tr>`).join('') || '<tr><td colspan="2" class="empty">—</td></tr>';
    document.querySelector('#shopTags tbody').innerHTML = (s.top_order_tags || []).map(t =>
      `<tr><td><span class="tag src">${esc(t.tag)}</span></td><td>${t.c}</td></tr>`).join('') || '<tr><td colspan="2" class="empty">— (tags fill in as the re-sync runs)</td></tr>';
    const fulTag = st => st === 'fulfilled' ? 'approved' : st === 'restocked' ? 'src' : 'pending';
    document.querySelector('#shopFulfil tbody').innerHTML = (s.fulfillment || []).map(f =>
      `<tr><td><span class="tag ${fulTag(f.status)}">${esc(f.status)}</span></td><td>${f.c}</td></tr>`).join('') || '<tr><td colspan="2" class="empty">—</td></tr>';
    const aw = s.awaiting || [];
    const awBase = s.admin_base;
    document.querySelector('#shopAwaiting tbody').innerHTML = aw.length ? aw.map(o => {
      const num = awBase ? `<a href="${awBase}${o.shopify_id}" target="_blank"><b>${esc(o.order_number)}</b></a>` : `<b>${esc(o.order_number)}</b>`;
      return `<tr${o.age_days >= 4 ? ' style="background:rgba(220,38,38,.06)"' : ''}><td>${num}</td>
       <td>${esc(String(o.d).slice(0,10))}</td>
       <td><b>${o.age_days}d</b>${o.age_days >= 4 ? ' ⚠️' : ''}</td>
       <td>${esc(o.country)}</td><td>${money(o.total_price, o.currency)}</td>
       <td><span class="tag ${o.financial_status === 'paid' ? 'approved' : 'pending'}">${esc(o.financial_status || '—')}</span></td>
       <td><span class="tag pending">${esc(o.fulfillment_status || 'unfulfilled')}</span></td></tr>`;
    }).join('')
      : '<tr><td colspan="7" class="empty">Nothing awaiting fulfillment 🎉</td></tr>';
    document.getElementById('shopAwaitNote').textContent = aw.length
      ? `${aw.length} order${aw.length > 1 ? 's' : ''}`
      : '';
    document.querySelector('#shopRecent tbody').innerHTML = s.recent.map(o =>
      `<tr${o.cancelled ? ' style="opacity:.5"' : ''}><td><b>${esc(o.order_number)}</b>${o.cancelled ? ' <span class="tag src">cancelled</span>' : ''}</td>
       <td>${esc(String(o.d).slice(0,10))}</td><td>${esc(o.country)}</td><td>${money(o.total_price, o.currency)}</td>
       <td><span class="tag ${o.financial_status === 'paid' ? 'approved' : 'pending'}">${esc(o.financial_status)}</span></td>
       <td><span class="tag ${o.fulfillment_status === 'fulfilled' ? 'approved' : 'pending'}">${esc(o.fulfillment_status)}</span></td>
       <td>${(o.order_tags || []).map(t => `<span class="tag src">${esc(t)}</span>`).join(' ') || '—'}</td></tr>`).join('');
    note.textContent = s.sync
      ? `Synced from Shopify · last run ${new Date(s.sync.last_run).toLocaleString()} · ${s.sync.cached ?? '?'} orders cached`
        + (s.sync.backfill_done ? '' : ' · ⏳ history backfill in progress') + (s.sync.last_error ? ` · ⚠️ ${s.sync.last_error}` : '')
      : '';
    loadFulfilledByDay(); // re-run so the fulfilled-by-day card reflects the current product/country/tag filters
    loadCancellations();
  } catch (e) { note.textContent = 'Shopify error: ' + e.message; }
  finally { document.getElementById('shopUpdating').classList.remove('on'); }
}
// ---- fulfilled-by-day (real fulfillment date) ----
let fulDays = 14, fulLoaded = false;
// current product/country/tag filters from the Shopify filter bar, as query params
function shopFilterParams() {
  const qs = new URLSearchParams();
  ['shProduct','shCountry','shTag'].forEach((id, i) => {
    const v = document.getElementById(id)?.value;
    if (v) qs.set(['product','country','tag'][i], v);
  });
  return qs;
}
document.querySelectorAll('#fulPeriods button').forEach(b => b.onclick = () => {
  if (+b.dataset.d === fulDays) return; // already showing this window
  document.querySelectorAll('#fulPeriods button').forEach(x => x.classList.remove('active'));
  b.classList.add('active'); fulDays = +b.dataset.d;
  document.getElementById('fulDayDetail').style.display = 'none'; // stale drilldown
  loadFulfilledByDay();
});
async function loadFulfilledByDay() {
  const pill = document.getElementById('fulUpdating'); pill.classList.add('on');
  const tb = document.querySelector('#shopFulByDay tbody');
  const range = document.getElementById('fulRange');
  tb.innerHTML = '<tr><td colspan="4" class="empty">Loading…</td></tr>';
  const from = new Date(Date.now() - fulDays * 864e5).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  const to = new Date().toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  range.textContent = `Showing last ${fulDays} days · ${from} → ${to}`;
  try {
    const qs = shopFilterParams(); qs.set('days', fulDays);
    const r = await api('/api/shopify/fulfillments?' + qs.toString());
    const total = (r.by_day || []).reduce((s, d) => s + d.orders, 0);
    range.textContent = `Showing last ${fulDays} days · ${from} → ${to} · ${total.toLocaleString()} orders across ${(r.by_day || []).length} day(s)`;
    tb.innerHTML = (r.by_day || []).length ? r.by_day.map(d =>
      `<tr><td><b>${esc(d.d)}</b></td><td>${d.orders.toLocaleString()}</td><td>${d.units.toLocaleString()}</td>
       <td><a href="#" onclick="showFulfilledDay('${d.d}');return false">view orders →</a></td></tr>`).join('')
      : `<tr><td colspan="4" class="empty">${r.backfill_done === false ? '⏳ Fulfillment dates are still backfilling — check back shortly.' : 'No fulfillments in this window.'}</td></tr>`;
  } catch (e) { tb.innerHTML = `<tr><td colspan="4" class="empty">⚠️ ${esc(e.message)}</td></tr>`; }
  finally { pill.classList.remove('on'); }
}
// ---- product cancellation explorer ----
let canRows = [], canBase = '';
function renderCanTable() {
  const q = (document.getElementById('canSearch').value || '').toLowerCase();
  const rows = canRows.filter(r => (r.sku + ' ' + (r.name || '')).toLowerCase().includes(q));
  document.querySelector('#canTable tbody').innerHTML = rows.length ? rows.map(r =>
    `<tr>
      <td><span class="tag src">${esc(r.sku)}</span>${r.name && r.name !== r.sku ? ` ${esc(r.name)}` : ''}</td>
      <td style="text-align:right;font-weight:600">${r.units.toLocaleString()}</td>
      <td style="text-align:right">${r.orders.toLocaleString()}</td></tr>`).join('')
    : '<tr><td colspan="3" class="empty">No cancellations in this window 🎉</td></tr>';
}
document.getElementById('canSearch').oninput = renderCanTable;
async function loadCancellations() {
  const pill = document.getElementById('canUpdating'); pill.classList.add('on');
  try {
    const r = await api('/api/shopify/cancellations?window=90');
    canRows = r.rows || []; canBase = r.admin_base || '';
    renderCanTable();
    const totU = canRows.reduce((s, x) => s + x.units, 0);
    document.getElementById('canNote').textContent = canRows.length
      ? `${canRows.length} products · ${totU.toLocaleString()} units cancelled (90d)`
      : 'No cancellations in the last 90 days.';
  } catch (e) { document.getElementById('canNote').textContent = '⚠️ ' + e.message; }
  finally { pill.classList.remove('on'); }
}
async function showFulfilledDay(day) {
  if (!day) return;
  document.getElementById('fulDate').value = day;
  const pill = document.getElementById('fulUpdating'); pill.classList.add('on');
  const note = document.getElementById('fulDayNote');
  try {
    const qs = shopFilterParams(); qs.set('date', day);
    const r = await api('/api/shopify/fulfillments?' + qs.toString());
    const base = r.admin_base;
    document.getElementById('fulDayDetail').style.display = 'block';
    document.getElementById('fulDayTitle').textContent = `Orders fulfilled on ${day}`;
    note.textContent = `${r.count} order${r.count !== 1 ? 's' : ''}`;
    document.querySelector('#shopFulOrders tbody').innerHTML = r.orders.length ? r.orders.map(o => {
      const num = base ? `<a href="${base}${o.shopify_id}" target="_blank"><b>${esc(o.order_number)}</b></a>` : `<b>${esc(o.order_number)}</b>`;
      const items = (o.items || []).map(i => `${esc(i.title || i.sku || '?')}×${i.qty}`).join(', ');
      const lag = o.days_to_fulfill;
      return `<tr${lag != null && lag >= 7 ? ' style="background:rgba(220,38,38,.06)"' : ''}><td>${num}</td>
        <td>${esc(String(o.created_at).slice(0,10))}</td><td>${esc(String(o.fulfilled_at).slice(0,10))}</td>
        <td><b>${lag == null ? '—' : lag + 'd'}</b>${lag != null && lag >= 7 ? ' ⚠️' : ''}</td>
        <td>${esc(o.country)}</td><td>${money(o.total_price, o.currency)}</td>
        <td style="font-size:12px;color:var(--muted)">${esc(items)}</td></tr>`;
    }).join('') : '<tr><td colspan="7" class="empty">No orders fulfilled on this day.</td></tr>';
    document.getElementById('fulDayDetail').scrollIntoView({ behavior: 'smooth' });
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { pill.classList.remove('on'); }
}
let stockItems = [];
const stockColor = v => v == null ? 'var(--muted)' : v < 10 ? '#dc2626' : v <= 25 ? '#b45309' : '#059669';
function renderStockTable() {
  const q = (document.getElementById('stockSearch').value || '').toLowerCase();
  const rows = stockItems.filter(i => (i.sku + ' ' + i.name + ' ' + (i.upc || '')).toLowerCase().includes(q));
  const cell = v => v == null ? '<span style="color:var(--muted)">—</span>' : `<span style="color:${stockColor(v)};font-weight:600">${v}</span>`;
  const admin = window.isAdmin;
  document.querySelector('#stockTable tbody').innerHTML = rows.length ? rows.map(i => {
    const actions = admin
      ? `<div style="display:flex;gap:4px;justify-content:flex-end">
          <button class="btn" style="margin:0;padding:2px 9px;font-size:13px" onclick="editStock('${esc(i.sku)}')" title="Edit">✎</button>
          <button class="btn" style="margin:0;padding:2px 9px;font-size:13px;background:#fff;color:var(--red);border:1px solid var(--line);box-shadow:none" onclick="deleteStock('${esc(i.sku)}')" title="Delete">✕</button></div>`
      : '';
    return `<tr>
     <td style="font-size:12px;color:var(--muted)">${esc(i.upc || '—')}</td>
     <td><span class="tag src">${esc(i.sku)}</span></td><td>${esc(i.name)}</td>
     <td style="text-align:center">${cell(i.brand_new)}</td><td style="text-align:center">${cell(i.non_pristine)}</td>
     <td style="text-align:center">${cell(i.damaged)}</td><td style="text-align:center">${cell(i.founders)}</td>
     <td style="text-align:center;font-weight:700;color:${stockColor(i.qty)}">${i.qty ?? '?'}</td>
     <td>${actions}</td></tr>`;
  }).join('') : '<tr><td colspan="9" class="empty">No matches</td></tr>';
}
// ---- admin stock management ----
function editStock(sku) { const i = stockItems.find(x => x.sku === sku); if (i) openStockModal(i); }
function openStockModal(item) {
  const el = id => document.getElementById(id);
  el('stockModalTitle').textContent = item ? 'Edit product' : 'Add product';
  el('stkOldSku').value = item ? item.sku : '';
  el('stkUpc').value = item?.upc || ''; el('stkSku').value = item?.sku || ''; el('stkDesc').value = item?.name || '';
  el('stkNew').value = item?.brand_new ?? 0; el('stkNonp').value = item?.non_pristine ?? 0;
  el('stkDmg').value = item?.damaged ?? 0; el('stkFnd').value = item?.founders ?? 0;
  el('stkErr').textContent = '';
  el('stockModal').style.display = 'flex';
}
function closeStockModal() { document.getElementById('stockModal').style.display = 'none'; }
async function saveStock() {
  const el = id => document.getElementById(id);
  el('stkErr').textContent = '';
  const sku = el('stkSku').value.trim();
  if (!sku) { el('stkErr').textContent = 'SKU is required.'; return; }
  try {
    await api('/api/stock/item', {method:'POST', body: JSON.stringify({
      old_sku: el('stkOldSku').value, sku, upc: el('stkUpc').value.trim(), description: el('stkDesc').value.trim(),
      brand_new: el('stkNew').value, non_pristine: el('stkNonp').value, damaged: el('stkDmg').value, founders: el('stkFnd').value
    })});
    closeStockModal(); loadStock();
  } catch (e) { el('stkErr').textContent = e.message; }
}
async function deleteStock(sku) {
  if (!confirm(`Delete ${sku} from stock?`)) return;
  try { await api('/api/stock/item/delete', {method:'POST', body: JSON.stringify({ sku })}); loadStock(); }
  catch (e) { document.getElementById('stockNote').textContent = '⚠️ ' + e.message; }
}
function exportStock() { window.open('/api/stock/export', '_blank'); }
// ---- barcode scanner ----
let scanInstance = null;
function loadScanLib() {
  return new Promise((res, rej) => {
    if (window.Html5Qrcode) return res();
    const s = document.createElement('script');
    s.src = 'https://cdnjs.cloudflare.com/ajax/libs/html5-qrcode/2.3.8/html5-qrcode.min.js';
    s.onload = res; s.onerror = () => rej(new Error('Could not load the scanner library.'));
    document.head.appendChild(s);
  });
}
async function openScan() {
  document.getElementById('scanModal').style.display = 'flex';
  const note = document.getElementById('scanNote'); note.textContent = 'Starting camera…';
  try {
    await loadScanLib();
    scanInstance = new Html5Qrcode('scanReader');
    const F = Html5QrcodeSupportedFormats;
    await scanInstance.start({ facingMode: 'environment' },
      { fps: 10, qrbox: { width: 260, height: 150 }, formatsToSupport: [F.UPC_A, F.UPC_E, F.EAN_13, F.EAN_8, F.CODE_128] },
      onScan, () => {});
    note.textContent = 'Point the camera at a product barcode.';
  } catch (e) { note.textContent = '⚠️ ' + (e.message || 'Camera error — allow camera access and use HTTPS.'); }
}
let scanBusy = false;
async function onScan(code) {
  if (scanBusy) return; scanBusy = true;
  const upc = String(code).trim();
  await closeScan();
  try {
    const r = await api('/api/stock/by-upc?upc=' + encodeURIComponent(upc));
    if (r.found) { editStock(r.item.sku); document.getElementById('stkErr').textContent = '✓ Found — update quantities and save.'; }
    else { openStockModal(); document.getElementById('stkUpc').value = upc; document.getElementById('stkErr').textContent = 'New UPC — fill in the product details.'; }
  } catch (e) { openStockModal(); document.getElementById('stkUpc').value = upc; }
  scanBusy = false;
}
async function closeScan() {
  document.getElementById('scanModal').style.display = 'none';
  if (scanInstance) { try { await scanInstance.stop(); scanInstance.clear(); } catch {} scanInstance = null; }
}
// ---- sign-out cart (admins) ----
const CONDLBL = { brand_new: 'Brand New', non_pristine: 'Non-Pristine', damaged: 'Damaged', founders: 'Founders' };
let cartItems = [];
function populateCartProduct() {
  const sel = document.getElementById('cartProduct'); const cur = sel.value;
  sel.innerHTML = '<option value="">Select product…</option>' + stockItems.map(i =>
    `<option value="${esc(i.sku)}">${esc(i.sku)} — ${esc(i.name)} (${i.qty ?? 0} in stock)</option>`).join('');
  sel.value = cur;
}
function addToCart() {
  const sku = document.getElementById('cartProduct').value;
  if (!sku) return;
  const it = stockItems.find(i => i.sku === sku);
  if (!it) return;
  cartItems.push({ sku, description: it.name, upc: it.upc || '', condition: document.getElementById('cartCond').value,
    qty: Math.max(1, parseInt(document.getElementById('cartQty').value) || 1) });
  document.getElementById('cartQty').value = 1;
  renderCart();
}
function renderCart() {
  document.querySelector('#cartTable tbody').innerHTML = cartItems.length ? cartItems.map((c, i) => {
    const it = stockItems.find(x => x.sku === c.sku);
    const avail = it ? (it[c.condition] || 0) : 0;
    const over = c.qty > avail;
    return `<tr><td><span class="tag src">${esc(c.sku)}</span></td><td>${esc(c.description)}</td><td>${CONDLBL[c.condition]}</td>
      <td style="text-align:center"><input type="number" value="${c.qty}" min="1" style="width:70px;text-align:center" onchange="updateCartQty(${i},this.value)"></td>
      <td style="text-align:center;color:${over ? 'var(--red)' : 'inherit'}">${avail}${over ? ' ⚠️' : ''}</td>
      <td style="text-align:right"><button class="btn" style="margin:0;padding:2px 9px;background:#fff;color:var(--red);border:1px solid var(--line);box-shadow:none" onclick="removeCartItem(${i})">✕</button></td></tr>`;
  }).join('') : '<tr><td colspan="6" class="empty">Cart is empty — add products above.</td></tr>';
}
function updateCartQty(i, v) { cartItems[i].qty = Math.max(1, parseInt(v) || 1); renderCart(); }
function removeCartItem(i) { cartItems.splice(i, 1); renderCart(); }
function clearCart() {
  cartItems = [];
  ['cartPo', 'cartDest', 'cartNotes'].forEach(id => document.getElementById(id).value = '');
  document.getElementById('cartInvoice').checked = false;
  document.getElementById('cartErr').textContent = '';
  renderCart();
}
async function signOutCart() {
  const err = document.getElementById('cartErr'); err.textContent = '';
  if (!cartItems.length) { err.textContent = 'Cart is empty.'; return; }
  const po = document.getElementById('cartPo').value.trim() ||
    ('PO-' + new Date().toISOString().slice(0,10).replace(/-/g,'') + '-' + Math.random().toString(36).slice(2,6).toUpperCase());
  for (const c of cartItems) {
    const it = stockItems.find(x => x.sku === c.sku);
    if (!it || (it[c.condition] || 0) < c.qty) { err.textContent = `Insufficient ${CONDLBL[c.condition]} for ${c.sku}.`; return; }
  }
  if (!confirm(`Sign out ${cartItems.length} line(s) under ${po}? This deducts stock.`)) return;
  const invoice = document.getElementById('cartInvoice').checked;
  try {
    const r = await api('/api/stock/sign-out', {method:'POST', body: JSON.stringify({
      po_number: po, destination: document.getElementById('cartDest').value.trim(),
      notes: document.getElementById('cartNotes').value.trim(), include_invoice: invoice, items: cartItems })});
    window.open('/api/stock/sign-out-doc?id=' + r.id + '&type=packing', '_blank');
    if (invoice) window.open('/api/stock/sign-out-doc?id=' + r.id + '&type=invoice', '_blank');
    clearCart(); loadStock(); loadSignOuts();
  } catch (e) { err.textContent = e.message; }
}
async function loadSignOuts() {
  if (!window.isAdmin) return;
  try {
    const rows = await api('/api/stock/sign-outs');
    document.querySelector('#poTable tbody').innerHTML = rows.length ? rows.map(p => {
      const units = (p.items || []).reduce((n, i) => n + (i.qty || 0), 0);
      return `<tr><td><b>${esc(p.po_number)}</b></td><td>${esc(p.destination || '—')}</td>
        <td>${(p.items || []).length} line(s) · ${units} units</td><td>${esc(p.created_by || '—')}</td>
        <td>${esc(new Date(p.created_at).toLocaleString())}</td>
        <td><a href="/api/stock/sign-out-doc?id=${p.id}&type=packing" target="_blank">Packing</a>${p.include_invoice ? ` · <a href="/api/stock/sign-out-doc?id=${p.id}&type=invoice" target="_blank">Invoice</a>` : ''}</td></tr>`;
    }).join('') : '<tr><td colspan="6" class="empty">No sign-outs yet.</td></tr>';
  } catch {}
}
async function loadStock() {
  const note = document.getElementById('stockNote');
  document.getElementById('stockUpdating').classList.add('on');
  try {
    const s = await api('/api/stock');
    // clicks-brain now owns UK stock, so show admin controls to admins
    document.getElementById('stockAdminBar').style.display = window.isAdmin ? 'inline' : 'none';
    document.getElementById('stockAdminCards').style.display = window.isAdmin ? 'block' : 'none';
    if (!s.configured && !(s.items && s.items.length)) {
      note.textContent = window.isAdmin
        ? 'No stock yet — use ＋ Add product or 📷 Scan to start.'
        : 'No stock data yet.';
      return;
    }
    const t = s.totals || {};
    document.getElementById('stockKpis').innerHTML = [
      {l:'Total units', v: (t.units ?? 0).toLocaleString()},
      {l:'Brand new', v: (t.brand_new ?? 0).toLocaleString()},
      {l:'Non-pristine', v: (t.non_pristine ?? 0).toLocaleString()},
      {l:'Damaged', v: (t.damaged ?? 0).toLocaleString()},
      {l:'Founders', v: (t.founders ?? 0).toLocaleString()},
      {l:'Products (SKUs)', v: t.skus ?? '—'},
      {l:'Low stock (<10)', v: t.low ?? '—'},
      {l:'Out of stock', v: t.out_of_stock ?? '—'}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    stockItems = s.items || [];
    renderStockTable();
    if (window.isAdmin) { populateCartProduct(); renderCart(); loadSignOuts(); }
    document.querySelector('#stockHistory tbody').innerHTML = (s.history || []).length ? s.history.map(h =>
      `<tr><td>${esc(new Date(h.taken_at).toLocaleString())}</td><td><span class="tag src">${esc(h.sku)}</span></td>
       <td>${esc(h.name || '')}</td><td><b>${h.qty ?? '?'}</b></td></tr>`).join('')
      : '<tr><td colspan="4" class="empty">No changes recorded yet — history builds as levels move</td></tr>';
    note.textContent = `${stockItems.length} products · colour: red <10, amber ≤25, green >25`;
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { document.getElementById('stockUpdating').classList.remove('on'); }
}
document.getElementById('stockSearch').oninput = renderStockTable;
// redo returns tab
// shared product-name label: catalog name + only the variant bits it doesn't already say.
// UK-stock names often already encode model+colour (e.g. "16 Pro - Onyx"), so we only append
// Shopify variant tokens (split on ·) whose words aren't mostly already in the name — avoids
// "16 Pro - Onyx — iPhone 16 Pro · Onyx" while still adding colour to a bare name like "Clicks Power Keyboard".
function prodLabel(name, variant) {
  const base = (name || '—').trim();
  if (!variant) return base;
  const nameWords = new Set((base.toLowerCase().match(/[a-z0-9]+/g) || []));
  const keep = String(variant).split('·').map(s => s.trim()).filter(tok => {
    if (!tok) return false;
    const words = (tok.toLowerCase().match(/[a-z0-9]+/g) || []).filter(w => w !== 'iphone');
    if (!words.length) return false;
    const overlap = words.filter(w => nameWords.has(w)).length;
    return overlap / words.length < 0.5; // keep only if it adds something new
  });
  return keep.length ? `${base} — ${keep.join(' · ')}` : base;
}
async function loadRedo() {
  const note = document.getElementById('rdNote');
  document.getElementById('rdUpdating').classList.add('on');
  try {
    const s = await api('/api/redo/summary');
    if (!s.configured) { note.textContent = 'Redo is not connected — an admin can add it on the ＋ page.'; return; }
    if (s.empty) { note.textContent = 'Connected — waiting for the first returns to sync' + (s.sync?.last_error ? ` (⚠️ ${s.sync.last_error})` : '…'); return; }
    const t = s.totals_30d || {};
    const ccy = s.currency;
    document.getElementById('rdKpis').innerHTML = [
      {l:'Returns (30d)', v: t.returns ?? '—'},
      {l:'Claims / warranties (30d)', v: `${t.claims ?? 0} / ${t.warranties ?? 0}`},
      {l:'Refunded (30d)', v: money(t.refund_total, ccy)},
      {l:'Kept as exchanges (30d)', v: money(t.exchange_total, ccy)},
      {l:'Store credit (30d)', v: money(t.credit_total, ccy)}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    document.querySelector('#rdReasons tbody').innerHTML = (s.top_reasons || []).map(r =>
      `<tr><td>${esc(r.reason)}</td><td>${r.c}</td></tr>`).join('') || '<tr><td colspan="2" class="empty">—</td></tr>';
    document.querySelector('#rdStatuses tbody').innerHTML = (s.open_by_status || []).map(r =>
      `<tr><td><span class="tag pending">${esc(r.status)}</span></td><td>${r.c}</td></tr>`).join('') || '<tr><td colspan="2" class="empty">Nothing in progress 🎉</td></tr>';
    // silent-defect radar: highlight SKUs whose return rate is well above the median
    const defs = s.defects || [];
    const rates = defs.map(d => +d.return_pct).filter(x => x >= 0).sort((a,b)=>a-b);
    const median = rates.length ? rates[Math.floor(rates.length/2)] : 0;
    document.querySelector('#rdDefects tbody').innerHTML = defs.length ? defs.map(d => {
      const rate = d.return_pct == null ? null : +d.return_pct;
      const hot = rate != null && rate >= Math.max(median * 2, 10);
      return `<tr${hot ? ' style="background:rgba(220,38,38,.07)"' : ''}>
        <td><span class="tag src">${esc(d.sku)}</span></td><td>${esc(prodLabel(d.title, d.variant))}</td>
        <td>${d.sold}</td><td>${d.returned}</td>
        <td><b>${rate == null ? '—' : rate + '%'}</b>${hot ? ' 🚩' : ''}</td></tr>`;
    }).join('') : '<tr><td colspan="5" class="empty">Needs both Shopify sales and Redo returns synced.</td></tr>';
    loadReturnProducts();
    document.querySelector('#rdReasonProduct tbody').innerHTML = (s.reason_by_product || []).length ? s.reason_by_product.map(r =>
      `<tr><td>${esc(prodLabel(r.name, r.variant))}</td><td><span class="tag src">${esc(r.sku)}</span></td><td>${esc(r.reason)}</td><td><b>${r.c}</b></td></tr>`).join('')
      : '<tr><td colspan="4" class="empty">No reason/product data yet.</td></tr>';
    document.querySelector('#rdLeakage tbody').innerHTML = (s.leakage || []).length ? s.leakage.map(m =>
      `<tr><td>${esc(m.month)}</td><td>${money(m.revenue, ccy)}</td><td>${money(m.refunded, ccy)}</td>
       <td><b>${m.pct == null ? '—' : m.pct + '%'}</b></td></tr>`).join('') : '<tr><td colspan="4" class="empty">Needs Shopify + Redo synced.</td></tr>';
    document.querySelector('#rdRecent tbody').innerHTML = (s.recent || []).map(r => {
      const items = (r.items || []).map(i => `${i.qty}× ${i.sku || '?'}${i.reason ? ` (${i.reason})` : ''}${i.green ? ' 🌱' : ''}`).join(', ');
      return `<tr><td><b>${esc(r.order_name)}</b></td>
        <td><span class="tag src">${esc(r.type)}</span></td>
        <td><span class="tag ${r.status === 'complete' ? 'approved' : r.status === 'rejected' ? 'src' : 'pending'}">${esc(r.status)}</span></td>
        <td>${esc(String(r.d).slice(0,10))}</td><td>${esc(items)}</td>
        <td>${(+r.refund) ? money(r.refund, ccy) : '—'}</td>
        <td>${(r.return_tags || []).map(t => `<span class="tag src">${esc(t)}</span>`).join(' ') || '—'}</td></tr>`;
    }).join('');
    note.textContent = s.sync
      ? `Synced ${s.sync.last_run ? new Date(s.sync.last_run).toLocaleString() : ''} · ${s.sync.cached ?? '?'} returns cached`
        + (s.sync.backfill_done ? '' : ' · ⏳ history backfill in progress') + (s.sync.last_error ? ` · ⚠️ ${s.sync.last_error}` : '')
      : '';
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { document.getElementById('rdUpdating').classList.remove('on'); }
}
let rdProductsLoaded = false;
async function loadReturnProducts() {
  if (rdProductsLoaded) return;
  try {
    const list = await api('/api/redo/products');
    const sel = document.getElementById('rdProductSelect');
    // label = product name + variant (color/model) + SKU so identical products stay distinguishable
    const label = p =>
      `${prodLabel(p.name || p.sku, p.variant)} · ${p.sku} — ${p.returns} return${p.returns !== 1 ? 's' : ''}`;
    sel.innerHTML = '<option value="">Select a product…</option>' + list.map(p =>
      `<option value="${esc(p.sku)}">${esc(label(p))}</option>`).join('');
    sel.onchange = () => showReturnProduct(sel.value);
    rdProductsLoaded = true;
  } catch {}
}
async function showReturnProduct(sku) {
  const detail = document.getElementById('rdProductDetail');
  const note = document.getElementById('rdProductNote');
  if (!sku) { detail.style.display = 'none'; note.textContent = 'Pick a product to see its total returns and reason breakdown.'; return; }
  try {
    const p = await api('/api/redo/product?sku=' + encodeURIComponent(sku));
    document.getElementById('rdProductName').textContent = `${prodLabel(p.name, p.variant)}  ·  ${sku}`;
    document.getElementById('rdProductTotal').textContent = `${p.total} returns`;
    const img = document.getElementById('rdProductImg');
    if (p.image) { img.src = p.image; img.style.display = 'block'; } else { img.style.display = 'none'; }
    document.querySelector('#rdProductReasons tbody').innerHTML = p.reasons.length
      ? p.reasons.map(r => `<tr><td>${esc(r.reason)}</td><td><b>${r.c}</b></td></tr>`).join('')
      : '<tr><td colspan="2" class="empty">No reasons recorded</td></tr>';
    detail.style.display = 'block';
    note.textContent = p.image ? '' : 'No product image synced for this SKU yet (Shopify product image sync runs daily).';
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
}
async function rdSync() {
  const b = document.getElementById('rdSyncBtn');
  b.disabled = true; b.textContent = '⏳ Syncing…';
  try { await api('/api/redo/sync', {method:'POST', body:'{}'}); loadRedo(); }
  catch (e) { document.getElementById('rdNote').textContent = '⚠️ ' + e.message; }
  finally { b.disabled = false; b.textContent = '🔄 Sync now'; }
}

// klaviyo tab
async function loadKlaviyo() {
  const note = document.getElementById('kvNote');
  document.getElementById('kvUpdating').classList.add('on');
  try {
    const s = await api('/api/klaviyo/summary');
    if (!s.configured) { note.textContent = 'Klaviyo is not connected — an admin can add it on the ＋ page.'; return; }
    const t = s.totals_30d || {};
    const rs = s.revenue_share;
    const ccy = s.currency;
    document.getElementById('kvKpis').innerHTML = [
      {l:'Campaigns sent (30d)', v: t.campaigns ?? '—'},
      {l:'Avg open rate (30d)', v: t.avg_open_pct != null ? t.avg_open_pct + '%' : '—'},
      {l:'Avg click rate (30d)', v: t.avg_click_pct != null ? t.avg_click_pct + '%' : '—'},
      {l:'Attributed revenue (30d)', v: money(t.revenue, ccy)},
      {l:'Email share of revenue (30d)', v: rs ? rs.pct + '%' : '—'}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    const unsub = c => c.unsub_rate == null ? '—' : (Math.round(c.unsub_rate*1000)/10) + '%';
    document.querySelector('#kvTable tbody').innerHTML = (s.recent || []).length ? s.recent.map(c =>
      `<tr><td><a href="#" onclick="openMail('${esc(c.klaviyo_id)}');return false"><b>${esc(c.name)}</b></a></td><td><span class="tag src">${esc(c.channel)}</span></td>
       <td>${esc(String(c.send_time).slice(0,10))}</td>
       <td>${c.recipients != null ? c.recipients.toLocaleString() : '—'}</td>
       <td>${c.open_rate != null ? Math.round(c.open_rate*100) + '%' : '—'}</td>
       <td>${c.click_rate != null ? Math.round(c.click_rate*100) + '%' : '—'}</td>
       <td${c.unsub_rate != null && c.unsub_rate >= 0.005 ? ' style="color:var(--red);font-weight:700"' : ''}>${unsub(c)}${c.unsub_rate != null && c.unsub_rate >= 0.005 ? ' ⚠️' : ''}</td>
       <td>${c.revenue != null ? money(Math.round(+c.revenue), ccy) : '—'}</td>
       <td>${c.tickets_created ?? '—'}</td>
       <td>${c.tickets_closed ?? '—'}</td></tr>`).join('')
      : '<tr><td colspan="10" class="empty">No campaigns synced yet — hit Sync now</td></tr>';
    document.querySelector('#kvFlows tbody').innerHTML = (s.flows || []).length ? s.flows.map(f =>
      `<tr><td><b>${esc(f.name || '(unnamed)')}</b></td><td><span class="tag src">${esc(f.channel || '—')}</span></td>
       <td><span class="tag ${f.status === 'live' ? 'approved' : 'src'}">${esc(f.status || '—')}</span></td>
       <td>${f.recipients != null ? f.recipients.toLocaleString() : '—'}</td>
       <td>${f.open_rate != null ? Math.round(f.open_rate*100) + '%' : '—'}</td>
       <td>${f.click_rate != null ? Math.round(f.click_rate*100) + '%' : '—'}</td>
       <td>${f.revenue != null ? money(Math.round(+f.revenue), ccy) : '—'}</td></tr>`).join('')
      : '<tr><td colspan="7" class="empty">No flow data yet — hit Sync now (flows need a sync to populate)</td></tr>';
    note.textContent = s.sync
      ? `Synced ${s.sync.last_run ? new Date(s.sync.last_run).toLocaleString() : ''}${s.sync.last_error ? ' · ⚠️ ' + s.sync.last_error : ''}`
      : '';
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { document.getElementById('kvUpdating').classList.remove('on'); }
}
async function openMail(id) {
  try {
    const c = await api('/api/klaviyo/campaign/' + encodeURIComponent(id));
    document.getElementById('mailTitle').textContent = c.subject || c.name;
    document.getElementById('mailMeta').textContent =
      [`${c.channel} · sent ${String(c.send_time).slice(0,10)}`,
       c.from_email ? `from ${c.from_email}` : null,
       c.preview ? `preview: ${c.preview}` : null].filter(Boolean).join(' · ');
    const frame = document.getElementById('mailFrame');
    const empty = document.getElementById('mailEmpty');
    if (c.html) {
      frame.style.display = 'block'; empty.style.display = 'none';
      frame.srcdoc = c.html; // sandboxed: no scripts run
    } else if (c.text_body) {
      frame.style.display = 'block'; empty.style.display = 'none';
      frame.srcdoc = `<pre style="font:14px/1.6 sans-serif;padding:20px;white-space:pre-wrap">${c.text_body.replace(/[&<>]/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[ch]))}</pre>`;
    } else {
      frame.style.display = 'none'; empty.style.display = 'block';
      empty.textContent = c.subject === null
        ? 'Content not synced yet — it fetches a few campaigns per sync, try again shortly.'
        : 'Body not available — check the API key has the "templates: read" scope, then Sync now.';
    }
    document.getElementById('mailModal').style.display = 'block';
  } catch (e) { toast(e.message); }
}
function closeMail() { document.getElementById('mailModal').style.display = 'none'; }
document.getElementById('mailModal').addEventListener('click', (e) => { if (e.target.id === 'mailModal') closeMail(); });

async function kvSync() {
  const b = document.getElementById('kvSyncBtn');
  b.disabled = true; b.textContent = '⏳ Syncing…';
  try { await api('/api/klaviyo/sync', {method:'POST', body:'{}'}); loadKlaviyo(); ovCache.clear(); loadOverview(); }
  catch (e) { document.getElementById('kvNote').textContent = '⚠️ ' + e.message; }
  finally { b.disabled = false; b.textContent = '🔄 Sync now'; }
}
async function kvTestNotify(btn) {
  const old = btn.textContent; btn.disabled = true; btn.textContent = '⏳ Sending…';
  try { const r = await api('/api/klaviyo/test-notify', {method:'POST', body:'{}'}); btn.textContent = '✅ Sent to Slack'; }
  catch (e) { btn.textContent = '⚠️ ' + e.message; }
  finally { setTimeout(() => { btn.disabled = false; btn.textContent = old; }, 4000); }
}
async function shopSync() {
  const b = document.getElementById('shopSyncBtn');
  b.disabled = true; b.textContent = '⏳ Syncing…';
  try { await api('/api/shopify/sync', {method:'POST', body:'{}'}); loadShopify(); loadOverview(); }
  catch (e) { document.getElementById('shopNote').textContent = '⚠️ ' + e.message; }
  finally { b.disabled = false; b.textContent = '🔄 Sync now'; }
}
async function gSync() {
  const b = document.getElementById('gorgiasSyncBtn');
  b.disabled = true; b.textContent = '⏳ Syncing…';
  try { await api('/api/gorgias/sync', {method:'POST', body:'{}'}); loadGorgias(); loadOverview(); }
  catch (e) { document.getElementById('gorgiasNote').textContent = '⚠️ ' + e.message; }
  finally { b.disabled = false; b.textContent = '🔄 Sync now'; }
}

// ---------- gorgias live tab ----------
let gChart;
let gDays = 7, gCustom = null;
document.querySelectorAll('#gPeriods button[data-d]').forEach(b => b.onclick = () => {
  if (b.dataset.d === 'custom') {
    const cp = document.getElementById('gPeriodsCustom');
    cp.style.display = cp.style.display === 'none' ? 'inline-flex' : 'none';
    return;
  }
  document.getElementById('gPeriodsCustom').style.display = 'none';
  document.querySelectorAll('#gPeriods button[data-d]').forEach(x => x.classList.remove('active'));
  b.classList.add('active');
  gDays = +b.dataset.d; gCustom = null;
  loadGorgias();
});
function applyGCustom() {
  const from = document.getElementById('gFrom').value, to = document.getElementById('gTo').value;
  if (!from || !to || from >= to) { toast('Pick a valid start and end date.'); return; }
  gCustom = { from, to: to + 'T23:59:59' };
  document.querySelectorAll('#gPeriods button[data-d]').forEach(x => x.classList.remove('active'));
  document.querySelector('#gPeriods button[data-d="custom"]').classList.add('active');
  loadGorgias();
}
const gLabel = () => gCustom
  ? `${new Date(gCustom.from).toLocaleDateString(undefined,{month:'short',day:'numeric'})}–${new Date(gCustom.to).toLocaleDateString(undefined,{month:'short',day:'numeric'})}`
  : ({7:'7d',30:'30d',90:'3m',180:'6m',365:'1y'})[gDays] || gDays + 'd';
async function loadCancelRefund() {
  document.getElementById('crLabel').textContent = '· ' + (gCustom ? gLabel() : 'last ' + gLabel());
  const qs = gCustom ? `from=${gCustom.from}&to=${gCustom.to}` : `days=${gDays}`;
  const clean = v => String(v || '').split('::').pop().trim(); // "iPhone::iPhone 15::15 Pro" → "15 Pro"
  const block = (title, d) => {
    const cap = (n, w) => `<span title="${w} of ${n} tickets have this field filled in">${w}/${n}</span>`;
    const res = (d.resolutions || []).map(r => {
      const done = /refund|cancellation|replacement/i.test(r.solved_by);
      return `<tr><td>${done ? '✅ ' : ''}${esc(r.solved_by)}</td><td style="text-align:right">${r.c}</td></tr>`;
    }).join('') || '<tr><td colspan="2" class="empty">—</td></tr>';
    const variants = (d.variants || []).length ? d.variants.map(v =>
      `<tr><td>${esc(clean(v.model))}</td><td style="text-align:right">${v.c}</td></tr>`).join('') : '<tr><td colspan="2" class="empty">—</td></tr>';
    const lbl = t => `<div style="font-size:12px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.03em;margin-top:10px">${t}</div>`;
    return `<div class="card" style="margin:0">
      <h2 style="font-size:15px">${title} <span style="font-weight:700">${(d.total||0).toLocaleString()}</span></h2>
      <div class="note" style="margin:2px 0 0">Fields captured — model ${cap(d.total, d.with_model)} · category ${cap(d.total, d.with_category)}</div>
      ${lbl('📱 Models flagged')}<table style="margin-top:4px"><tbody>${variants}</tbody></table>
      ${lbl('Resolved as')}<table style="margin-top:4px"><tbody>${res}</tbody></table>
    </div>`;
  };
  try {
    const r = await api('/api/gorgias/cancel-refund?' + qs);
    document.getElementById('crGrid').innerHTML = block('🚫 Cancellation tickets', r.cancel) + block('💸 Refund tickets', r.refund);
    document.getElementById('crNote').textContent = '✅ = resolved as an actual refund / cancellation / replacement (not just a query). Populates as the ticket re-sync captures custom fields.';
  } catch (e) { document.getElementById('crNote').textContent = '⚠️ ' + e.message; }
}
async function loadGorgias() {
  loadCancelRefund();
  commSnapshot();
  const note = document.getElementById('gorgiasNote');
  document.getElementById('gLoading').classList.add('on');
  document.getElementById('gUpdating').classList.add('on');
  try {
    const g = await api('/api/gorgias/stats?' + (gCustom ? `from=${gCustom.from}&to=${gCustom.to}` : `days=${gDays}`));
    document.getElementById('gChartTitle').textContent = `Tickets created and closed — ${gCustom ? gLabel() : 'last ' + gLabel()}${g.bucket === 'week' ? ' (weekly)' : ''}`;
    const frt = g.avg_first_response_seconds != null ? (g.avg_first_response_seconds/3600).toFixed(1) + 'h' : '—';
    document.getElementById('gorgiasKpis').innerHTML = [
      {l:'Total tickets (all time)', v: g.total_tickets ?? (g.cached_total != null ? `${g.cached_total} synced` : '—')},
      {l:'Open now', v: g.open_total ?? '—'},
      {l:`Created (${gLabel()})`, v: g.created_last_7d ?? '—'},
      {l:`Closed (${gLabel()})`, v: g.closed_last_7d ?? '—'},
      {l:'Avg first response', v: frt},
      {l:`CSAT (${g.csat_responses ?? 0} responses)`, v: g.csat_avg_5 != null ? g.csat_avg_5 + '/5' : '—'}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    const days = g.created_per_day || {};
    const closedMap = g.closed_per_day || {};
    const labels = Object.keys(days);
    if (gChart) gChart.destroy();
    gChart = new Chart(document.getElementById('gorgiasChart'), {
      data:{labels, datasets:[
        {type:'bar', label:'Tickets created', data:labels.map(l => days[l] ?? 0), backgroundColor:'#ffc800', borderColor:'rgba(16,17,20,.2)', borderWidth:1, borderRadius:6, order:2},
        {type:'line', label:'Tickets closed', data:labels.map(l => closedMap[l] ?? 0), borderColor:'#101114', backgroundColor:'#101114', borderWidth:2.5, tension:.3, pointRadius:3, pointBackgroundColor:'#fff', pointBorderColor:'#101114', order:1}
      ]},
      options:{responsive:true, maintainAspectRatio:false,
        plugins:{legend:{position:'bottom', labels:{usePointStyle:true}},
          tooltip:{callbacks:{title: items => fmtAxisDate(items[0].label, g.bucket)}}},
        scales:{y:{beginAtZero:true, ticks:{precision:0}},
          x:{ticks:{maxRotation:0, autoSkipPadding: g.bucket === 'week' ? 26 : 16,
             callback: function(v){ return fmtAxisDate(this.getLabelForValue(v), g.bucket); }}}}}
    });
    note.textContent = (g.configured
      ? 'Synced data + live Gorgias metrics · ' + new Date(g.fetched_at).toLocaleString()
      : '⚠️ ' + (g.message || 'Live metrics unavailable'))
      + (g.errors?.length ? ' · issues: ' + g.errors.join('; ') : '');
    document.querySelector('#gTags tbody').innerHTML = (g.top_tags || []).map(t =>
      `<tr><td><span class="tag src">${esc(t.tag)}</span></td><td>${t.c}</td></tr>`).join('') || '<tr><td colspan="2" class="empty">—</td></tr>';
    document.querySelector('#gChannels tbody').innerHTML = (g.channels || []).map(c =>
      `<tr><td>${esc(c.channel)}</td><td>${c.c}</td></tr>`).join('') || '<tr><td colspan="2" class="empty">—</td></tr>';
    const tk = (id, label) => g.gorgias_domain
      ? `<a href="https://${esc(g.gorgias_domain)}.gorgias.com/app/ticket/${id}" target="_blank">${label}</a>`
      : label;
    document.querySelector('#gOldest tbody').innerHTML = (g.oldest_open || []).map(t =>
      `<tr${t.age_days >= 4 ? ' style="background:rgba(220,38,38,.06)"' : ''}><td>${tk(t.gorgias_id, esc(t.subject || '(no subject)'))}</td>
       <td><b>${t.age_days}d</b>${t.age_days >= 4 ? ' ⚠️' : ''}</td><td>${esc(t.channel)}</td></tr>`).join('')
      || '<tr><td colspan="3" class="empty">No open tickets 🎉</td></tr>';
    document.querySelector('#gDifficult tbody').innerHTML = (g.difficult_tickets || []).map(t =>
      `<tr><td>${tk(t.gorgias_id, esc(t.subject || '(no subject)'))} <span class="tag src">#${t.gorgias_id}</span></td><td><b>${t.messages_count}</b></td>
       <td><span class="tag ${t.status === 'open' ? 'pending' : 'approved'}">${esc(t.status)}</span></td></tr>`).join('')
      || '<tr><td colspan="3" class="empty">No open tickets with 10+ messages 🎉 (or still backfilling message counts)</td></tr>';
    if (g.repeat_customers) {
      document.getElementById('gRepeatCard').style.display = 'block';
      document.querySelector('#gRepeat tbody').innerHTML = g.repeat_customers.length ? g.repeat_customers.map(c =>
        `<tr><td>${esc(c.customer_name || '—')}</td><td>${esc(c.customer_email)}</td><td><b>${c.tickets}</b></td></tr>`).join('')
        : '<tr><td colspan="3" class="empty">No repeat contacters (or still backfilling)</td></tr>';
    }
    document.querySelector('#gRecent tbody').innerHTML = (g.recent || []).map(t =>
      `<tr><td>${esc(t.subject || '(no subject)')}</td><td>${esc(t.channel)}</td>
       <td><span class="tag ${t.status === 'open' ? 'pending' : 'approved'}">${esc(t.status)}</span></td>
       <td>${esc(String(t.d).slice(0,10))}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">—</td></tr>';
  } catch (e) { note.textContent = 'Gorgias error: ' + e.message; }
  finally { document.getElementById('gLoading').classList.remove('on'); document.getElementById('gUpdating').classList.remove('on'); }
}

// compact Communicator snapshot shown on the Gorgias & Shopify tabs (deep detail lives in its own tab)
async function commSnapshot() {
  if (!document.getElementById('gCommSnapText') && !document.getElementById('shCommSnapText')) return;
  try {
    const r = await api('/api/communicator/stats?days=30');
    const t = r.totals || {}, sh = r.shopify || {};
    const g = document.getElementById('gCommSnapText');
    if (g) g.textContent = `${t.created ?? 0} tickets created (30d) · ${t.open ?? 0} open now · ${t.total ?? 0} tagged all-time`;
    const s = document.getElementById('shCommSnapText');
    if (s) s.textContent = `${sh.sold ?? 0} units sold (30d) · ${sh.cancelled ?? 0} cancelled · ${sh.refunded ?? 0} refunded orders`;
  } catch (e) {
    const el = document.getElementById('gCommSnapText') || document.getElementById('shCommSnapText');
    if (el) el.textContent = 'stats unavailable';
  }
}
// ---------- Communicator repairs (Gorgias tickets tagged "repair") ----------
let repDays = 365, repData = [], repGorgiasDomain = null;
let repStages = ['troubleshooting', 'shipping', 'received', 'fixed', 'returning', 'arrived'];
document.querySelectorAll('#repPeriods button[data-d]').forEach(b => b.onclick = () => {
  document.querySelectorAll('#repPeriods button[data-d]').forEach(x => x.classList.remove('active'));
  b.classList.add('active'); repDays = +b.dataset.d; loadRepairs();
});
document.getElementById('repSearch').oninput = renderRepairs;
async function loadRepairs() {
  document.getElementById('repUpdating').classList.add('on');
  try {
    const r = await api('/api/repairs?days=' + repDays);
    repData = r.tickets || []; repGorgiasDomain = r.gorgias_domain;
    if (Array.isArray(r.stages) && r.stages.length) repStages = r.stages;
    if (Array.isArray(r.topics) && r.topics.length) repTopics = r.topics;
    renderRepairs();
    document.getElementById('repNote').textContent = `${repData.length} repair ticket${repData.length === 1 ? '' : 's'} in range.`;
  } catch (e) { document.getElementById('repNote').textContent = '⚠️ ' + e.message; }
  finally { document.getElementById('repUpdating').classList.remove('on'); }
}
const repTk = (id, label) => repGorgiasDomain ? `<a href="https://${esc(repGorgiasDomain)}.gorgias.com/app/ticket/${id}" target="_blank">${label}</a>` : label;
// repair topics: label, colours and a small inline-SVG "logo" per topic
const REP_ICON = {
  screen: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
  keys: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M8 14h8"/></svg>',
  dead: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="7" width="18" height="10" rx="2"/><path d="M22 10v4M7 12h6"/></svg>',
  'physical damage': '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l9 16H3z"/><path d="M12 10v4M12 17h.01"/></svg>',
  'clicks care': '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4-3 7-7 9-4-2-7-5-7-9V6z"/><path d="M9 12l2 2 4-4"/></svg>'
};
const REP_TOPIC_META = {
  screen: { label: 'Screen', color: '#2563eb', bg: '#eff6ff', border: '#bfdbfe' },
  keys: { label: 'Keys', color: '#7c3aed', bg: '#f5f3ff', border: '#ddd6fe' },
  dead: { label: 'Dead', color: '#4b5563', bg: '#f3f4f6', border: '#d1d5db' },
  'physical damage': { label: 'Physical damage', color: '#ea580c', bg: '#fff7ed', border: '#fed7aa' },
  'clicks care': { label: 'Clicks Care', color: '#16a34a', bg: '#f0fdf4', border: '#bbf7d0' }
};
let repTopics = ['screen', 'keys', 'dead', 'physical damage', 'clicks care'];
function repTopicBadge(t) {
  const id = `reptopic-${t.gorgias_id}`;
  const m = t.topic && REP_TOPIC_META[t.topic];
  if (!m) return `<span id="${id}" class="rep-topic to-assign">to assign</span>`;
  return `<span id="${id}" class="rep-topic" style="--tc:${m.color};background:${m.bg};border-color:${m.border}">${REP_ICON[t.topic] || ''}${esc(m.label)}</span>`;
}
function repTopicPicker(t) {
  if (!window.isAdmin) return '';
  const cur = t.topic || '';
  const btns = repTopics.map(tp => {
    const m = REP_TOPIC_META[tp] || { label: tp, color: '#6b7280' };
    const on = tp === cur;
    const style = on ? `background:${m.color};border-color:${m.color};color:#fff` : `color:${m.color}`;
    return `<button type="button" class="${on ? 'on' : ''}" style="${style}" title="${on ? 'Click to clear' : 'Assign ' + m.label}" onclick="setRepairTopic(${t.gorgias_id}, '${tp.replace(/'/g, "\\'")}')">${REP_ICON[tp] || ''}${esc(m.label)}</button>`;
  }).join('');
  return `<div class="rep-topicpick" id="reppick-${t.gorgias_id}">${btns}</div>
    <div class="rr-hint" style="margin-top:4px">Click any topic to assign or change it; click the highlighted one to clear.</div>`;
}
// Tracking code — editable while the repair is at the "shipping" stage (or if one is already set), else read-only.
function repTrackOne(id, kind, label, value, editable) {
  if (editable) {
    return `<h4>${label}</h4>
      <div class="rc-track-row">
        <input id="reptrack-input-${kind}-${id}" class="rc-track-input" placeholder="Carrier tracking number…" value="${esc(value || '')}">
        <button class="btn" style="margin:0;padding:6px 12px;font-size:12px" onclick="saveRepairTracking(${id}, this, '${kind}')">Save</button>
      </div>`;
  }
  if (value) return `<h4>${label}</h4><div class="rc-track-view">📦 ${esc(value)}</div>`;
  return '';
}
function repTrackingBlock(t) {
  const id = t.gorgias_id;
  const admin = window.isAdmin;
  const ship = repTrackOne(id, 'ship', 'Shipping tracking', t.tracking, admin && (t.stage === 'shipping' || t.tracking));
  const ret = repTrackOne(id, 'return', 'Return tracking', t.return_tracking, admin && (t.stage === 'returning' || t.return_tracking));
  return `<div id="reptrack-${id}" class="rc-track">${[ship, ret].filter(Boolean).join('')}</div>`;
}
function repStepper(t) {
  const cur = repStages.indexOf(t.stage); // -1 when unset
  const admin = window.isAdmin;
  return `<div class="stepper" id="repstep-${t.gorgias_id}">` + repStages.map((st, i) => {
    const done = cur >= 0 && i <= cur;
    const cls = ['fstep', done ? 'done' : '', i === cur ? 'cur' : '',
      (cur >= 0 && i <= cur && i > 0) ? 'fillL' : '', (cur >= 0 && i < cur) ? 'fillR' : '',
      admin ? 'clk' : ''].filter(Boolean).join(' ');
    const onclick = admin ? ` onclick="setRepairStage(${t.gorgias_id}, '${st}')"` : '';
    return `<div class="${cls}"${onclick} title="${admin ? 'Set stage to ' + st : st}"><div class="dot">${done ? '✓' : i + 1}</div>${esc(st)}</div>`;
  }).join('') + `</div>`;
}
function repChip(t) {
  return t.stage
    ? `<span class="rep-chip" id="repchip-${t.gorgias_id}">${esc(t.stage)}</span>`
    : `<span class="rep-chip unset" id="repchip-${t.gorgias_id}">stage not set</span>`;
}
// Everything inside a card except the lazily-loaded detail. Re-rendered wholesale on stage change
// so the stepper animation and the inline tracking fields always reflect the current stage.
function repBodyInner(t) {
  const device = [t.cf_model, t.cf_colour, t.cf_country].filter(Boolean).map(esc).join(' · ');
  const open = document.getElementById('repc-' + t.gorgias_id)?.classList.contains('open');
  return `
      <div class="rc-top">
        <div class="rc-id">${repTk(t.gorgias_id, '#' + t.gorgias_id)} ${repChip(t)}</div>
        <div class="rc-date"><span class="tag ${t.status === 'open' ? 'pending' : 'approved'}">${esc(t.status)}</span> · ${esc(t.d)}</div>
      </div>
      <div class="rc-cust">${esc(t.customer_name || '—')} ${repTopicBadge(t)}</div>
      <div class="rc-meta">${esc(t.customer_email || '')}${device ? ' · ' + device : ''}</div>
      <div class="rc-subj">${esc(t.subject || '(no subject)')}</div>
      ${repStepper(t)}
      ${repTrackingBlock(t)}
      <div class="rc-actions">
        <button class="btn" style="margin:0;padding:5px 12px;font-size:12px;background:#fff;color:var(--ink);border:1px solid var(--line);box-shadow:none" onclick="repToggle(${t.gorgias_id}, this)">${open ? 'Hide details ▴' : 'Open details ▾'}</button>
      </div>`;
}
function renderRepairs() {
  const q = (document.getElementById('repSearch').value || '').toLowerCase();
  const rows = repData.filter(t => [t.customer_name, t.customer_email, t.subject, t.cf_model, t.cf_colour, t.stage, t.topic].join(' ').toLowerCase().includes(q));
  const box = document.getElementById('repCards');
  if (!rows.length) { box.innerHTML = '<div class="empty" style="padding:24px">No repair-tagged tickets in this range.</div>'; return; }
  box.innerHTML = rows.map(t => {
    return `<div class="rep-card" id="repc-${t.gorgias_id}">
      <div id="repbody-${t.gorgias_id}">${repBodyInner(t)}</div>
      <div class="rc-detail" id="repd-${t.gorgias_id}"></div>
    </div>`;
  }).join('');
}
async function setRepairStage(id, stage) {
  try {
    await api('/api/repairs/' + id + '/stage', { method: 'POST', body: JSON.stringify({ stage }) });
    const t = repData.find(x => x.gorgias_id === id);
    if (t) {
      t.stage = stage;
      const body = document.getElementById('repbody-' + id);
      if (body) body.innerHTML = repBodyInner(t); // rebuilds stepper + inline tracking for the new stage
    }
    toast('Stage set to “' + stage + '”', 'ok');
    // Shipping / returning expose their tracking field right on the card — focus it.
    if (stage === 'shipping' || stage === 'returning') {
      const kind = stage === 'returning' ? 'return' : 'ship';
      setTimeout(() => {
        const inp = document.getElementById('reptrack-input-' + kind + '-' + id);
        if (inp) { inp.scrollIntoView({ block: 'center', behavior: 'smooth' }); inp.focus(); }
      }, 60);
    }
  } catch (e) { toast(e.message); }
}
async function saveRepairTracking(id, btn, kind) {
  kind = kind || 'ship';
  const inp = document.getElementById('reptrack-input-' + kind + '-' + id);
  const tracking = (inp?.value || '').trim();
  btn.disabled = true;
  try {
    await api('/api/repairs/' + id + '/tracking', { method: 'POST', body: JSON.stringify({ tracking, kind: kind === 'return' ? 'return' : 'ship' }) });
    const t = repData.find(x => x.gorgias_id === id);
    if (t) {
      if (kind === 'return') t.return_tracking = tracking; else t.tracking = tracking;
      const body = document.getElementById('repbody-' + id);
      if (body) body.innerHTML = repBodyInner(t);
    }
    toast(tracking ? 'Tracking saved' : 'Tracking cleared', 'ok');
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; }
}
async function setRepairTopic(id, topic) {
  const t = repData.find(x => x.gorgias_id === id);
  const next = (t && t.topic === topic) ? '' : topic; // click the active topic again to clear it
  try {
    await api('/api/repairs/' + id + '/topic', { method: 'POST', body: JSON.stringify({ topic: next }) });
    if (t) {
      t.topic = next;
      const badge = document.getElementById('reptopic-' + id);
      if (badge) badge.outerHTML = repTopicBadge(t);
      const pick = document.getElementById('reppick-' + id);
      if (pick) pick.outerHTML = repTopicPicker(t);
    }
    toast(next ? 'Topic set to “' + (REP_TOPIC_META[next]?.label || next) + '”' : 'Topic cleared', 'ok');
  } catch (e) { toast(e.message); }
}
async function repToggle(id, btn) {
  const card = document.getElementById('repc-' + id);
  const box = document.getElementById('repd-' + id);
  if (!card || !box) return;
  if (card.classList.contains('open')) { card.classList.remove('open'); btn.textContent = 'Open details ▾'; return; }
  card.classList.add('open'); btn.textContent = 'Hide details ▴';
  if (box.dataset.loaded) return; // keep what we fetched (incl. a draft reply)
  box.innerHTML = '<div class="note">Loading…</div>';
  try {
    const d = await api('/api/repairs/' + id);
    box.dataset.loaded = '1';
    const t = repData.find(x => x.gorgias_id === id);
    const topic = (window.isAdmin && t) ? `<h4>Repair topic</h4>${repTopicPicker(t)}` : '';
    const cc = d.clicksCare
      ? (d.clicksCare.has
          ? `<div class="rc-care yes">🛡️ Clicks Care coverage — <b>yes</b> (${d.clicksCare.orders.map(esc).join(', ')})</div>`
          : `<div class="rc-care no">🛡️ Clicks Care coverage — <b>none found</b></div>`)
      : '';
    const issue = `<h4 style="margin-top:14px">Customer issue</h4><div class="rc-body">${d.body ? esc(d.body) : (d.bodyErr ? '⚠️ ' + esc(d.bodyErr) : 'No message text found.')}</div>`;
    const ords = (d.orders || []).length
      ? `<h4 style="margin-top:14px">Shopify orders — ${esc(d.customer_email || 'this customer')}</h4>` + d.orders.map(o => `
          <div class="rc-order">
            <div class="ro-top"><span>${o.admin_url ? `<a href="${o.admin_url}" target="_blank">${esc(o.order_number)}</a>` : esc(o.order_number)}</span>
              <span class="tag ${o.fulfillment_status === 'fulfilled' ? 'approved' : 'pending'}">${esc(o.fulfillment_status || '—')}</span></div>
            <div style="color:var(--muted);margin-top:2px">${esc(o.date)} · ${esc(money(o.total, o.currency))}${o.ship_city ? ' · ' + esc(o.ship_city) : ''}${o.country ? ', ' + esc(o.country) : ''}</div>
            <div style="margin-top:3px">${(o.items || []).map(i => `${esc(i.title)}${i.variant ? ' <span style="color:var(--muted)">(' + esc(i.variant) + ')</span>' : ''} ×${i.qty}`).join('<br>')}</div>
          </div>`).join('')
      : `<h4 style="margin-top:14px">Shopify orders</h4><div class="note">${d.ordersErr ? '⚠️ ' + esc(d.ordersErr) : 'No orders found for ' + esc(d.customer_email || 'this customer') + '.'}</div>`;
    const reply = window.isAdmin ? `
      <div class="rc-reply" style="margin-top:14px">
        <h4>Reply to customer <span style="text-transform:none;font-weight:500;color:var(--muted)">(sends via Gorgias)</span></h4>
        <textarea id="reptext-${id}" placeholder="Write your reply to ${esc(d.customer_email || 'the customer')}…"></textarea>
        <div class="rr-row">
          <button class="btn" style="margin:0" onclick="repSendReply(${id}, this)">Send via Gorgias</button>
          <span class="rr-hint">Posts an outgoing email on ticket #${id}. Double-check before sending — it goes to the customer.</span>
        </div>
      </div>` : '';
    box.innerHTML = topic + cc + issue + ords + reply;
  } catch (e) { box.innerHTML = '<div class="note">⚠️ ' + esc(e.message) + '</div>'; }
}
async function repSendReply(id, btn) {
  const ta = document.getElementById('reptext-' + id);
  const body = (ta?.value || '').trim();
  if (!body) { toast('Write a reply first.'); return; }
  if (!confirm('Send this reply to the customer via Gorgias (ticket #' + id + ')?')) return;
  btn.disabled = true; const old = btn.textContent; btn.textContent = 'Sending…';
  try {
    const r = await api('/api/repairs/' + id + '/reply', { method: 'POST', body: JSON.stringify({ body }) });
    ta.value = '';
    toast('Reply sent to ' + (r.to || 'customer'), 'ok');
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; btn.textContent = old; }
}
// ---------- Communicator device (Gorgias tickets tagged Communicator) ----------
let commDays = 30, commChart;
document.querySelectorAll('#commPeriods button[data-d]').forEach(b => b.onclick = () => {
  document.querySelectorAll('#commPeriods button[data-d]').forEach(x => x.classList.remove('active'));
  b.classList.add('active'); commDays = +b.dataset.d; loadCommunicator();
});
async function syncCommunicator(btn) {
  const pill = document.getElementById('commSyncPill');
  btn.disabled = true; pill.classList.add('on');
  try {
    await api('/api/shopify/sync', { method: 'POST', body: '{}' }); // re-fetches orders incl. line-item variant
    await loadCommunicator();
  } catch (e) { document.getElementById('commShopNote').textContent = '⚠️ ' + e.message; }
  finally { btn.disabled = false; pill.classList.remove('on'); }
}
async function loadCommunicator() {
  document.getElementById('commSyncBtn').style.display = window.isAdmin ? 'inline-flex' : 'none';
  document.getElementById('commUpdating').classList.add('on');
  try {
    const r = await api('/api/communicator/stats?days=' + commDays);
    const t = r.totals || {};
    const lbl = { 7:'7d', 30:'1mo', 90:'3mo', 180:'6mo', 365:'1y' }[commDays] || commDays + 'd';
    document.getElementById('commKpis').innerHTML = [
      {l:'Tickets tagged Communicator (all)', v: t.total ?? 0},
      {l:`Created (${lbl})`, v: t.created ?? 0},
      {l:`Closed (${lbl})`, v: t.closed ?? 0},
      {l:'Open now', v: t.open ?? 0},
      {l:`Cancel / refund (${lbl})`, v: t.cancel_refund ?? 0}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    // Shopify sales
    const sh = r.shopify || { sold:0, cancelled:0, refunded:0, by_color:[], by_layout:[], has_data:false };
    document.getElementById('commShopKpis').innerHTML = [
      {l:`Units sold (${lbl})`, v: sh.sold ?? 0},
      {l:`From reservations (${lbl})`, v: sh.reservation_sold ?? 0},
      {l:`Brand-new orders (${lbl})`, v: sh.new_sold ?? 0},
      {l:`Cancelled (${lbl})`, v: sh.cancelled ?? 0},
      {l:`Refunded orders (${lbl})`, v: sh.refunded ?? 0}
    ].map(k => `<div class="kpi"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div></div>`).join('');
    const blankVariant = (sh.by_color || []).every(x => x.k === '(unknown)') && (sh.by_layout || []).every(x => x.k === '(unknown)');
    document.getElementById('commShopNote').textContent = !sh.has_data
      ? 'No Communicator device orders found in this period. If you expect some, click 🔄 Sync Shopify — product data was just added, so older orders need a re-sync (may take a couple of clicks).'
      : blankVariant
        ? 'Orders found, but the colour/layout isn\'t captured yet — click 🔄 Sync Shopify to pull it in.'
        : 'Communicator device units sold on Shopify (product ' + '15906286371185), split by variant.';
    const vrows = (arr, empty) => arr.length ? arr.map(x => `<tr><td>${esc(x.k)}</td><td style="text-align:right">${x.c}</td></tr>`).join('') : `<tr><td colspan="2" class="empty">${empty}</td></tr>`;
    document.querySelector('#commByColor tbody').innerHTML = vrows(sh.by_color || [], '—');
    document.querySelector('#commByLayout tbody').innerHTML = vrows(sh.by_layout || [], '—');
    // accessories
    const acc = r.accessories || { sold:0, rows:[] };
    document.getElementById('commAccTotal').textContent = `${acc.sold ?? 0} units sold (${lbl})`;
    document.querySelector('#commAcc tbody').innerHTML = (acc.rows || []).length
      ? acc.rows.map(a => `<tr><td>${esc(a.title || '—')}</td><td>${esc(a.variant || '—')}</td><td style="text-align:right">${a.sold}</td></tr>`).join('')
      : '<tr><td colspan="3" class="empty">No accessory sales in this period (re-sync Shopify if you expect some).</td></tr>';
    // chart
    const days = r.series || [];
    const labels = days.map(d => String(d.d).slice(0,10));
    if (commChart) commChart.destroy();
    commChart = new Chart(document.getElementById('commChart'), {
      type: 'bar',
      data: { labels, datasets: [{ label: 'Communicator tickets created', data: days.map(d => d.c),
        backgroundColor: '#ffc800', borderColor: 'rgba(16,17,20,.2)', borderWidth: 1, borderRadius: 6 }] },
      options: { responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false }, tooltip: { callbacks: { title: i => fmtAxisDate(i[0].label, r.bucket) } } },
        scales: { y: { beginAtZero: true, ticks: { precision: 0 } },
          x: { ticks: { maxRotation: 0, autoSkipPadding: r.bucket === 'week' ? 26 : 16,
               callback: function(v){ return fmtAxisDate(this.getLabelForValue(v), r.bucket); } }, grid: { display: false } } } }
    });
    const rows = (arr, empty) => arr.length ? arr.map(x => `<tr><td>${esc(x.k || x.tag)}</td><td>${x.c}</td></tr>`).join('') : `<tr><td colspan="2" class="empty">${empty}</td></tr>`;
    document.querySelector('#commCats tbody').innerHTML = rows(r.categories || [], '—');
    document.querySelector('#commSolved tbody').innerHTML = rows(r.resolutions || [], '—');
    document.querySelector('#commColours tbody').innerHTML = rows(r.colours || [], '—');
    document.querySelector('#commTags tbody').innerHTML = rows(r.tags || [], 'No other tags');
    const tk = (id, label) => r.gorgias_domain
      ? `<a href="https://${esc(r.gorgias_domain)}.gorgias.com/app/ticket/${id}" target="_blank">${label}</a>` : label;
    document.querySelector('#commRecent tbody').innerHTML = (r.recent || []).length
      ? r.recent.map(x => `<tr>
          <td>${tk(x.gorgias_id, esc(x.subject || '(no subject)'))}</td>
          <td>${esc(x.cf_category || '—')}</td><td>${esc(x.cf_colour || '—')}</td>
          <td><span class="tag ${x.status === 'open' ? 'pending' : 'approved'}">${esc(x.status)}</span></td>
          <td>${esc(String(x.created_datetime).slice(0,10))}</td></tr>`).join('')
      : '<tr><td colspan="5" class="empty">No Communicator-tagged tickets in this period.</td></tr>';
    document.getElementById('commNote').textContent = `${t.total ?? 0} tickets ever tagged Communicator · matched on any tag containing "communicator".`;
  } catch (e) { document.getElementById('commNote').textContent = '⚠️ ' + e.message; }
  finally { document.getElementById('commUpdating').classList.remove('on'); }
}

// ---------- Clicks Knowledge Base (single flat list of sources) ----------
let curSource = null;
async function loadKbs() {
  const admin = window.isAdmin;
  document.getElementById('kbSearchCard').style.display = admin ? 'block' : 'none';
  document.getElementById('kbSubHead').textContent = admin ? '➕ Add a source' : '📤 Submit a source';
  document.getElementById('kbSubBtn').textContent = admin ? 'Add source' : 'Submit for review';
  document.getElementById('kbSubIntro').textContent = admin
    ? 'A link or a file is enough — added straight to the knowledge base. Don\'t paste keys or passwords.'
    : 'A link or a file is enough — an admin reviews it before it goes live. Don\'t paste keys or passwords.';
  if (!admin) document.getElementById('kbDetail').style.display = 'none';
  try {
    const r = await api('/api/kb/sources');
    const src = r.sources || [];
    document.querySelector('#kbSourcesTable tbody').innerHTML = src.length ? src.map(s => {
      const tags = [(s.link || s.has_link) ? '🔗' : '', (s.file_name || s.has_file) ? '📎' : ''].filter(Boolean).join(' ');
      const name = r.can_open
        ? `<a href="#" onclick="openSource(${s.id});return false"><b>${esc(s.title)}</b></a>`
        : `<b>${esc(s.title)}</b>`;
      const date = s.updated_at ? esc(String(s.updated_at).slice(0,10)) : '';
      const del = admin
        ? `<button title="Delete" onclick="kbDeleteRow(${s.id}, ${JSON.stringify(s.title).replace(/"/g,'&quot;')})" style="border:none;background:none;cursor:pointer;color:var(--red);font-size:14px;padding:0 0 0 10px">🗑️</button>`
        : '';
      return `<tr><td>${name} ${tags}</td><td style="text-align:right;color:var(--muted);font-size:12px;white-space:nowrap">${date}${del}</td></tr>`;
    }).join('') : '<tr><td colspan="2" class="empty">No sources yet.</td></tr>';
    document.getElementById('kbSourcesNote').textContent = admin
      ? `${src.length} source${src.length === 1 ? '' : 's'} · click a title to view / edit · 🗑️ to delete`
      : `${src.length} source${src.length === 1 ? '' : 's'} · 🔗 link · 📎 file · content is admin-only`;
  } catch (e) { document.getElementById('kbSourcesNote').textContent = '⚠️ ' + e.message; }
  if (admin) { loadKbSubmissions(); loadSlackKb(); }
}
async function loadSlackKb() {
  const card = document.getElementById('kbSlackCard');
  if (!window.isAdmin) { card.style.display = 'none'; return; }
  card.style.display = 'block';
  try {
    const c = await api('/api/slack/kb-inbox');
    document.getElementById('slkbUrl').textContent = c.events_url || '—';
    const st = document.getElementById('slkbStatus');
    if (!c.configured) { st.innerHTML = '⚪ Slack isn\'t connected yet — add it on the ＋ page first.'; return; }
    const ids = c.allowed_user_ids || [];
    document.getElementById('slkbIds').value = ids.join(', ');
    st.innerHTML = `${c.has_signing_secret ? '🟢' : '🟠'} Slack connected${c.has_signing_secret ? '' : ' — <b>signing secret missing</b> (add it to the Slack connector)'} · ${ids.length} allowed sender${ids.length === 1 ? '' : 's'}${ids.length ? ` (${ids.map(esc).join(', ')})` : ' — <b>add KP\'s Slack ID below</b>'}`;
  } catch (e) { document.getElementById('slkbStatus').textContent = '⚠️ ' + e.message; }
}
async function saveSlackKb(btn) {
  const note = document.getElementById('slkbNote');
  btn.disabled = true; note.textContent = 'Saving…';
  try {
    const r = await api('/api/slack/kb-inbox', { method: 'POST', body: JSON.stringify({ allowed_user_ids: document.getElementById('slkbIds').value }) });
    note.textContent = `✅ Allowlist saved (${(r.allowed_user_ids || []).length} ID${(r.allowed_user_ids || []).length === 1 ? '' : 's'}).`;
    loadSlackKb();
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { btn.disabled = false; }
}
async function loadTelegram() {
  const card = document.getElementById('kbTelegramCard');
  if (!window.isAdmin) { card.style.display = 'none'; return; }
  card.style.display = 'block';
  try {
    const c = await api('/api/telegram/config');
    const st = document.getElementById('tgStatus');
    if (!c.configured) {
      st.innerHTML = '⚪ Not connected yet. Expand below to add a bot — then KP can forward WhatsApp updates straight into the knowledge base.';
    } else {
      const ids = (c.allowed_ids || []);
      st.innerHTML = `🟢 Connected as <b>@${esc(c.bot_username || 'bot')}</b> · ${ids.length} allowed sender${ids.length === 1 ? '' : 's'}${ids.length ? ` (${ids.map(esc).join(', ')})` : ' — <b>add KP\'s ID below</b>'}`;
      document.getElementById('tgIds').value = ids.join(', ');
    }
  } catch (e) { document.getElementById('tgStatus').textContent = '⚠️ ' + e.message; }
}
async function saveTelegram(btn) {
  const note = document.getElementById('tgSaveNote');
  const bot_token = document.getElementById('tgToken').value.trim();
  const allowed_ids = document.getElementById('tgIds').value.trim();
  if (!bot_token && !allowed_ids) { note.textContent = 'Paste a bot token (and/or allowed IDs).'; return; }
  btn.disabled = true; note.textContent = 'Connecting…';
  try {
    // if only updating the allowlist, the token field may be blank — but setup needs the token,
    // so require it unless already connected (server keeps the stored token only via re-entry).
    const body = { bot_token, allowed_ids };
    const r = await api('/api/telegram/setup', { method: 'POST', body: JSON.stringify(body) });
    note.textContent = `✅ Connected as @${r.bot_username}. ` + (r.webhook_ok ? 'Webhook active.' : '⚠️ Webhook: ' + (r.webhook_error || 'failed'));
    document.getElementById('tgToken').value = '';
    loadTelegram();
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { btn.disabled = false; }
}
async function submitKbDoc(btn) {
  const note = document.getElementById('kbSubNote');
  const title = document.getElementById('kbSubTitle').value.trim();
  const notes = document.getElementById('kbSubNotes').value.trim();
  const link = document.getElementById('kbSubLink').value.trim();
  const f = document.getElementById('kbSubFile').files[0];
  if (!notes && !link && !f) { note.textContent = '⚠️ add a link, a file, or some notes'; return; }
  btn.disabled = true; note.textContent = 'Saving…';
  try {
    const body = { title, notes, link };
    if (f) {
      if (f.size > 8 * 1024 * 1024) throw new Error('file too big (max 8MB)');
      body.file_data = await new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result).split(',')[1] || ''); r.onerror = rej; r.readAsDataURL(f); });
      body.file_name = f.name; body.file_mime = f.type;
    }
    await api(window.isAdmin ? '/api/kb/source' : '/api/kb/submit', {method:'POST', body: JSON.stringify(body)});
    note.textContent = window.isAdmin ? '✅ Added to the knowledge base' : '✅ Submitted for review';
    document.getElementById('kbSubTitle').value = ''; document.getElementById('kbSubNotes').value = '';
    document.getElementById('kbSubLink').value = ''; document.getElementById('kbSubFile').value = '';
    loadKbs();
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { btn.disabled = false; setTimeout(() => note.textContent = '', 5000); }
}
async function loadKbSubmissions() {
  try {
    const subs = await api('/api/kb/submissions');
    document.getElementById('kbSubmissionsCard').style.display = subs.length ? 'block' : 'none';
    document.getElementById('kbSubmissionsList').innerHTML = subs.map(s => `
      <div class="evt" style="align-items:flex-start"><div style="flex:1">
        <div class="t"><b>${esc(s.title)}</b></div>
        <div class="m">by ${esc(s.submitted_by)} · ${esc(String(s.created_at).slice(0,10))}</div>
        ${s.notes ? `<div style="font-size:13px;margin-top:4px;white-space:pre-wrap">${esc(s.notes.slice(0,400))}${s.notes.length > 400 ? '…' : ''}</div>` : ''}
        ${s.link ? `<div style="font-size:12px;margin-top:4px">🔗 <a href="${esc(s.link)}" target="_blank">${esc(s.link)}</a></div>` : ''}
        ${s.file_name ? `<div style="font-size:12px;margin-top:4px">📎 <a href="/api/kb/submission/${s.id}/file" target="_blank">${esc(s.file_name)}</a></div>` : ''}
      </div>
      <div style="display:flex;gap:6px">
        <button class="btn" style="margin:0;padding:5px 12px" onclick="decideSubmission(${s.id},'approved')">Approve</button>
        <button class="btn" style="margin:0;padding:5px 12px;background:#fff;color:var(--red);border:1px solid var(--line);box-shadow:none" onclick="decideSubmission(${s.id},'rejected')">Reject</button>
      </div></div>`).join('');
  } catch {}
}
async function decideSubmission(id, decision) {
  try { await api(`/api/kb/submission/${id}/decision`, {method:'POST', body: JSON.stringify({ decision })}); loadKbs(); }
  catch (e) { toast(e.message); }
}
async function openSource(id) {
  const p = await api('/api/kb/pages/' + id);
  curSource = p;
  document.getElementById('kbDetail').style.display = 'block';
  document.getElementById('kbPageTitle').textContent = p.title;
  const bits = [];
  if (p.link) bits.push(`🔗 <a href="${esc(p.link)}" target="_blank">${esc(p.link)}</a>`);
  if (p.file_name) bits.push(`📎 <a href="/api/kb/pages/${p.id}/file" target="_blank">${esc(p.file_name)}</a>`);
  if (p.added_by) bits.push(`by ${esc(p.added_by)}`);
  document.getElementById('kbPageMeta').innerHTML = bits.join(' · ');
  document.getElementById('kbPageContent').textContent = p.content || '(no notes)';
  document.getElementById('kbPageEdit').style.display = 'none';
  document.getElementById('kbEditBtn').textContent = '✏️ Edit';
  document.getElementById('kbDetail').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}
function kbEditToggle() {
  const e = document.getElementById('kbPageEdit');
  const showing = e.style.display !== 'none';
  e.style.display = showing ? 'none' : 'block';
  document.getElementById('kbEditBtn').textContent = showing ? '✏️ Edit' : '✕ Cancel';
  if (!showing) {
    document.getElementById('kbEditTitle').value = curSource.title;
    document.getElementById('kbEditContent').value = curSource.content;
  }
}
async function kbSavePage() {
  try {
    await api('/api/kb/pages/' + curSource.id, {method:'PUT', body: JSON.stringify({
      title: document.getElementById('kbEditTitle').value.trim(),
      content: document.getElementById('kbEditContent').value
    })});
    await openSource(curSource.id);
    loadKbs();
  } catch (e) { document.getElementById('kbEditErr').textContent = e.message; }
}
async function kbDeleteSource() {
  if (!curSource || !confirm('Delete this source? It will no longer be used by Ask the Brain.')) return;
  try { await api('/api/kb/pages/' + curSource.id + '/delete', {method:'POST', body:'{}'}); document.getElementById('kbDetail').style.display = 'none'; loadKbs(); }
  catch (e) { toast(e.message); }
}
async function kbDeleteRow(id, title) {
  if (!confirm(`Delete “${title}”? It will no longer be used by Ask the Brain.`)) return;
  try {
    await api('/api/kb/pages/' + id + '/delete', {method:'POST', body:'{}'});
    if (curSource && curSource.id === id) document.getElementById('kbDetail').style.display = 'none';
    loadKbs();
  } catch (e) { toast(e.message); }
}
async function kbDoSearch() {
  const q = document.getElementById('kbQ').value.trim();
  const box = document.getElementById('kbSearchResults');
  if (!q) { box.innerHTML = ''; return; }
  const hits = await api('/api/kb/search?q=' + encodeURIComponent(q));
  box.innerHTML = hits.length ? hits.map(h => `
    <div class="evt"><div class="pin">📄</div><div>
      <div class="t"><a href="#" onclick="openSource(${h.id});return false">${esc(h.title)}</a></div>
      <div class="m">${(h.snippet || '').replace(/</g,'&lt;').replace(/\*\*(.*?)\*\*/g, '<b style="background:rgba(255,200,0,.35)">$1</b>')}</div>
    </div></div>`).join('')
    : '<div class="empty">No sources matched.</div>';
}
document.getElementById('kbQ').addEventListener('keydown', e => { if (e.key === 'Enter') kbDoSearch(); });

function renderAudit(a) {
  const note = document.getElementById('kbAuditNote');
  const box = document.getElementById('kbAuditResults');
  if (!a || !a.findings) { note.textContent = 'No audit run yet.'; box.innerHTML = ''; return; }
  const sev = s => s === 'high' ? 'background:#fee2e2;color:#b91c1c' : s === 'medium' ? 'background:#fef3c7;color:#b45309' : 'background:#f3f4f6;color:#5f6368';
  box.innerHTML = a.findings.length ? a.findings.map(f => `
    <div class="evt"><div class="pin">${f.severity === 'high' ? '🚨' : f.severity === 'medium' ? '⚠️' : 'ℹ️'}</div><div>
      <div class="t">${esc(f.kb)} <span class="tag" style="${sev(f.severity)}">${esc(f.severity)}</span></div>
      <div>${esc(f.issue)}</div>
      <div class="m">fix: ${esc(f.suggestion)}</div>
    </div></div>`).join('')
    : '<div class="empty">✅ No flaws found — the bases are consistent with each other and the live data.</div>';
  note.textContent = `Last audit ${new Date(a.at).toLocaleString()} by ${a.by}`;
}
async function loadKbAudit() {
  if (!window.isAdmin) return; // the flaws section exists only for admins
  document.getElementById('kbAuditCard').style.display = 'block';
  try { renderAudit(await api('/api/kb/audit')); } catch {}
}
async function runKbAudit() {
  const b = document.getElementById('kbAuditBtn');
  b.disabled = true; b.textContent = '⏳ Auditing…';
  try { renderAudit(await api('/api/kb/audit', {method:'POST', body:'{}'})); }
  catch (e) { document.getElementById('kbAuditNote').textContent = '⚠️ ' + e.message; }
  finally { b.disabled = false; b.textContent = 'Run audit'; }
}
async function decideKb(id, decision) {
  try { await api(`/api/kb/${id}/decision`, {method:'POST', body: JSON.stringify({ decision })}); loadKbs(); loadBadges(); }
  catch (e) { toast(e.message); }
}
async function addKb() {
  const el = id => document.getElementById(id);
  el('kErr').textContent = '';
  try {
    await api('/api/kb', {method:'POST', body: JSON.stringify({
      name: el('kName').value.trim(), description: el('kDesc').value.trim(),
      suggested_by: el('kBy').value.trim() || 'anonymous'
    })});
    ['kName','kBy','kDesc'].forEach(id => el(id).value = '');
    loadKbs();
  } catch (e) { el('kErr').textContent = e.message; }
}

// ---------- connectors ----------
let connTypes = {};
async function loadConnectorTypes() {
  connTypes = await api('/api/connector-types');
  const sel = document.getElementById('cType');
  const prev = sel.value;
  sel.innerHTML = Object.entries(connTypes).map(([k, v]) => `<option value="${k}">${esc(v.label)}</option>`).join('');
  if (prev && connTypes[prev]) sel.value = prev;
  sel.onchange = renderConnFields;
  renderConnFields();
}
function renderConnFields() {
  const t = connTypes[document.getElementById('cType').value];
  document.getElementById('cFields').innerHTML = (t?.fields || []).map(f =>
    `<label>${esc(f.label)}</label><input id="cf_${esc(f.key)}" type="${f.secret ? 'password' : 'text'}" autocomplete="off">`).join('');
  const n = document.getElementById('cNotes');
  if (t?.notes) { n.textContent = t.notes + (t.dynamic ? ' (integration wired after credentials are saved)' : ''); n.style.display = 'block'; }
  else { n.style.display = 'none'; }
}
function connStatus(c) {
  if (!c.active) return `<span class="tag src">${c.approval_status === 'rejected' ? 'rejected' : 'replaced'}</span>`;
  if (c.decrypt_ok === false) return '<span class="tag pending">🔑 re-enter credentials — encryption key changed</span>';
  if (c.approval_status === 'pending') return '<span class="tag pending">awaiting approval</span>';
  if (c.meta?.integration === 'pending') return '<span class="tag pending">approved · wiring sync</span>';
  return '<span class="tag approved">active</span>';
}
async function loadConnectors() {
  const conns = await api('/api/connectors');
  document.querySelector('#connTable tbody').innerHTML = conns.length ? conns.map(c =>
    `<tr><td><b>${esc(c.type)}</b></td><td>${esc(c.name)}</td><td><span class="tag src">${esc(Object.entries(c.meta || {}).filter(([k]) => k !== 'integration').map(([,v]) => v).join(' · '))}</span></td>
     <td>${connStatus(c)}</td><td>${esc(c.added_by)}</td></tr>`).join('')
    : '<tr><td colspan="5" class="empty">No connectors yet — ask the brain below</td></tr>';
  loadPending();
  loadSlackChannels();
}
async function loadSlackChannels() {
  const card = document.getElementById('slackChanCard');
  if (!window.isAdmin) { card.style.display = 'none'; return; }
  try {
    const s = await api('/api/slack/channels');
    card.style.display = s.configured ? 'block' : 'none';
    if (s.configured) {
      document.getElementById('slAlertChan').value = s.alert_channel || '';
      document.getElementById('slFreightChan').value = s.freight_channel || '';
    }
  } catch { card.style.display = 'none'; }
}
async function saveSlackChannels(btn) {
  const note = document.getElementById('slChanNote');
  btn.disabled = true; note.textContent = 'Saving…';
  try {
    await api('/api/slack/channels', {method:'POST', body: JSON.stringify({
      alert_channel: document.getElementById('slAlertChan').value.trim(),
      freight_channel: document.getElementById('slFreightChan').value.trim() })});
    note.textContent = '✅ Saved';
  } catch (e) { note.textContent = '⚠️ ' + e.message; }
  finally { btn.disabled = false; setTimeout(() => note.textContent = '', 4000); }
}
async function loadPending() {
  const pend = await api('/api/integrations/pending');
  const card = document.getElementById('pendingCard');
  card.style.display = pend.length ? 'block' : 'none';
  document.getElementById('pendingList').innerHTML = pend.map(p => `
    <div class="evt"><div class="pin">🕐</div><div style="flex:1">
      <div class="t">${esc(p.name)} <span class="tag src">${esc(p.type)}</span></div>
      <div class="m">requested by ${esc(p.added_by)} · ${esc(String(p.created_at).slice(0, 10))}</div>
    </div>
    <div>
      <button class="btn" style="margin:0;padding:5px 12px" onclick="decide(${p.id},'approved')">Approve</button>
      <button class="btn" style="margin:0;padding:5px 12px;background:#fff;color:var(--red);border:1px solid var(--line);box-shadow:none" onclick="decide(${p.id},'rejected')">Reject</button>
    </div></div>`).join('');
}
async function decide(id, decision) {
  const el = i => document.getElementById(i);
  el('apErr').textContent = '';
  try {
    await api(`/api/connectors/${id}/decision`, {method:'POST', body: JSON.stringify({
      decision, admin_password: el('apPw').value, decided_by: el('apBy').value.trim() || 'admin'
    })});
    loadConnectors();
  } catch (e) { el('apErr').textContent = e.message; }
}
async function addConnector() {
  const el = id => document.getElementById(id);
  el('cErr').textContent = '';
  const type = el('cType').value;
  const config = {};
  for (const f of connTypes[type].fields) config[f.key] = el('cf_' + f.key).value.trim();
  try {
    const saved = await api('/api/connectors', {method:'POST', body: JSON.stringify({
      type, config, added_by: el('cBy').value.trim() || 'anonymous', admin_password: el('cPw').value })});
    connTypes[type].fields.forEach(f => el('cf_' + f.key).value = '');
    loadConnectors(); loadGorgias(); loadOverview();
    connAppend('assistant', saved.meta?.integration === 'pending'
      ? `✅ "${connTypes[type].label}" credentials saved (encrypted). Integration status: pending — data sync will be wired next.`
      : `✅ "${connTypes[type].label}" connected and working.`);
  } catch (e) { el('cErr').textContent = e.message; }
}

// nav pending-count badges (admins only)
function setNavBadge(dataS, count) {
  const btn = document.querySelector(`nav button[data-s="${dataS}"]`);
  if (!btn) return;
  btn.querySelector('.nbadge')?.remove();
  if (count > 0) {
    const b = document.createElement('span');
    b.className = 'nbadge'; b.textContent = count;
    btn.appendChild(b);
  }
}
async function loadBadges() {
  if (!window.isAdmin) return;
  try {
    const c = await api('/api/pending-counts');
    setNavBadge('conn', c.requests);
    setNavBadge('kb', c.kb);
  } catch {}
}

// system status (admins only)
async function loadHealth() {
  if (!window.isAdmin) return;
  try {
    const rows = await api('/api/health/connectors');
    document.getElementById('healthCard').style.display = 'block';
    document.querySelector('#healthTable tbody').innerHTML = rows.map(r => {
      let tag, note = '';
      if (!r.connected) { tag = '<span class="tag src">not connected</span>'; }
      else if (r.last_error) { tag = '<span class="tag" style="background:#fee2e2;color:#b91c1c">error</span>'; note = r.last_error; }
      else if (r.backfill_done === false) { tag = '<span class="tag pending">backfilling</span>'; }
      else if (r.stale) { tag = '<span class="tag pending">stale</span>'; note = 'no sync in 90+ min'; }
      else { tag = '<span class="tag approved">ok</span>'; }
      return `<tr><td><b>${esc(r.label)}</b></td><td>${tag}</td>
        <td>${r.last_run ? new Date(r.last_run).toLocaleString() : '—'}</td>
        <td>${r.cached != null ? r.cached.toLocaleString() : '—'}</td>
        <td style="color:var(--muted);font-size:12px">${esc(note)}</td></tr>`;
    }).join('');
  } catch {}
}

// members (admins only)
const inviteUrl = token => `${location.origin}/login.html?invite=${token}`;
async function copyInvite(token, btn) {
  try { await navigator.clipboard.writeText(inviteUrl(token)); const t = btn.textContent; btn.textContent = '✓ Copied'; setTimeout(() => btn.textContent = t, 1500); }
  catch { prompt('Copy this invite link:', inviteUrl(token)); }
}
async function loadMembers() {
  if (!window.isAdmin) return;
  try {
    const users = await api('/api/users');
    document.getElementById('membersCard').style.display = 'block';
    document.querySelector('#membersTable tbody').innerHTML = users.map(u => {
      let invite = '—';
      if (u.activated) invite = '<span style="color:var(--muted)">—</span>';
      else if (u.invite_token) {
        const expired = u.invite_expires && new Date(u.invite_expires) < new Date();
        invite = expired
          ? `<span class="tag src">expired</span> <button class="btn" style="margin:0;padding:3px 10px;font-size:12px" onclick="regenInvite('${esc(u.email)}')">New link</button>`
          : `<button class="btn" style="margin:0;padding:3px 10px;font-size:12px" onclick="copyInvite('${esc(u.invite_token)}',this)">📋 Copy link</button>
             <button class="btn" style="margin:0;padding:3px 10px;font-size:12px;background:#fff;border:1px solid var(--line);box-shadow:none" onclick="regenInvite('${esc(u.email)}')">↻</button>`;
      }
      const canRemove = u.email !== window.myEmail;
      const remove = canRemove
        ? `<button class="btn" style="margin:0;padding:3px 10px;font-size:12px;background:#fff;color:var(--red);border:1px solid var(--line);box-shadow:none" onclick="removeUser('${esc(u.email)}')">Remove</button>`
        : '<span style="color:var(--muted);font-size:12px">you</span>';
      const ship = u.role === 'admin'
        ? '<span style="color:var(--muted);font-size:12px">✓ (admin)</span>'
        : `<button class="btn" style="margin:0;padding:3px 10px;font-size:12px;${u.shipping ? '' : 'background:#fff;border:1px solid var(--line);box-shadow:none;color:var(--muted)'}" onclick="toggleShipping('${esc(u.email)}',${u.shipping ? 'false' : 'true'})">${u.shipping ? '🚢 On' : 'Off'}</button>`;
      return `<tr><td><b>${esc(u.email)}</b></td>
       <td><span class="tag ${u.role === 'admin' ? 'date' : 'src'}">${esc(u.role)}</span></td>
       <td>${ship}</td>
       <td><span class="tag ${u.activated ? 'approved' : 'pending'}">${u.activated ? 'active' : 'awaiting activation'}</span></td>
       <td>${invite}</td><td>${remove}</td></tr>`;
    }).join('');
  } catch {}
}
async function toggleShipping(email, on) {
  try { await api('/api/users/shipping', {method:'POST', body: JSON.stringify({ email, shipping: on })}); loadMembers(); }
  catch (e) { toast(e.message); }
}
async function removeUser(email) {
  if (!confirm(`Remove ${email}? Their account and password are deleted. You can re-add them to send a fresh invite.`)) return;
  try {
    await api('/api/users/remove', {method:'POST', body: JSON.stringify({ email })});
    document.getElementById('uInvite').style.display = 'none';
    loadMembers();
  } catch (e) { document.getElementById('uErr').textContent = e.message; }
}
async function regenInvite(email) {
  try {
    const u = await api('/api/users/invite', {method:'POST', body: JSON.stringify({ email })});
    showInvite(u);
    loadMembers();
  } catch (e) { document.getElementById('uErr').textContent = e.message; }
}
function showInvite(u) {
  const box = document.getElementById('uInvite');
  if (!u.invite_token) { box.style.display = 'none'; return; }
  box.style.display = 'block';
  box.innerHTML = `Invite link for <b>${esc(u.email)}</b> (single-use, expires in 7 days):<br>
    <code style="word-break:break-all;font-size:12px">${esc(inviteUrl(u.invite_token))}</code>
    <button class="btn" style="margin:6px 0 0;padding:4px 12px;font-size:12px" onclick="copyInvite('${esc(u.invite_token)}',this)">📋 Copy</button>`;
}
async function addUser() {
  const el = i => document.getElementById(i);
  el('uErr').textContent = '';
  try {
    const u = await api('/api/users', {method:'POST', body: JSON.stringify({ email: el('uEmail').value.trim(), role: el('uRole').value })});
    el('uEmail').value = '';
    showInvite(u);
    loadMembers();
  } catch (e) { el('uErr').textContent = e.message; }
}

// requests
async function loadRequests() {
  const reqs = await api('/api/requests');
  const card = document.getElementById('reqCard');
  card.style.display = reqs.length ? 'block' : 'none';
  document.getElementById('reqList').innerHTML = reqs.map(r => `
    <div class="evt"><div class="pin">${r.status === 'pending' ? '📨' : r.status === 'approved' ? '✅' : '🚫'}</div><div style="flex:1">
      <div class="t">${esc(r.service)} <span class="tag ${r.status === 'approved' ? 'approved' : r.status === 'pending' ? 'pending' : 'src'}">${esc(r.status)}</span></div>
      <div>${esc(r.reason)}</div>
      <div class="m">by ${esc(r.requested_by)} · ${esc(String(r.created_at).slice(0, 10))}${r.decided_by ? ` · decided by ${esc(r.decided_by)}` : ''}</div>
    </div>
    ${r.status === 'pending' ? `<div>
      <button class="btn" style="margin:0;padding:5px 12px" onclick="decideReq(${r.id},'approved')">Approve</button>
      <button class="btn" style="margin:0;padding:5px 12px;background:#fff;color:var(--red);border:1px solid var(--line);box-shadow:none" onclick="decideReq(${r.id},'rejected')">Reject</button>
    </div>` : ''}</div>`).join('');
}
async function decideReq(id, decision) {
  const el = i => document.getElementById(i);
  el('rqErr').textContent = '';
  try {
    await api(`/api/requests/${id}/decision`, {method:'POST', body: JSON.stringify({ decision, admin_password: el('rqPw').value })});
    loadRequests(); loadBadges();
  } catch (e) { el('rqErr').textContent = e.message; }
}

// inline connector chat (same assistant, own thread)
const connHistory = [];
function connAppend(role, text) {
  const d = document.createElement('div');
  d.className = 'msg ' + role;
  d.textContent = text;
  const log = document.getElementById('connLog');
  log.appendChild(d);
  log.scrollTop = 1e9;
  return d;
}
let connBusy = false;
async function connSend() {
  if (connBusy) return;
  const input = document.getElementById('connInput');
  const text = input.value.trim();
  if (!text) return;
  input.value = '';
  connAppend('user', text);
  connHistory.push({ role: 'user', content: text });
  const thinking = connAppend('assistant', '…');
  connBusy = true;
  try {
    const r = await api('/api/assistant', {method:'POST', body: JSON.stringify({ messages: connHistory })});
    thinking.textContent = r.reply;
    if (r.configured !== false) connHistory.push({ role: 'assistant', content: r.reply });
    await loadConnectorTypes(); // the assistant may have created a new form
    loadConnectors(); loadRequests();
  } catch (e) { thinking.textContent = '⚠️ ' + e.message; }
  finally { connBusy = false; }
}
document.getElementById('connInput').addEventListener('keydown', e => { if (e.key === 'Enter') connSend(); });

// ---------- assistant ----------
const aiHistory = [];
const aiPanel = document.getElementById('aiPanel');
function aiOpen() {
  aiPanel.classList.add('open');
  if (!aiHistory.length) {
    aiAppend('assistant', 'Hi! I\'m the brain\'s assistant. Ask me about the data ("refund tickets closed this week"), how to add connectors, or log an event. What do you need?');
  }
}
document.getElementById('aiFab').onclick = () => aiPanel.classList.contains('open') ? aiPanel.classList.remove('open') : aiOpen();
document.getElementById('aiClose').onclick = () => aiPanel.classList.remove('open');
document.getElementById('aiInput').addEventListener('keydown', e => { if (e.key === 'Enter') aiSend(); });
document.getElementById('askInput').addEventListener('keydown', e => { if (e.key === 'Enter') askBrain(); });
async function sendDailyReport(btn) {
  const old = btn.textContent; btn.disabled = true; btn.textContent = '⏳ Sending…';
  try { await api('/api/report/daily', {method:'POST', body:'{}'}); btn.textContent = '✅ Posted to Slack'; }
  catch (e) { btn.textContent = '⚠️ ' + e.message; }
  finally { setTimeout(() => { btn.disabled = false; btn.textContent = old; }, 4000); }
}
function askBrain() {
  const q = document.getElementById('askInput').value.trim();
  if (!q) return aiOpen();
  document.getElementById('askInput').value = '';
  aiAsk(q);
}
function aiAsk(text) {
  aiOpen();
  document.getElementById('aiInput').value = text;
  aiSend();
}
function aiAppend(role, text) {
  const d = document.createElement('div');
  d.className = 'msg ' + role;
  d.textContent = text;
  document.getElementById('aiLog').appendChild(d);
  document.getElementById('aiLog').scrollTop = 1e9;
  return d;
}
let aiBusy = false;
async function aiSend() {
  if (aiBusy) return;
  const input = document.getElementById('aiInput');
  const text = input.value.trim();
  if (!text) return;
  input.value = '';
  aiAppend('user', text);
  aiHistory.push({ role: 'user', content: text });
  const thinking = aiAppend('assistant', '…');
  aiBusy = true;
  try {
    const r = await api('/api/assistant', {method:'POST', body: JSON.stringify({ messages: aiHistory })});
    thinking.textContent = r.reply;
    if (r.configured !== false) aiHistory.push({ role: 'assistant', content: r.reply });
  } catch (e) { thinking.textContent = '⚠️ ' + e.message; }
  finally { aiBusy = false; }
}

// signed-in identity + role + sign out
window.isAdmin = false;
api('/api/auth/me').then(m => {
  const w = document.getElementById('whoami');
  if (m.email) {
    window.isAdmin = m.role === 'admin';
    window.myEmail = m.email;
    w.textContent = `👤 ${m.email}${window.isAdmin ? ' · admin' : ''} · sign out`;
    w.onclick = async () => { await api('/api/auth/logout', {method:'POST', body:'{}'}); location.href = '/login.html'; };
    if (window.isAdmin) {
      // admins act via their login — hide the password prompts
      document.getElementById('rqPw')?.closest('div')?.style.setProperty('display', 'none');
      document.getElementById('cPw')?.closest('div')?.style.setProperty('display', 'none');
      document.getElementById('reportNowWrap').style.display = 'block';
    }
    loadKbs(); // re-render with admin controls if applicable
    loadMembers();
    loadHealth();
    loadBadges();
    setInterval(loadBadges, 3 * 60 * 1000);
    // the admin check can resolve AFTER a tab was already opened (slow DB), so admin controls
    // (Import, Sync all/now, ＋ Add, edit/delete, approve/reject) would stay hidden. Re-run whichever
    // admin-gated tab is currently active so those controls appear without needing to re-click.
    if (window.isAdmin) {
      const active = (document.querySelector('.section.active')?.id || '').replace('s-', '');
      const reload = {
        fulfillment: loadFulfillment, freight: loadFreight, stock: loadStock,
        gorgias: loadGorgias, sales: loadShopify, klaviyo: loadKlaviyo, redo: loadRedo, communicator: loadCommunicator,
        kb: () => { loadKbs(); loadKbAudit(); },
        conn: () => { loadConnectorTypes(); loadConnectors(); loadRequests(); }
      };
      reload[active]?.();
    }
  }
}).catch(() => {});

// only load what the default (Overview) tab needs up front; every other tab loads its own data
// when you switch to it (see the nav handler), so we don't hammer the DB with ~13 concurrent
// queries on first paint. prefetch of other periods is deferred so it doesn't compete with the first render.
loadOverview().then(() => setTimeout(prefetchPeriods, 4000)); loadEvents(); loadImpactEvents();
openTabFromHash(); // honour a #freight (etc) deep-link on first load, e.g. from a Slack message
