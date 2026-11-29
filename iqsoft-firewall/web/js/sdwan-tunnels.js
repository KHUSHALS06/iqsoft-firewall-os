(function () {
  'use strict';

  const { h, icon, clear, toast, openModal, confirmBox, every, ms, num, errorText } = Shell;

  const $ = (id) => document.getElementById(id);
  if (!$('tunnelBody')) return;

  const POLL_MS = 3000;
  const DIRTY_KEY = 'iqsoft.tunnels.dirty';

  const state = {
    status: null,      // last /api/overlay/status
    tunnels: [],
    settings: null,    // last /api/overlay/settings
    dirty: false,
    switchBusy: false
  };

  /* ---------------- helpers ---------------- */

  async function lock(buttons, work) {
    const list = buttons.filter(Boolean);
    list.forEach((b) => { b.disabled = true; b.classList.add('busy'); });
    try {
      return await work();
    } finally {
      list.forEach((b) => { b.disabled = false; b.classList.remove('busy'); });
    }
  }

  function badge(text, kind) {
    return h('span', { class: 'badge' + (kind ? ' ' + kind : ''), text });
  }

  function failText(e) {
    if (e && e.data && typeof e.data === 'object' && e.data.message) return String(e.data.message);
    return errorText(e);
  }

  function emptyRow(columns, text) {
    return h('tr', null, h('td', { class: 'empty-row', colspan: columns, text }));
  }

  function isIPv4(text) {
    const parts = String(text).split('.');
    return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
  }

  function isCidr(text) {
    const [ip, prefix, extra] = String(text).split('/');
    return extra === undefined && isIPv4(ip) && /^\d{1,2}$/.test(prefix || '') && Number(prefix) <= 32;
  }

  function readInt(el, label, min, max, problems) {
    el.classList.remove('invalid');
    const raw = el.value.trim();
    const value = Number(raw);

    if (raw === '' || !Number.isInteger(value) || value < min || value > max) {
      el.classList.add('invalid');
      problems.push(label + ' must be a whole number from ' + min + ' to ' + max + '.');
      return null;
    }

    return value;
  }

  function flag(el, bad, message, problems) {
    el.classList.toggle('invalid', !!bad);
    if (bad) problems.push(message);
  }

  function bytes(value) {
    if (value === null || value === undefined) return '–';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let n = Number(value);
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i += 1; }
    return (i === 0 ? String(n) : n.toFixed(1)) + ' ' + units[i];
  }

  function duration(secs) {
    if (secs === null || secs === undefined) return '–';
    const s = Number(secs);
    if (s < 60) return s + ' s';
    if (s < 3600) return Math.floor(s / 60) + ' min';
    if (s < 86400) return Math.floor(s / 3600) + ' h ' + Math.floor((s % 3600) / 60) + ' min';
    return Math.floor(s / 86400) + ' d ' + Math.floor((s % 86400) / 3600) + ' h';
  }

  /* ---------------- unsaved-commit marker ---------------- */

  function loadDirty() {
    try { return sessionStorage.getItem(DIRTY_KEY) === '1'; } catch (_) { return false; }
  }

  function setDirty(value) {
    state.dirty = value;
    try {
      if (value) sessionStorage.setItem(DIRTY_KEY, '1');
      else sessionStorage.removeItem(DIRTY_KEY);
    } catch (_) {}
    renderNotices();
  }

  state.dirty = loadDirty();

  /* ---------------- notices ---------------- */

  function renderNotices() {
    const box = clear($('tnNotice'));
    const st = state.status;
    if (!st) return;

    const items = [];

    if (state.dirty) {
      items.push({
        kind: 'warn',
        title: 'Changes are saved but not live yet.',
        text: 'Press Commit to apply them.',
        action: h('button', { class: 'btn sm primary', type: 'button', onClick: commit }, 'Commit now')
      });
    }

    const usable = state.tunnels.filter((t) => t.enabled);

    if (!state.tunnels.length) {
      items.push({ kind: '', title: 'No site tunnels yet.', text: 'Press "Add tunnel" to connect this firewall to another site.' });
    } else if (st.enabled) {
      const down = usable.filter((t) => t.state === 'down');

      if (usable.length && down.length === usable.length) {
        items.push({ kind: 'bad', title: 'Every site tunnel is down.', text: 'Traffic to the other sites cannot get through until one comes back.' });
      } else if (down.length) {
        items.push({
          kind: 'warn',
          title: down.length === 1 ? '1 tunnel is down.' : down.length + ' tunnels are down.',
          text: down.map((t) => t.name).join(', ') + ' cannot be reached. Traffic uses the other tunnels.'
        });
      }
    } else {
      items.push({ kind: '', title: 'Site tunnels are switched off.', text: 'Your tunnels are saved, but nothing connects until you turn them on and commit.' });
    }

    items.forEach((item) => {
      box.append(h('div', { class: 'notice' + (item.kind ? ' ' + item.kind : '') },
        icon(item.kind === 'bad' || item.kind === 'warn' ? 'i-alert' : 'i-info'),
        h('div', null, h('b', { text: item.title }), ' ', item.text, item.action ? h('div', { class: 'btn-row' }, item.action) : null)));
    });
  }

  /* ---------------- tunnel table ---------------- */

  function stateBadge(t) {
    if (!t.enabled) return badge('Disabled', '');
    if (t.state === 'up') return badge('Connected', 'ok');
    if (t.state === 'down') return badge('Down', 'bad');
    return badge('Waiting', '');
  }

  function detailText(t) {
    const words = {
      established: 'secured', connecting: 'connecting', down: 'down',
      installed: 'ready', full: 'exchanged', forming: 'forming', unknown: '–'
    };
    const w = (v) => words[v] || '–';
    return 'Secure link: ' + w(t.ike_state) + ' · Data path: ' + w(t.child_state) + ' · Routes: ' + w(t.routing_state);
  }

  function renderTunnels() {
    $('tabCountTunnels').textContent = String(state.tunnels.length);
    const body = clear($('tunnelBody'));

    if (!state.tunnels.length) {
      body.append(emptyRow(10, 'No tunnels yet. Press "Add tunnel" to create the first one.'));
      return;
    }

    state.tunnels.forEach((t) => {
      const live = t.enabled && t.state === 'up';
      const cost = t.applied_cost && t.applied_cost !== t.ospf_cost
        ? t.ospf_cost + ' (now ' + t.applied_cost + ')'
        : String(t.ospf_cost);

      body.append(h('tr', { class: t.enabled ? '' : 'is-off' },
        h('td', null,
          h('span', { class: 'state-dot ' + (t.enabled ? t.state : '') }), t.name,
          t.comment ? h('span', { class: 'sub', text: t.comment }) : null),
        h('td', { class: 'mono nowrap', text: t.remote_address }),
        h('td', { class: 'mono nowrap', text: t.inner_local }),
        h('td', null,
          stateBadge(t),
          t.enabled && t.state === 'down' && t.last_error ? h('span', { class: 'sub', text: t.last_error }) : null,
          t.enabled ? h('span', { class: 'sub', text: detailText(t) }) : null),
        h('td', { class: 'num nowrap', text: live ? ms(t.latency_ms) : '–' }),
        h('td', { class: 'num nowrap', text: live && t.loss_pct !== null && t.loss_pct !== undefined ? t.loss_pct + ' %' : '–' }),
        h('td', { class: 'num nowrap', text: live && t.jitter_ms !== null && t.jitter_ms !== undefined ? ms(t.jitter_ms) : '–' }),
        h('td', { class: 'nowrap' },
          h('span', { text: live ? '↓ ' + bytes(t.bytes_in) : '–' }),
          live ? h('span', { class: 'sub', text: '↑ ' + bytes(t.bytes_out) + ' · up ' + duration(t.uptime_secs) }) : null),
        h('td', { class: 'num nowrap', text: cost }),
        h('td', { class: 'actions' },
          h('button', { class: 'btn sm', type: 'button', onClick: () => tunnelDialog(t) }, icon('i-edit'), 'Edit'),
          h('button', { class: 'btn sm danger', type: 'button', onClick: () => deleteTunnel(t) }, icon('i-trash'), 'Delete'))));
    });
  }

  async function deleteTunnel(t) {
    const ok = await confirmBox('Delete the tunnel "' + t.name + '"? This cannot be undone.', { ok: 'Delete', danger: true, title: 'Delete tunnel' });
    if (!ok) return;

    try {
      await api('/api/overlay/tunnels/' + encodeURIComponent(t.id), { method: 'DELETE' });
      toast('Tunnel deleted. Press Commit to put it into effect.', 'ok');
      setDirty(true);
      await refresh();
    } catch (e) {
      toast(errorText(e), 'bad');
    }
  }

  /* ---------------- tunnel form ---------------- */

  async function tunnelDialog(tunnel) {
    const editing = !!tunnel;
    let links = [];

    try {
      const st = await api('/api/sdwan/status');
      links = (st.links || []).filter((l) => l.id !== null && l.id !== undefined);
    } catch (e) {
      toast(errorText(e), 'bad');
      return;
    }

    if (!links.length) {
      toast('Add an internet connection first on the "WAN links" tab.', 'warn');
      return;
    }

    const save = h('button', { class: 'btn primary', type: 'button' }, editing ? 'Save' : 'Add tunnel');
    const cancel = h('button', { class: 'btn', type: 'button' }, 'Cancel');

    const modal = openModal({
      title: editing ? 'Edit tunnel: ' + tunnel.name : 'Add site tunnel',
      body: $('tplTunnel').content.cloneNode(true),
      footer: [cancel, save],
      wide: true
    });

    const root = modal.root;
    const f = (id) => root.querySelector('#' + id);

    links.forEach((l) => {
      f('tfLink').append(h('option', { value: String(l.id), text: l.name + ' (' + l.interface_name + ')' }));
    });

    const base = tunnel || {
      name: '', enabled: true, link_id: links[0].id, remote_address: '', local_id: '', remote_id: '',
      auth_method: 'psk', initiate: true, inner_local: '', inner_remote: '', mtu: 1400,
      dpd_delay_secs: 10, ospf_cost: 10, comment: '', local_cert: '', local_key: '', remote_ca: ''
    };

    f('tfName').value = base.name;
    f('tfLink').value = String(base.link_id);
    f('tfRemote').value = base.remote_address;
    f('tfAuth').value = base.auth_method;
    f('tfPsk').value = '';
    f('tfCert').value = base.local_cert || '';
    f('tfKey').value = base.local_key || '';
    f('tfCa').value = base.remote_ca || '';
    f('tfLocalId').value = base.local_id || '';
    f('tfRemoteId').value = base.remote_id || '';
    f('tfInner').value = base.inner_local;
    f('tfInnerPeer').value = base.inner_remote;
    f('tfMtu').value = base.mtu;
    f('tfDpd').value = base.dpd_delay_secs;
    f('tfCost').value = base.ospf_cost;
    f('tfComment').value = base.comment || '';
    f('tfInitiate').checked = !!base.initiate;
    f('tfEnabled').checked = !!base.enabled;

    if (editing && tunnel.psk_set) f('tfPskHelp').textContent = 'A secret is already saved. Leave this empty to keep it.';

    function showAuth() {
      const cert = f('tfAuth').value === 'cert';
      f('tfPskBlock').hidden = cert;
      f('tfCertBlock').hidden = !cert;
    }

    showAuth();
    f('tfAuth').addEventListener('change', showAuth);

    root.addEventListener('input', (ev) => { if (ev.target.classList) ev.target.classList.remove('invalid'); });
    cancel.addEventListener('click', modal.close);

    save.addEventListener('click', async () => {
      modal.setError('');
      const problems = [];

      const name = f('tfName').value.trim();
      flag(f('tfName'), !name, 'Enter a name for the tunnel.', problems);

      const remote = f('tfRemote').value.trim();
      flag(f('tfRemote'), !isIPv4(remote), 'The other site\'s address must be an IPv4 address such as 203.0.113.10.', problems);

      const inner = f('tfInner').value.trim();
      flag(f('tfInner'), !isCidr(inner), 'This side\'s tunnel address needs a prefix, for example 10.255.0.1/30.', problems);

      const innerPeer = f('tfInnerPeer').value.trim();
      flag(f('tfInnerPeer'), !isIPv4(innerPeer), 'The other side\'s tunnel address must be an IPv4 address such as 10.255.0.2.', problems);

      const mtu = readInt(f('tfMtu'), 'The packet size', 1280, 1500, problems);
      const dpd = readInt(f('tfDpd'), 'The keepalive time', 2, 300, problems);
      const cost = readInt(f('tfCost'), 'The path cost', 1, 60000, problems);

      const auth = f('tfAuth').value;
      const psk = f('tfPsk').value;
      const cert = f('tfCert').value.trim();
      const key = f('tfKey').value.trim();
      const ca = f('tfCa').value.trim();

      if (auth === 'psk') {
        const needed = !editing || !tunnel.psk_set || tunnel.auth_method !== 'psk';
        flag(f('tfPsk'), (needed && psk === '') || (psk !== '' && psk.length < 16),
          'The shared secret must be at least 16 characters.', problems);
      } else {
        flag(f('tfCert'), !cert, 'Enter the certificate file name.', problems);
        flag(f('tfKey'), !key, 'Enter the private key file name.', problems);
        flag(f('tfCa'), !ca, 'Enter the file name of the other site\'s authority certificate.', problems);
      }

      if (problems.length) {
        modal.setError(problems[0]);
        return;
      }

      const body = {
        name,
        enabled: f('tfEnabled').checked,
        link_id: Number(f('tfLink').value),
        remote_address: remote,
        local_id: f('tfLocalId').value.trim() || null,
        remote_id: f('tfRemoteId').value.trim() || null,
        auth_method: auth,
        initiate: f('tfInitiate').checked,
        inner_local: inner,
        inner_remote: innerPeer,
        mtu,
        dpd_delay_secs: dpd,
        ospf_cost: cost,
        comment: f('tfComment').value.trim() || null
      };

      if (auth === 'psk') {
        if (psk !== '') body.psk = psk;
      } else {
        body.local_cert = cert;
        body.local_key = key;
        body.remote_ca = ca;
      }

      try {
        await lock([save], () => api(
          editing ? '/api/overlay/tunnels/' + encodeURIComponent(tunnel.id) : '/api/overlay/tunnels',
          { method: editing ? 'PUT' : 'POST', body }));
      } catch (e) {
        modal.setError(errorText(e));
        return;
      }

      modal.close();
      toast((editing ? 'Tunnel saved.' : 'Tunnel added.') + ' Press Commit to put it into effect.', 'ok');
      setDirty(true);
      await refresh();
    });
  }

  /* ---------------- site settings ---------------- */

  function fillSettings(s) {
    $('tnSite').value = s.site_name || '';
    $('tnRouter').value = s.router_id || '';
    $('tnNetworks').value = (s.advertised_networks || []).join('\n');
    $('tnHello').value = s.ospf_hello_secs;
    $('tnDead').value = s.ospf_dead_secs;
    $('tnEnabled').checked = !!s.enabled;
  }

  async function loadSettings() {
    state.settings = await api('/api/overlay/settings');
    fillSettings(state.settings);
  }

  /* The server replaces the whole settings record, so every field is sent each time. */
  function settingsBody(enabled) {
    const problems = [];

    const site = $('tnSite').value.trim();
    flag($('tnSite'), !site, 'Enter a name for this site.', problems);

    const router = $('tnRouter').value.trim();
    flag($('tnRouter'), router !== '' && !isIPv4(router), 'The site ID must look like an IPv4 address, for example 10.0.0.1.', problems);

    const networks = $('tnNetworks').value.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
    const badNet = networks.find((n) => !isCidr(n));
    flag($('tnNetworks'), !!badNet, 'Each local network needs a prefix, for example 192.168.10.0/24 (not: ' + badNet + ').', problems);

    const hello = readInt($('tnHello'), 'The hello time', 1, 60, problems);
    const dead = readInt($('tnDead'), 'The dead time', 2, 240, problems);
    if (hello !== null && dead !== null && dead <= hello) {
      $('tnDead').classList.add('invalid');
      problems.push('The dead time must be longer than the hello time.');
    }

    if (problems.length) return { problems };

    const s = state.settings || {};
    return {
      body: {
        enabled,
        site_name: site,
        router_id: router || null,
        ospf_area: s.ospf_area || '0.0.0.0',
        advertised_networks: networks,
        ospf_hello_secs: hello,
        ospf_dead_secs: dead
      }
    };
  }

  async function saveSettings() {
    const built = settingsBody($('tnEnabled').checked);
    if (built.problems) { toast(built.problems[0], 'bad'); return; }

    try {
      await lock([$('btnSaveSite')], () => api('/api/overlay/settings', { method: 'PUT', body: built.body }));
      state.settings = built.body;
      toast('Saved. Press Commit to put it into effect.', 'ok');
      setDirty(true);
    } catch (e) {
      toast(errorText(e), 'bad');
    }

    await refresh();
  }

  async function switchOnOff() {
    const want = $('tnEnabled').checked;
    const built = settingsBody(want);

    if (built.problems) {
      $('tnEnabled').checked = !want;
      toast(built.problems[0], 'bad');
      return;
    }

    state.switchBusy = true;

    try {
      await api('/api/overlay/settings', { method: 'PUT', body: built.body });
      state.settings = built.body;
      toast('Site tunnels ' + (want ? 'switched on' : 'switched off') + '. Press Commit to put it into effect.', 'ok');
      setDirty(true);
    } catch (e) {
      $('tnEnabled').checked = !want;
      toast(errorText(e), 'bad');
    } finally {
      state.switchBusy = false;
    }

    await refresh();
  }

  /* ---------------- actions ---------------- */

  async function commit() {
    const ok = await confirmBox(
      'Apply the saved tunnel configuration now? Connections to the other sites are rebuilt. If it cannot be applied, the previous setup is kept.',
      { ok: 'Commit', title: 'Commit site tunnels' }
    );
    if (!ok) return;

    try {
      const result = await lock([$('btnTnCommit')], () => api('/api/overlay/commit', { method: 'POST' }));
      toast(result && result.message ? result.message : 'Committed.', 'ok');
      setDirty(false);
    } catch (e) {
      toast(failText(e), 'bad');
    }

    await refresh();
  }

  async function rollback() {
    const ok = await confirmBox(
      'Go back to the previous committed tunnel configuration? Connections to the other sites are rebuilt.',
      { ok: 'Roll back', danger: true, title: 'Roll back site tunnels' }
    );
    if (!ok) return;

    try {
      const result = await lock([$('btnTnRollback')], () => api('/api/overlay/rollback', { method: 'POST' }));
      toast(result && result.message ? result.message : 'Rolled back.', 'ok');
    } catch (e) {
      toast(failText(e), 'bad');
    }

    await Promise.all([refresh(), loadSettings().catch(() => {})]);
  }

  async function probeNow() {
    try {
      const r = await lock([$('btnTnProbe')], () => api('/api/overlay/probe', { method: 'POST' }));
      toast('Checked ' + num(r.checked) + (r.checked === 1 ? ' tunnel.' : ' tunnels.') + (r.changed ? ' ' + r.changed + ' changed state.' : ''), 'ok');
    } catch (e) {
      toast(errorText(e), 'bad');
    }

    await refresh();
  }

  /* ---------------- polling ---------------- */

  function renderStats(st) {
    $('tnUp').textContent = num(st.tunnels_up);
    $('tnDown').textContent = num(st.tunnels_down);
    $('tnUnknown').textContent = num(st.tunnels_unknown);
    $('tnTotal').textContent = num(st.tunnels_total);
  }

  function applyStatus(st) {
    state.status = st;
    state.tunnels = st.tunnels || [];

    renderStats(st);
    if (!state.switchBusy) $('tnEnabled').checked = !!st.enabled;
    $('tnSwHelp').textContent = st.enabled
      ? 'On. Tunnels are kept up and checked all the time.'
      : 'Off. Needs a site ID and at least one enabled tunnel.';
    renderNotices();

    // The live figures change on every poll, so the table is always redrawn (it is small).
    renderTunnels();
  }

  async function refresh() {
    try {
      applyStatus(await api('/api/overlay/status'));
    } catch (_) {
      /* the page header already shows the connection light */
    }
  }

  /* ---------------- wiring ---------------- */

  $('btnAddTunnel').addEventListener('click', () => tunnelDialog(null));
  $('btnSaveSite').addEventListener('click', saveSettings);
  $('tnEnabled').addEventListener('change', switchOnOff);
  $('btnTnCommit').addEventListener('click', commit);
  $('btnTnRollback').addEventListener('click', rollback);
  $('btnTnProbe').addEventListener('click', probeNow);

  loadSettings().catch(() => {});
  every(refresh, POLL_MS);
})();
