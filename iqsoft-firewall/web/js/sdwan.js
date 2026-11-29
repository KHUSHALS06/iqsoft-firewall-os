(function () {
  'use strict';

  const { h, icon, clear, toast, openModal, confirmBox, every, tabs, live, ago, ms, num, errorText } = Shell;

  const $ = (id) => document.getElementById(id);
  const POLL_MS = 3000;
  const DIRTY_KEY = 'iqsoft.sdwan.dirty';
  const OV_DIRTY_KEY = 'iqsoft.overlay.dirty';

  const frame = Shell.mount({
    active: 'sdwan',
    title: 'SD-WAN',
    subtitle: 'Use several internet connections and fail over automatically',
    content: $('page')
  });
  if (!frame) return;

  const state = {
    status: null,        // last /api/sdwan/status
    links: [],           // status.links, with live health
    rules: [],
    apps: [],            // status.apps: the ready-made application choices
    rulesLoaded: false,
    linkKey: '',         // settings of the links as last drawn, so the table is only redrawn when they change
    tab: 'overview',
    switchBusy: false,
    dirty: false,        // saved changes that a commit has not put into effect yet
    ov: {
      status: null,      // last /api/overlay/status
      settings: null,    // last /api/overlay/settings (what is saved, not what is typed)
      tunnels: [],
      dirty: false,      // saved overlay changes that an overlay commit has not put into effect yet
      switchBusy: false
    }
  };

  const btnRefresh = h('button', { class: 'icon-square', type: 'button', 'aria-label': 'Refresh now', title: 'Refresh now' },
    icon('i-refresh'));
  frame.tools.append(btnRefresh);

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

  /* Commit and rollback answer with {"status":"error","message":...}, other calls with {"error":...}. */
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

  function isNetwork(text) {
    const [ip, prefix, extra] = String(text).split('/');
    if (extra !== undefined || !isIPv4(ip)) return false;
    if (prefix === undefined) return true;
    return /^\d{1,2}$/.test(prefix) && Number(prefix) <= 32;
  }

  /* Reads a whole number from a field, marking the field when it is wrong. */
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

  function loadOvDirty() {
    try { return sessionStorage.getItem(OV_DIRTY_KEY) === '1'; } catch (_) { return false; }
  }

  function setOvDirty(value) {
    state.ov.dirty = value;
    try {
      if (value) sessionStorage.setItem(OV_DIRTY_KEY, '1');
      else sessionStorage.removeItem(OV_DIRTY_KEY);
    } catch (_) {}
    renderNotices();
  }

  state.ov.dirty = loadOvDirty();

  /* ---------------- notices ---------------- */

  function renderNotices() {
    const box = clear($('notice'));
    const st = state.status;
    if (!st) return;

    const items = [];

    if (state.dirty) {
      items.push({
        kind: 'warn',
        title: 'Changes are saved but not live yet.',
        text: 'Press Commit to apply them to the firewall.',
        action: h('button', { class: 'btn sm primary', type: 'button', onClick: commit }, 'Commit now')
      });
    }

    const usable = state.links.filter((l) => l.enabled);

    if (!state.links.length) {
      items.push({ kind: '', title: 'No WAN links yet.', text: 'Start on the "WAN links" tab by adding each of your internet connections.' });
    } else if (st.enabled) {
      const down = usable.filter((l) => l.state === 'down');

      if (usable.length && down.length === usable.length) {
        items.push({ kind: 'bad', title: 'Every link is down.', text: 'No connection answers its checks, so traffic cannot leave until one comes back.' });
      } else if (down.length) {
        items.push({
          kind: 'warn',
          title: down.length === 1 ? '1 link is down.' : down.length + ' links are down.',
          text: down.map((l) => l.name).join(', ') + (down.length === 1 ? ' has' : ' have') + ' stopped answering. Traffic is using the other links.'
        });
      }
    } else {
      items.push({ kind: '', title: 'SD-WAN is switched off.', text: 'Your links are saved, but nothing is checked or routed until you turn it on and commit.' });
    }

    if (state.ov.dirty) {
      items.push({
        kind: 'warn',
        title: 'Overlay changes are saved but not live yet.',
        text: 'Press Commit on the Overlay tab to set up the tunnels.',
        action: h('button', { class: 'btn sm primary', type: 'button', onClick: ovCommit }, 'Commit overlay')
      });
    }

    const ovs = state.ov.status;

    if (ovs && ovs.enabled) {
      const active = state.ov.tunnels.filter((t) => t.enabled);
      const ovDown = active.filter((t) => t.state === 'down');

      if (active.length && ovDown.length === active.length) {
        items.push({ kind: 'bad', title: 'Every overlay tunnel is down.', text: 'The other sites cannot be reached until a tunnel comes back.' });
      } else if (ovDown.length) {
        items.push({
          kind: 'warn',
          title: ovDown.length === 1 ? '1 overlay tunnel is down.' : ovDown.length + ' overlay tunnels are down.',
          text: ovDown.map((t) => t.name).join(', ') + ' stopped answering. Traffic uses the other tunnels where there are any.'
        });
      }
    }

    items.forEach((item) => {
      box.append(h('div', { class: 'notice' + (item.kind ? ' ' + item.kind : '') },
        icon(item.kind === 'bad' || item.kind === 'warn' ? 'i-alert' : 'i-info'),
        h('div', null, h('b', { text: item.title }), ' ', item.text, item.action ? h('div', { class: 'btn-row' }, item.action) : null)));
    });
  }

  /* ---------------- overview ---------------- */

  function renderStats(st) {
    $('stUp').textContent = num(st.links_up);
    $('stDown').textContent = num(st.links_down);
    $('stUnknown').textContent = num(st.links_unknown);
    $('stRules').textContent = num(st.rules_total);
  }

  function renderSwitch(st) {
    if (!state.switchBusy) $('swEnabled').checked = !!st.enabled;
    $('swHelp').textContent = st.enabled
      ? 'On. Links are checked and traffic follows your rules.'
      : 'Off. Needs at least one enabled WAN link.';
  }

  function stateBadge(link) {
    if (!link.enabled) return badge('Disabled', '');
    if (link.state === 'up') return badge('Up', 'ok');
    if (link.state === 'down') return badge('Down', 'bad');
    return badge('Not checked', '');
  }

  function renderHealth() {
    const body = clear($('healthBody'));

    if (!state.links.length) {
      body.append(emptyRow(8, 'No links yet.'));
      return;
    }

    state.links.forEach((l) => {
      const checked = l.enabled && l.last_check;

      body.append(h('tr', { class: l.enabled ? '' : 'is-off' },
        h('td', null, h('span', { class: 'state-dot ' + (l.enabled ? l.state : '') }), l.name),
        h('td', { class: 'mono nowrap', text: l.interface_name }),
        h('td', null,
          stateBadge(l),
          l.enabled && l.state === 'down' && l.last_error ? h('span', { class: 'sub', text: l.last_error }) : null),
        h('td', { class: 'num nowrap', text: checked && l.state !== 'down' ? ms(l.latency_ms) : '–' }),
        h('td', { class: 'num nowrap', text: checked && l.loss_pct !== null && l.loss_pct !== undefined ? l.loss_pct + ' %' : '–' }),
	h('td', { class: 'num nowrap', text: checked && l.state !== 'down' && l.jitter_ms !== null && l.jitter_ms !== undefined ? ms(l.jitter_ms) : '–' }),
        h('td', { class: 'nowrap', text: l.enabled ? ago(l.last_check) : '–' }),
        h('td', { class: 'nowrap', text: l.last_change ? ago(l.last_change) : '–' })));
    });
  }

  /* ---------------- WAN links tab ---------------- */

  function linkConfigKey(list) {
    return JSON.stringify(list.map((l) => [
      l.id, l.name, l.interface_name, l.gateway, l.enabled, l.priority, l.weight, l.probe_target,
      l.probe_interval_secs, l.probe_timeout_secs, l.fail_threshold, l.recover_threshold, l.comment
    ]));
  }

  function renderLinks() {
    $('tabCountLinks').textContent = String(state.links.length);
    const body = clear($('linkBody'));

    if (!state.links.length) {
      body.append(emptyRow(8, 'No links yet. Press "Add link" to create the first one.'));
      return;
    }

    state.links.forEach((l) => {
      body.append(h('tr', { class: l.enabled ? '' : 'is-off' },
        h('td', null, l.name, l.comment ? h('span', { class: 'sub', text: l.comment }) : null),
        h('td', { class: 'mono nowrap', text: l.interface_name }),
        h('td', { class: 'mono nowrap', text: l.gateway || '–' }),
        h('td', { class: 'num', text: l.priority }),
        h('td', { class: 'num', text: l.weight }),
        h('td', null,
          h('span', { class: 'mono', text: l.probe_target }),
          h('span', { class: 'sub', text: 'every ' + l.probe_interval_secs + ' s · wait ' + l.probe_timeout_secs + ' s · down after ' + l.fail_threshold + ' misses' })),
        h('td', null, l.enabled ? badge('In use', 'ok') : badge('Off', '')),
        h('td', { class: 'actions' },
          h('button', { class: 'btn sm', type: 'button', onClick: () => linkDialog(l) }, icon('i-edit'), 'Edit'),
          h('button', { class: 'btn sm danger', type: 'button', onClick: () => deleteLink(l) }, icon('i-trash'), 'Delete'))));
    });
  }

  async function deleteLink(l) {
    const ok = await confirmBox('Delete the link "' + l.name + '"? This cannot be undone.', { ok: 'Delete', danger: true, title: 'Delete link' });
    if (!ok) return;

    try {
      await api('/api/sdwan/links/' + encodeURIComponent(l.id), { method: 'DELETE' });
      toast('Link deleted. Press Commit to put it into effect.', 'ok');
      setDirty(true);
      await refresh(true);
      if (state.rulesLoaded) renderRules();
    } catch (e) {
      toast(errorText(e), 'bad');
    }
  }

  function linkDialog(link) {
    const editing = !!link;
    const save = h('button', { class: 'btn primary', type: 'button' }, editing ? 'Save' : 'Add link');
    const cancel = h('button', { class: 'btn', type: 'button' }, 'Cancel');

    const modal = openModal({
      title: editing ? 'Edit link: ' + link.name : 'Add WAN link',
      body: $('tplLink').content.cloneNode(true),
      footer: [cancel, save],
      wide: true
    });

    const root = modal.root;
    const f = (id) => root.querySelector('#' + id);

    const base = link || {
      name: '', interface_name: '', gateway: '', enabled: true, priority: 10, weight: 1,
      probe_target: '1.1.1.1', probe_interval_secs: 5, probe_timeout_secs: 2,
      fail_threshold: 3, recover_threshold: 2, comment: ''
    };

    f('lfName').value = base.name;
    f('lfInterface').value = base.interface_name;
    f('lfGateway').value = base.gateway || '';
    f('lfTarget').value = base.probe_target;
    f('lfPriority').value = base.priority;
    f('lfWeight').value = base.weight;
    f('lfInterval').value = base.probe_interval_secs;
    f('lfTimeout').value = base.probe_timeout_secs;
    f('lfFail').value = base.fail_threshold;
    f('lfRecover').value = base.recover_threshold;
    f('lfComment').value = base.comment || '';
    f('lfEnabled').checked = !!base.enabled;

    root.addEventListener('input', (ev) => { if (ev.target.classList) ev.target.classList.remove('invalid'); });
    root.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && ev.target.tagName === 'INPUT' && ev.target.type !== 'checkbox') {
        ev.preventDefault();
        save.click();
      }
    });

    cancel.addEventListener('click', modal.close);

    save.addEventListener('click', async () => {
      modal.setError('');
      const problems = [];

      const name = f('lfName').value.trim();
      flag(f('lfName'), !name, 'Enter a name for the link.', problems);

      const iface = f('lfInterface').value.trim();
      flag(f('lfInterface'), !/^[A-Za-z0-9_.-]{1,15}$/.test(iface),
        'The interface name can use letters, digits, "_", "." and "-" (up to 15 characters), for example eth0.', problems);

      const gateway = f('lfGateway').value.trim();
      flag(f('lfGateway'), gateway !== '' && !isIPv4(gateway), 'The gateway must be an IPv4 address such as 203.0.113.1, or empty.', problems);

      const target = f('lfTarget').value.trim();
      flag(f('lfTarget'), !isIPv4(target), 'The address to ping must be an IPv4 address such as 1.1.1.1.', problems);

      const priority = readInt(f('lfPriority'), 'Priority', 1, 100, problems);
      const weight = readInt(f('lfWeight'), 'Weight', 1, 100, problems);
      const interval = readInt(f('lfInterval'), 'The check interval', 1, 3600, problems);
      const timeout = readInt(f('lfTimeout'), 'The reply wait', 1, 30, problems);
      const fail = readInt(f('lfFail'), 'The failed-check count', 1, 20, problems);
      const recover = readInt(f('lfRecover'), 'The good-check count', 1, 20, problems);

      if (problems.length) {
        modal.setError(problems[0]);
        return;
      }

      const comment = f('lfComment').value.trim();

      const body = {
        name,
        interface_name: iface,
        gateway: gateway || null,
        enabled: f('lfEnabled').checked,
        priority,
        weight,
        probe_target: target,
        probe_interval_secs: interval,
        probe_timeout_secs: timeout,
        fail_threshold: fail,
        recover_threshold: recover,
        comment: comment || null
      };

      try {
        await lock([save], () => api(
          editing ? '/api/sdwan/links/' + encodeURIComponent(link.id) : '/api/sdwan/links',
          { method: editing ? 'PUT' : 'POST', body }
        ));
      } catch (e) {
        modal.setError(errorText(e));
        return;
      }

      modal.close();
      toast((editing ? 'Link saved.' : 'Link added.') + ' Press Commit to put it into effect.', 'ok');
      setDirty(true);
      await refresh(true);
      if (state.rulesLoaded) renderRules();
    });
  }

  /* ---------------- traffic rules tab ---------------- */

  function linkName(id) {
    const l = state.links.find((x) => x.id === id);
    return l ? l : null;
  }

  function trafficLines(r) {
    const from = r.src_cidr || 'any source';
    const to = r.dst_cidr || 'any destination';
    const proto = r.protocol === 'any' ? 'any protocol' : String(r.protocol).toUpperCase();

    let ports = '';
    if (r.dport_start !== null && r.dport_start !== undefined && r.dport_end !== null && r.dport_end !== undefined) {
      ports = r.dport_start === r.dport_end
        ? ' · port ' + r.dport_start
        : ' · ports ' + r.dport_start + ' to ' + r.dport_end;
    }

    const app = appByKey(r.app);
    const kind = r.app ? (app ? app.label : String(r.app)) : proto + ports;
    const mark = r.dscp !== null && r.dscp !== undefined ? ' · priority mark ' + r.dscp : '';

    return [from + ' → ' + to, kind + mark];
  }

  function appByKey(key) {
    return key ? (state.apps || []).find((a) => a.key === key) || null : null;
  }

  function sendThrough(r) {
    if (r.strategy === 'link') {
      const l = linkName(r.link_id);
      return [l ? l.name : 'Unknown link', l ? l.interface_name : 'this link no longer exists'];
    }
    if (r.strategy === 'balance') return ['Best links', 'spread by weight'];
    return ['Fastest link', 'lowest delay and loss right now'];
  }

  function renderRules() {
    $('tabCountRules').textContent = String(state.rules.length);
    const body = clear($('ruleBody'));

    if (!state.rules.length) {
      body.append(emptyRow(7, 'No rules. All traffic uses the preferred links.'));
      return;
    }

    state.rules.forEach((r) => {
      const [line1, line2] = trafficLines(r);
      const [via, viaSub] = sendThrough(r);

      body.append(h('tr', { class: r.enabled ? '' : 'is-off' },
        h('td', { class: 'num', text: r.position }),
        h('td', null, r.name, r.comment ? h('span', { class: 'sub', text: r.comment }) : null),
        h('td', null, h('span', { class: 'mono', text: line1 }), h('span', { class: 'sub', text: line2 })),
        h('td', null, via, h('span', { class: 'sub', text: viaSub })),
        h('td', null, r.strategy === 'link'
          ? (r.on_link_down === 'block' ? badge('Block traffic', 'bad') : badge('Use other links', 'info'))
          : '–'),
        h('td', null, r.enabled ? badge('Active', 'ok') : badge('Off', '')),
        h('td', { class: 'actions' },
          h('button', { class: 'btn sm', type: 'button', onClick: () => ruleDialog(r) }, icon('i-edit'), 'Edit'),
          h('button', { class: 'btn sm danger', type: 'button', onClick: () => deleteRule(r) }, icon('i-trash'), 'Delete'))));
    });
  }

  async function loadRules() {
    state.rules = await api('/api/sdwan/rules');
    state.rulesLoaded = true;
    renderRules();
  }

  async function deleteRule(r) {
    const ok = await confirmBox('Delete the rule "' + r.name + '"?', { ok: 'Delete', danger: true, title: 'Delete rule' });
    if (!ok) return;

    try {
      await api('/api/sdwan/rules/' + encodeURIComponent(r.id), { method: 'DELETE' });
      toast('Rule deleted. Press Commit to put it into effect.', 'ok');
      setDirty(true);
      await Promise.all([loadRules(), refresh(true)]);
    } catch (e) {
      toast(errorText(e), 'bad');
    }
  }

  const STRATEGY_HELP = {
    link: 'Always use the chosen link while it is up.',
    balance: 'Spread new connections over the preferred links by their weight.',
    best_quality: 'Use whichever link has the lowest delay and packet loss at the moment.'
  };

  function ruleDialog(rule) {
    const editing = !!rule;
    const save = h('button', { class: 'btn primary', type: 'button' }, editing ? 'Save' : 'Add rule');
    const cancel = h('button', { class: 'btn', type: 'button' }, 'Cancel');

    const modal = openModal({
      title: editing ? 'Edit rule: ' + rule.name : 'Add traffic rule',
      body: $('tplRule').content.cloneNode(true),
      footer: [cancel, save],
      wide: true
    });

    const root = modal.root;
    const f = (id) => root.querySelector('#' + id);

    const nextPosition = state.rules.length
      ? Math.min(9999, Math.max(...state.rules.map((r) => r.position)) + 10)
      : 100;

    const base = rule || {
      name: '', enabled: true, position: nextPosition, src_cidr: '', dst_cidr: '', protocol: 'any',
      app: null, dscp: null,
      dport_start: null, dport_end: null, strategy: 'link', link_id: null, on_link_down: 'fallback', comment: ''
    };

    const appSelect = f('rfApp');
    (state.apps || []).forEach((a) => appSelect.append(h('option', { value: a.key, text: a.label })));
    if (base.app && !appByKey(base.app)) appSelect.append(h('option', { value: base.app, text: String(base.app) }));

    // A mark set some other way (the API) still shows up and survives a save.
    const dscpSelect = f('rfDscp');
    if (base.dscp !== null && base.dscp !== undefined && !Array.from(dscpSelect.options).some((o) => o.value === String(base.dscp))) {
      dscpSelect.append(h('option', { value: String(base.dscp), text: 'Mark ' + base.dscp }));
    }

    const linkSelect = f('rfLink');
    state.links.forEach((l) => linkSelect.append(h('option', { value: String(l.id), text: l.name + ' (' + l.interface_name + ')' })));
    if (!state.links.length) {
      linkSelect.append(h('option', { value: '', text: 'No links yet' }));
      linkSelect.disabled = true;
    }

    f('rfName').value = base.name;
    f('rfPosition').value = base.position;
    f('rfSrc').value = base.src_cidr || '';
    f('rfDst').value = base.dst_cidr || '';
    appSelect.value = base.app || '';
    dscpSelect.value = base.dscp === null || base.dscp === undefined ? '' : String(base.dscp);
    f('rfProtocol').value = base.protocol;
    f('rfPortStart').value = base.dport_start === null || base.dport_start === undefined ? '' : base.dport_start;
    f('rfPortEnd').value = base.dport_end === null || base.dport_end === undefined ? '' : base.dport_end;
    f('rfStrategy').value = base.strategy;
    if (base.link_id !== null && base.link_id !== undefined) linkSelect.value = String(base.link_id);
    f('rfOnDown').value = base.on_link_down;
    f('rfComment').value = base.comment || '';
    f('rfEnabled').checked = !!base.enabled;

    function syncFields() {
      const protocol = f('rfProtocol').value;
      const strategy = f('rfStrategy').value;
      const app = appByKey(appSelect.value);
      f('rfAppHelp').textContent = app
        ? 'Matches ' + app.description + '.'
        : 'Fills in the protocol and ports for you.';
      f('rfProtocolBox').hidden = !!appSelect.value;
      f('rfPortsBox').hidden = !!appSelect.value || (protocol !== 'tcp' && protocol !== 'udp');
      f('rfLinkBox').hidden = strategy !== 'link';
      f('rfDownBox').hidden = strategy !== 'link';
      f('rfStrategyHelp').textContent = STRATEGY_HELP[strategy] || '';
    }
    syncFields();

    appSelect.addEventListener('change', syncFields);
    f('rfProtocol').addEventListener('change', syncFields);
    f('rfStrategy').addEventListener('change', syncFields);
    root.addEventListener('input', (ev) => { if (ev.target.classList) ev.target.classList.remove('invalid'); });
    root.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && ev.target.tagName === 'INPUT' && ev.target.type !== 'checkbox') {
        ev.preventDefault();
        save.click();
      }
    });

    cancel.addEventListener('click', modal.close);

    save.addEventListener('click', async () => {
      modal.setError('');
      const problems = [];

      const name = f('rfName').value.trim();
      flag(f('rfName'), !name, 'Enter a name for the rule.', problems);

      const position = readInt(f('rfPosition'), 'Position', 1, 9999, problems);

      const src = f('rfSrc').value.trim();
      flag(f('rfSrc'), src !== '' && !isNetwork(src), 'The "from" network must look like 192.168.10.0/24 (or a single address), or be empty.', problems);

      const dst = f('rfDst').value.trim();
      flag(f('rfDst'), dst !== '' && !isNetwork(dst), 'The "to" network must look like 8.8.8.0/24 (or a single address), or be empty.', problems);

      const app = appSelect.value || null;
      const dscp = dscpSelect.value === '' ? null : Number(dscpSelect.value);
      const protocol = app ? 'any' : f('rfProtocol').value;
      const strategy = f('rfStrategy').value;

      let portStart = null;
      let portEnd = null;

      if (!app && (protocol === 'tcp' || protocol === 'udp')) {
        const a = f('rfPortStart').value.trim();
        const b = f('rfPortEnd').value.trim();

        f('rfPortStart').classList.remove('invalid');
        f('rfPortEnd').classList.remove('invalid');

        if (a !== '' || b !== '') {
          const ports = [Number(a), Number(b)];
          const good = a !== '' && b !== '' && ports.every((p) => Number.isInteger(p) && p >= 1 && p <= 65535);

          if (!good) {
            f('rfPortStart').classList.add('invalid');
            f('rfPortEnd').classList.add('invalid');
            problems.push('Enter both a first and a last port (1 to 65535), or leave both empty.');
          } else if (ports[0] > ports[1]) {
            f('rfPortStart').classList.add('invalid');
            problems.push('The first port cannot be higher than the last port.');
          } else {
            portStart = ports[0];
            portEnd = ports[1];
          }
        }
      }

      let linkId = null;

      if (strategy === 'link') {
        const chosen = Number(linkSelect.value);
        if (!state.links.length || !Number.isInteger(chosen) || linkSelect.value === '') {
          linkSelect.classList.add('invalid');
          problems.push('Add a WAN link first, then choose it here.');
        } else {
          linkId = chosen;
        }
      }

      if (problems.length) {
        modal.setError(problems[0]);
        return;
      }

      const comment = f('rfComment').value.trim();

      const body = {
        name,
        enabled: f('rfEnabled').checked,
        position,
        src_cidr: src || null,
        dst_cidr: dst || null,
        protocol,
        dport_start: portStart,
        dport_end: portEnd,
        app,
        dscp,
        strategy,
        link_id: linkId,
        on_link_down: strategy === 'link' ? f('rfOnDown').value : 'fallback',
        comment: comment || null
      };

      try {
        await lock([save], () => api(
          editing ? '/api/sdwan/rules/' + encodeURIComponent(rule.id) : '/api/sdwan/rules',
          { method: editing ? 'PUT' : 'POST', body }
        ));
      } catch (e) {
        modal.setError(errorText(e));
        return;
      }

      modal.close();
      toast((editing ? 'Rule saved.' : 'Rule added.') + ' Press Commit to put it into effect.', 'ok');
      setDirty(true);
      await Promise.all([loadRules(), refresh(true)]);
    });
  }

  /* ---------------- preview tab ---------------- */

  async function loadPreview() {
    loadOverlayPreview();

    try {
      const p = await api('/api/sdwan/generate');

      if (!p.enabled) {
        $('pvMarking').textContent = 'SD-WAN is switched off, so a commit would apply nothing.';
        $('pvRouting').textContent = 'SD-WAN is switched off, so a commit would apply nothing.';
        return;
      }

      $('pvMarking').textContent = p.marking && p.marking.trim() ? p.marking : '(nothing)';
      $('pvRouting').textContent = p.routing && p.routing.trim() ? p.routing : '(nothing)';
    } catch (e) {
      $('pvMarking').textContent = errorText(e);
      $('pvRouting').textContent = '';
    }
  }

  async function loadOverlayPreview() {
    try {
      const p = await api('/api/overlay/generate');

      if (!p.enabled) {
        const off = 'The overlay is switched off, so a commit would apply nothing.';
        $('pvOvService').textContent = off;
        $('pvOvRouting').textContent = off;
        $('pvOvInterfaces').textContent = off;
        return;
      }

      const text = (value) => (value && value.trim() ? value : '(nothing)');
      $('pvOvService').textContent = text((p.tunnel_service_options || '') + '\n' + (p.tunnel_service || ''));
      $('pvOvRouting').textContent = text(p.routing);
      $('pvOvInterfaces').textContent = text(p.interfaces);
    } catch (e) {
      $('pvOvService').textContent = errorText(e);
      $('pvOvRouting').textContent = '';
      $('pvOvInterfaces').textContent = '';
    }
  }

  /* ---------------- actions ---------------- */

  async function commit() {
    const ok = await confirmBox(
      'Apply the saved SD-WAN configuration now? Traffic routing changes immediately. If the new setup cannot be applied, the previous one is kept.',
      { ok: 'Commit', title: 'Commit SD-WAN' }
    );
    if (!ok) return;

    try {
      const result = await lock([$('btnCommit')], () => api('/api/sdwan/commit', { method: 'POST' }));
      toast(result && result.message ? result.message : 'Committed.', 'ok');
      setDirty(false);
    } catch (e) {
      toast(failText(e), 'bad');
    }

    await refresh(true);
    if (state.tab === 'preview') loadPreview();
  }

  async function rollback() {
    const ok = await confirmBox(
      'Go back to the previous committed SD-WAN configuration? This changes traffic routing immediately.',
      { ok: 'Roll back', danger: true, title: 'Roll back SD-WAN' }
    );
    if (!ok) return;

    try {
      const result = await lock([$('btnRollback')], () => api('/api/sdwan/rollback', { method: 'POST' }));
      toast(result && result.message ? result.message : 'Rolled back.', 'ok');
    } catch (e) {
      toast(failText(e), 'bad');
    }

    await Promise.all([refresh(true), loadRules().catch(() => {})]);
  }

  async function probeNow() {
    try {
      const r = await lock([$('btnProbe')], () => api('/api/sdwan/probe', { method: 'POST' }));

      if (!r.probed) {
        toast(state.status && state.status.enabled
          ? 'There are no enabled links to check.'
          : 'SD-WAN is switched off, so links are not checked. Turn it on and commit first.', 'warn');
      } else {
        toast('Checked ' + r.probed + (r.probed === 1 ? ' link.' : ' links.') + (r.changed ? ' ' + r.changed + ' changed state.' : ''), 'ok');
      }
    } catch (e) {
      toast(errorText(e), 'bad');
    }

    await refresh(true);
  }

  /* ---------------- overlay tab ---------------- */

  function bytesText(n) {
    if (n === null || n === undefined) return '–';
    const v = Number(n);
    if (!Number.isFinite(v)) return '–';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let value = v;
    let i = 0;
    while (value >= 1024 && i < units.length - 1) { value /= 1024; i += 1; }
    return (i === 0 ? String(Math.round(value)) : value.toFixed(1)) + ' ' + units[i];
  }

  function durationText(secs) {
    if (secs === null || secs === undefined) return '–';
    const v = Math.floor(Number(secs));
    if (!Number.isFinite(v) || v < 0) return '–';
    if (v < 60) return v + ' s';
    if (v < 3600) return Math.floor(v / 60) + ' min';
    if (v < 86400) return Math.floor(v / 3600) + ' h ' + Math.floor((v % 3600) / 60) + ' min';
    return Math.floor(v / 86400) + ' d ' + Math.floor((v % 86400) / 3600) + ' h';
  }

  function ipToInt(text) {
    return String(text).split('.').reduce((acc, part) => acc * 256 + Number(part), 0);
  }

  /* "10.0.0.0/24": a real network written with its size and no host bits set (what the server accepts). */
  function isStrictNetwork(text) {
    const parts = String(text).split('/');
    if (parts.length !== 2 || !isIPv4(parts[0]) || !/^\d{1,2}$/.test(parts[1])) return false;
    const prefix = Number(parts[1]);
    if (prefix < 1 || prefix > 32) return false;
    const host = prefix === 32 ? 0 : 2 ** (32 - prefix);
    return ipToInt(parts[0]) % host === 0;
  }

  function inNetwork(address, cidr) {
    const [base, prefixText] = cidr.split('/');
    const size = 2 ** (32 - Number(prefixText));
    const start = Math.floor(ipToInt(base) / size) * size;
    const value = ipToInt(address);
    return value >= start && value < start + size;
  }

  function ovStateBadge(t) {
    if (!t.enabled) return badge('Disabled', '');
    if (t.state === 'up') return badge('Up', 'ok');
    if (t.state === 'down') return badge('Down', 'bad');
    return badge('Not checked', '');
  }

  const WORDS = {
    unknown: 'unknown', down: 'down', connecting: 'connecting', established: 'established',
    installed: 'ready', forming: 'forming', full: 'ready'
  };

  function word(value) {
    return WORDS[value] || String(value || 'unknown');
  }

  function wanName(id) {
    const l = state.links.find((x) => x.id === id);
    return l ? l.name : 'Unknown link';
  }

  function renderTunnels() {
    const tunnels = state.ov.tunnels;
    $('tabCountTunnels').textContent = String(tunnels.length);
    const body = clear($('tunnelBody'));

    if (!tunnels.length) {
      body.append(emptyRow(8, 'No tunnels yet. Press "Add tunnel" to connect this site to another one.'));
      return;
    }

    tunnels.forEach((t) => {
      const live = t.enabled && t.last_check;
      const up = t.enabled && t.state === 'up';

      body.append(h('tr', { class: t.enabled ? '' : 'is-off' },
        h('td', null,
          h('span', { class: 'state-dot ' + (t.enabled ? t.state : '') }), t.name,
          h('span', { class: 'sub', text: 'xfrm' + t.id + ' · cost ' + (t.applied_cost !== null && t.applied_cost !== undefined ? t.applied_cost : t.ospf_cost) }),
          t.comment ? h('span', { class: 'sub', text: t.comment }) : null),
        h('td', null,
          h('span', { class: 'mono', text: t.remote_address }),
          h('span', { class: 'sub', text: 'via ' + wanName(t.link_id) + (t.initiate ? '' : ' · waits for the other side') })),
        h('td', null,
          ovStateBadge(t),
          t.enabled && t.state === 'down' && t.last_error
            ? h('span', { class: 'sub', text: t.last_error })
            : null,
          live
            ? h('span', { class: 'sub', text: 'connection ' + word(t.ike_state) + ' · tunnel ' + word(t.child_state) + ' · routes ' + word(t.routing_state) })
            : null),
        h('td', { class: 'num nowrap', text: up ? ms(t.latency_ms) : '–' }),
        h('td', { class: 'num nowrap', text: up && t.loss_pct !== null && t.loss_pct !== undefined ? t.loss_pct + ' %' : '–' }),
        h('td', { class: 'nowrap', text: up ? durationText(t.uptime_secs) : '–' }),
        h('td', { class: 'nowrap', text: up ? bytesText(t.bytes_in) + ' / ' + bytesText(t.bytes_out) : '–' }),
        h('td', { class: 'actions' },
          h('button', { class: 'btn sm', type: 'button', onClick: () => tunnelDialog(t) }, icon('i-edit'), 'Edit'),
          h('button', { class: 'btn sm danger', type: 'button', onClick: () => deleteTunnel(t) }, icon('i-trash'), 'Delete'))));
    });
  }

  function renderOvSwitch() {
    const st = state.ov.status;
    if (!st) return;
    if (!state.ov.switchBusy) $('ovEnabled').checked = !!st.enabled;
    $('ovHelp').textContent = st.enabled
      ? 'On. Tunnels are checked and the sites exchange their networks.'
      : 'Off. Needs at least one enabled tunnel.';
  }

  /* Puts the saved settings into the fields. Only done on load and after a save, never while polling,
     so something half typed is not wiped out. */
  function fillOvSettings(st) {
    $('ovSite').value = st.site_name || '';
    $('ovRouterId').value = st.router_id || '';
    $('ovArea').value = st.ospf_area || '0.0.0.0';
    $('ovHello').value = st.ospf_hello_secs;
    $('ovDead').value = st.ospf_dead_secs;
    $('ovNetworks').value = (st.advertised_networks || []).join('\n');
  }

  async function loadOverlaySettings() {
    const st = await api('/api/overlay/settings');
    state.ov.settings = st;
    fillOvSettings(st);
  }

  async function refreshOverlay() {
    const st = await api('/api/overlay/status');
    state.ov.status = st;
    state.ov.tunnels = st.tunnels || [];
    renderOvSwitch();
    renderTunnels();
    renderNotices();
  }

  async function saveOverlaySettings(extra) {
    // Starts from what is saved, so toggling the switch never saves half-typed fields.
    if (!state.ov.settings) await loadOverlaySettings();
    const body = Object.assign({}, state.ov.settings, extra || {});
    await api('/api/overlay/settings', { method: 'PUT', body });
    state.ov.settings = body;
  }

  function readOvForm() {
    const problems = [];
    const el = (id) => $(id);

    ['ovSite', 'ovRouterId', 'ovArea', 'ovHello', 'ovDead', 'ovNetworks'].forEach((id) => el(id).classList.remove('invalid'));

    const site = el('ovSite').value.trim();
    flag(el('ovSite'), !/^[A-Za-z0-9_][A-Za-z0-9_-]{0,39}$/.test(site),
      'The site name can use letters, numbers, "-" and "_" (up to 40 characters) and cannot start with "-".', problems);

    const routerId = el('ovRouterId').value.trim();
    flag(el('ovRouterId'), routerId !== '' && !isIPv4(routerId), 'The router ID must be an IPv4 address such as 10.0.0.1, or empty.', problems);

    const area = el('ovArea').value.trim();
    flag(el('ovArea'), !isIPv4(area), 'The OSPF area must be written like an IPv4 address, for example 0.0.0.0.', problems);

    const hello = readInt(el('ovHello'), 'The hello time', 1, 60, problems);
    const dead = readInt(el('ovDead'), 'The neighbour timeout', 2, 240, problems);

    if (hello !== null && dead !== null && dead <= hello) {
      el('ovDead').classList.add('invalid');
      problems.push('The neighbour timeout must be longer than the hello time.');
    }

    const networks = [];
    const lines = el('ovNetworks').value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    const badLine = lines.find((x) => !isStrictNetwork(x));

    flag(el('ovNetworks'), badLine !== undefined,
      'The network "' + badLine + '" is not valid. Write each one like 192.168.10.0/24 (the address must be the first one of the network).', problems);

    if (lines.length > 64) {
      el('ovNetworks').classList.add('invalid');
      problems.push('At most 64 networks can be shared.');
    }

    lines.forEach((x) => { if (!networks.includes(x)) networks.push(x); });

    if (problems.length) return { problems };

    return {
      problems,
      values: {
        site_name: site,
        router_id: routerId || null,
        ospf_area: area,
        advertised_networks: networks,
        ospf_hello_secs: hello,
        ospf_dead_secs: dead
      }
    };
  }

  async function saveOvSettingsClick() {
    const read = readOvForm();

    if (read.problems.length) {
      toast(read.problems[0], 'bad');
      return;
    }

    try {
      await lock([$('btnOvSave')], () => saveOverlaySettings(read.values));
      toast('Overlay settings saved. Press Commit to put them into effect.', 'ok');
      setOvDirty(true);
      await loadOverlaySettings();
      await refreshOverlay();
    } catch (e) {
      toast(errorText(e), 'bad');
    }
  }

  async function ovSwitchChange() {
    const want = $('ovEnabled').checked;
    state.ov.switchBusy = true;

    try {
      await saveOverlaySettings({ enabled: want });
      toast('Overlay ' + (want ? 'switched on' : 'switched off') + '. Press Commit to put it into effect.', 'ok');
      setOvDirty(true);
    } catch (e) {
      $('ovEnabled').checked = !want;
      toast(errorText(e), 'bad');
    } finally {
      state.ov.switchBusy = false;
    }

    await refreshOverlay().catch(() => {});
  }

  async function deleteTunnel(t) {
    const ok = await confirmBox('Delete the tunnel "' + t.name + '"? This cannot be undone.', { ok: 'Delete', danger: true, title: 'Delete tunnel' });
    if (!ok) return;

    try {
      await api('/api/overlay/tunnels/' + encodeURIComponent(t.id), { method: 'DELETE' });
      toast('Tunnel deleted. Press Commit to put it into effect.', 'ok');
      setOvDirty(true);
      await refreshOverlay();
    } catch (e) {
      toast(errorText(e), 'bad');
    }
  }

  function tunnelDialog(tunnel) {
    const editing = !!tunnel;
    const save = h('button', { class: 'btn primary', type: 'button' }, editing ? 'Save' : 'Add tunnel');
    const cancel = h('button', { class: 'btn', type: 'button' }, 'Cancel');

    const modal = openModal({
      title: editing ? 'Edit tunnel: ' + tunnel.name : 'Add overlay tunnel',
      body: $('tplTunnel').content.cloneNode(true),
      footer: [cancel, save],
      wide: true
    });

    const root = modal.root;
    const f = (id) => root.querySelector('#' + id);

    const base = tunnel || {
      name: '', enabled: true, link_id: state.links.length ? state.links[0].id : null, remote_address: '',
      local_id: '', remote_id: '', auth_method: 'psk', psk_set: false, local_cert: '', local_key: '', remote_ca: '',
      initiate: true, inner_local: '', inner_remote: '', mtu: 1400, dpd_delay_secs: 10, ospf_cost: 10, comment: ''
    };

    const linkSelect = f('tfLink');
    state.links.forEach((l) => linkSelect.append(h('option', { value: String(l.id), text: l.name + ' (' + l.interface_name + ')' })));
    if (!state.links.length) {
      linkSelect.append(h('option', { value: '', text: 'Add a WAN link first' }));
      linkSelect.disabled = true;
    }

    f('tfName').value = base.name;
    if (base.link_id !== null && base.link_id !== undefined) linkSelect.value = String(base.link_id);
    f('tfRemote').value = base.remote_address;
    f('tfAuth').value = base.auth_method;
    f('tfCert').value = base.local_cert || '';
    f('tfKey').value = base.local_key || '';
    f('tfCa').value = base.remote_ca || '';
    f('tfInnerLocal').value = base.inner_local;
    f('tfInnerRemote').value = base.inner_remote;
    f('tfLocalId').value = base.local_id || '';
    f('tfRemoteId').value = base.remote_id || '';
    f('tfMtu').value = base.mtu;
    f('tfDpd').value = base.dpd_delay_secs;
    f('tfCost').value = base.ospf_cost;
    f('tfComment').value = base.comment || '';
    f('tfInitiate').checked = !!base.initiate;
    f('tfEnabled').checked = !!base.enabled;

    // The stored key is never sent to the browser. Empty means "keep the one that is saved".
    const keepsKey = editing && base.auth_method === 'psk' && !!base.psk_set;

    function syncAuth() {
      const cert = f('tfAuth').value === 'cert';
      f('tfPskBox').hidden = cert;
      f('tfCertBox1').hidden = !cert;
      f('tfCertBox2').hidden = !cert;
      f('tfCertBox3').hidden = !cert;
      f('tfPskHelp').textContent = keepsKey && !cert
        ? 'A key is saved. Leave this empty to keep it, or type a new one (16 to 128 characters).'
        : '16 to 128 characters. Use the same key on both sites.';
    }
    syncAuth();

    f('tfAuth').addEventListener('change', syncAuth);
    root.addEventListener('input', (ev) => { if (ev.target.classList) ev.target.classList.remove('invalid'); });
    root.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && ev.target.tagName === 'INPUT' && ev.target.type !== 'checkbox') {
        ev.preventDefault();
        save.click();
      }
    });

    cancel.addEventListener('click', modal.close);

    function fileName(el, label, problems) {
      const value = el.value.trim();
      const good = /^[A-Za-z0-9._-]{1,100}$/.test(value) && !value.startsWith('.') && !value.includes('..');
      flag(el, !good, label + ' must be a plain file name (letters, numbers, ".", "_" and "-").', problems);
      return value;
    }

    function peerName(el, label, problems) {
      const value = el.value.trim();
      const good = value === '' || (value.length <= 128 && /^[\x21-\x7e]+$/.test(value) && !/["'\\#{}=;]/.test(value));
      flag(el, !good, label + ' cannot contain spaces, quotes or any of \\ # { } = ;', problems);
      return value;
    }

    save.addEventListener('click', async () => {
      modal.setError('');
      const problems = [];

      const name = f('tfName').value.trim();
      flag(f('tfName'), !name || name.length > 40 || /["\\]/.test(name), 'Enter a name of up to 40 characters, without quotes or backslashes.', problems);

      const linkValue = linkSelect.value;
      const linkId = Number(linkValue);
      flag(linkSelect, !state.links.length || linkValue === '' || !Number.isInteger(linkId), 'Add a WAN link first, then choose it here.', problems);

      const remote = f('tfRemote').value.trim();
      flag(f('tfRemote'), !isIPv4(remote), 'The remote site address must be an IPv4 address such as 203.0.113.10.', problems);

      const auth = f('tfAuth').value;
      let psk = null;
      let cert = null;
      let key = null;
      let ca = null;

      if (auth === 'psk') {
        const typed = f('tfPsk').value;
        f('tfPsk').classList.remove('invalid');

        if (typed === '') {
          if (!keepsKey) {
            f('tfPsk').classList.add('invalid');
            problems.push('Enter a shared key (16 to 128 characters).');
          }
        } else if (typed.length < 16 || typed.length > 128) {
          f('tfPsk').classList.add('invalid');
          problems.push('The shared key must be 16 to 128 characters long.');
        } else if (typed.trim() !== typed) {
          f('tfPsk').classList.add('invalid');
          problems.push('The shared key cannot start or end with a space.');
        } else if (!/^[\x20-\x7e]+$/.test(typed) || /["\\]/.test(typed)) {
          f('tfPsk').classList.add('invalid');
          problems.push('The shared key can only use printable English characters, without quotes or backslashes.');
        } else {
          psk = typed;
        }
      } else {
        cert = fileName(f('tfCert'), 'The certificate file', problems);
        key = fileName(f('tfKey'), 'The private key file', problems);
        ca = fileName(f('tfCa'), 'The CA certificate file', problems);
      }

      const innerLocal = f('tfInnerLocal').value.trim();
      const innerRemote = f('tfInnerRemote').value.trim();
      const localParts = innerLocal.split('/');
      const localOk = localParts.length === 2 && isIPv4(localParts[0]) && /^\d{1,2}$/.test(localParts[1])
        && Number(localParts[1]) >= 16 && Number(localParts[1]) <= 31;

      flag(f('tfInnerLocal'), !localOk, 'The tunnel address of this side must look like 10.255.0.1/30 (size from /16 to /31).', problems);

      const remoteOk = isIPv4(innerRemote);
      flag(f('tfInnerRemote'), !remoteOk, 'The tunnel address of the other side must be an IPv4 address such as 10.255.0.2.', problems);

      if (localOk && remoteOk) {
        if (!inNetwork(innerRemote, innerLocal)) {
          f('tfInnerRemote').classList.add('invalid');
          problems.push('The other side\'s tunnel address must be inside the same network as this side\'s.');
        } else if (innerRemote === localParts[0]) {
          f('tfInnerRemote').classList.add('invalid');
          problems.push('The two tunnel addresses must be different.');
        }

        if (isIPv4(remote) && inNetwork(remote, innerLocal)) {
          f('tfRemote').classList.add('invalid');
          problems.push('The remote site address is inside the tunnel network. It must be the other site\'s public address.');
        }
      }

      const localId = peerName(f('tfLocalId'), 'Our name', problems);
      const remoteId = peerName(f('tfRemoteId'), 'Their name', problems);

      const mtu = readInt(f('tfMtu'), 'The MTU', 1280, 1500, problems);
      const dpd = readInt(f('tfDpd'), 'The peer check time', 2, 300, problems);
      const cost = readInt(f('tfCost'), 'The route cost', 1, 60000, problems);

      if (problems.length) {
        modal.setError(problems[0]);
        return;
      }

      const comment = f('tfComment').value.trim();

      const body = {
        name,
        enabled: f('tfEnabled').checked,
        link_id: linkId,
        remote_address: remote,
        local_id: localId || null,
        remote_id: remoteId || null,
        auth_method: auth,
        psk,
        local_cert: cert,
        local_key: key,
        remote_ca: ca,
        initiate: f('tfInitiate').checked,
        inner_local: innerLocal,
        inner_remote: innerRemote,
        mtu,
        dpd_delay_secs: dpd,
        ospf_cost: cost,
        comment: comment || null
      };

      try {
        await lock([save], () => api(
          editing ? '/api/overlay/tunnels/' + encodeURIComponent(tunnel.id) : '/api/overlay/tunnels',
          { method: editing ? 'PUT' : 'POST', body }
        ));
      } catch (e) {
        modal.setError(errorText(e));
        return;
      }

      modal.close();
      toast((editing ? 'Tunnel saved.' : 'Tunnel added.') + ' Press Commit to put it into effect.', 'ok');
      setOvDirty(true);
      await refreshOverlay().catch(() => {});
    });
  }

  async function loadOverlay() {
    try {
      await Promise.all([loadOverlaySettings(), refreshOverlay()]);
    } catch (e) {
      toast(errorText(e), 'bad');
    }
  }

  async function ovCommit() {
    const ok = await confirmBox(
      'Set up the saved overlay now? The tunnels and the routes between the sites change immediately. If the new setup cannot be applied, the previous one is kept.',
      { ok: 'Commit', title: 'Commit overlay' }
    );
    if (!ok) return;

    try {
      const result = await lock([$('btnOvCommit')], () => api('/api/overlay/commit', { method: 'POST' }));
      toast(result && result.message ? result.message : 'Committed.', 'ok');
      setOvDirty(false);
    } catch (e) {
      toast(failText(e), 'bad');
    }

    await refreshOverlay().catch(() => {});
    if (state.tab === 'preview') loadPreview();
  }

  async function ovRollback() {
    const ok = await confirmBox(
      'Go back to the previous committed overlay configuration? The tunnels and routes change immediately.',
      { ok: 'Roll back', danger: true, title: 'Roll back overlay' }
    );
    if (!ok) return;

    try {
      const result = await lock([$('btnOvRollback')], () => api('/api/overlay/rollback', { method: 'POST' }));
      toast(result && result.message ? result.message : 'Rolled back.', 'ok');
    } catch (e) {
      toast(failText(e), 'bad');
    }

    await loadOverlay();
  }

  async function ovProbeNow() {
    try {
      const r = await lock([$('btnOvProbe')], () => api('/api/overlay/probe', { method: 'POST' }));

      if (!r.checked) {
        toast(state.ov.status && state.ov.status.enabled
          ? 'There are no enabled tunnels to check.'
          : 'The overlay is switched off, so tunnels are not checked. Turn it on and commit first.', 'warn');
      } else {
        toast('Checked ' + r.checked + (r.checked === 1 ? ' tunnel.' : ' tunnels.') + (r.changed ? ' ' + r.changed + ' changed state.' : ''), 'ok');
      }
    } catch (e) {
      toast(errorText(e), 'bad');
    }

    await refreshOverlay().catch(() => {});
  }

  /* ---------------- polling ---------------- */

  function applyStatus(st, force) {
    state.status = st;
    state.links = st.links || [];
    state.apps = st.apps || [];

    renderStats(st);
    renderSwitch(st);
    renderHealth();
    renderNotices();

    const key = linkConfigKey(state.links);
    if (force || key !== state.linkKey) {
      state.linkKey = key;
      renderLinks();
      if (state.rulesLoaded) renderRules();
    }
  }

  async function refresh(force) {
    try {
      applyStatus(await api('/api/sdwan/status'), force === true);
      if (state.tab === 'overlay') await refreshOverlay().catch(() => {});
      live(true, 'Live');
    } catch (e) {
      live(false, 'Connection lost');
    }
  }

  /* ---------------- wiring ---------------- */

  tabs($('page'), 'sdwan', (name) => {
    state.tab = name;
    if (name === 'preview') loadPreview();
    if (name === 'rules') loadRules().catch((e) => toast(errorText(e), 'bad'));
    if (name === 'overlay') loadOverlay();
  });

  $('swEnabled').addEventListener('change', async () => {
    const want = $('swEnabled').checked;
    state.switchBusy = true;

    try {
      await api('/api/sdwan/settings', { method: 'PUT', body: { enabled: want } });
      toast('SD-WAN ' + (want ? 'switched on' : 'switched off') + '. Press Commit to put it into effect.', 'ok');
      setDirty(true);
    } catch (e) {
      $('swEnabled').checked = !want;
      toast(errorText(e), 'bad');
    } finally {
      state.switchBusy = false;
    }

    await refresh(true);
  });

  $('btnCommit').addEventListener('click', commit);
  $('btnRollback').addEventListener('click', rollback);
  $('btnProbe').addEventListener('click', probeNow);
  $('btnAddLink').addEventListener('click', () => linkDialog(null));
  $('btnAddRule').addEventListener('click', () => ruleDialog(null));
  $('btnPvRefresh').addEventListener('click', loadPreview);

  $('ovEnabled').addEventListener('change', ovSwitchChange);
  $('btnOvSave').addEventListener('click', saveOvSettingsClick);
  $('btnOvCommit').addEventListener('click', ovCommit);
  $('btnOvRollback').addEventListener('click', ovRollback);
  $('btnOvProbe').addEventListener('click', ovProbeNow);
  $('btnAddTunnel').addEventListener('click', () => tunnelDialog(null));

  btnRefresh.addEventListener('click', async () => {
    btnRefresh.classList.add('spin');
    await refresh(true);
    if (state.tab === 'rules') await loadRules().catch(() => {});
    if (state.tab === 'overlay') await loadOverlay();
    if (state.tab === 'preview') await loadPreview();
    btnRefresh.classList.remove('spin');
  });

  loadRules().catch(() => {});
  if (state.tab !== 'overlay') refreshOverlay().catch(() => {});  // for the tab count and the notices
  every(refresh, POLL_MS);
})();
