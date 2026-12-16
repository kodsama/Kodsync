// The token lives in sessionStorage only: it ends with the tab and is sent
// nowhere but this server. Stored values reach the page through textContent,
// never as markup.
(function () {
  'use strict';
  var KEY = 'kodsync-admin-token';
  var PAGE = 50;
  var root = document.getElementById('root');
  var signout = document.getElementById('signout');
  var serverLabel = document.getElementById('server');
  var state = { offset: 0, filters: { app: '', protocol: '', inactiveDays: '' } };

  function token() { try { return sessionStorage.getItem(KEY) || ''; } catch (e) { return ''; } }
  function setToken(t) { try { if (t) sessionStorage.setItem(KEY, t); else sessionStorage.removeItem(KEY); } catch (e) { /* tab storage off */ } }

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === 'text') node.textContent = attrs[k];
      else if (k.slice(0, 2) === 'on') node.addEventListener(k.slice(2), attrs[k]);
      else node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) { if (c) node.appendChild(c); });
    return node;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function api(method, path) {
    return fetch(path, { method: method, headers: { Authorization: 'Bearer ' + token() } }).then(function (r) {
      if (r.status === 401) { setToken(''); showLogin('The token was refused.'); throw new Error('unauthorized'); }
      if (r.status === 204) return null;
      return r.json().then(function (body) {
        if (!r.ok) throw new Error((body.error && body.error.message) || r.statusText);
        return body;
      });
    });
  }

  function bytes(n) {
    var units = ['B', 'KiB', 'MiB', 'GiB'], i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : String(n)) + ' ' + units[i];
  }

  function showLogin(message) {
    signout.hidden = true;
    clear(root);
    var input = el('input', { type: 'password', autocomplete: 'off', required: 'required' });
    var form = el('form', { onsubmit: function (e) {
      e.preventDefault();
      setToken(input.value.trim());
      load();
    } }, [el('label', { text: 'Admin token' }, [input]), el('button', { type: 'submit', text: 'Sign in' })]);
    root.appendChild(el('div', { class: 'login' }, [
      el('h2', { text: 'Sign in' }),
      message ? el('p', { class: 'error', text: message }) : null,
      form
    ]));
  }

  function card(label, value) {
    return el('div', { class: 'card' }, [el('div', { class: 'n', text: String(value) }), el('div', { class: 'l', text: label })]);
  }
  function breakdown(title, rows) {
    return el('div', {}, [el('strong', { text: title + ': ' }), el('span', { text: rows.length ? rows.join(', ') : 'none' })]);
  }

  function renderStats(s) {
    serverLabel.textContent = s.server + ' / protocol ' + s.protocol.min + '-' + s.protocol.max + ' (recommended ' + s.protocol.recommended + ')';
    return el('section', {}, [
      el('h2', { text: 'Stats' }),
      el('div', { class: 'cards' }, [
        card('pools', s.pools), card('devices', s.devices), card('records', s.records), card('stored', bytes(s.bytes)),
        card('rotation due', s.rotationDue), card('offers open', s.offersOpen),
        card('inactive 30 days', s.inactive.d30), card('inactive 180 days', s.inactive.d180), card('inactive 365 days', s.inactive.d365)
      ]),
      el('div', { class: 'breakdown' }, [
        breakdown('protocols', s.byProtocol.map(function (r) { return 'v' + r.protocol + ': ' + r.pools; })),
        breakdown('apps', s.byApp.map(function (r) { return r.app + ': ' + r.pools; })),
        breakdown('libraries', s.byLibrary.map(function (r) { return r.library + ': ' + r.devices; }))
      ])
    ]);
  }

  function filterForm(onChange) {
    var f = state.filters;
    var app = el('input', { name: 'app', value: f.app, placeholder: 'any' });
    var protocol = el('input', { name: 'protocol', type: 'number', min: '1', value: f.protocol, placeholder: 'any' });
    var inactive = el('input', { name: 'inactiveDays', type: 'number', min: '0', value: f.inactiveDays, placeholder: 'any' });
    return el('form', { class: 'filters', onsubmit: function (e) {
      e.preventDefault();
      state.filters = { app: app.value.trim(), protocol: protocol.value, inactiveDays: inactive.value };
      state.offset = 0;
      onChange();
    } }, [
      el('label', { text: 'App' }, [app]),
      el('label', { text: 'Protocol' }, [protocol]),
      el('label', { text: 'Inactive for days' }, [inactive]),
      el('button', { type: 'submit', text: 'Filter' })
    ]);
  }

  function poolsQuery() {
    var q = new URLSearchParams({ limit: String(PAGE), offset: String(state.offset) });
    ['app', 'protocol', 'inactiveDays'].forEach(function (k) { if (state.filters[k] !== '') q.set(k, state.filters[k]); });
    return '/admin/v1/pools?' + q.toString();
  }

  function renderPools(data, detailBox) {
    var head = el('tr', {}, ['Pool', 'App', 'Proto', 'Devices', 'Records', 'Size', 'Last activity', 'Rotation', 'Min max', 'Libraries'].map(function (h) {
      return el('th', { text: h });
    }));
    var body = el('tbody', {}, data.pools.map(function (p) {
      var cells = [p.poolId, p.app, p.protocol, p.devices, p.records, bytes(p.bytes), p.lastActivityOn, p.rotationDue ? 'due' : '', p.minProtocolMax === null ? '' : p.minProtocolMax, p.libraries.join(', ')];
      return el('tr', { class: 'pool', onclick: function () { openPool(p.poolId, detailBox); } }, cells.map(function (c, i) {
        return el('td', { text: String(c), class: i >= 3 && i <= 5 ? 'num' : '' });
      }));
    }));
    var from = data.total === 0 ? 0 : state.offset + 1;
    var to = Math.min(state.offset + PAGE, data.total);
    var prev = el('button', { text: 'Previous', onclick: function () { state.offset = Math.max(0, state.offset - PAGE); load(); } });
    var next = el('button', { text: 'Next', onclick: function () { state.offset += PAGE; load(); } });
    prev.disabled = state.offset === 0;
    next.disabled = to >= data.total;
    return el('div', {}, [
      el('table', {}, [el('thead', {}, [head]), body]),
      el('div', { class: 'pager' }, [prev, next, el('span', { text: from + '-' + to + ' of ' + data.total })])
    ]);
  }

  function openPool(id, box) {
    clear(box);
    api('GET', '/admin/v1/pools/' + encodeURIComponent(id)).then(function (p) {
      var rows = [['Pool', p.poolId], ['App', p.app], ['Protocol', p.protocol], ['Epoch', p.currentEpoch], ['Rotation due', p.rotationDue ? 'yes' : 'no'],
        ['Created', p.createdOn], ['Last activity', p.lastActivityOn], ['Last write', p.lastWriteOn], ['Records', p.recordCount], ['Size', bytes(p.bytes)]];
      var dl = el('dl', {}, []);
      rows.forEach(function (r) { dl.appendChild(el('dt', { text: r[0] })); dl.appendChild(el('dd', { text: String(r[1]) })); });
      var head = el('tr', {}, ['Device', 'Status', 'Platform', 'Client', 'Library', 'Range', 'Joined', 'Joined at', 'Last seen'].map(function (h) { return el('th', { text: h }); }));
      var body = el('tbody', {}, p.devices.map(function (d) {
        var cells = [d.id, d.status, d.platform, d.client, d.library, d.protocolMin + '-' + d.protocolMax, d.joinedOn, 'v' + d.joinedProtocol + ' / ' + d.joinedLibrary, d.lastSeenOn];
        return el('tr', {}, cells.map(function (c) { return el('td', { text: String(c) }); }));
      }));
      var confirm = el('input', { placeholder: 'Type the pool id to confirm', size: '24', autocomplete: 'off' });
      var del = el('button', { class: 'danger', text: 'Delete pool', onclick: function () {
        api('DELETE', '/admin/v1/pools/' + encodeURIComponent(p.poolId)).then(function () { clear(box); load(); }).catch(function (e) { box.appendChild(el('p', { class: 'error', text: e.message })); });
      } });
      del.disabled = true;
      confirm.addEventListener('input', function () { del.disabled = confirm.value.trim() !== p.poolId; });
      box.appendChild(el('div', { class: 'detail' }, [
        el('h2', { text: 'Pool ' + p.poolId }), dl,
        el('table', {}, [el('thead', {}, [head]), body]),
        el('div', { class: 'filters', style: 'display:flex;gap:0.6rem;margin-top:0.8rem' }, [confirm, del])
      ]));
    }).catch(function (e) { if (e.message !== 'unauthorized') box.appendChild(el('p', { class: 'error', text: e.message })); });
  }

  function load() {
    if (!token()) { showLogin(''); return; }
    signout.hidden = false;
    Promise.all([api('GET', '/admin/v1/stats'), api('GET', poolsQuery())]).then(function (r) {
      var detailBox = el('div', {});
      clear(root);
      root.appendChild(renderStats(r[0]));
      root.appendChild(el('h2', { text: 'Pools, oldest activity first' }));
      root.appendChild(filterForm(load));
      root.appendChild(renderPools(r[1], detailBox));
      root.appendChild(detailBox);
    }).catch(function (e) {
      if (e.message !== 'unauthorized') { clear(root); root.appendChild(el('p', { class: 'error', text: e.message })); }
    });
  }

  signout.addEventListener('click', function () { setToken(''); showLogin(''); });
  load();
})();
