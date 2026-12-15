'use strict';

// Every API value is inserted as text. Authorization is enforced by the API.
(() => {
  const view = document.getElementById('view');
  const notice = document.getElementById('notice');
  const account = document.getElementById('account');
  const footer = document.getElementById('footer-status');
  const pages = new Set(['overview', 'nas', 'certificates', 'activity', 'users', 'settings']);
  let state = null;
  let busy = false;
  let workflow = false;
  let unsavedSecret = false;

  function node(tag, text, className) {
    const e = document.createElement(tag);
    if (text !== undefined && text !== null) e.textContent = String(text);
    if (className) e.className = className;
    return e;
  }
  function append(parent, ...children) {
    for (const child of children) if (child) parent.appendChild(child);
    return parent;
  }
  function setNotice(message, isError = false) {
    notice.hidden = !message;
    notice.className = isError ? 'error-notice' : '';
    notice.textContent = message || '';
  }
  function button(label, action, primary = false) {
    const e = node('button', label, primary ? 'primary' : undefined);
    e.type = 'button';
    e.addEventListener('click', action);
    return e;
  }
  function inputField(label, options = {}) {
    const wrapper = node('div', undefined, 'field');
    const id = `field-${crypto.randomUUID()}`;
    const caption = node('label', label);
    caption.htmlFor = id;
    const input = document.createElement(options.multiline ? 'textarea' : 'input');
    input.id = id;
    if (!options.multiline) input.type = options.type || 'text';
    if (options.required) input.required = true;
    if (options.autocomplete) input.autocomplete = options.autocomplete;
    if (options.value) input.value = options.value;
    append(wrapper, caption, input);
    if (options.hint) wrapper.appendChild(node('p', options.hint, 'hint'));
    return {wrapper, input};
  }
  function selectField(label, choices, selected) {
    const wrapper = node('div', undefined, 'field');
    const id = `field-${crypto.randomUUID()}`;
    const caption = node('label', label);
    caption.htmlFor = id;
    const select = document.createElement('select');
    select.id = id;
    for (const [value, text] of choices) {
      const option = node('option', text);
      option.value = value;
      option.selected = value === selected;
      select.appendChild(option);
    }
    append(wrapper, caption, select);
    return {wrapper, input: select};
  }
  function header(title, description, actions) {
    return append(node('header'), append(node('div'), node('h1', title), node('p', description)), actions);
  }
  function panel(title, description) {
    const card = node('div', undefined, 'panel');
    if (title) card.appendChild(node('h2', title));
    if (description) card.appendChild(node('p', description));
    return card;
  }
  function status(text, kind) { return node('span', text || 'Unknown', `status ${kind || ''}`.trim()); }
  function vaultLabel(value) {
    return ({ready: 'OpenBao unlocked', sealed: 'OpenBao locked', unconfigured: 'Vault not configured', unavailable: 'Vault unavailable', 'recovery-required': 'Vault recovery required'})[value] || 'Vault status unknown';
  }
  function vaultKind(value) { return value === 'ready' ? 'good' : value === 'unavailable' ? 'bad' : 'warn'; }
  function dateText(value) {
    if (!value) return 'Unknown';
    const time = new Date(value);
    return Number.isNaN(time.getTime()) ? 'Unknown' : time.toLocaleString('en-GB', {day:'numeric', month:'short', year:'numeric', hour:'2-digit', minute:'2-digit'});
  }
  function daysLeft(value) {
    const t = Date.parse(value);
    if (!Number.isFinite(t)) return null;
    const delta = t - Date.now();
    return delta < 0 ? -1 : Math.ceil(delta / 86400000);
  }
  function table(columns, rows) {
    const wrap = node('div', undefined, 'table-wrap');
    const el = document.createElement('table');
    const head = document.createElement('thead');
    const headings = document.createElement('tr');
    for (const column of columns) { const th = node('th', column); th.scope = 'col'; headings.appendChild(th); }
    head.appendChild(headings);
    const body = document.createElement('tbody');
    for (const row of rows) {
      const tr = document.createElement('tr');
      for (const [index, cell] of row.entries()) {
        const td = document.createElement('td');
        td.setAttribute('data-label', columns[index]);
        if (cell instanceof Node) td.appendChild(cell);
        else td.textContent = cell === undefined || cell === null ? 'Unknown' : String(cell);
        tr.appendChild(td);
      }
      body.appendChild(tr);
    }
    append(el, head, body); wrap.appendChild(el); return wrap;
  }
  function empty(message) { return node('p', message, 'empty'); }
  function isAdmin() { return state?.user?.role === 'admin'; }
  function devices() { return Array.isArray(state?.devices) ? state.devices : []; }
  function events() { return Array.isArray(state?.events) ? state.events : []; }
  function activityRows(items) {
    const labels = new Map(Object.entries({
      bootstrap:'First administrator assigned', setup:'Vault configured', acknowledge:'Recovery file saved',
      recover:'Administration recovered', pending:'Recovery file retrieved', restore:'Vault restored',
      issue:'Certificate issued', revoke:'NAS access revoked', confirm:'Certificate renewed', unseal:'Vault unlocked',
      ipAccess:'KMIP IP filter updated', alerts:'Email alerts updated', testAlerts:'Test email requested', ackMissing:'Missing key alert acknowledged',
      renewServer:'Server certificate renewal', serverRenewal:'Renewal preference updated'
    }));
    return items.map(e => {
      const actor = devices().find(d=>d.id===e.actor)?.name || e.actor || 'Unknown';
      const result = e.result === 'success' ? status('Success','good') : e.result === 'failed' ? status('Failed','bad') : e.result;
      return [dateText(e.time), actor, labels.get(e.action) || e.action, result];
    });
  }
  function modeLabel(mode) {
    return ({auto:'Embedded · Automatic unlock',manual:'Embedded · Manual unlock',external:'External OpenBao'})[mode] || 'Setup required';
  }
  function actions(...items) { return append(node('div', undefined, 'actions'), ...items); }

  async function getState() {
    const response = await fetch('/api/state', {credentials: 'same-origin', cache: 'no-store'});
    if (!response.ok) throw new Error(response.status === 401 ? 'Your Cloudron session has expired. Sign in again.' : `Unable to load service status (${response.status}).`);
    return response.json();
  }
  async function request(action, body) {
    const response = await fetch(`/api/${action}`, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: {'Content-Type': 'application/json', 'X-KMIP-Request': '1'},
      body: JSON.stringify(body),
    });
    let data;
    try { data = await response.json(); } catch (_) { throw new Error(`The service returned an invalid response (${response.status}).`); }
    if (!response.ok || data.error) {
      const error = new Error(data.error || `The request failed (${response.status}).`);
      // A definitive client rejection can be corrected; a transport or server
      // failure leaves one-time outputs and mutations potentially committed.
      error.definitive = response.status >= 400 && response.status < 500 && response.status !== 409;
      throw error;
    }
    if (data.ok !== true) throw new Error('The service did not confirm the operation.');
    return data;
  }
  async function submit(action, body, done, onError) {
    if (busy) return;
    busy = true;
    setNotice('Working…');
    try {
      const result = await request(action, body);
      setNotice('');
      if (done) await done(result);
      else { workflow = false; await refresh(); }
    } catch (error) {
      setNotice(error.message || 'The request failed.', true);
      if (onError && !error.definitive) onError(error);
    }
    finally { busy = false; }
  }
  async function refresh() {
    try { state = await getState(); setNotice(''); render(); }
    catch (error) {
      state = null;
      account.textContent = 'Cloudron SSO';
      footer.textContent = 'Service status unavailable';
      view.replaceChildren(header('Service unavailable', 'The dashboard could not reach its API.'));
      const card = panel('Connection error', error.message);
      card.appendChild(button('Try again', refresh)); view.appendChild(card);
    }
  }
  function openPage(page) {
    workflow = false; setNotice('');
    if (location.hash === `#${page}`) render(); else location.hash = page;
  }
  function render() {
    if (!state) return;
    const user = state.user || {};
    account.replaceChildren(node('span', user.name || user.id || 'Cloudron user'), document.createElement('br'), node('span', user.role === 'admin' ? 'Administrator' : user.role === 'observer' ? 'Observer' : 'No KMIP role'));
    footer.textContent = 'DSM volume status is not automatically verified';
    const current = pages.has(location.hash.slice(1)) ? location.hash.slice(1) : 'overview';
    for (const link of document.querySelectorAll('nav a')) {
      if (link.dataset.page === current) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    view.replaceChildren();
    if (!state.initialized) { renderBootstrap(); return; }
    if (!['admin', 'observer'].includes(user.role)) { renderNoRole(); return; }
    const renderers = {overview: renderOverview, nas: renderNAS, certificates: renderCertificates, activity: renderActivity, users: renderUsers, settings: renderSettings};
    renderers[current]();
  }

  function onboardingProgress(label, steps, current) {
    const navigation = node('nav', undefined, 'onboarding-progress');
    navigation.setAttribute('aria-label', label);
    const list = node('ol');
    steps.forEach((text, index) => {
      const item = node('li', undefined, index === current ? 'current' : index < current ? 'complete' : '');
      if (index === current) item.setAttribute('aria-current', 'step');
      const number = node('span', String(index + 1), 'onboarding-step-number');
      append(item, number, node('span', text, 'onboarding-step-label'));
      list.appendChild(item);
    });
    navigation.appendChild(list);
    return navigation;
  }

  function savedConfirmation(label) {
    const wrapper = node('div', undefined, 'onboarding-confirmation');
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.id = `confirmation-${crypto.randomUUID()}`;
    const caption = node('label', label);
    caption.htmlFor = checkbox.id;
    append(wrapper, checkbox, caption);
    return {wrapper, checkbox};
  }

  function renderBootstrap() {
    view.appendChild(header('Set up KMIP Server', 'Prepare your administrator account and the vault that will hold your NAS keys.'));
    view.appendChild(onboardingProgress('Setup progress', ['Administrator', 'Recovery code', 'Vault mode', 'Vault recovery'], 0));
    const card = panel('First administrator', state.eligible ? 'You are signed in with an eligible Cloudron account. Initializing makes this account the first KMIP administrator.' : 'A Cloudron administrator or an operator of this app must complete the first setup.');
    if (state.eligible) {
      card.appendChild(node('p', 'Have your password manager ready. Save the admin code first. If you choose the built-in vault, you will also save a separate recovery file.', 'onboarding-note'));
      card.appendChild(append(node('div', undefined, 'form-actions'), button('Initialize application', () => submit('bootstrap', {}, result => showCode(result.code, 'Save your administration recovery code', 'Keep this code in a password manager. It is required with an eligible Cloudron account to recover KMIP administration.', () => {
        if (state?.vault?.state === 'unconfigured') renderSetup();
        else openPage('settings');
      }), () => showUncertain('Initialization')), true)));
    }
    view.appendChild(card);
  }

  function renderNoRole() {
    view.appendChild(header('No KMIP role', 'You are signed in, but this account has no KMIP role.'));
    const card = panel('Access required', 'Ask a KMIP administrator to assign your account a role.');
    if (state.eligible) card.appendChild(button('Recover administration', renderRecovery));
    view.appendChild(card);
  }

  function renderOverview() {
    const vault = state.vault || {};
    const right = append(node('div', undefined, 'vault-state'), status(vaultLabel(vault.state), vaultKind(vault.state)), node('p', modeLabel(vault.mode)));
    view.appendChild(header('Overview', 'Vault and NAS activity', right));
    const active = devices().filter(d => d.status === 'active');
    const expiring = active.filter(d => { const days = daysLeft(d.expires); return days !== null && days >= 0 && days <= 30; });
    const expired = active.filter(d => { const days = daysLeft(d.expires); return days !== null && days < 0; });
    const unknownExpiry = active.some(d => daysLeft(d.expires) === null);
    const summary = node('div', undefined, 'summary'); summary.setAttribute('aria-label', 'Overview summary');
    for (const [label, value] of [['Registered NAS', devices().length], ['Recent events', events().length], ['Expiring in 30 days', unknownExpiry ? 'Unknown' : expiring.length]]) {
      summary.appendChild(append(node('div'), node('small', label), node('b', value)));
    }
    view.appendChild(summary);
    const important = (state.warnings || []).filter(w => w.page !== 'certificates' && (vault.state === 'ready' || w.page !== 'settings' || w.title.toLowerCase().includes('certificate')));
    if (['failed','testFailed'].includes(state.alerts?.status)) important.push({title:'Email delivery failed',detail:'Check your recipient and Cloudron mail settings.',page:'settings'});
    if (important.length) {
      const box = panel('Needs attention');
      for (const w of important) box.appendChild(append(node('div', undefined, 'alert-line'),append(node('div'), node('strong', w.title),node('p', w.detail)),button(w.page === 'activity' ? 'View activity' : 'Open settings',()=>openPage(w.page))));
      view.appendChild(box);
    }
    const cards = document.createElement('article');
    const warning = node('figure', undefined, 'renewal');
    if (!devices().length || vault.state !== 'ready' || state.pendingRecovery) {
      const canAdd = vault.state === 'ready' && !state.pendingRecovery;
      const intro = node('figure',undefined,canAdd ? 'welcome' : 'panel');
      const title = state.pendingRecovery ? 'Save your recovery file' : canAdd ? 'Add your first NAS' : vaultLabel(vault.state);
      const detail = state.pendingRecovery ? 'Download the recovery file in Settings and confirm you have stored it securely.' :
        canAdd ? 'Name your NAS and let your browser prepare the files. A step-by-step guide will show you where they go in DSM.' :
        vault.state === 'unconfigured' ? 'Choose how your vault will unlock before connecting your first NAS.' :
        'Check the vault in Settings before connecting a NAS.';
      append(intro,node('h2',title),node('p',detail));
      if (canAdd && !state.port) intro.appendChild(node('p', 'Before connecting DSM, restrict access to your private network and enable the KMIP port in Cloudron.', 'listener'));
      if (isAdmin()) {
        if (canAdd) intro.appendChild(button('Add NAS', () => renderIssue(), true));
        else if (vault.state === 'unconfigured' && !state.pendingRecovery) intro.appendChild(button('Configure vault', renderSetup, true));
        else intro.appendChild(button('Open settings', () => openPage('settings'), true));
      }
      view.appendChild(intro);
    } else {
    if (expired.length) {
      const first = expired[0];
      append(warning, node('em', 'Certificate expired'), node('h3', `${first.name || first.id} certificate expired`), node('p', `Expired ${dateText(first.expires)}.`));
      if (isAdmin() && !first.pending && first.status !== 'revoked') warning.appendChild(button('Renew certificate', () => renderIssue(first), true));
    } else if (expiring.length) {
      const nearest = [...expiring].sort((a, b) => Date.parse(a.expires) - Date.parse(b.expires))[0];
      append(warning, node('em', 'Certificate renewal'), node('h3', `${nearest.name || nearest.id} expires in ${daysLeft(nearest.expires)} days`), node('p', `Expires ${dateText(nearest.expires)}.`));
      if (isAdmin() && !nearest.pending && nearest.status !== 'revoked') warning.appendChild(button('Renew certificate', () => renderIssue(nearest), true));
    } else if (unknownExpiry) append(warning, node('em', 'Certificate renewal'), node('h3', 'Certificate expiration unknown'), node('p', 'One or more registered certificates have no available expiration date.'));
    else append(warning, node('em', 'Certificate renewal'), node('h3', 'No certificates expiring in 30 days'), node('p', 'Dates are based on registered client certificates.'));
    const clients = document.createElement('figure');
    append(clients, node('h2', 'NAS devices'), node('p', 'Last successful KMIP exchange'));
    if (!devices().length) clients.appendChild(empty('No NAS devices registered.'));
    for (const d of devices().slice(0, 3)) clients.appendChild(append(node('div', undefined, 'pair'), node('b', d.name || d.id), node('small', d.lastSeen ? dateText(d.lastSeen) : 'No exchange recorded')));
    append(cards, warning, clients); view.appendChild(cards);
    }
    view.appendChild(node('h2', 'Recent activity'));
    if (!events().length) view.appendChild(empty('No activity recorded.'));
    else view.appendChild(table(['Time', 'Actor', 'Event', 'Result'], activityRows(events().slice(0, 5))));
  }

  function renderNAS() {
    view.appendChild(header('NAS devices', 'Manage the identities authorized to request their own keys.', isAdmin() ? actions(button('Add NAS', () => renderIssue(), true)) : null));
    if (!devices().length) { view.appendChild(empty('No NAS devices registered yet.')); return; }
    if (devices().some(d => d.status === 'suspended')) {
      view.appendChild(panel('NAS identities quarantined', 'Suspended NAS devices cannot request keys. An administrator must re-enroll each device with a new certificate and verify its volume unlocks in DSM.'));
    }
    for (const d of devices()) {
      const card = panel(d.name || d.id, `Last exchange · ${d.lastSeen ? dateText(d.lastSeen) : 'No exchange recorded'}`);
      append(card, node('p', `Identity · ${d.fingerprint || 'Unknown'}`, 'hint truncate'), node('p', 'Volume status · Unconfirmed', 'hint'));
      const row = node('div', undefined, 'row');
      row.appendChild(status(`Registration · ${d.status || 'Unknown'}`, d.status === 'active' ? 'good' : 'warn'));
      if (isAdmin()) {
        const controls = [];
        if (d.pending) controls.push(button('Complete renewal', () => renderRenewalConfirmation(d)));
        else if (d.status === 'suspended') controls.push(button('Re-enroll', () => renderIssue(d)));
        else if (d.status !== 'revoked') controls.push(button('Renew certificate', () => renderIssue(d)));
        if (d.status !== 'revoked' && d.status !== 'suspended') controls.push(button('Revoke access', () => renderRevoke(d)));
        row.appendChild(actions(...controls));
      }
      card.appendChild(row); view.appendChild(card);
    }
  }

  function renderCertificates() {
    view.appendChild(header('Certificates', 'Server and NAS certificates for the private KMIP connection.'));
    const server = state.serverCertificate;
    if (server) {
      const card = panel('KMIP server', 'This certificate identifies your key server to DSM. Cloudron manages the dashboard’s HTTPS certificate separately.');
      const mode = server.automatic ? 'Automatic renewal' : 'Manual renewal';
      const dates = node('div', undefined, 'cert-dates');
      const date = (label,value) => append(node('div'),node('small',label),node('b',dateText(value)));
      append(dates,date('Server expires',server.expires),date('Authority expires',server.authorityExpires));
      append(card,status(mode,server.automatic ? 'good' : 'warn'),dates);
      if (!server.canExtend) card.appendChild(node('p','The authority cannot extend this certificate. Plan a trust migration before expiry.','onboarding-note'));
      else if (server.automatic) card.appendChild(node('p', 'Renewal starts 30 days before expiry, on '+dateText(server.renewAt)+'.','hint'));
      else card.appendChild(node('p','Renew before the expiry date. The current authority and NAS identities will stay the same.','hint'));
      if (isAdmin()) {
        const change = button(server.automatic ? 'Switch to manual' : 'Enable automatic renewal', () => submit('serverRenewal',{mode:server.automatic ? 'manual' : 'auto'}));
        const renew = button('Renew server certificate',()=>{
          if (window.confirm('Replace the server certificate now? The authority stays the same. Test the connection in DSM afterwards.')) return submit('renewServer',{});
        },true);
        card.appendChild(actions(change,server.canExtend && !server.automatic ? renew : null));
      }
      view.appendChild(card);
      view.appendChild(node('h2','NAS certificates'));
    }
    if (!devices().length) { view.appendChild(empty('No client certificates registered yet.')); return; }
    const rows = devices().map(d => {
      const days = daysLeft(d.expires);
      const result = d.pending ? (d.pendingSeen ? 'New certificate seen' : 'Waiting for DSM') : d.status === 'revoked' ? 'Revoked' : d.status === 'suspended' ? 'Suspended' : days === null ? 'Unknown' : days < 0 ? 'Expired' : `${days} days left`;
      const controls = isAdmin() && d.status !== 'revoked' ? d.pending ? button('Complete renewal', () => renderRenewalConfirmation(d)) : button(d.status === 'suspended' ? 'Re-enroll' : 'Renew', () => renderIssue(d)) : node('span', '');
      return [d.name || d.id, dateText(d.expires), result, controls];
    });
    view.appendChild(table(['NAS device', 'Expiration', 'Status', ''], rows));
  }

  function renderActivity() {
    view.appendChild(header('Activity', 'Recent operations, without keys or secrets.'));
    if (!events().length) view.appendChild(empty('No activity recorded.'));
    else view.appendChild(table(['Time', 'Actor', 'Event', 'Result'], activityRows(events())));
  }

  function renderUsers() {
    view.appendChild(header('Users', isAdmin() ? 'Manage KMIP roles for Cloudron users.' : 'KMIP roles.'));
    if (!isAdmin()) {
      view.appendChild(panel('Administrator access required', 'User management is available to KMIP administrators.'));
      return;
    }
    const users = Array.isArray(state.users) ? state.users : [];
    if (!users.length) { view.appendChild(empty('No users available.')); return; }
    for (const user of users) {
      const card = panel(user.name || user.id);
      card.className = 'panel user-card';
      card.appendChild(append(node('details'),node('summary','Cloudron identity'),node('p',user.id,'truncate')));
      if (!isAdmin()) card.appendChild(node('p', `Role · ${user.role || 'none'}`));
      else {
        const form = document.createElement('form');
        const role = selectField('Role', [['none', 'No KMIP role'], ['observer', 'Observer'], ['admin', 'Administrator']], user.role || 'none');
        const save = node('button', 'Save role'); save.type = 'submit';
        form.addEventListener('submit', event => { event.preventDefault(); submit('role', {id: user.id, role: role.input.value}); });
        append(form, role.wrapper, save); card.appendChild(form);
      }
      view.appendChild(card);
    }
  }

  function renderIPAccess() {
    const cfg = state.ipAccess;
    const saved = (cfg.addresses || []).join('\n');
    const card = panel('KMIP access', 'Limit KMIP connections to your NAS devices. The dashboard stays accessible.');
    card.appendChild(status(cfg.restricted ? 'Only listed addresses can connect' : 'IP filter off · Client certificates required', cfg.restricted ? 'good' : ''));
    const peer = state.lastPeer;
    if (peer) {
      const result = peer.allowed ? 'Passed the IP filter' : 'Blocked by the IP filter';
      card.appendChild(node('p', 'Last connection attempt · ' + peer.ip + ' · ' + result + ' · ' + dateText(peer.time), 'hint'));
    }
    const form = node('form');
    const field = inputField('Allowed IP addresses', {multiline:true, value:saved, required:true,
      hint:'One IPv4 or IPv6 address per line. Allowing a shared gateway lets every device behind it reach KMIP.'});
    field.input.placeholder = '192.0.2.10';
    field.input.spellcheck = false;
    const save = node('button', cfg.restricted ? 'Save addresses' : 'Enable IP filter', 'primary');
    save.type = 'submit';
    const update = () => {
      const value = field.input.value.trim();
      save.disabled = !value || value === saved;
    };
    field.input.addEventListener('input', update);
    update();
    form.addEventListener('submit', event => {
      event.preventDefault();
      if (!save.disabled) return submit('ipAccess', {mode:'restrict', addresses:field.input.value.trim()});
    });
    const controls = actions(save);
    controls.className = 'actions form-actions';
    if (cfg.restricted) controls.appendChild(button('Turn off IP filter', () => {
      if (window.confirm('Allow KMIP connections from any reachable address? A valid client certificate is still required.')) return submit('ipAccess', {mode:'off'});
    }));
    append(form, field.wrapper, node('p', 'Saving immediately disconnects devices outside the list.', 'hint'), controls);
    card.appendChild(form);
    view.appendChild(card);
  }

  function renderAlerts() {
    const cfg = state.alerts;
    const card = panel('Email alerts', 'Get reminders 30 days, 7 days and 24 hours before certificates expire, and again at expiry. You’ll also hear about vault problems and missing keys.');
    const messages = {
      queued:['Sending test email…','warn'], tested:['Test accepted by Cloudron. Check your inbox.','good'],
      testFailed:['Test failed. Check the address and Cloudron mail settings.','bad'],
      failed:['Delivery failed. Active alerts retry every 5 minutes.','bad'],
      sent:['Last notification accepted by Cloudron','good']
    };
    const [label,kind] = !cfg.available ? ['Cloudron mail unavailable. Dashboard alerts still work.','warn'] :
      messages[cfg.status] || (cfg.email ? ['Enabled · Checked every 5 minutes','good'] : ['Optional · Dashboard only','']);
    card.appendChild(status(label,kind));
    if (cfg.available) {
      const form = node('form', undefined, 'alert-form');
      const email = inputField('Recipient email', {type:'email', value:cfg.email, required:true, autocomplete:'email'});
      const save = node('button',cfg.email ? 'Save changes' : 'Enable alerts','primary');
      save.type = 'submit';
      const test = button('Send test email', () => submit('testAlerts', {}));
      const update = () => {
        const changed = email.input.value.trim() !== cfg.email;
        save.disabled = !changed || !email.input.value.trim();
        test.disabled = changed || cfg.status === 'queued';
      };
      email.input.addEventListener('input',update);
      update();
      form.addEventListener('submit', event => {
        event.preventDefault();
        if (!save.disabled) return submit('alerts',{email:email.input.value.trim()});
      });
      append(form,email.wrapper,save);
      card.appendChild(form);
      if (cfg.email) card.appendChild(actions(test,button('Turn off email',()=>submit('alerts',{email:''}))));
    } else if (cfg.email) card.appendChild(actions(button('Turn off email',()=>submit('alerts',{email:''}))));
    view.appendChild(card);
  }

  function renderSettings() {
    const vault = state.vault || {};
    view.appendChild(header('Settings', 'Vault, KMIP access, alerts and recovery.'));
    const card = panel('Vault', modeLabel(vault.mode));
    card.appendChild(status(vaultLabel(vault.state), vaultKind(vault.state)));
    card.appendChild(node('p', state.port ? `KMIP listener · TCP ${state.port}` : 'KMIP listener disabled in Cloudron. A NAS cannot connect yet.', 'listener'));
    if (isAdmin() && vault.state === 'unconfigured') card.appendChild(append(node('div', undefined, 'form-actions'), button('Configure vault', renderSetup, true)));
    if (isAdmin() && vault.state === 'sealed') card.appendChild(append(node('div', undefined, 'form-actions'), button('Unlock vault', renderUnseal, true)));
    if (isAdmin() && vault.state === 'recovery-required') card.appendChild(append(node('div', undefined, 'form-actions'), button('Restore vault', renderRestore, true)));
    view.appendChild(card);
    if (isAdmin() && state.pendingRecovery === true) {
      const recoveryFile = panel('Vault recovery file pending', 'The recovery file remains available until you confirm that you have saved it. Store it outside Cloudron.');
      recoveryFile.appendChild(button('Retrieve recovery file', () => submit('pending', {}, result => {
        if (typeof result.recovery !== 'string' || !result.recovery) throw new Error('The recovery file is unavailable.');
        showRecoveryFile(result.recovery);
      }), true));
      view.appendChild(recoveryFile);
    }
    if (isAdmin() && state.ipAccess) renderIPAccess();
    if (isAdmin() && state.alerts) {
      if (state.alerts.missing) {
        const missing = panel('A requested key was not found', 'Check the failed read in Activity. Acknowledging dismisses the alert and does not restore a key.');
        missing.appendChild(actions(button('View activity',()=>openPage('activity')),button('Acknowledge',()=>submit('ackMissing',{}))));
        view.appendChild(missing);
      }
      renderAlerts();
    }
    if (state.ca) {
      const ca = panel('Certificate authority', 'Public CA certificate used by NAS devices.');
      for (const w of state.warnings || []) if (w.page === 'settings' && w.title.toLowerCase().includes('certificate')) ca.appendChild(node('p',w.title+' · '+w.detail,'onboarding-note'));
      ca.appendChild(actions(button('Download CA certificate', () => download('kmip-ca.pem', state.ca)),button('Manage certificates',()=>openPage('certificates'))));
      view.appendChild(ca);
    }
    if (state.eligible && !isAdmin()) {
      const recovery = panel('Administration recovery', 'Use the recovery code to recover KMIP administration.');
      recovery.appendChild(button('Recover administration', renderRecovery));
      view.appendChild(recovery);
    }
  }
  function showUncertain(operation, key) {
    workflow = true;
    unsavedSecret = Boolean(key);
    view.replaceChildren(header(`${operation} result unconfirmed`, 'The request may have completed even though the response was not received.'));
    const explanation = operation === 'Vault configuration'
      ? 'Do not repeat setup until you have checked its result. Look for a pending vault recovery file in Settings.'
      : 'Do not repeat the operation until you have checked its result. A recovery code shown only once may require administrator recovery if its response was lost.';
    const card = panel('Check the current state', explanation);
    if (key) {
      card.appendChild(node('p', 'A client key was generated in this browser. Save it before leaving this page.'));
      card.appendChild(button('Download generated private key', () => download('nas-client-key.pem', key), true));
    }
    card.appendChild(append(node('div', undefined, 'form-actions'), button('Check service state', async () => { key = ''; unsavedSecret = false; workflow = false; await refresh(); openPage(operation === 'Vault configuration' ? 'settings' : 'overview'); })));
    view.appendChild(card);
  }

  function showCode(code, title, explanation, next) {
    workflow = true;
    if (!code) { showUncertain('Recovery'); return; }
    unsavedSecret = true;
    view.replaceChildren(header(title, explanation));
    const initialSetup = state?.initialized === false;
    view.appendChild(initialSetup
      ? onboardingProgress('Setup progress', ['Administrator', 'Recovery code', 'Vault mode', 'Vault recovery'], 1)
      : onboardingProgress('Administration recovery progress', ['Recover access', 'Save new code'], 1));
    const card = panel('Recovery code', 'Save this code in a password manager outside Cloudron. It is required to recover KMIP administration.');
    const value = inputField('Recovery code', {value: code, multiline: true});
    value.input.readOnly = true; value.input.spellcheck = false;
    const confirmSaved = savedConfirmation('I have saved this code outside Cloudron and can retrieve it later.');
    const nextStep = button('I have saved the code', async () => {
      if (!confirmSaved.checkbox.checked) { setNotice('Confirm that you saved the code before continuing.', true); return; }
      value.input.value = ''; code = ''; unsavedSecret = false; workflow = false;
      await refresh(); next();
    }, true);
    nextStep.disabled = true;
    confirmSaved.checkbox.addEventListener('change', () => { nextStep.disabled = !confirmSaved.checkbox.checked; if (confirmSaved.checkbox.checked) setNotice(''); });
    append(card, value.wrapper, button('Copy code', async () => {
      try { await navigator.clipboard.writeText(code); setNotice('Code copied. Clear your clipboard after saving it.'); }
      catch (_) { setNotice('Copy failed. Select and copy the code manually.', true); }
    }), confirmSaved.wrapper, append(node('div', undefined, 'form-actions'), nextStep));
    view.appendChild(card);
  }

  function renderRecovery() {
    workflow = true;
    view.replaceChildren(header('Recover administration', 'Use your Cloudron account and recovery code to regain KMIP administration.'));
    view.appendChild(onboardingProgress('Administration recovery progress', ['Recover access', 'Save new code'], 0));
    const card = panel('Recovery code', 'This replaces existing KMIP administrator roles. It does not unlock OpenBao or a DSM volume.');
    const code = inputField('Recovery code', {type: 'password', required: true, autocomplete: 'off'});
    const form = document.createElement('form');
    const confirm = node('button', 'Recover administration', 'primary'); confirm.type = 'submit';
    form.addEventListener('submit', event => { event.preventDefault(); const value = code.input.value; code.input.value = ''; submit('recover', {code: value}, result => showCode(result.code, 'Save your new recovery code', 'The previous code is no longer valid.', () => openPage('overview')), () => showUncertain('Recovery')); });
    append(form, code.wrapper, append(node('div', undefined, 'form-actions'), confirm, button('Cancel', () => openPage('overview'))));
    card.appendChild(form); view.appendChild(card);
  }

  function renderSetup() {
    workflow = true;
    view.replaceChildren(header('Configure vault', 'Choose how the vault stores and unlocks the keys requested by your NAS devices.'));
    view.appendChild(onboardingProgress('Setup progress', ['Administrator', 'Recovery code', 'Vault mode', 'Vault recovery'], 2));
    const card = panel('Choose a vault mode', 'For a first installation, automatic unlock lets your NAS reconnect after a restart without waiting for you.');
    const form = document.createElement('form');
    const modeOptions = document.createElement('fieldset');
    modeOptions.className = 'onboarding-options';
    modeOptions.appendChild(node('legend', 'Vault mode', 'onboarding-legend'));
    let selectedMode = 'auto';
    const choices = [
      {value: 'auto', title: 'Automatic unlock', detail: 'The embedded vault starts automatically after a restart. Protect the unlock key and keep a separate recovery copy.'},
      {value: 'manual', title: 'Manual unlock', detail: 'An administrator unlocks the embedded vault after each restart. NAS devices must wait until it is unlocked.'},
      {value: 'external', title: 'Existing OpenBao', detail: 'Connect an independently managed vault. Its administrator manages unlock and recovery.'},
    ];
    for (const choice of choices) {
      const option = node('label', undefined, 'onboarding-option');
      const radio = document.createElement('input');
      radio.type = 'radio'; radio.name = 'vault-mode'; radio.value = choice.value;
      radio.checked = choice.value === selectedMode;
      const text = append(node('span', undefined, 'onboarding-option-text'), node('strong', choice.title), node('span', choice.detail));
      append(option, radio, text);
      modeOptions.appendChild(option);
      radio.addEventListener('change', () => { if (radio.checked) { selectedMode = choice.value; toggle(); } });
    }
    const url = inputField('OpenBao URL', {type: 'url', hint: 'Use the private HTTPS address of the external vault.'});
    const mount = inputField('KV mount', {hint: 'Name of the existing KV v2 mount.'});
    const token = inputField('OpenBao token', {type: 'password', autocomplete: 'off', hint: 'Use the least-privileged token provided by the vault administrator.'});
    const recoveryDetail = node('span');
    const recoveryNote = append(node('p', undefined, 'onboarding-note'),
      node('strong', 'Keep a vault backup on storage independent of the NAS it protects. '), recoveryDetail);
    function toggle() {
      const external = selectedMode === 'external';
      for (const item of [url, mount, token]) { item.wrapper.hidden = !external; item.input.required = external; item.input.disabled = !external; }
      if (!external) token.input.value = '';
      recoveryDetail.textContent = external
        ? 'Ask your OpenBao administrator how to restore the vault if the NAS is locked.'
        : 'After setup, download the recovery file and keep it outside Cloudron, separate from the backup.';
    }
    toggle();
    const save = node('button', 'Configure vault', 'primary'); save.type = 'submit';
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (busy) return;
      const external = selectedMode === 'external';
      if (external && (!url.input.value.trim() || !mount.input.value.trim() || !token.input.value)) {
        setNotice('Enter the external vault URL, KV mount and token.', true); return;
      }
      const body = {mode: selectedMode, url: external ? url.input.value.trim() : '', mount: external ? mount.input.value.trim() : '', token: external ? token.input.value : ''};
      token.input.value = '';
      save.disabled = true;
      try {
        await submit('setup', body, result => {
          body.token = '';
          if (result.recovery) showRecoveryFile(result.recovery);
          else if (body.mode !== 'external') showUncertain('Vault configuration');
          else { workflow = false; refresh().then(() => openPage('settings')); }
        }, () => { body.token = ''; showUncertain('Vault configuration'); });
      } finally { body.token = ''; save.disabled = false; }
    });
    append(form, modeOptions, recoveryNote, url.wrapper, mount.wrapper, token.wrapper, append(node('div', undefined, 'form-actions'), save, button('Cancel', () => openPage('settings'))));
    card.appendChild(form); view.appendChild(card);
  }

  function download(filename, contents) {
    const url = URL.createObjectURL(new Blob([contents], {type: 'application/octet-stream'}));
    const link = document.createElement('a'); link.href = url; link.download = filename;
    document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function showRecoveryFile(contents) {
    workflow = true;
    unsavedSecret = true;
    view.replaceChildren(header('Save vault recovery file', 'The file remains available to administrators until you confirm receipt.'));
    view.appendChild(onboardingProgress('Setup progress', ['Administrator', 'Recovery code', 'Vault mode', 'Vault recovery'], 3));
    const card = panel('Recovery file', 'Save this file in a secure password manager outside Cloudron. It is separate from the KMIP administration recovery code and DSM recovery keys.');
    card.appendChild(node('p', 'You will need this file if the vault must be restored on another machine.', 'onboarding-note'));
    const save = button('Download recovery file', () => download('kmip-vault-recovery.txt', contents), true);
    const confirmSaved = savedConfirmation('I have saved this recovery file outside Cloudron and can retrieve it later.');
    const done = button('I have saved the recovery file', () => {
      if (!confirmSaved.checkbox.checked) { setNotice('Confirm that you saved the recovery file before continuing.', true); return; }
      return submit('acknowledge', {}, async () => {
        contents = ''; unsavedSecret = false; workflow = false;
        await refresh(); openPage('settings');
      });
    });
    done.disabled = true;
    confirmSaved.checkbox.addEventListener('change', () => { done.disabled = !confirmSaved.checkbox.checked; if (confirmSaved.checkbox.checked) setNotice(''); });
    const later = button('Return to settings', async () => {
      if (!window.confirm('Have you saved the recovery file? If not, retrieve it later from Settings while it remains pending.')) return;
      contents = ''; unsavedSecret = false; workflow = false;
      await refresh(); openPage('settings');
    });
    append(card, save, confirmSaved.wrapper, append(node('div', undefined, 'form-actions'), done, later)); view.appendChild(card);
  }

  function renderUnseal() {
    workflow = true;
    view.replaceChildren(header('Unlock vault', 'Provide an unseal key for this vault.'));
    view.appendChild(onboardingProgress('Vault unlock progress', ['Enter unseal key', 'Check vault status'], 0));
    const card = panel('Unseal key', 'Use the key from your vault recovery file. This unlocks OpenBao; each NAS handles its own DSM volume unlock.');
    card.appendChild(node('p', 'Your input is sent to the vault service and is not stored by the dashboard.', 'onboarding-note'));
    const form = document.createElement('form');
    const key = inputField('Unseal key', {type: 'password', required: true, autocomplete: 'off'});
    const unlock = node('button', 'Unlock vault', 'primary'); unlock.type = 'submit';
    form.addEventListener('submit', event => { event.preventDefault(); const value = key.input.value; key.input.value = ''; submit('unseal', {key: value}, async () => { workflow = false; await refresh(); openPage('settings'); }); });
    append(form, key.wrapper, append(node('div', undefined, 'form-actions'), unlock, button('Cancel', () => openPage('settings'))));
    card.appendChild(form); view.appendChild(card);
  }

  function renderRestore() {
    if (!isAdmin() || state?.vault?.state !== 'recovery-required') return;
    workflow = true;
    view.replaceChildren(header('Restore vault', 'Import the recovery file saved outside Cloudron.'));
    view.appendChild(onboardingProgress('Vault restore progress', ['Import recovery file', 'Review NAS access'], 0));
    const card = panel('Recovery file', 'The file contains sensitive credentials. Select it from your secure storage. It is sent only to this application for recovery and is not displayed by the dashboard.');
    const form = document.createElement('form');
    const upload = inputField('Recovery file', {type: 'file', required: true, hint: 'Select the original vault recovery file. Do not share it with other users.'});
    upload.input.accept = '.json,.txt,application/json,text/plain';
    const restore = node('button', 'Restore vault', 'primary'); restore.type = 'submit';
    let reading = false;
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (busy || reading) return;
      let file = upload.input.files?.[0];
      if (!file) { setNotice('Select a recovery file to continue.', true); return; }
      if (file.size > 65536) { upload.input.value = ''; setNotice('The recovery file is too large.', true); return; }
      reading = true;
      restore.disabled = true;
      let bundle = '';
      let body = null;
      try {
        try { bundle = await file.text(); }
        catch (_) { setNotice('Unable to read the recovery file.', true); return; }
        upload.input.value = '';
        file = null;
        if (!form.isConnected) return;
        if (!bundle.trim()) { setNotice('The recovery file is empty.', true); return; }
        body = {bundle};
        if (new TextEncoder().encode(JSON.stringify(body)).length > 65536) {
          setNotice('The recovery file is too large.', true);
          return;
        }
        busy = true;
        setNotice('Restoring vault…');
        try {
          await request('restore', body);
          setNotice('');
          showRestoreComplete();
          const contents = Array.from(view.children);
          view.replaceChildren(contents[0], onboardingProgress('Vault restore progress', ['Import recovery file', 'Review NAS access'], 1), ...contents.slice(1));
        } catch (error) {
          // Never display the server's error text: it might contain the kit.
          if (error.definitive) setNotice('The recovery file was rejected. Check the file and try again.', true);
          else showRestoreUncertain();
        }
      } finally {
        bundle = '';
        if (body) body.bundle = '';
        upload.input.value = '';
        file = null;
        busy = false;
        reading = false;
        restore.disabled = false;
      }
    });
    append(form, upload.wrapper, append(node('div', undefined, 'form-actions'), restore, button('Cancel', () => openPage('settings'))));
    card.appendChild(form); view.appendChild(card);
  }

  function showRestoreComplete() {
    workflow = true;
    view.replaceChildren(header('Vault restore completed', 'Review the restored NAS identities before resuming key access.'));
    const card = panel('NAS identities quarantined', 'Restored NAS access is suspended. Re-enroll each NAS with a new certificate and verify its volume unlocks in DSM before completing the transition. A successful key exchange alone does not confirm the volume is unlocked.');
    card.appendChild(button('Review NAS devices', async () => { workflow = false; await refresh(); openPage('nas'); }, true));
    view.appendChild(card);
  }

  function showRestoreUncertain() {
    workflow = true;
    setNotice('The restore result could not be confirmed. Check the current state before retrying.', true);
    view.replaceChildren(header('Restore result unconfirmed', 'The request may have completed even though the response was not received.'));
    const card = panel('Check the current state', 'The recovery file was not retained by this page. Check the vault and NAS statuses before starting another restore.');
    card.appendChild(button('Check service state', async () => { workflow = false; await refresh(); openPage('settings'); }));
    view.appendChild(card);
  }

  function renderIssue(device) {
    workflow = true;
    const renew = Boolean(device);
    const title = device?.status === 'suspended' ? 'Re-enroll NAS' : renew ? 'Renew client certificate' : 'Add NAS';
    view.replaceChildren(header(title, renew ? 'Create a replacement certificate and complete the transition in DSM.' : 'Create a distinct certificate for this NAS.'));
    const card = renew ? panel('Prepare the replacement', 'Keep the original certificate in DSM. Save your DSM recovery material before changing the KMIP assignment.') :
      panel('Name your NAS', 'For a first setup, let this browser create the files. Your private key stays in the browser until you download it.');
    if (renew) view.appendChild(onboardingProgress('NAS renewal',['Prepare files','Switch in DSM','Verify unlock'],0));
    const form = document.createElement('form');
    const name = inputField('NAS name', {required: true, value: device?.name || ''});
    if (renew) name.input.readOnly = true;
    const method = selectField('Certificate request', [['browser', 'Create the files for me'], ['csr', 'Use an existing CSR (advanced)']], 'browser');
    const csr = inputField('Certificate signing request (PEM)', {multiline: true, hint: 'Paste the CSR generated for this NAS. Never paste the private key.'});
    const upload = inputField('Import CSR file', {type: 'file', hint: 'Select a PEM encoded certificate signing request.'});
    upload.input.accept = '.csr,.pem,application/pkcs10,text/plain';
    upload.input.addEventListener('change', async () => {
      const file = upload.input.files?.[0];
      if (!file) return;
      if (file.size > 65536) { upload.input.value = ''; setNotice('The CSR file is too large.', true); return; }
      try {
        const content = await file.text();
        if (content.includes('PRIVATE KEY')) { upload.input.value = ''; setNotice('Choose a CSR file, not a private key.', true); return; }
        csr.input.value = content;
        setNotice('');
      } catch (_) { setNotice('Unable to read the CSR file.', true); }
    });
    function toggle() { csr.wrapper.hidden = method.input.value !== 'csr'; upload.wrapper.hidden = csr.wrapper.hidden; csr.input.required = !csr.wrapper.hidden; }
    method.input.addEventListener('change', toggle); toggle();
    const create = node('button', renew ? 'Create replacement certificate' : 'Create certificate', 'primary'); create.type = 'submit';
    let preparing = false;
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (busy || preparing) return;
      let generated = null;
      let csrText = csr.input.value;
      if (method.input.value === 'browser') {
        if (typeof window.generateKMIP !== 'function') { setNotice('Browser key generation is unavailable. Use an existing CSR.', true); return; }
        preparing = true;
        create.disabled = true;
        setNotice('Generating a client key in this browser…');
        try { generated = await window.generateKMIP(name.input.value); csrText = generated.csr; }
        catch (_) { setNotice('Unable to generate a client key in this browser.', true); return; }
        finally { preparing = false; create.disabled = false; }
        if (!form.isConnected) return;
      }
      if (!csrText || csrText.includes('PRIVATE KEY')) { setNotice('Provide a certificate signing request, not a private key.', true); return; }
      await submit('issue', {id: device?.id || '', name: name.input.value, csr: csrText}, result => {
        csr.input.value = '';
        if (!result.cert || !result.ca) { showUncertain('Certificate issuance', generated?.key || ''); return; }
        showCertificate(result, generated?.key || '', renew);
        generated = null;
      }, () => showUncertain('Certificate issuance', generated?.key || ''));
    });
    append(form, name.wrapper, method.wrapper, upload.wrapper, csr.wrapper, append(node('div', undefined, 'form-actions'), create, button('Cancel', () => openPage(renew ? 'certificates' : 'nas'))));
    card.appendChild(form); view.appendChild(card);
  }

  function showCertificate(result, key, renew) {
    workflow = true;
    unsavedSecret = Boolean(key);
    view.replaceChildren(header(renew ? 'Switch certificates in DSM' : 'Set up this NAS in DSM', 'Save the files and complete the connection on the Synology.'));
    if (renew) view.appendChild(onboardingProgress('NAS renewal',['Prepare files','Switch in DSM','Verify unlock'],1));
    const card = panel('Certificate files', key ? 'Save the private key now. It was generated in your browser and will not be available again.' : 'Use the private key associated with your CSR.');
    const downloads = [];
    if (key) downloads.push(button('Download private key', () => download('nas-client-key.pem', key), true));
    if (result.cert) downloads.push(button('Download client certificate', () => download('nas-client-cert.pem', result.cert)));
    if (result.ca) downloads.push(button('Download CA certificate', () => download('kmip-ca.pem', result.ca)));
    card.appendChild(actions(...downloads));
    const steps = node('ol', undefined, 'dsm-guide');
    function step(title, detail) {
      const item = append(node('li'), node('strong', title), node('p', detail));
      steps.appendChild(item);
      return item;
    }
    const files = step('Import the NAS certificate', 'In DSM, open Control Panel → Security → Certificate → Add. Choose a new certificate, then Import. Leave the system default unchanged.');
    function entry(parent, label, value) {
      parent.appendChild(append(node('div'), node('span', label), node('code', value)));
    }
    entry(files, 'Private key', key ? 'nas-client-key.pem' : 'Your original CSR key');
    entry(files, 'Certificate', 'nas-client-cert.pem');
    entry(files, 'Intermediate certificate', 'kmip-ca.pem');
    step('Assign it to KMIP', 'Under Certificate → Settings, change only the KMIP row. Select the certificate you just imported and save.');
    if (state.port) {
      const connect = step(renew ? 'Check the existing server' : 'Connect to the key server', renew ? 'In Security → KMIP, keep the same server and select Test Connection. If the test fails, return to the previous certificate in DSM.' : 'Open Security → KMIP and select Remote Key Client. Use these settings over your private network.');
      entry(connect, 'Host', state.hostname || 'Your server hostname');
      entry(connect, 'Port', state.port);
      entry(connect, 'Certificate authority', 'kmip-ca.pem');
      const test = step(renew ? 'Verify the replacement' : 'Test the connection', renew ? 'Check that DSM used the new certificate. This does not prove a volume can unlock.' : 'Check the server details before selecting Trust, then select Test Connection in DSM. Leave volume settings unchanged for this test.');
      if (renew && result.id) {
        renewalCheck(test,result.id);
      } else if (result.id) {
        const feedback = node('p', 'Check here after testing in DSM. Your downloads will stay available.');
        feedback.setAttribute('role', 'status');
        const check = button('Check NAS connection', async () => {
          check.disabled = true;
          feedback.textContent = 'Checking recent activity…';
          try {
            const current = await getState();
            const nas = current.devices?.find(d => d.id === result.id);
            feedback.textContent = nas?.status === 'active' && nas.lastSeen
              ? `KMIP request received from ${nas.name} on ${dateText(nas.lastSeen)}. Volume unlock is still unverified.`
              : 'No confirmed request from this NAS yet. Check the KMIP certificate assignment and server address, then test again in DSM.';
          } catch (error) {
            feedback.textContent = error.message;
          } finally { check.disabled = false; }
        });
        append(test, check, feedback);
      }
    } else {
      step('Prepare the private connection', 'The KMIP listener is not enabled. Enable the port in Cloudron on a private network before connecting DSM.');
    }
    view.appendChild(card);
    const guide = panel('Connect in DSM', 'Use the files above on this NAS only.');
    guide.appendChild(steps);
    guide.appendChild(button(renew ? 'Files saved · Review renewal' : 'I have saved the files', async () => {
      if (renew) {
        try {
          const current = await getState();
          const device = current.devices?.find(d=>d.id===result.id && d.pending);
          if (!device || current.user?.role!=='admin') {setNotice('No pending renewal found. Check NAS devices.',true);return;}
          state=current;key='';unsavedSecret=false;setNotice('');renderRenewalConfirmation(device);
        } catch(error){setNotice(error.message,true);}
        return;
      }
      key = ''; unsavedSecret = false; workflow = false; await refresh(); openPage('nas');
    }));
    view.appendChild(guide);
  }

  function renewalCheck(parent,id,seen) {
    const feedback=node('p',undefined,'hint');
    feedback.setAttribute('role','status');
    const show = time => {feedback.textContent=time ? 'New certificate used for a KMIP request on '+dateText(time)+'. Volume unlock still needs verification.' : 'No request using the new certificate since the server started. Select Test Connection in DSM, then check again.';};
    show(seen);
    const check=button('Check new certificate',async()=>{
      check.disabled=true;
      try{
        const current=await getState();
        const d=current.devices?.find(n=>n.id===id && n.pending);
        if (d) show(d.pendingSeen);
        else feedback.textContent='Renewal no longer pending. Return to NAS devices.';
      } catch(error){feedback.textContent=error.message;} finally{check.disabled=false;}
    });
    append(parent,check,feedback);
  }

  function renderRenewalConfirmation(device) {
    workflow = true;
    view.replaceChildren(header('Complete certificate renewal', `Confirm the transition for ${device.name || device.id}.`));
    view.appendChild(onboardingProgress('NAS renewal',['Prepare files','Switch in DSM','Verify unlock'],2));
    const checks=panel('Check the new certificate','In DSM, open Control Panel → Security → KMIP and select Test Connection.');
    renewalCheck(checks,device.id,device.pendingSeen);
    view.appendChild(checks);
    const card = panel('Verify volume access', 'Keep your recovery keys available. Follow Synology’s instructions for resetting the Encryption Key Vault after changing the KMIP certificate. Verify the volume unlocks before retiring the previous certificate.');
    const help=node('a','Synology KMIP instructions','renewal-help');
    help.href='https://kb.synology.com/en-global/DSM/help/DSM/AdminCenter/connection_security_kmip';
    help.target='_blank';help.rel='noopener noreferrer';card.appendChild(help);
    const form = document.createElement('form');
    const checkbox = document.createElement('input'); checkbox.type = 'checkbox'; checkbox.id = 'confirm-dsm'; checkbox.required = true;
    const label = node('label', ' I verified in DSM that the volume unlocks with the new certificate.'); label.htmlFor = checkbox.id;
    const wrap = append(node('div', undefined, 'onboarding-confirmation'), checkbox, label);
    const confirm = node('button', 'Confirm and revoke previous certificate', 'primary'); confirm.type = 'submit';
    confirm.disabled = true;
    checkbox.addEventListener('change', () => { confirm.disabled = !checkbox.checked; if (checkbox.checked) setNotice(''); });
    form.addEventListener('submit', event => {
      event.preventDefault();
      if (!checkbox.checked) { setNotice('Confirm the DSM verification before continuing.', true); return; }
      submit('confirm', {id: device.id}, undefined, () => showUncertain('Renewal'));
    });
    append(form, wrap, append(node('div', undefined, 'form-actions'), confirm, button('Finish later', () => openPage(location.hash === '#certificates' ? 'certificates' : 'nas'))));
    card.appendChild(form); view.appendChild(card);
  }

  function renderRevoke(device) {
    workflow = true;
    view.replaceChildren(header('Revoke NAS access', `Block future key requests from ${device.name || device.id}.`));
    const card = panel('Confirm revocation', 'This does not delete the NAS keys or lock a volume that is already unlocked. Other NAS devices retain their access.');
    card.appendChild(actions(button('Revoke access', () => submit('revoke', {id: device.id}, undefined, () => showUncertain('Revocation')), true), button('Cancel', () => openPage('nas'))));
    view.appendChild(card);
  }
  for (const link of document.querySelectorAll('nav a')) {
    link.addEventListener('click', event => {
      if (!unsavedSecret) return;
      if (!window.confirm('The recovery material or private key has not been confirmed saved. Leave this page?')) event.preventDefault();
      else unsavedSecret = false;
    });
  }
  window.addEventListener('beforeunload', event => {
    if (unsavedSecret) { event.preventDefault(); event.returnValue = ''; }
  });
  window.addEventListener('hashchange', () => { workflow = false; setNotice(''); render(); });
  refresh();
  setInterval(() => { if (!workflow && !busy && !document.activeElement?.closest('form')) refresh(); }, 30000);
})();
