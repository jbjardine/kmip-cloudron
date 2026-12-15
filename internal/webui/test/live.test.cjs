// Runs the client against a tiny DOM and a synthetic same-origin API.
// No production service, credential, or browser profile is used.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {randomUUID} = require('node:crypto');

const source = fs.readFileSync(path.join(__dirname, '../static/live.js'), 'utf8');

class Element {
  constructor(tag) {
    this.tagName = tag;
    this.children = [];
    this.listeners = {};
    this.attributes = {};
    this.dataset = {};
    this.value = '';
    this._text = '';
    this.isConnected = true;
  }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(c => c.textContent).join(''); }
  appendChild(child) {
    child.parentElement = this;
    if (this.tagName === 'select' && child.selected) this.value = child.value;
    this.children.push(child);
    return child;
  }
  replaceChildren(...children) { this.children.forEach(c => c.isConnected = false); this.children = []; this._text = ''; children.forEach(c => this.appendChild(c)); }
  setAttribute(name, value) { this.attributes[name] = value; }
  removeAttribute(name) { delete this.attributes[name]; }
  addEventListener(name, fn) { (this.listeners[name] ||= []).push(fn); }
  async emit(name) {
    const event = {defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }};
    for (const fn of this.listeners[name] || []) await fn(event);
    return event;
  }
  async click() { return this.emit('click'); }
  closest() { return null; }
  remove() { this.isConnected = false; }
}

function all(root) { return [root, ...root.children.flatMap(all)]; }
function find(root, tag, text) { return all(root).find(e => e.tagName === tag && e._text === text); }
function field(root, label) {
  const caption = find(root, 'label', label);
  assert.ok(caption, `field ${label} exists`);
  return caption.parentElement.children.find(c => ['input', 'textarea', 'select'].includes(c.tagName));
}
const tick = () => new Promise(resolve => setImmediate(resolve));

async function harness(initial, issueStatus = 200, options = {}) {
  let fixture = structuredClone(initial);
  let hash = '';
  const calls = [];
  const listeners = {};
  const roots = Object.fromEntries(['view', 'notice', 'account', 'footer-status'].map(id => [id, new Element('div')]));
  const nav = ['overview', 'nas', 'certificates', 'activity', 'users', 'settings'].map(page => { const a = new Element('a'); a.dataset.page = page; return a; });
  const document = {
    getElementById: id => roots[id],
    createElement: tag => new Element(tag),
    querySelectorAll: selector => selector === 'nav a' ? nav : [],
    activeElement: null,
    body: new Element('body'),
  };
  const location = {
    get hash() { return hash; },
    set hash(value) { hash = '#' + String(value).replace(/^#/, ''); queueMicrotask(() => listeners.hashchange?.()); },
  };
  const api = async (url, opts = {}) => {
    if (url === '/api/state') return {ok: true, status: 200, json: async () => structuredClone(fixture)};
    assert.equal(opts.headers['X-KMIP-Request'], '1');
    const body = JSON.parse(opts.body);
    calls.push({url, body});
    if (url === '/api/ipAccess') {
      fixture.ipAccess = {restricted:body.mode==='restrict', addresses:body.addresses?.split('\n') || []};
      return {ok:true,status:200,json:async()=>({ok:true})};
    }
    if (url === '/api/serverRenewal') {
      fixture.serverCertificate.automatic = body.mode === 'auto';
      return {ok:true,status:200,json:async()=>({ok:true})};
    }
    if (url === '/api/alerts' || url === '/api/testAlerts') {
      if (url === '/api/alerts') fixture.alerts.email = body.email;
      fixture.alerts.status = url === '/api/testAlerts' ? 'tested' : '';
      return {ok:true,status:200,json:async()=>({ok:true})};
    }
    if (url === '/api/issue') return {
      ok: issueStatus === 200, status: issueStatus,
      json: async () => issueStatus === 200 ? {ok: true, id: 'dev1', cert: 'CERT', ca: 'CA'} : {error: 'Check state before retrying'},
    };
    if (url === '/api/bootstrap') {
      fixture.initialized = true; fixture.user.role = 'admin';
      return {ok: true, status: 200, json: async () => ({ok: true, code: 'synthetic-recovery-code'})};
    }
    if (url === '/api/recover') {
      fixture.user.role = 'admin';
      return {ok: true, status: 200, json: async () => ({ok: true, code: 'synthetic-new-code'})};
    }
    if (url === '/api/setup') {
      fixture.vault = {mode: body.mode, state: 'ready'};
      fixture.pendingRecovery = body.mode !== 'external';
      if (options.setupInterrupted) throw new Error('simulated interrupted response');
      return {ok: true, status: 200, json: async () => ({ok: true, recovery: body.mode === 'external' ? '' : 'synthetic-vault-recovery-file'})};
    }
    if (url === '/api/unseal') {
      fixture.vault.state = 'ready';
      return {ok: true, status: 200, json: async () => ({ok: true})};
    }
    if (url === '/api/pending') {
      return {ok: true, status: 200, json: async () => ({ok: true, recovery: 'synthetic-vault-recovery-file'})};
    }
    if (url === '/api/acknowledge') {
      if (options.ackStatus) return {ok: false, status: options.ackStatus, json: async () => ({error: 'Acknowledgement not confirmed'})};
      fixture.pendingRecovery = false;
      return {ok: true, status: 200, json: async () => ({ok: true})};
    }
    if (url === '/api/restore') {
      if (options.restoreInterrupted) throw new Error('simulated interrupted response');
      if (options.restoreStatus) return {ok: false, status: options.restoreStatus, json: async () => ({error: 'synthetic-sensitive-kit'})};
      fixture.vault = {mode: 'manual', state: 'ready'};
      fixture.devices = [{id: 'dev1', name: 'Test NAS', status: 'suspended', pending: false}];
      return {ok: true, status: 200, json: async () => ({ok: true})};
    }
    if (url === '/api/confirm') {
      fixture.devices[0].pending = false;
      fixture.devices[0].status = 'active';
      return {ok: true, status: 200, json: async () => ({ok: true})};
    }
    throw new Error(`unexpected API call ${url}`);
  };
  const sandbox = {
    document, location, fetch: api, Node: Element,
    crypto: {randomUUID}, navigator: {clipboard: {writeText: async () => {}}},
    window: {addEventListener: (name, fn) => { listeners[name] = fn; }, confirm: () => false, generateKMIP: async () => ({key: 'PRIVATE KEY FOR TEST ONLY', csr: 'PUBLIC CSR FOR TEST ONLY'})},
    setInterval() {}, setTimeout() {}, console, URL: {createObjectURL: () => 'blob:test', revokeObjectURL() {}}, Blob, TextEncoder,
  };
  vm.runInNewContext(source, sandbox, {filename: 'live.js'});
  await tick(); await tick();
  return {roots, calls, location, nav, setFixture: f => {fixture = structuredClone(f);}};
}

function base(role = 'admin') {
  return {user: {id: 'u1', name: 'Test user', role}, eligible: role === 'admin', initialized: true,
    vault: {mode: 'manual', state: 'ready'}, hostname: 'example.invalid', port: '5696',
    devices: [], users: [], events: [], ca: 'TEST CA'};
}

async function openAddNAS(h) {
  h.location.hash = 'nas'; await tick();
  assert.ok(find(h.roots.view, 'button', 'Add NAS'));
  await find(h.roots.view, 'button', 'Add NAS').click();
  field(h.roots.view, 'NAS name').value = 'Test NAS';
  const form = all(h.roots.view).find(e => e.tagName === 'form');
  assert.ok(form);
  return form;
}

async function run() {
  const access = await harness({...base(),ipAccess:{restricted:false,addresses:null}});
  access.location.hash='settings'; await tick();
  const ips = field(access.roots.view,'Allowed IP addresses');
  assert.equal(find(access.roots.view,'button','Enable IP filter').disabled,true);
  ips.value='192.0.2.7\n2001:db8::1'; await ips.emit('input');
  await ips.parentElement.parentElement.emit('submit');
  assert.deepEqual(access.calls[0],{url:'/api/ipAccess',body:{mode:'restrict',addresses:ips.value}});
  assert.equal(field(access.roots.view,'Allowed IP addresses').value, ips.value);
  await find(access.roots.view,'button','Turn off IP filter').click();
  assert.equal(access.calls.length,1);

  // Enrollment sends a CSR but never the browser-generated private key.
  const reminders = await harness({...base(), alerts:{email:'',available:true}});
  reminders.location.hash = 'settings'; await tick();
  const recipient = field(reminders.roots.view,'Recipient email');
  recipient.value='admin@example.test'; await recipient.emit('input');
  await recipient.parentElement.parentElement.emit('submit');
  assert.equal(reminders.calls[0].body.email,'admin@example.test');
  await find(reminders.roots.view,'button','Send test email').click();
  assert.match(reminders.roots.view.textContent,/Test accepted by Cloudron/);
  await find(reminders.roots.view,'button','Turn off email').click();
  assert.equal(reminders.calls[2].body.email,'');
  const noMail = await harness({...base(), alerts:{available:false,email:''}});
  noMail.location.hash='settings'; await tick();
  assert.match(noMail.roots.view.textContent,/Dashboard alerts still work/);
  assert.equal(find(noMail.roots.view,'button','Enable alerts'),undefined);

  const admin = await harness(base());
  const form = await openAddNAS(admin);
  await form.emit('submit');
  assert.equal(admin.calls.length, 1);
  assert.equal(admin.calls[0].url, '/api/issue');
  assert.equal(admin.calls[0].body.csr, 'PUBLIC CSR FOR TEST ONLY');
  assert.equal(JSON.stringify(admin.calls[0]).includes('PRIVATE KEY FOR TEST ONLY'), false);
  assert.ok(find(admin.roots.view, 'button', 'Download private key'));
  assert.ok(find(admin.roots.view, 'button', 'Download client certificate'));
  assert.match(admin.roots.view.textContent, /nas-client-key.pem.*nas-client-cert.pem.*only the KMIP row.*example.invalid.*5696.*kmip-ca.pem/);
  assert.match(admin.roots.view.textContent, /Test Connection/);
  const checkNAS = find(admin.roots.view, 'button', 'Check NAS connection');
  const connected = {name:'Test NAS', status:'active', lastSeen:'2026-12-14T11:37:59Z'};
  admin.setFixture({...base(), devices:[{...connected, id:'other'}]});
  await checkNAS.click();
  assert.match(admin.roots.view.textContent, /No confirmed request/);
  admin.setFixture({...base(), devices:[{...connected, id:'dev1'}]});
  await checkNAS.click();
  assert.match(admin.roots.view.textContent, /KMIP request received from Test NAS.*Volume unlock is still unverified/);
  assert.ok(find(admin.roots.view, 'button', 'Download private key'));
  assert.equal(admin.calls.length, 1);
  assert.equal((await admin.nav[1].click()).defaultPrevented, true);

  // An empty server port means the listener is not enabled; do not suggest a
  // default KMIP endpoint after issuing the certificate.
  const noPortState = base(); noPortState.port = '';
  const noPort = await harness(noPortState);
  await (await openAddNAS(noPort)).emit('submit');
  assert.match(noPort.roots.view.textContent, /KMIP listener is not enabled/);
  assert.doesNotMatch(noPort.roots.view.textContent, /5696/);

  // An ambiguous 409 must not produce an automatic retry or offer immediate resubmission.
  const uncertain = await harness(base(), 409);
  const retryForm = await openAddNAS(uncertain);
  await retryForm.emit('submit');
  assert.equal(uncertain.calls.length, 1);
  assert.match(uncertain.roots.view.textContent, /result unconfirmed/);
  assert.ok(find(uncertain.roots.view, 'button', 'Download generated private key'));
  assert.equal(find(uncertain.roots.view, 'button', 'Create certificate'), undefined);

  // Observers have no enrollment or revocation controls.
  const fixture = base('observer');
  fixture.devices = [{id: 'dev1', name: 'Test NAS', status: 'active', expires: '', pending: false}];
  const observer = await harness(fixture);
  assert.match(observer.roots.view.textContent, /Certificate expiration unknown/);
  observer.location.hash = 'nas'; await tick();
  assert.equal(find(observer.roots.view, 'button', 'Add NAS'), undefined);
  assert.equal(find(observer.roots.view, 'button', 'Revoke access'), undefined);

  // A renewed or restored NAS is not confirmed until the user explicitly
  // attests the DSM volume was unlocked with its replacement certificate.
  const pendingDevice = base();
  const service = {automatic:true,canExtend:true,expires:'2027-12-01T10:00:00Z',authorityExpires:'2036-12-01T10:00:00Z',renewAt:'2027-11-01T10:00:00Z'};
  const serverUI = await harness({...base(),serverCertificate:service});
  serverUI.location.hash='certificates';await tick();
  assert.match(serverUI.roots.view.textContent,/Automatic renewal/);
  await find(serverUI.roots.view,'button','Switch to manual').click();await tick();
  assert.ok(find(serverUI.roots.view,'button','Renew server certificate'));
  await find(serverUI.roots.view,'button','Enable automatic renewal').click();await tick();
  assert.equal(serverUI.calls[1].body.mode,'auto');
  const certViewer = await harness({...base('observer'),serverCertificate:service});
  certViewer.location.hash='certificates';await tick();
  assert.equal(find(certViewer.roots.view,'button','Switch to manual'),undefined);
  pendingDevice.devices = [{id: 'dev1', name: 'Test NAS', status: 'suspended', expires: '', pending: true}];
  const renewal = await harness(pendingDevice);
  renewal.location.hash = 'nas'; await tick();
  await find(renewal.roots.view, 'button', 'Complete renewal').click();
  assert.match(renewal.roots.view.textContent,/No request using the new certificate/);
  pendingDevice.devices[0].pendingSeen='2026-12-14T12:05:00Z';
  renewal.setFixture(pendingDevice);
  await find(renewal.roots.view,'button','Check new certificate').click();
  assert.match(renewal.roots.view.textContent,/New certificate used.*Volume unlock still needs verification/);
  const confirmForm = all(renewal.roots.view).find(e => e.tagName === 'form');
  const confirmBox = all(confirmForm).find(e => e.tagName === 'input' && e.type === 'checkbox');
  const retire = find(confirmForm,'button','Confirm and revoke previous certificate');
  assert.equal(retire.disabled,true);
  await confirmForm.emit('submit');
  assert.equal(renewal.calls.length, 0);
  assert.match(renewal.roots.notice.textContent, /Confirm the DSM verification/);
  confirmBox.checked = true;
  await confirmBox.emit('change');
  assert.equal(retire.disabled,false);
  await confirmForm.emit('submit');
  assert.equal(renewal.calls.length, 1);
  assert.equal(renewal.calls[0].url, '/api/confirm');

  // Only an eligible account sees initialization, and the returned code is shown once.
  const pending = base('none'); pending.initialized = false; pending.eligible = true;
  const initial = await harness(pending);
  assert.match(initial.roots.view.textContent, /Administrator.*Recovery code.*Vault mode.*Vault recovery/);
  await find(initial.roots.view, 'button', 'Initialize application').click();
  const savedCode = find(initial.roots.view, 'button', 'I have saved the code');
  assert.ok(savedCode);
  assert.equal(savedCode.disabled, true);
  assert.equal(field(initial.roots.view, 'Recovery code').value, 'synthetic-recovery-code');
  assert.equal((await initial.nav[1].click()).defaultPrevented, true);
  await savedCode.click();
  assert.match(initial.roots.notice.textContent, /Confirm that you saved/);
  const confirmCode = field(initial.roots.view, 'I have saved this code outside Cloudron and can retrieve it later.');
  confirmCode.checked = true; await confirmCode.emit('change');
  assert.equal(savedCode.disabled, false);
  await savedCode.click();
  assert.equal((await initial.nav[1].click()).defaultPrevented, false);
  const denied = structuredClone(pending); denied.eligible = false;
  const noPrivilege = await harness(denied);
  assert.equal(find(noPrivilege.roots.view, 'button', 'Initialize application'), undefined);

  // Initial setup advances through the administrator code to the vault mode
  // without silently initializing the vault.
  const firstSetup = base('none'); firstSetup.initialized = false; firstSetup.eligible = true;
  firstSetup.vault = {mode: '', state: 'unconfigured'};
  const guided = await harness(firstSetup);
  await find(guided.roots.view, 'button', 'Initialize application').click();
  const savedAdminCode = field(guided.roots.view, 'I have saved this code outside Cloudron and can retrieve it later.');
  savedAdminCode.checked = true; await savedAdminCode.emit('change');
  await find(guided.roots.view, 'button', 'I have saved the code').click();
  assert.match(guided.roots.view.textContent, /Choose a vault mode/);
  assert.match(guided.roots.view.textContent, /Automatic unlock.*Manual unlock.*Existing OpenBao/);
  assert.match(guided.roots.view.textContent, /independent of the NAS it protects.*separate from the backup/);
  assert.equal(guided.calls.length, 1);
  const guidedStep = all(guided.roots.view).find(e => e.tagName === 'li' && e.attributes['aria-current'] === 'step');
  assert.match(guidedStep.textContent, /Vault mode/);

  // External credentials are not accidentally sent if the operator switches
  // back to an embedded mode before submitting setup.
  const externalRadio = all(guided.roots.view).find(e => e.tagName === 'input' && e.type === 'radio' && e.value === 'external');
  externalRadio.checked = true; await externalRadio.emit('change');
  assert.match(guided.roots.view.textContent, /independent of the NAS it protects.*OpenBao administrator/);
  const vaultURL = field(guided.roots.view, 'OpenBao URL');
  const vaultMount = field(guided.roots.view, 'KV mount');
  const vaultToken = field(guided.roots.view, 'OpenBao token');
  assert.equal(vaultURL.disabled, false);
  vaultURL.value = 'https://vault.example.invalid'; vaultMount.value = 'kmip'; vaultToken.value = 'synthetic-external-token';
  const manualRadio = all(guided.roots.view).find(e => e.tagName === 'input' && e.type === 'radio' && e.value === 'manual');
  manualRadio.checked = true; await manualRadio.emit('change');
  assert.equal(vaultURL.disabled, true);
  assert.equal(vaultToken.value, '');
  await all(guided.roots.view).find(e => e.tagName === 'form').emit('submit'); await tick();
  assert.equal(guided.calls.at(-1).url, '/api/setup');
  assert.deepEqual(guided.calls.at(-1).body, {mode: 'manual', url: '', mount: '', token: ''});
  assert.ok(find(guided.roots.view, 'button', 'Download recovery file'));

  // The externally managed mode exposes its fields and submits their values.
  const externalSetup = base(); externalSetup.vault = {mode: '', state: 'unconfigured'};
  const external = await harness(externalSetup);
  external.location.hash = 'settings'; await tick();
  await find(external.roots.view, 'button', 'Configure vault').click();
  const externalChoice = all(external.roots.view).find(e => e.tagName === 'input' && e.type === 'radio' && e.value === 'external');
  externalChoice.checked = true; await externalChoice.emit('change');
  field(external.roots.view, 'OpenBao URL').value = 'https://vault.example.invalid';
  field(external.roots.view, 'KV mount').value = 'kmip';
  const externalToken = field(external.roots.view, 'OpenBao token'); externalToken.value = 'synthetic-external-token';
  await all(external.roots.view).find(e => e.tagName === 'form').emit('submit'); await tick();
  assert.deepEqual(external.calls[0].body, {mode: 'external', url: 'https://vault.example.invalid', mount: 'kmip', token: 'synthetic-external-token'});
  assert.equal(externalToken.value, '');
  assert.equal(find(external.roots.view, 'button', 'Download recovery file'), undefined);

  // Administration recovery and manual vault unlock remain distinct flows.
  const needsAdmin = base('none'); needsAdmin.eligible = true;
  const adminRecovery = await harness(needsAdmin);
  await find(adminRecovery.roots.view, 'button', 'Recover administration').click();
  assert.match(adminRecovery.roots.view.textContent, /Recover access.*Save new code/);
  field(adminRecovery.roots.view, 'Recovery code').value = 'synthetic-old-code';
  await all(adminRecovery.roots.view).find(e => e.tagName === 'form').emit('submit'); await tick();
  assert.equal(adminRecovery.calls[0].url, '/api/recover');
  assert.equal(field(adminRecovery.roots.view, 'Recovery code').value, 'synthetic-new-code');
  const sealed = base(); sealed.vault = {mode: 'manual', state: 'sealed'};
  const unlocking = await harness(sealed);
  unlocking.location.hash = 'settings'; await tick();
  await find(unlocking.roots.view, 'button', 'Unlock vault').click();
  assert.match(unlocking.roots.view.textContent, /Enter unseal key.*Check vault status/);
  field(unlocking.roots.view, 'Unseal key').value = 'synthetic-unseal-key';
  await all(unlocking.roots.view).find(e => e.tagName === 'form').emit('submit'); await tick();
  assert.equal(unlocking.calls[0].url, '/api/unseal');

  // A pending vault recovery file is requested explicitly, only by an admin,
  // then acknowledged only after the user says it has been saved.
  const withKit = base(); withKit.pendingRecovery = true;
  const recovering = await harness(withKit);
  recovering.location.hash = 'settings'; await tick();
  await find(recovering.roots.view, 'button', 'Retrieve recovery file').click();
  assert.deepEqual(recovering.calls.map(c => c.url), ['/api/pending']);
  assert.deepEqual(recovering.calls[0].body, {});
  assert.doesNotMatch(recovering.roots.view.textContent, /synthetic-vault-recovery-file/);
  assert.ok(find(recovering.roots.view, 'button', 'Download recovery file'));
  const savedFile = find(recovering.roots.view, 'button', 'I have saved the recovery file');
  assert.equal(savedFile.disabled, true);
  await savedFile.click();
  assert.deepEqual(recovering.calls.map(c => c.url), ['/api/pending']);
  const confirmFile = field(recovering.roots.view, 'I have saved this recovery file outside Cloudron and can retrieve it later.');
  confirmFile.checked = true; await confirmFile.emit('change');
  assert.equal(savedFile.disabled, false);
  await savedFile.click();
  assert.deepEqual(recovering.calls.map(c => c.url), ['/api/pending', '/api/acknowledge']);
  assert.deepEqual(recovering.calls[1].body, {});
  assert.equal(find(recovering.roots.view, 'button', 'Retrieve recovery file'), undefined);

  const observerKit = base('observer'); observerKit.pendingRecovery = true;
  const noKitAccess = await harness(observerKit);
  noKitAccess.location.hash = 'settings'; await tick();
  assert.equal(find(noKitAccess.roots.view, 'button', 'Retrieve recovery file'), undefined);
  assert.equal(noKitAccess.calls.length, 0);

  // If acknowledgement fails, keep the already retrieved file available and
  // never retry the acknowledgement automatically.
  const ackFailed = await harness(withKit, 200, {ackStatus: 409});
  ackFailed.location.hash = 'settings'; await tick();
  await find(ackFailed.roots.view, 'button', 'Retrieve recovery file').click();
  const ackConfirm = field(ackFailed.roots.view, 'I have saved this recovery file outside Cloudron and can retrieve it later.');
  ackConfirm.checked = true; await ackConfirm.emit('change');
  await find(ackFailed.roots.view, 'button', 'I have saved the recovery file').click();
  assert.deepEqual(ackFailed.calls.map(c => c.url), ['/api/pending', '/api/acknowledge']);
  assert.ok(find(ackFailed.roots.view, 'button', 'Download recovery file'));
  assert.match(ackFailed.roots.notice.textContent, /Acknowledgement not confirmed/);

  // A setup response lost after the server retained the kit is reconciled via
  // Settings without repeating setup or disclosing the kit in GET state.
  const beforeSetup = base(); beforeSetup.vault = {mode: '', state: 'unconfigured'};
  const interrupted = await harness(beforeSetup, 200, {setupInterrupted: true});
  interrupted.location.hash = 'settings'; await tick();
  await find(interrupted.roots.view, 'button', 'Configure vault').click();
  const setupForm = all(interrupted.roots.view).find(e => e.tagName === 'form');
  await setupForm.emit('submit'); await tick(); await tick();
  assert.match(interrupted.roots.view.textContent, /result unconfirmed/);
  await find(interrupted.roots.view, 'button', 'Check service state').click(); await tick();
  assert.ok(find(interrupted.roots.view, 'button', 'Retrieve recovery file'));
  assert.deepEqual(interrupted.calls.map(c => c.url), ['/api/setup']);

  // Only an administrator can reach restore. File contents are submitted
  // once and never echoed into the page or notice, including error responses.
  const needsRestore = base(); needsRestore.vault = {mode: 'manual', state: 'recovery-required'};
  const restoring = await harness(needsRestore);
  restoring.location.hash = 'settings'; await tick();
  assert.match(restoring.roots.view.textContent, /Vault recovery required/);
  await find(restoring.roots.view, 'button', 'Restore vault').click();
  const restoreInput = field(restoring.roots.view, 'Recovery file');
  const restoreForm = all(restoring.roots.view).find(e => e.tagName === 'form');
  restoreInput.files = [{size: 23, text: async () => 'synthetic-sensitive-kit'}];
  assert.equal(restoring.calls.length, 0);
  await restoreForm.emit('submit');
  assert.deepEqual(restoring.calls.map(c => c.url), ['/api/restore']);
  assert.equal(restoring.calls[0].body.bundle, 'synthetic-sensitive-kit');
  assert.doesNotMatch(restoring.roots.view.textContent, /synthetic-sensitive-kit/);
  assert.doesNotMatch(restoring.roots.notice.textContent, /synthetic-sensitive-kit/);
  assert.match(restoring.roots.view.textContent, /NAS identities quarantined/);
  assert.match(restoring.roots.view.textContent, /Re-enroll each NAS/);
  const restoreStep = all(restoring.roots.view).find(e => e.tagName === 'li' && e.attributes['aria-current'] === 'step');
  assert.match(restoreStep.textContent, /Review NAS access/);
  await find(restoring.roots.view, 'button', 'Review NAS devices').click(); await tick();
  assert.match(restoring.roots.view.textContent, /NAS identities quarantined/);
  assert.ok(find(restoring.roots.view, 'button', 'Re-enroll'));

  const noRestore = base('observer'); noRestore.vault = {mode: 'manual', state: 'recovery-required'};
  const readOnly = await harness(noRestore);
  readOnly.location.hash = 'settings'; await tick();
  assert.equal(find(readOnly.roots.view, 'button', 'Restore vault'), undefined);
  assert.equal(readOnly.calls.length, 0);

  const rejected = await harness(needsRestore, 200, {restoreStatus: 400});
  rejected.location.hash = 'settings'; await tick();
  await find(rejected.roots.view, 'button', 'Restore vault').click();
  field(rejected.roots.view, 'Recovery file').files = [{size: 23, text: async () => 'synthetic-sensitive-kit'}];
  await all(rejected.roots.view).find(e => e.tagName === 'form').emit('submit');
  assert.equal(rejected.calls.length, 1);
  assert.match(rejected.roots.notice.textContent, /rejected/);
  assert.doesNotMatch(rejected.roots.notice.textContent, /synthetic-sensitive-kit/);

  const lostResponse = await harness(needsRestore, 200, {restoreInterrupted: true});
  lostResponse.location.hash = 'settings'; await tick();
  await find(lostResponse.roots.view, 'button', 'Restore vault').click();
  field(lostResponse.roots.view, 'Recovery file').files = [{size: 23, text: async () => 'synthetic-sensitive-kit'}];
  await all(lostResponse.roots.view).find(e => e.tagName === 'form').emit('submit');
  assert.equal(lostResponse.calls.length, 1);
  assert.match(lostResponse.roots.view.textContent, /result unconfirmed/);
  assert.doesNotMatch(lostResponse.roots.view.textContent, /synthetic-sensitive-kit/);
  assert.equal(find(lostResponse.roots.view, 'button', 'Restore vault'), undefined);

  const tooLarge = await harness(needsRestore);
  tooLarge.location.hash = 'settings'; await tick();
  await find(tooLarge.roots.view, 'button', 'Restore vault').click();
  let fileRead = false;
  field(tooLarge.roots.view, 'Recovery file').files = [{size: 65537, text: async () => {fileRead = true; return '';}}];
  await all(tooLarge.roots.view).find(e => e.tagName === 'form').emit('submit');
  assert.equal(fileRead, false);
  assert.equal(tooLarge.calls.length, 0);

  // The actual encoded JSON body, including escaping, must fit the API limit.
  const escaped = await harness(needsRestore);
  escaped.location.hash = 'settings'; await tick();
  await find(escaped.roots.view, 'button', 'Restore vault').click();
  field(escaped.roots.view, 'Recovery file').files = [{size: 40000, text: async () => '"'.repeat(40000)}];
  await all(escaped.roots.view).find(e => e.tagName === 'form').emit('submit');
  assert.equal(escaped.calls.length, 0);
  assert.match(escaped.roots.notice.textContent, /too large/);

  // A second submit while the selected file is still being read must not
  // submit the sensitive kit twice.
  const twice = await harness(needsRestore);
  twice.location.hash = 'settings'; await tick();
  await find(twice.roots.view, 'button', 'Restore vault').click();
  let releaseRead;
  const reading = new Promise(resolve => { releaseRead = resolve; });
  field(twice.roots.view, 'Recovery file').files = [{size: 23, text: () => reading}];
  const twiceForm = all(twice.roots.view).find(e => e.tagName === 'form');
  const firstSubmit = twiceForm.emit('submit');
  const secondSubmit = twiceForm.emit('submit');
  releaseRead('synthetic-sensitive-kit');
  await Promise.all([firstSubmit, secondSubmit]);
  assert.deepEqual(twice.calls.map(c => c.url), ['/api/restore']);
}

run().catch(error => { console.error(error); process.exitCode = 1; });
