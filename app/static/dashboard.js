const view = document.querySelector('#view');
const recent = document.querySelector('#recent');
const crumb = document.querySelector('#location');
const dialog = document.querySelector('#upload-dialog');
const upload = document.querySelector('#upload');
const notice = document.querySelector('#notice');
const state = { reports: [], report: null, tab: 'indicators', query: '', type: '', selected: null, sequence: 0 };
const types = {ipv4: 'IPv4', domain: 'Domain', url: 'URL', sha256: 'SHA-256', md5: 'MD5', registry: 'Registry', filepath: 'File path', executable: 'Executable'};
const tabNames = {indicators: 'Indicators', techniques: 'ATT&CK', rules: 'Sigma rules', text: 'Report text'};

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== null && text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
function box(cls, ...children) {
  const node = el('div', null, cls);
  node.append(...children);
  return node;
}
function button(label, cls, action) {
  const node = el('button', label, cls);
  node.type = 'button';
  node.addEventListener('click', action);
  return node;
}
function link(label, target, cls) {
  const node = el('a', label, cls);
  node.href = target;
  return node;
}
function count(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }
function typeName(key) { return types[key] || key; }
function panel(title, extra) {
  const body = el('section', null, 'panel');
  const head = box('panel-head', el('h2', title));
  if (extra) head.append(extra);
  body.append(head);
  return body;
}
async function request(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(typeof data.detail === 'string' ? data.detail : 'Could not complete the request.');
  }
  return response.json();
}
function announce(message, error = false) {
  notice.hidden = !message;
  notice.textContent = message;
  notice.className = error ? 'error' : '';
}
function fileBadge(status) {
  return el('span', status ? status[0].toUpperCase() + status.slice(1) : 'Unknown', 'status');
}
function updateRail() {
  const library = document.querySelector('#library-link');
  if (location.hash === '#reports') library.setAttribute('aria-current', 'page');
  else library.removeAttribute('aria-current');
  recent.replaceChildren();
  for (const row of state.reports.slice(0, 8)) {
    const a = link('', '#report-' + row.id, 'recent-item');
    a.append(el('span', null, 'file-icon'), el('span', row.filename, 'recent-name'));
    a.title = row.filename;
    if (row.id === state.report?.id) a.setAttribute('aria-current', 'page');
    recent.append(a);
  }
}
function renderLibrary() {
  crumb.textContent = 'Report library';
  const header = box('library-head', el('h1', 'Report library'));
  const list = panel('Recent reports', el('span', String(state.reports.length), 'count-note'));
  const rows = box('library-list');
  for (const item of state.reports) {
    const a = link('', '#report-' + item.id, 'library-row');
    a.append(el('span', null, 'file-icon'), el('strong', item.filename), fileBadge(item.status));
    rows.append(a);
  }
  if (!state.reports.length) rows.append(el('p', 'Upload a CTI report to start reviewing its findings.', 'empty'));
  list.append(rows);
  view.replaceChildren(header, list);
}
async function route() {
  const ticket = ++state.sequence;
  if (location.hash === '#reports' || !state.reports.length) {
    state.report = null;
    updateRail();
    renderLibrary();
    return;
  }
  const explicit = /^#report-(\d+)$/.exec(location.hash);
  const id = explicit ? Number(explicit[1]) : state.reports[0].id;
  try {
    const report = await request('/reports/' + id);
    if (ticket !== state.sequence) return;
    Object.assign(state, { report, tab:'indicators', query:'', type:'', selected:null });
    updateRail();
    renderReport();
  } catch (err) {
    if (ticket !== state.sequence) return;
    state.report = null;
    updateRail();
    view.replaceChildren(el('p', err.message, 'empty error'), link('Open report library', '#reports', 'secondary'));
  }
}
function renderReport() {
  const r = state.report;
  crumb.textContent = 'Report review';
  const meta = box('report-meta', el('span', count(r.pages, 'page')));
  if (r.metadata?.threat_actor) meta.append(el('span', r.metadata.threat_actor));
  if (r.metadata?.publication_date) meta.append(el('span', r.metadata.publication_date));
  const title = box('report-title', el('div', 'Report ' + String(r.id).padStart(3, '0'), 'eyebrow'), el('h1', r.filename), meta);
  const tabs = box('tabs');
  tabs.setAttribute('role','tablist');
  tabs.setAttribute('aria-label','Report sections');
  const sizes = {indicators:r.iocs.length, techniques:r.techniques.length, rules:r.rules.length};
  for (const [key,name] of Object.entries(tabNames)) {
    const control = button(name, 'tab', () => selectTab(key));
    control.id = 'tab-' + key;
    control.dataset.key = key;
    control.setAttribute('role','tab');
    control.setAttribute('aria-controls','report-panel');
    if (key in sizes) control.append(el('span', String(sizes[key]), 'tab-count'));
    control.addEventListener('keydown', (evt) => {
      const keys = Object.keys(tabNames);
      const i = keys.indexOf(key);
      const dest = {ArrowRight:(i+1)%keys.length, ArrowLeft:(i-1+keys.length)%keys.length, Home:0, End:keys.length-1}[evt.key];
      if (dest === undefined) return;
      evt.preventDefault();
      selectTab(keys[dest]);
      document.querySelector('#tab-' + keys[dest]).focus();
    });
    tabs.append(control);
  }
  const body = box('');
  body.id = 'report-panel';
  body.setAttribute('role', 'tabpanel');
  view.replaceChildren(box('hero', title, fileBadge(r.status)), tabs, body);
  selectTab(state.tab);
}
function selectTab(key) {
  state.tab = key;
  for (const control of view.querySelectorAll('[role=tab]')) {
    const chosen = control.dataset.key === key;
    control.setAttribute('aria-selected', String(chosen));
    control.tabIndex = chosen ? 0 : -1;
  }
  const body = document.querySelector('#report-panel');
  body.setAttribute('aria-labelledby','tab-' + key);
  body.replaceChildren();
  if (key === 'indicators') renderIndicators(body);
  else if (key === 'text') renderText(body);
  else renderRecords(body, key);
}
function highlight(text, original) {
  const p = el('p');
  const at = original ? text.indexOf(original) : -1;
  if (at < 0) p.textContent = text;
  else p.append(text.slice(0, at), el('mark', original), text.slice(at + original.length));
  return p;
}
function evidencePanel(item) {
  const section = panel('Source evidence');
  section.classList.add('inspector');
  if (!item) {
    section.append(el('p', 'Select an indicator to inspect its source.', 'empty'));
    return section;
  }
  const details = box('inspect-body', el('div', typeName(item.type), 'label'), el('h3', item.value, 'inspect-value'),
    el('p', 'Confidence ' + item.confidence.toFixed(2) + ' · Found in ' + count(item.report_count, 'report'), 'inspect-stats'));
  for (const evidence of item.evidence) {
    const page = evidence.page == null ? 'Source passage' : 'Page ' + evidence.page;
    const passage = box('passage', el('div', page, 'label'), highlight(evidence.context || '', evidence.original));
    if (evidence.original && !evidence.context?.includes(evidence.original)) passage.append(el('div', evidence.original, 'original'));
    details.append(passage);
  }
  if (!item.evidence.length) details.append(el('p', 'No passages are available for this indicator.', 'muted'));
  section.append(details);
  return section;
}
function renderIndicators(body) {
  const r = state.report;
  const tally = el('span', null, 'count-note');
  const listing = panel('Indicator register', tally);
  const search = el('input');
  search.type = 'search'; search.placeholder = 'Find an indicator…'; search.value = state.query;
  search.setAttribute('aria-label', 'Find an indicator');
  const kind = el('select');
  kind.setAttribute('aria-label','Filter by indicator type');
  kind.add(new Option('All types',''));
  for (const key of [...new Set(r.iocs.map(item => item.type))].sort((a,b) => typeName(a).localeCompare(typeName(b)))) {
    kind.add(new Option(typeName(key),key));
  }
  kind.value = state.type;
  const rows = el('tbody');
  const table = el('table');
  table.setAttribute('aria-label','Extracted indicators');
  const thead = el('thead');
  const labels = el('tr');
  for (const [name,cls] of [['Indicator','value-col'],['Type','type-col'],['Confidence','score-col']]) {
    const th = el('th',name,cls); th.scope='col'; labels.append(th);
  }
  thead.append(labels); table.append(thead,rows);
  const empty = el('p',null,'empty');
  listing.append(box('filters',box('searchbox',search),kind), table, empty);
  const inspector = box('');
  body.append(box('review',listing,inspector));
  const ordered = [...r.iocs].sort((a,b) => b.evidence.length-a.evidence.length || a.value.localeCompare(b.value));
  function draw() {
    const term = state.query.trim().toLowerCase();
    const filtered = ordered.filter(item => (!state.type || item.type === state.type) &&
      (!term || item.value.toLowerCase().includes(term) || typeName(item.type).toLowerCase().includes(term)));
    const selected = filtered.find(item => item.id === state.selected) || filtered[0];
    state.selected = selected?.id ?? null;
    tally.textContent = filtered.length === ordered.length ? count(filtered.length, 'finding') : filtered.length + ' of ' + ordered.length;
    rows.replaceChildren();
    function choose(item, scroll) {
      state.selected = item.id;
      for (const row of rows.children) {
        const chosen = row.dataset.id === String(item.id);
        row.classList.toggle('selected', chosen);
        row.querySelector('button').setAttribute('aria-pressed', String(chosen));
      }
      inspector.replaceChildren(evidencePanel(item));
      if (scroll && matchMedia('(max-width:680px)').matches) inspector.scrollIntoView({block:'start'});
    }
    for (const item of filtered) {
      const row = el('tr');
      row.dataset.id = item.id;
      const key = button(item.value, 'value', () => choose(item,true));
      key.title = item.value;
      key.setAttribute('aria-pressed', String(item.id === state.selected));
      const name = el('td'); name.append(key);
      const meter = el('meter'); meter.min=0; meter.max=1; meter.value=item.confidence; meter.setAttribute('aria-hidden','true');
      const score = el('td'); score.append(box('score',meter,el('span',item.confidence.toFixed(2))));
      row.classList.toggle('selected', item.id === state.selected);
      row.addEventListener('click', evt => { if (!evt.target.closest('button')) choose(item,true); });
      row.append(name,el('td',typeName(item.type),'type-name'),score);
      rows.append(row);
    }
    empty.hidden = Boolean(filtered.length);
    empty.textContent = ordered.length ? 'No indicators match these filters.' : 'No indicators were extracted.';
    inspector.replaceChildren(evidencePanel(selected));
  }
  search.addEventListener('input',()=>{state.query=search.value;draw();});
  kind.addEventListener('change',()=>{state.type=kind.value;draw();});
  draw();
}
function renderRecords(body,key) {
  const mapping = key === 'techniques';
  const items = state.report[key];
  const section = panel(mapping ? 'Technique candidates' : 'Draft Sigma rules',el('span',count(items.length,mapping ? 'mapping' : 'rule'),'count-note'));
  const list = box('rows');
  for (const item of items) {
    const info = el('details',null,'record');
    if (mapping) {
      info.append(el('summary',item.technique_id + ' · ' + item.technique_name),
        el('p', (item.source_page ? 'Page ' + item.source_page + ' · ' : '') + item.method.replaceAll('_',' ') + ' · Confidence ' + item.confidence.toFixed(2)),
        el('p',item.source_sentence));
    } else {
      // FR-31: syntax-highlighted YAML plus class, lifecycle and quality badges.
      // Lifecycle is honestly "Generated" only: no rule has moved past generation
      // yet (lifecycle transitions arrive with M7). Quality is "Not scored yet":
      // scoring is FR-38, deferred, so no score is invented here.
      const badges = box('rule-badges',
        el('span', 'Class: ' + (item.rule_class === 'ioc_based' ? 'IOC-based' : (item.rule_class || 'IOC-based')), 'badge'),
        el('span', 'Lifecycle: Generated', 'badge'),
        el('span', 'Quality: Not scored yet', 'badge'));
      info.append(el('summary',item.title), el('p',item.description), badges, highlightYaml(item.yaml ?? ''), reviewControls(item));
    }
    list.append(info);
  }
  if (!items.length) list.append(el('p',mapping ? 'No technique candidates were extracted.' : 'No draft rules met the generation criteria.','empty'));
  section.append(list); body.append(section);
  if (!mapping) {
    // FR-34: decision history for this report, filled in live.
    const history = panel('Review decisions');
    history.append(box('decision-history'));
    body.append(history);
    refreshDecisions();
  }
}
// FR-34: five review controls per rule; the comment is persisted with the
// decision. Re-Test and Rollback are recorded for audit but honestly report
// that execution is not available yet (FR-45/FR-41, deferred).
function reviewControls(rule) {
  const wrap = box('review-controls');
  const comment = el('input');
  comment.type = 'text'; comment.placeholder = 'Comment (saved with the decision)'; comment.maxLength = 500;
  comment.setAttribute('aria-label', 'Review comment for ' + rule.title);
  wrap.append(comment);
  const labels = {approve: 'Approve', reject: 'Reject', needs_tuning: 'Needs Tuning', retest: 'Re-Test', rollback: 'Rollback'};
  for (const [decision, label] of Object.entries(labels)) {
    wrap.append(button(label, 'review-btn', async () => {
      try {
        const saved = await request(`/reports/${state.report.id}/decisions`, {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({decision, rule_id: rule.id, rule_title: rule.title, comment: comment.value}),
        });
        announce(saved.execution === 'not_available'
          ? `${label} recorded for “${rule.title}”. Execution is not available yet (FR-45/FR-41, deferred).`
          : `${label} recorded for “${rule.title}”.`);
        comment.value = '';
        refreshDecisions();
      } catch (err) { announce(err.message, true); }
    }));
  }
  return wrap;
}
async function refreshDecisions() {
  const host = document.querySelector('.decision-history');
  if (!host || !state.report) return;
  try {
    const decisions = await request(`/reports/${state.report.id}/decisions`);
    host.replaceChildren();
    if (!decisions.length) {
      host.append(el('p', 'No review decisions yet.', 'empty'));
      return;
    }
    const labels = {approve: 'Approved', reject: 'Rejected', needs_tuning: 'Needs tuning', retest: 'Re-Test requested', rollback: 'Rollback requested'};
    for (const d of decisions) {
      const row = box('decision-row');
      row.append(el('span', (labels[d.decision] || d.decision) + (d.rule_title ? ' · ' + d.rule_title : ''), 'decision-label'));
      row.append(el('p', (d.comment || 'No comment.') + ' — ' + d.analyst + ' · ' + d.created_at));
      host.append(row);
    }
  } catch (err) { host.replaceChildren(el('p', err.message, 'empty error')); }
}
// Dependency-free YAML highlighting (FR-31): keys, quoted strings, numbers,
// booleans and comments get spans; everything else stays plain text.
function yamlTokens(line) {
  const tokens = [];
  const key = line.match(/^(\s*[\w][\w -]*)(:)(.*)$/);
  let rest = line;
  if (key) {
    tokens.push({text: key[1], cls: 'yaml-key'});
    tokens.push({text: ':', cls: null});
    rest = key[3];
  }
  const pattern = /( #.*$|^\s*#.*$)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|\b(true|false|null)\b|\b(\d[\d._]*)\b/g;
  let last = 0, match;
  while ((match = pattern.exec(rest))) {
    if (match.index > last) tokens.push({text: rest.slice(last, match.index), cls: null});
    if (match[1]) tokens.push({text: match[1], cls: 'yaml-comment'});
    else if (match[2]) tokens.push({text: match[2], cls: 'yaml-string'});
    else if (match[3]) tokens.push({text: match[3], cls: 'yaml-bool'});
    else tokens.push({text: match[4], cls: 'yaml-number'});
    last = match.index + match[0].length;
  }
  if (last < rest.length) tokens.push({text: rest.slice(last), cls: null});
  return tokens;
}
function highlightYaml(text) {
  const pre = el('pre', null, 'rule-yaml');
  for (const line of String(text ?? '').split('\n')) {
    for (const token of yamlTokens(line)) {
      pre.append(token.cls ? el('span', token.text, token.cls) : document.createTextNode(token.text));
    }
    pre.append(document.createTextNode('\n'));
  }
  return pre;
}
function renderText(body) {
  const r = state.report;
  const text = panel('Extracted text',el('span',count(r.pages,'page'),'count-note'));
  text.append(el('p',r.text ?? 'Upload the original PDF again to recover its text.','report-text'));
  const info = panel('File details');
  const fields = el('dl',null,'file-details');
  for (const [name,value] of [['Filename',r.filename],['SHA-256',r.sha256],['Source URL',r.metadata?.source_url],['Publication date',r.metadata?.publication_date],['Threat actor',r.metadata?.threat_actor]]) {
    if (value) fields.append(el('dt',name),el('dd',value));
  }
  info.append(fields); body.append(box('review',text,info));
}
const uploadStatus = document.querySelector('#upload-status');
const uploadProgress = document.querySelector('#upload-progress');
async function watchJob(jobId) {
  // Live progress over server-sent events (FR-28); falls back to polling.
  if (typeof EventSource === 'undefined') {
    for (;;) {
      const job = await request(`/jobs/${jobId}`);
      uploadProgress.value = job.progress;
      uploadStatus.textContent = `${job.stage}… ${job.progress}%`;
      if (job.status === 'done') return job;
      if (job.status === 'failed') throw new Error(job.error || 'Analysis failed.');
      await new Promise(resolve => setTimeout(resolve, 500));
    }
  }
  return new Promise((resolve, reject) => {
    const source = new EventSource(`/jobs/${jobId}/events`);
    let finished = false;
    source.onmessage = evt => {
      const job = JSON.parse(evt.data);
      uploadProgress.value = job.progress;
      uploadStatus.textContent = `${job.stage}… ${job.progress}%`;
      if (job.status === 'done') { finished = true; source.close(); resolve(job); }
      if (job.status === 'failed') { finished = true; source.close(); reject(new Error(job.error || 'Analysis failed.')); }
    };
    source.addEventListener('timeout', () => { finished = true; source.close(); reject(new Error('Analysis timed out.')); });
    source.onerror = () => {
      source.close();
      if (!finished) reject(new Error('Progress stream closed before the job finished.'));
    };
  });
}
let submitting = false;
document.querySelector('#new-report').addEventListener('click',() => {
  uploadStatus.textContent=''; uploadStatus.className=''; uploadProgress.hidden=true; uploadProgress.value=0;
  dialog.showModal(); document.querySelector('#pdf').focus();
});
for (const id of ['close-upload','cancel-upload']) document.getElementById(id).addEventListener('click',()=>{if(!submitting)dialog.close();});
dialog.addEventListener('cancel',evt=>{if(submitting)evt.preventDefault();});
upload.addEventListener('submit',async evt=>{
  evt.preventDefault();
  if (submitting) return;
  submitting=true;
  const buttons = [...dialog.querySelectorAll('button')];
  buttons.forEach(node=>{node.disabled=true;});
  uploadStatus.className=''; uploadStatus.textContent='Uploading…'; uploadProgress.hidden=true;
  try {
    const receipt = await request('/reports/upload',{method:'POST',body:new FormData(upload)});
    uploadProgress.hidden=false; uploadProgress.value=0;
    uploadStatus.textContent='Queued… 0%';
    const job = await watchJob(receipt.job_id);
    upload.reset(); dialog.close();
    announce('Report saved.');
    state.reports = await request('/reports');
    location.hash = 'report-' + job.report_id;
  } catch(err) {
    if (dialog.open) {uploadStatus.className='error';uploadStatus.textContent=err.message;}
    else announce(err.message,true);
  } finally {
    submitting=false; buttons.forEach(node=>{node.disabled=false;});
  }
});
window.addEventListener('hashchange', route);
(async () => {
  try {state.reports=await request('/reports'); await route();}
  catch(err) {view.replaceChildren(el('p',err.message,'empty error'));}
})();
