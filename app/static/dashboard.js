const form = document.querySelector('#upload');
const status = document.querySelector('#status');
const history = document.querySelector('#history');
const article = document.querySelector('#results');
const submit = form.querySelector('button');
let selection = 0;
let active = null;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

async function request(url, options) {
  const response = await fetch(url, options);
  const result = await response.json();
  if (!response.ok) throw new Error(typeof result.detail === 'string' ? result.detail : 'The request could not be completed.');
  return result;
}

async function loadHistory() {
  const results = await request('/reports');
  history.replaceChildren();
  if (!results.length) history.append(element('p', 'No reports yet.', 'hint'));
  for (const report of results) {
    const item = element('button', report.filename);
    item.type = 'button';
    item.dataset.report = report.id;
    item.setAttribute('aria-current', String(report.id === active));
    item.addEventListener('click', () => showReport(report.id));
    history.append(item);
  }
}

function section(title) {
  const group = element('section', undefined, 'group');
  group.append(element('h3', title));
  article.append(group);
  return group;
}

function disclosure(container, title, value) {
  const details = element('details');
  details.append(element('summary', title), element('pre', value));
  container.append(details);
}

async function showReport(id) {
  const requested = ++selection;
  try {
    const report = await request('/reports/' + id);
    if (requested !== selection) return;
    active = id;
    for (const button of history.querySelectorAll('button')) {
      button.setAttribute('aria-current', String(button.dataset.report === String(id)));
    }
    article.replaceChildren(element('h2', report.filename));
    const meta = element('div', undefined, 'result-meta');
    meta.append(element('span', report.pages + ' pages · ' + report.iocs.length + ' indicators · ' + report.rules.length + ' draft rules'),
                element('span', 'SHA-256 ' + report.sha256));
    for (const [key, name] of [['source_url', 'Source'], ['publication_date', 'Published'], ['threat_actor', 'Threat actor']]) {
      if (report.metadata[key]) meta.append(element('span', name + ' ' + report.metadata[key]));
    }
    article.append(meta);
    disclosure(article, 'Extracted report text', report.text ?? 'The original report needs to be uploaded again to recover the text.');
    const groups = Map.groupBy(report.iocs, (item) => item.type);
    if (!groups.size) section('Indicators').append(element('p', 'No indicators were extracted.', 'hint'));
    for (const [type, items] of groups) {
      const list = element('ul');
      for (const item of items) {
        const row = element('li');
        row.append(element('code', item.value), element('span', item.confidence.toFixed(2), 'confidence'));
        const details = element('details');
        details.append(element('summary', item.evidence.length + ' evidence records · ' + item.report_count + ' reports'));
        for (const entry of item.evidence) {
          details.append(element('p', (entry.page ? 'Page ' + entry.page + ' · ' : '') + entry.original + ' · ' + entry.context, 'evidence'));
        }
        row.append(details);
        list.append(row);
      }
      section(type.replaceAll('_', ' ')).append(list);
    }
    const ttps = section('ATT&CK candidates');
    if (!report.techniques.length) ttps.append(element('p', 'No technique candidates were extracted.', 'hint'));
    for (const item of report.techniques) {
      const description = (item.source_page ? 'Page ' + item.source_page + '\n' : '') + item.method + '\n' + item.source_sentence;
      disclosure(ttps, item.technique_id + ' · ' + item.technique_name + ' · ' + item.confidence.toFixed(2), description);
    }
    const drafts = section('Draft Sigma rules');
    if (!report.rules.length) drafts.append(element('p', 'No draft rules met the report and indicator criteria.', 'hint'));
    for (const rule of report.rules) disclosure(drafts, rule.title, JSON.stringify(rule, null, 2));
  } catch (error) {
    if (requested === selection) article.replaceChildren(element('h2', 'Report results'), element('p', error.message, 'error'));
  }
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  submit.disabled = true;
  status.className = '';
  status.textContent = 'Uploading and analysing…';
  try {
    const report = await request('/reports/upload', { method: 'POST', body: new FormData(form) });
    status.textContent = report.expired ? 'Report saved. The publication date is outside the rule generation window.' : 'Report saved.';
    form.reset();
    await Promise.all([loadHistory(), showReport(report.report_id)]);
  } catch (error) {
    status.className = 'error';
    status.textContent = error.message;
  } finally {
    submit.disabled = false;
  }
});
loadHistory().catch((error) => history.replaceChildren(element('p', error.message, 'error')));

