'use strict';
const byId = id => document.getElementById(id);
const input = byId('file');
const drop = byId('drop');
const checkButton = byId('analyze');
const statusText = byId('status');
const pageSize = 50;
const maxCards = 20;
const visiblePaths = 5;
const maxBytes = 400 * 1024 ** 2;
let selected = null;
let report = null;
let page = 0;
const verdicts = {
  detected: 'Да, обнаружены признаки фишинга',
  not_detected: 'Нет, в проверенных ссылках признаки фишинга не обнаружены',
  inconclusive: 'Недостаточно данных для вывода по APK',
  no_links: 'Ссылок для проверки не найдено'
};

function chooseFile(file) {
  if (!file) return;
  selected = null;
  report = null;
  byId('result').hidden = true;
  byId('rows').replaceChildren();
  byId('filename').textContent = file.name;
  byId('detail').textContent = 'Нажмите, чтобы выбрать другой файл';
  checkButton.disabled = true;
  if (!file.name.toLowerCase().endsWith('.apk')) {
    statusText.textContent = 'Нужен файл с расширением .apk.';
  } else if (file.size === 0 || file.size > maxBytes) {
    statusText.textContent = file.size ? 'Файл превышает лимит в 400 МБ.' : 'Файл пуст.';
  } else {
    selected = file;
    const size = (file.size / 1024 ** 2).toLocaleString('ru-RU', {maximumFractionDigits: 1});
    byId('detail').textContent = size + ' МБ · Нажмите, чтобы заменить файл';
    statusText.textContent = '';
    checkButton.disabled = false;
  }
}

drop.addEventListener('click', () => input.click());
input.addEventListener('change', () => chooseFile(input.files[0]));
window.addEventListener('dragover', event => event.preventDefault());
window.addEventListener('drop', event => event.preventDefault());
drop.addEventListener('dragover', event => {
  event.preventDefault();
  if (!drop.disabled) drop.classList.add('dragging');
});
drop.addEventListener('dragleave', event => {
  if (!drop.contains(event.relatedTarget)) drop.classList.remove('dragging');
});
drop.addEventListener('drop', event => {
  event.preventDefault();
  drop.classList.remove('dragging');
  if (!drop.disabled) chooseFile(event.dataTransfer.files[0]);
});

function textNode(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function showFindings(flagged) {
  const cards = document.createDocumentFragment();
  for (const row of flagged.slice(0, maxCards)) {
    const card = cards.appendChild(document.createElement('article'));
    card.className = 'finding-card' + (row.score >= 3 ? ' high' : '');
    card.append(textNode('span', row.risk + ' риск', 'badge'),
                textNode('h3', row.host), textNode('code', row.url));
    for (const reason of row.reasons) card.append(textNode('p', reason, 'reason'));
    const files = card.appendChild(textNode('div', 'Где найдено в APK', 'locations'));
    for (const path of row.paths.slice(0, visiblePaths)) files.append(textNode('code', path));
    if (row.paths.length > visiblePaths) {
      const more = files.appendChild(document.createElement('details'));
      more.append(textNode('summary', 'Ещё файлов: ' + (row.paths.length - visiblePaths)));
      for (const path of row.paths.slice(visiblePaths)) more.append(textNode('code', path));
    }
  }
  if (flagged.length > maxCards) {
    cards.append(textNode('p', 'Показано ' + maxCards + ' из ' + flagged.length +
      ' ссылок с признаками. Остальные доступны в таблице ниже.', 'counts'));
  }
  const section = byId('finding');
  section.replaceChildren(cards);
  section.hidden = !flagged.length;
}

function showRows() {
  const first = page * pageSize;
  const rows = document.createDocumentFragment();
  for (const row of report.rows.slice(first, first + pageSize)) {
    const tr = rows.appendChild(document.createElement('tr'));
    tr.insertCell().append(textNode('strong', row.host, 'host'), textNode('code', row.url));
    const location = tr.insertCell();
    for (const path of row.paths) location.append(textNode('div', path));
    const risk = tr.insertCell();
    risk.append(textNode('div', row.risk, 'flag'));
    for (const reason of row.reasons) risk.append(textNode('p', reason, 'reason'));
  }
  const count = report.rows.length;
  byId('rows').replaceChildren(rows);
  byId('all').hidden = count === 0;
  byId('all-title').textContent = 'Все найденные адреса (' + count + ')';
  byId('pagination').hidden = count <= pageSize;
  byId('range').textContent = (first + 1) + '–' + Math.min(first + pageSize, count) + ' из ' + count;
  byId('previous').disabled = page === 0;
  byId('next').disabled = first + pageSize >= count;
}

function showReport(data) {
  report = data;
  page = 0;
  const partial = Boolean(data.skipped || data.capped);
  const flagged = data.rows.filter(row => row.score > 0);
  const head = byId('verdict');
  head.textContent = verdicts[data.verdict];
  head.className = 'verdict ' + data.verdict;
  head.classList.toggle('high', flagged.some(row => row.score >= 3));
  showFindings(flagged);
  byId('all').open = !flagged.length;
  byId('counts').textContent = 'Просмотрено файлов: ' + data.scanned + ' · Проверено ссылок: ' + data.checked + ' · С признаками: ' + data.flagged;
  const warning = byId('warning');
  warning.replaceChildren();
  warning.hidden = !partial;
  if (partial) warning.append(textNode('strong', 'Проверка частичная'));
  if (data.skipped) {
    warning.append(textNode('p', 'Пропущено файлов: ' + data.skipped + '. Возможные причины — размер распакованных данных, неподдерживаемое сжатие или ошибка чтения. В этих файлах могут быть другие ссылки.'));
    if (data.warnings.length) {
      const details = warning.appendChild(document.createElement('details'));
      details.append(textNode('summary', 'Показать пропущенные файлы'));
      for (const path of data.warnings) details.append(textNode('div', path));
    }
  }
  if (data.capped) warning.append(textNode('p', data.limit_reason || 'Достигнут лимит анализа. В таблице показаны результаты до остановки.'));
  showRows();
  byId('result').hidden = false;
  byId('verdict').focus();
}

byId('previous').onclick = () => { page--; showRows(); };
byId('next').onclick = () => { page++; showRows(); };
checkButton.addEventListener('click', async () => {
  if (!selected || checkButton.disabled) return;
  input.disabled = drop.disabled = checkButton.disabled = true;
  byId('result').hidden = true;
  statusText.textContent = 'Проверяем файлы внутри APK…';
  checkButton.textContent = 'Проверяем…';
  try {
    const response = await fetch('./analyze', {
      method: 'POST', headers: {'Content-Type': 'application/octet-stream'}, body: selected
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Не удалось прочитать APK.');
    showReport(data);
    statusText.textContent = '';
  } catch (error) {
    statusText.textContent = error instanceof TypeError || error instanceof SyntaxError
      ? 'Нет ответа от программы. Проверьте, открыто ли окно запуска, и повторите проверку.'
      : error.message;
  } finally {
    input.disabled = drop.disabled = checkButton.disabled = false;
    checkButton.textContent = 'Проверить APK';
  }
});

byId('export').onclick = () => {
  if (!report) return;
  function csvField(value) {
    const safe = /^\s*[=+@-]/.test(value) ? "'" + value : value;
    return '"' + safe.replaceAll('"', '""') + '"';
  }
  const records = [['URL', 'Домен', 'Пути внутри APK', 'Риск', 'Признаки', 'Итог по APK', 'Полнота проверки']];
  const outcome = [verdicts[report.verdict], report.capped || report.skipped ? 'Частичная' : 'Завершена'];
  for (const row of report.rows) {
    records.push([row.url, row.host, row.paths.join(' | '), row.risk, row.reasons.join(' | '), ...outcome]);
  }
  if (!report.rows.length) records.push(['', '', '', '', '', ...outcome]);
  const csv = records.map(fields => fields.map(csvField).join(';')).join('\r\n');
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob(['\ufeff', csv], {type: 'text/csv;charset=utf-8'}));
  link.download = 'apk-kontur.csv';
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};
