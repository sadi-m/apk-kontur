const byId = id => document.getElementById(id);
const picker = byId('apk');
const analyzeButton = byId('analyze');
const cancelButton = byId('cancel');
const statusText = byId('status');
const progress = byId('progress');
const pageSize = 25;
let worker;
let report;
let shown;

function busy(value) {
  picker.disabled = value;
  analyzeButton.disabled = value || !picker.files.length;
  cancelButton.hidden = !value;
  progress.hidden = !value;
  if (!value) {
    worker?.terminate();
    worker = undefined;
  }
}

function append(parent, tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  parent.append(node);
  return node;
}

function level(row) {
  if (row.namespace) return 'Идентификатор XML';
  return row.score >= 3 ? 'Высокий риск' : row.score ? 'Повышенный риск' : 'Признаки не обнаружены';
}

function showMore() {
  const box = byId('findings');
  for (const row of report.rows.slice(shown, shown + pageSize)) {
    const card = append(box, 'article', '');
    card.className = 'finding';
    append(card, 'strong', row.host + ' · ' + level(row));
    append(append(card, 'p', ''), 'code', row.address);
    for (const reason of row.reasons) append(card, 'p', reason);
    const paths = append(card, 'details', '');
    append(paths, 'summary', 'Где найдено: ' + row.paths[0]);
    for (const path of row.paths.slice(1)) append(paths, 'div', path);
    paths.hidden = row.paths.length === 1;
    if (paths.hidden) append(card, 'p', 'Где найдено: ' + row.paths[0]);
  }
  shown += pageSize;
  byId('more').hidden = shown >= report.rows.length;
}

function showReport(data) {
  report = data;
  shown = 0;
  const checked = data.rows.filter(row => !row.namespace).length;
  const flagged = data.rows.filter(row => row.score > 0).length;
  const partial = data.skipped > 0 || Boolean(data.limit);
  let verdict = 'Ссылок для проверки не найдено';
  if (flagged) verdict = 'Обнаружены признаки фишинга';
  else if (partial) verdict = 'Недостаточно данных для вывода по APK';
  else if (checked) verdict = 'В проверенных ссылках признаки фишинга не обнаружены';
  byId('verdict').textContent = verdict;
  byId('counts').textContent = 'Прочитано файлов: ' + data.scanned + ' · Проверено ссылок: ' + checked + ' · С признаками: ' + flagged;
  const warnings = byId('warnings');
  warnings.hidden = !partial;
  warnings.textContent = ['Проверка частичная.', data.skipped ? 'Пропущено файлов: ' + data.skipped + '.' : '', data.limit].filter(Boolean).join(' ');
  byId('findings').replaceChildren();
  showMore();
  byId('report').hidden = false;
  byId('verdict').focus();
}

picker.addEventListener('change', () => {
  analyzeButton.disabled = !picker.files.length;
  statusText.textContent = '';
  byId('report').hidden = true;
});

analyzeButton.addEventListener('click', () => {
  const file = picker.files[0];
  if (!file || worker) return;
  if (!file.name.toLowerCase().endsWith('.apk') || !file.size || file.size > 400 * 1024 ** 2) {
    statusText.textContent = 'Выберите непустой файл .apk размером до 400 МБ.';
    return;
  }
  byId('report').hidden = true;
  progress.removeAttribute('value');
  statusText.textContent = 'Читаем файлы внутри APK…';
  busy(true);
  try {
    worker = new Worker('./scanner-worker.js');
    worker.onmessage = ({data}) => {
      if (data.type === 'progress') {
        progress.max = data.total;
        progress.value = data.processed;
        return;
      }
      busy(false);
      statusText.textContent = data.type === 'error' ? data.message : '';
      if (data.type === 'result') showReport(data.report);
    };
    worker.onerror = () => {
      statusText.textContent = 'Браузер прервал проверку. Попробуйте обновить страницу или открыть APK в другом браузере.';
      busy(false);
    };
    worker.postMessage(file);
  } catch {
    statusText.textContent = 'Не удалось запустить проверку в этом браузере.';
    busy(false);
  }
});

cancelButton.addEventListener('click', () => {
  busy(false);
  statusText.textContent = 'Проверка отменена.';
  analyzeButton.focus();
});
byId('more').addEventListener('click', showMore);
byId('csv').addEventListener('click', () => {
  const verdict = byId('verdict').textContent;
  const completeness = report.skipped || report.limit ? 'Частичная' : 'Завершена';
  const records = [['URL', 'Домен', 'Файлы в APK', 'Риск', 'Признаки', 'Итог', 'Проверка']];
  for (const row of report.rows) {
    records.push([row.address, row.host, row.paths.join(' | '), level(row), row.reasons.join(' | '), verdict, completeness]);
  }
  if (!report.rows.length) records.push(['', '', '', '', '', verdict, completeness]);
  const csv = records.map(record => record.map(value => {
    const safe = /^\s*[=+@-]/.test(value) ? "'" + value : value;
    return '"' + safe.replaceAll('"', '""') + '"';
  }).join(';')).join('\r\n');
  const download = document.createElement('a');
  download.href = URL.createObjectURL(new Blob(['\ufeff', csv], {type: 'text/csv;charset=utf-8'}));
  download.download = 'apk-kontur.csv';
  download.click();
  setTimeout(() => URL.revokeObjectURL(download.href), 30000);
});
