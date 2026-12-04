const services = {
  google: ['google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com', 'google-analytics.com'],
  microsoft: ['microsoft.com', 'microsoftonline.com', 'live.com'],
  paypal: ['paypal.com'],
  apple: ['apple.com', 'icloud.com'],
  telegram: ['telegram.org', 't.me'],
  sberbank: ['sberbank.ru', 'sber.ru'],
  gosuslugi: ['gosuslugi.ru']
};
const accountTerms = 'account|login|signin|support|verify|secure|security|auth';
const lookalikes = {'0':'o', '1':'l', '3':'e', '5':'s', 'а':'a', 'е':'e', 'о':'o', 'р':'p',
  'с':'c', 'х':'x', 'у':'y', 'і':'i'};
const namespaces = new Set([
  'http://schemas.android.com/apk/res/android', 'http://schemas.android.com/apk/res-auto',
  'http://schemas.android.com/tools', 'http://www.w3.org/2000/svg', 'http://www.w3.org/2001/XMLSchema',
  'http://www.w3.org/2001/XMLSchema-instance', 'http://www.w3.org/1999/xlink', 'http://www.w3.org/1999/xhtml'
]);
const brands = Object.keys(services).map(name => ({
  name, pattern: new RegExp('^(?:(?:' + accountTerms + ')?' + name + '|' + name + '(?:' + accountTerms + '))$')
}));

async function loadGoogleDomains() {
  const response = await fetch('./google_domains.txt');
  if (!response.ok) throw new Error('Не удалось загрузить правила проверки. Обновите страницу.');
  services.google.push(...(await response.text()).split(/\s+/).filter(name => /^google\.[a-z.]+$/.test(name)));
}

function classifyUrl(address) {
  if (address.includes('\\')) return;
  let url;
  try { url = new URL(address); } catch { return; }
  const host = url.hostname.replace(/\.$/, '');
  if (!host) return;
  url.hostname = host;
  if (namespaces.has(url.href)) {
    return {key: url.href, address, host, score: 0, namespace: true, reasons: [], paths: []};
  }
  const reasons = [];
  let score = 0;
  if (host.startsWith('[') || /^(?:\d+\.){3}\d+$/.test(host)) {
    reasons.push('Вместо доменного имени указан IP-адрес.');
    score++;
  }
  const authority = address.split(/[/?#]/, 3)[2];
  if (authority?.includes('@')) {
    reasons.push('Фактический хост после @: ' + host + '.');
    score += 2;
  }
  const labels = host.split('.');
  const rawHost = authority?.split('@').at(-1).split(':')[0] || '';
  const words = rawHost.normalize('NFKC').toLowerCase().split(/[.\u3002\uff0e\uff61]/)
    .filter(Boolean).slice(0, -1).flatMap(label => label.split('-'))
    .map(word => word.replace(/[0135аеорсхуі]/g, letter => lookalikes[letter]));
  for (const {name, pattern} of brands) {
    const domains = services[name];
    if (domains.some(domain => host === domain || host.endsWith('.' + domain))) continue;
    const embedded = '.' + labels.slice(0, -1).join('.') + '.';
    if (words.some(word => pattern.test(word)) || domains.some(domain => embedded.includes('.' + domain + '.'))) {
      reasons.push('Домен похож на домен ' + name + ' и находится вне списка известных доменов сервиса.');
      score += 3;
      break;
    }
  }
  const terms = (url.pathname + url.search).match(/\b(?:verify|password|credential|recovery|confirm|otp)\b/gi);
  if (score && terms) {
    reasons.push('В пути или параметрах есть слова о подтверждении или учётных данных.');
    score++;
  }
  return {key: url.href, address, host, score, reasons, paths: []};
}
