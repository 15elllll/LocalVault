'use strict';

let csrfToken = '';
let currentEntries = [];
let editingId = 0;
let viewingSelected = false;

const byId = (id) => document.getElementById(id);

async function api(path, method = 'GET', body = undefined) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken;
  const response = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin'
  });
  const contentType = response.headers.get('content-type') || '';
  if (!response.ok) {
    const data = contentType.includes('application/json') ? await response.json() : {};
    throw new Error(data.error || 'Операция не выполнена');
  }
  return contentType.includes('application/json') ? response.json() : response;
}

function lowerLatin(value) {
  return value.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
}

function showAuth(exists) {
  byId('appView').hidden = true;
  byId('authView').hidden = false;
  byId('authTitle').textContent = exists ? 'Разблокировать хранилище' : 'Создать локальное хранилище';
  byId('authHint').textContent = exists
    ? 'При ошибке проверки файл не изменяется.'
    : 'Мастер-пароль должен содержать не менее 12 символов. Восстановить его нельзя.';
  byId('authSubmit').textContent = exists ? 'Разблокировать' : 'Создать хранилище';
  byId('repeatWrap').hidden = exists;
  byId('masterPassword').autocomplete = exists ? 'current-password' : 'new-password';
  byId('status').textContent = exists ? 'Заблокировано' : 'Не настроено';
}

function showApp() {
  byId('authView').hidden = true;
  byId('appView').hidden = false;
  byId('status').textContent = 'Разблокировано';
}

function refreshCategoryControls() {
  const categories = [...new Set(currentEntries.map((item) => item.category).filter(Boolean))]
    .sort((a, b) => a.localeCompare(b, 'ru'));
  const filter = byId('categoryFilter');
  const selected = byId('selectedCategory');
  const oldFilter = filter.value;
  const oldSelected = selected.value;

  filter.replaceChildren(new Option('Все категории', ''));
  selected.replaceChildren(new Option('Выберите категорию', ''));
  for (const category of categories) {
    filter.add(new Option(category, category));
    selected.add(new Option(category, category));
  }
  if (categories.includes(oldFilter)) filter.value = oldFilter;
  if (categories.includes(oldSelected)) selected.value = oldSelected;
}

function visibleEntries() {
  const query = lowerLatin(byId('search').value.trim());
  const category = byId('categoryFilter').value;
  const field = byId('sortField').value;
  const direction = byId('sortDirection').value === 'desc' ? -1 : 1;
  const filtered = currentEntries.filter((item) => {
    const titleMatches = !query || lowerLatin(item.entryName) === query;
    const categoryMatches = !category || item.category === category;
    return titleMatches && categoryMatches;
  });
  filtered.sort((left, right) =>
    String(left[field] || '').localeCompare(String(right[field] || ''), 'ru', { sensitivity: 'base' }) * direction);
  return filtered;
}

function renderEntries() {
  const host = byId('entries');
  host.replaceChildren();
  const entries = visibleEntries();
  if (entries.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'panel muted';
    empty.textContent = currentEntries.length === 0
      ? 'Записей нет.'
      : 'По заданным условиям записи не найдены.';
    host.append(empty);
    return;
  }

  for (const item of entries) {
    const card = document.createElement('article');
    card.className = 'entry-card';
    const title = document.createElement('h3');
    title.textContent = item.entryName;
    const site = document.createElement('p');
    site.textContent = item.site || 'Сайт не указан';
    const login = document.createElement('p');
    login.textContent = `Логин: ${item.login}`;
    const category = document.createElement('p');
    category.textContent = `Категория: ${item.category}`;
    const note = document.createElement('p');
    note.textContent = item.note ? `Примечание: ${item.note}` : 'Примечание отсутствует';
    const password = document.createElement('p');
    password.textContent = 'Пароль: ********';

    const reveal = document.createElement('button');
    reveal.className = 'button';
    reveal.type = 'button';
    reveal.textContent = 'Показать пароль';
    let isVisible = false;
    reveal.addEventListener('click', () => {
      isVisible = !isVisible;
      password.textContent = isVisible ? `Пароль: ${item.password}` : 'Пароль: ********';
      reveal.textContent = isVisible ? 'Скрыть пароль' : 'Показать пароль';
    });

    const actions = document.createElement('div');
    actions.className = 'entry-actions';
    actions.append(reveal);
    if (!viewingSelected) {
      const edit = document.createElement('button');
      edit.className = 'button';
      edit.type = 'button';
      edit.textContent = 'Изменить';
      edit.addEventListener('click', () => openEditor(item));
      const remove = document.createElement('button');
      remove.className = 'button warning';
      remove.type = 'button';
      remove.textContent = 'Удалить';
      remove.addEventListener('click', () => deleteEntry(item));
      actions.append(edit, remove);
    }
    card.append(title, site, login, category, note, password, actions);
    host.append(card);
  }
}

async function loadEntries() {
  const result = await api('/api/entries');
  currentEntries = result.entries;
  viewingSelected = false;
  byId('viewTitle').textContent = 'Ваши записи';
  byId('backButton').hidden = true;
  byId('createSelectedButton').hidden = false;
  byId('openSelectedButton').hidden = false;
  refreshCategoryControls();
  renderEntries();
}

function openEditor(item = null) {
  if (viewingSelected) return;
  editingId = item ? item.entryId : 0;
  byId('entryTitle').textContent = item ? 'Изменить запись' : 'Новая запись';
  byId('entryName').value = item ? item.entryName : '';
  byId('site').value = item ? item.site : '';
  byId('login').value = item ? item.login : '';
  byId('password').value = item ? item.password : '';
  byId('entryCategory').value = item ? item.category : '';
  byId('note').value = item ? item.note : '';
  byId('formError').textContent = '';
  byId('entryDialog').showModal();
  byId('entryName').focus();
}

async function deleteEntry(item) {
  if (!window.confirm(`Удалить запись «${item.entryName}»?`)) return;
  byId('appError').textContent = '';
  try {
    await api(`/api/entries/${encodeURIComponent(item.entryId)}`, 'DELETE', {});
    await loadEntries();
  } catch (error) {
    byId('appError').textContent = error.message;
  }
}

async function refreshState() {
  const state = await api('/api/state');
  if (state.unlocked) {
    csrfToken = state.csrfToken;
    showApp();
    await loadEntries();
  } else {
    csrfToken = '';
    currentEntries = [];
    showAuth(state.exists);
  }
}

byId('authForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  byId('authError').textContent = '';
  const masterPassword = byId('masterPassword').value;
  try {
    const state = await api('/api/state');
    if (!state.exists && masterPassword.length < 12) {
      byId('authError').textContent = 'Мастер-пароль должен содержать не менее 12 символов.';
      return;
    }
    if (!state.exists && masterPassword !== byId('repeatPassword').value) {
      byId('authError').textContent = 'Мастер-пароли не совпадают.';
      return;
    }
    const result = await api(state.exists ? '/api/unlock' : '/api/setup', 'POST', { masterPassword });
    csrfToken = result.csrfToken;
    byId('masterPassword').value = '';
    byId('repeatPassword').value = '';
    await refreshState();
  } catch (error) {
    byId('authError').textContent = error.message;
  }
});

byId('addButton').addEventListener('click', () => openEditor());
byId('cancelButton').addEventListener('click', () => byId('entryDialog').close());

byId('entryForm').addEventListener('submit', async (event) => {
  event.preventDefault();
  byId('formError').textContent = '';
  const body = {
    entryName: byId('entryName').value,
    site: byId('site').value,
    login: byId('login').value,
    password: byId('password').value,
    category: byId('entryCategory').value,
    note: byId('note').value
  };
  try {
    const path = editingId
      ? `/api/entries/${encodeURIComponent(editingId)}`
      : '/api/entries';
    await api(path, editingId ? 'PUT' : 'POST', body);
    byId('entryDialog').close();
    await loadEntries();
  } catch (error) {
    byId('formError').textContent = error.message;
  }
});

for (const id of ['search', 'categoryFilter', 'sortField', 'sortDirection']) {
  byId(id).addEventListener(id === 'search' ? 'input' : 'change', renderEntries);
}

byId('createSelectedButton').addEventListener('click', async () => {
  const category = byId('selectedCategory').value;
  if (!category) {
    byId('selectedMessage').textContent = 'Сначала выберите категорию.';
    return;
  }
  byId('selectedMessage').textContent = '';
  try {
    const result = await api('/api/selected', 'POST', { category });
    byId('selectedMessage').textContent = `Зашифрованный selected.dat сформирован. Записей: ${result.count}.`;
  } catch (error) {
    byId('appError').textContent = error.message;
  }
});

byId('openSelectedButton').addEventListener('click', async () => {
  byId('appError').textContent = '';
  try {
    const result = await api('/api/selected');
    currentEntries = result.entries;
    viewingSelected = true;
    byId('viewTitle').textContent = 'Содержимое selected.dat';
    byId('backButton').hidden = false;
    byId('createSelectedButton').hidden = true;
    byId('openSelectedButton').hidden = true;
    byId('search').value = '';
    refreshCategoryControls();
    renderEntries();
  } catch (error) {
    byId('appError').textContent = error.message;
  }
});

byId('backButton').addEventListener('click', async () => {
  byId('appError').textContent = '';
  try {
    await loadEntries();
  } catch (error) {
    byId('appError').textContent = error.message;
  }
});

byId('lockButton').addEventListener('click', async () => {
  byId('appError').textContent = '';
  try {
    await api('/api/lock', 'POST', {});
    currentEntries = [];
    csrfToken = '';
    byId('search').value = '';
    await refreshState();
  } catch (error) {
    byId('appError').textContent = error.message;
  }
});

byId('exportButton').addEventListener('click', async () => {
  const confirmed = window.confirm(
    'Экспорт JSON содержит логины и пароли в открытом виде. Продолжить?'
  );
  if (!confirmed) return;
  byId('appError').textContent = '';
  try {
    const response = await api('/api/export', 'POST', { confirmPlaintext: true });
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'local-vault-export.json';
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  } catch (error) {
    byId('appError').textContent = error.message;
  }
});

byId('generateButton').addEventListener('click', async () => {
  byId('formError').textContent = '';
  try {
    const result = await api('/api/generate', 'POST', {
      length: Number(byId('genLength').value),
      lower: byId('genLower').checked,
      upper: byId('genUpper').checked,
      numbers: byId('genNumbers').checked,
      symbols: byId('genSymbols').checked
    });
    byId('password').value = result.password;
  } catch (error) {
    byId('formError').textContent = error.message;
  }
});

async function start() {
  try {
    await refreshState();
  } catch (error) {
    byId('status').textContent = 'Нет соединения';
    byId('authView').hidden = false;
    byId('appView').hidden = true;
    byId('authTitle').textContent = 'Не удалось связаться с приложением';
    byId('authHint').textContent = 'Проверьте, запущен ли локальный сервер.';
    byId('authError').textContent = error.message;
  }
}

start();
