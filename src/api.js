let csrfToken = '';

export async function api(path, { method = 'GET', body, headers = {} } = {}) {
  const verb = method.toUpperCase();
  const response = await fetch(path, {
    method: verb,
    credentials: 'same-origin',
    headers: {
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      ...(verb !== 'GET' && csrfToken ? { 'X-CSRF-Token': csrfToken } : {}),
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json().catch(() => ({}));
  if (data.csrf) csrfToken = data.csrf;
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

export function money(cents, currency = 'USD') {
  return new Intl.NumberFormat('en-US', { style: 'currency', currency, maximumFractionDigits: 2 }).format((cents || 0) / 100);
}
