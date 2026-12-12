/*
 * Copyright (c) 2026 NNT
 * This file is part of NetCheck.
 * AGPL-3.0 License
 */

export function escapeHtml(s) {
  if (s == null) return '';
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatDate(iso) {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    return isNaN(d.getTime()) ? String(iso) : d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  } catch {
    return String(iso);
  }
}

// Literal or percent-encoded (incl. double-encoded %253F) secret separators
// ? # @. Fail closed: a host/field carrying one may embed credentials or a
// query/fragment secret that a downstream decode would resurrect.
const ENCODED_SECRET_SEP = /%(?:25)*(?:3f|23|40|2f|5c|3a|3b)/i;
export function hasSecretSeparator(s) {
  return typeof s === 'string' && (/[@?#;\\]/.test(s) || ENCODED_SECRET_SEP.test(s));
}

function parsePortString(s) {
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return n >= 1 && n <= 65535 ? n : null;
}

// Parse a host field that may carry an embedded port or be a pasted URL.
// Embedded port wins over the separate port field; caller applies that.
// Returns { host, port } with port null when none was embedded, or { error }.
export function parseHostPort(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return { error: 'Host is required.' };
  if (ENCODED_SECRET_SEP.test(s)) {
    return { error: 'URLs with embedded credentials are not supported.' };
  }

  if (s.includes('://')) {
    // Extract explicit authority port before URL normalization: the URL
    // parser drops scheme-default ports (https :443, http :80), but an
    // explicitly pasted port must still win over the port field.
    const authority = s.slice(s.indexOf('://') + 3).split(/[/?#]/, 1)[0];
    const hostPort = authority.slice(authority.lastIndexOf('@') + 1);
    let explicitPort = null;
    const bracketEnd = hostPort.startsWith('[') ? hostPort.indexOf(']') : -2;
    const colon =
      bracketEnd === -2
        ? hostPort.indexOf(':')
        : bracketEnd === -1
          ? -1
          : hostPort.indexOf(':', bracketEnd + 1);
    if (colon !== -1 && hostPort.slice(colon + 1) !== '') {
      explicitPort = parsePortString(hostPort.slice(colon + 1));
      if (explicitPort === null) return { error: 'Port must be 1–65535.' };
    }
    let u;
    try {
      u = new URL(s);
    } catch {
      return { error: 'Enter a valid host or URL.' };
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return { error: 'Only http:// or https:// URLs can be pasted here.' };
    }
    if (u.username || u.password) {
      return { error: 'URLs with embedded credentials are not supported.' };
    }
    const host = u.hostname.replace(/^\[(.*)\]$/, '$1');
    if (!host) return { error: 'Enter a valid host or URL.' };
    return { host, port: explicitPort };
  }

  if (s.startsWith('[')) {
    const m = s.match(/^\[([^\]]+)\](?::(.*))?$/);
    if (!m || !isValidIp(m[1]) || !m[1].includes(':')) return { error: 'Enter a valid host, e.g. example.com:8443 or [2001:db8::1]:8443.' };
    if (m[2] === undefined) return { host: m[1], port: null };
    const port = parsePortString(m[2]);
    return port === null ? { error: 'Port must be 1–65535.' } : { host: m[1], port };
  }

  if (s.includes('@')) return { error: 'URLs with embedded credentials are not supported.' };
  if (/[\s/?#;\\]/.test(s)) return { error: 'Enter a host only, e.g. example.com:8443.' };

  const colons = (s.match(/:/g) || []).length;
  if (colons >= 2) return isValidIp(s) ? { host: s, port: null } : { error: 'Enter a valid host or IPv6 address.' };
  if (colons === 1) {
    const idx = s.indexOf(':');
    const host = s.slice(0, idx);
    const port = parsePortString(s.slice(idx + 1));
    if (!host || !/^[A-Za-z0-9._-]+$/.test(host)) return { error: 'Enter a valid host, e.g. example.com:8443.' };
    return port === null ? { error: 'Port must be 1–65535.' } : { host, port };
  }
  if (!/^[A-Za-z0-9._-]+$/.test(s)) return { error: 'Enter a valid host, e.g. example.com:8443.' };
  return { host: s, port: null };
}

export function formatHostPort(host, port) {
  const h = String(host ?? '').trim().replace(/^\[(.*)\]$/, '$1');
  return h.includes(':') ? `[${h}]:${port}` : `${h}:${port}`;
}

const SECRET_NAME = /(?:token|secret|pass(?:word|wd)?|pwd|auth|credential|session|otp|csrf|xsrf|jwt|reset|signature|api[-_]?key|access[-_]?key|private[-_]?key|key)/i;
function redactSecretPath(pathname) {
  const parts = pathname.split('/');
  for (let i = 0; i < parts.length; i++) {
    let seg = parts[i];
    try { seg = decodeURIComponent(seg); } catch { /* keep raw */ }
    const eq = seg.indexOf('=');
    if (eq !== -1 && SECRET_NAME.test(seg.slice(0, eq))) parts[i] = 'REDACTED';
    else if (SECRET_NAME.test(seg)) {
      // /reset//TOKEN: empty segments must not shield the secret value.
      let j = i + 1;
      while (j < parts.length && parts[j] === '') j++;
      if (j < parts.length) parts[j] = 'REDACTED';
    }
  }
  return parts.join('/');
}

// Redact query values, userinfo, fragment, and secret-bearing path segments
// (/reset/TOKEN, /auth/TOKEN, ?TOKEN=1) for storage/share/display.
// Non-secret keys (incl. duplicates) and path are kept. Fail closed.
export function redactUrl(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return s;
  try {
    const relative = s.startsWith('/');
    const u = relative
      ? new URL(s, 'https://redacted.invalid')
      : new URL(s.includes('://') ? s : `https://${s}`);
    u.username = '';
    u.password = '';
    u.hash = '';
    // Encoded ?/#/@ in the path can hide a query/fragment secret behind a
    // later decode; cut the path there, fail closed.
    const encIdx = u.pathname.search(ENCODED_SECRET_SEP);
    if (encIdx !== -1) u.pathname = u.pathname.slice(0, encIdx);
    u.pathname = redactSecretPath(u.pathname);
    // Work on the raw query: URLSearchParams would decode a bare part or an
    // encoded separator (%3D/%26) into a "key" and leak the secret as a key
    // name. Bare parts and encoded-separator keys redact whole.
    if (u.search) {
      u.search = u.search
        .slice(1)
        .split('&')
        .map((part) => {
          const idx = part.indexOf('=');
          if (idx === -1) return part === '' ? part : 'REDACTED';
          const key = part.slice(0, idx);
          let decodedKey = key;
          try { decodedKey = decodeURIComponent(key.replace(/\+/g, ' ')); } catch { /* keep raw */ }
          if (/%(?:25)*(?:3d|26|3f|23|40)/i.test(key) || SECRET_NAME.test(decodedKey)) return 'REDACTED=REDACTED';
          return `${key}=REDACTED`;
        })
        .join('&');
    }
    return relative ? `${u.pathname}${u.search}` : u.toString();
  } catch {
    return redactSecretPath(s
      .replace(/\/\/[^/@?#]*@/, '//')
      .replace(/[?#].*$/, '')
      // Encoded / \ : ; ? # @ can resurrect a separator on a later decode;
      // cut there, fail closed (same set as the parsed-URL path above).
      .replace(/%(?:25)*(?:3f|23|40|2f|5c|3a|3b).*$/i, ''));
  }
}

export function isValidIp(s) {
  if (typeof s !== 'string') return false;
  const t = s.trim();
  if (!t) return false;
  // Reject leading zeros (010.0.0.1): other parsers read them as octal.
  const v4 = (x) => /^(\d{1,3}\.){3}\d{1,3}$/.test(x) && x.split('.').every((p) => +p <= 255 && String(+p) === p);
  if (!t.includes(':')) return v4(t);
  if (t.includes(':::')) return false;
  let rest = t;
  if (rest.includes('.')) { // embedded IPv4 tail, e.g. ::ffff:1.2.3.4
    const i = rest.lastIndexOf(':');
    if (!v4(rest.slice(i + 1))) return false;
    // An embedded IPv4 occupies two 16-bit groups, not one.
    rest = rest.slice(0, i + 1) + '0:0';
  }
  const halves = rest.split('::');
  if (halves.length > 2) return false;
  const groups = (x) => (x === '' ? [] : x.split(':'));
  const all = [...groups(halves[0]), ...(halves[1] !== undefined ? groups(halves[1]) : [])];
  if (!all.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  return halves.length === 2 ? all.length < 8 : all.length === 8;
}
