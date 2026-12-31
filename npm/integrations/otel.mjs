// Maps an OTLP span to a minimal, privacy-safe GenAI summary (OTel GenAI semconv).
const KEYS = { 'gen_ai.request.model': 'requestModel', 'gen_ai.response.model': 'responseModel', 'gen_ai.provider.name': 'provider' };
const PLACEHOLDER = /^(unknown|unspecified|not[-_]?applicable|null|none|nil|undefined|n\/?a|todo|tbd|placeholder|default|changeme|test|x+|-+|\?+|\*+)$|[<>{}$`]/i;
// Labels can wrap credentials in a provider namespace or model suffix.
const SECRET = /fp_sk_|(?:sk|pk|rk)[-_]|AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[abprs]-|AIza|eyJ|hf_|npm_|bearer|token|secret|password|api[-_]?key|[a-f0-9]{32}/i;
export function looksLikeCredential(value) {
  if (SECRET.test(value)) return true;
  return (value.match(/[A-Za-z0-9+\/=_-]{32,}/g) ?? []).some(part =>
    /\d/.test(part) && /[A-Z]/.test(part) && /[a-z]/.test(part));
}
const IP = /^\d{1,3}(\.\d{1,3}){3}(:\d+)?$|^\[?[0-9a-f]*:[0-9a-f:]+\]?$/i;
const MODEL = /^[A-Za-z0-9][A-Za-z0-9._:@+\/-]{0,127}$/;
const PROVIDER = /^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)*$/;
const fail = (m) => { throw new TypeError(`mapGenAI: ${m}`); };

function checkId(v, len, name) {
  if (typeof v !== 'string' || !new RegExp(`^[0-9a-f]{${len}}$`).test(v) || /^0+$/.test(v)) fail(`invalid ${name}`);
  return v;
}

function checkValue(key, v) {
  if (typeof v !== 'string') fail(`${key} must be a string`);
  if (v !== v.trim() || !v || v.length > 128 || v.includes('@')) fail(`${key} malformed`);
  if (PLACEHOLDER.test(v)) fail(`${key} is a placeholder`);
  if (looksLikeCredential(v)) fail(`${key} looks like a credential`);
  if (IP.test(v) || v.includes('://') || /^(localhost|[\w-]+(\.[\w-]+)*\.(com|net|org|io|ai|internal|local))(:\d+)?(\/|$)/i.test(v)) fail(`${key} looks like an endpoint`);
  if (!(key === 'gen_ai.provider.name' ? PROVIDER : MODEL).test(v)) fail(`${key} malformed`);
  return v;
}

function collect(attrs) {
  const out = new Map();
  const put = (k, v) => {
    if (!Object.hasOwn(KEYS, k)) return;
    if (out.has(k)) fail(`duplicate ${k}`);
    out.set(k, v);
  };
  if (attrs == null) return out;
  if (Array.isArray(attrs)) {
    for (const kv of attrs) {
      if (!kv || typeof kv.key !== 'string') fail('malformed KeyValue');
      if (!Object.hasOwn(KEYS, kv.key)) continue;
      const val = kv.value;
      if (!val || typeof val !== 'object' || Object.keys(val).length !== 1 || !Object.hasOwn(val, 'stringValue')) fail(`${kv.key} must be stringValue`);
      put(kv.key, val.stringValue);
    }
  } else if (typeof attrs === 'object' && [null, Object.prototype].includes(Object.getPrototypeOf(attrs))) {
    for (const k of Object.keys(attrs)) put(k, attrs[k]);
  } else fail('attributes must be object or KeyValue array');
  return out;
}

export function mapGenAI(span) {
  if (!span || typeof span !== 'object' || Array.isArray(span)) fail('span must be an object');
  const r = { traceId: checkId(span.traceId, 32, 'traceId'), spanId: checkId(span.spanId, 16, 'spanId'), requestModel: null, responseModel: null, provider: null };
  for (const [k, v] of collect(span.attributes)) r[KEYS[k]] = checkValue(k, v);
  return Object.freeze(r);
}

export function safeModel(value) {
  try { return checkValue('gen_ai.request.model', value); }
  catch { return null; }
}
