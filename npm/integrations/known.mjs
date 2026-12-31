// Keep in parity with known in shared/receiptPresentation.ts.
// Keys hold only letters, marks and digits, so 'N/A', 'not_recorded' and 'Not Applicable' all match.
const PLACEHOLDERS = new Set([
  'unknown', 'unspecified', 'notspecified', 'na', 'nd', 'none', 'nil', 'null', 'undefined', 'empty',
  'notapplicable', 'notrecorded', 'notprovided', 'notsupplied', 'notshared', 'notset', 'notcaptured',
  'notavailable', 'notdisclosed', 'notknown', 'notreported', 'notverified', 'notdetermined',
  'undisclosed', 'undetermined', 'unverified', 'unconfirmed', 'unavailable', 'missing', 'redacted',
  'withheld', 'pending', 'tbd', 'tba', 'placeholder', 'nodata', 'nomodel', 'noprovider',
  'unknownmodel', 'unknownprovider', 'unspecifiedmodel', 'unspecifiedprovider', 'zz', 'xx',
]);
// CI operation markers name a workflow, never a model, provider or response.
// Not applied to country fields, where 'CI' is Côte d'Ivoire.
const OPERATIONS = new Set(['ci', 'githubactions', 'githubactionsbot', 'githubpush']);
// Keep in parity with shared/knownCountry.ts: the 249 assigned ISO 3166-1 alpha-2 codes.
const ISO_COUNTRIES = new Set(`
  AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ
  BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR
  CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
  GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU
  ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ
  LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ
  MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF
  PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI
  SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR
  TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
`.trim().split(/\s+/));
const IGNORABLE = /\p{DI}+/gu;
const SEPARATORS = /[^\p{L}\p{M}\p{N}]+/gu;
const ALPHANUMERIC = /[\p{L}\p{N}]/u;
const RULES = [
  ['requireKnownModel', 'modelName'],
  ['requireKnownProvider', 'modelProvider'],
  ['requireResponseModel', 'responseModel'],
  ['requireCountry', 'countryOfOrigin'],
];
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Returns the uppercase assigned code or null. For comparison only; never write it to a signed field. */
export function assignedCountry(value) {
  if (typeof value !== 'string') return null;
  // Require ASCII before uppercasing: '\u00df'.toUpperCase() is 'SS' (South Sudan).
  const match = /^ *([A-Za-z]{2}) *$/.exec(value);
  if (!match) return null;
  const code = match[1].toUpperCase();
  return ISO_COUNTRIES.has(code) ? code : null;
}

const keyOf = (value) => typeof value === 'string'
  ? value.normalize('NFKC').replace(IGNORABLE, '').toLowerCase().replace(SEPARATORS, '') : '';
/** True unless the value is empty or a placeholder. Operation markers such as 'CI' count as stated. */
export const isStated = (value) => {
  const key = keyOf(value);
  return ALPHANUMERIC.test(key) && !PLACEHOLDERS.has(key);
};
// True when a country field holds something other than a placeholder, whether or not the code is valid.
const isCountryStated = (value) =>
  isStated(value) || (typeof value === 'string' && /^na$/i.test(value.trim()));

/**
 * Compares a normalized key only; the value itself is never modified.
 * Pass country = true for country fields: only assigned codes are known there, including 'NA' and 'CI'.
 * Elsewhere 'NA' is a placeholder and 'CI' is an operation marker.
 */
export function isKnown(value, country) {
  if (country === true) return assignedCountry(value) !== null;
  return isStated(value) && !OPERATIONS.has(keyOf(value));
}

export function assessFields(input, requirements) {
  const inp = isObj(input) ? input : {};
  const req = isObj(requirements) ? requirements : {};
  const failures = [], missing = [];
  if (!isObj(input)) failures.push('input');
  // source is informational only; it can never relax requirements.
  if (typeof inp.source !== 'boolean') failures.push('source');
  for (const [flag, field] of RULES) {
    const v = inp[field];
    const required = req[flag] === true || (field === 'modelName' && req.requireModel === true);
    if (v !== undefined && v !== null && typeof v !== 'string') { failures.push(field); continue; }
    const country = field === 'countryOfOrigin';
    if (!(country ? isCountryStated(v) : isKnown(v))) {
      if (required) { missing.push(field); failures.push(field); }
      continue;
    }
    // A stated but unassigned country is invalid, not missing, so it fails even when optional.
    if (country && !isKnown(v, true)) failures.push(field);
  }
  return { pass: failures.length === 0, failures, missing };
}
