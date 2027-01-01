// Scalar validation only; structured values require a dedicated schema validator.
export function validateValue(entry, value) {
  const fail = reason => ({ valid:false, reason });
  if (!entry || typeof entry !== 'object') return fail('INVALID_ENTRY');
  const c = entry.constraints ?? {};
  if (!c || typeof c !== 'object' || Array.isArray(c)) return fail('INVALID_CONSTRAINTS');
  const type = entry.valueType;
  const allowed = {string:['minLength','maxLength','enum'],integer:['minimum','maximum','enum'],number:['minimum','maximum','enum'],boolean:['enum']};
  if (!Object.hasOwn(allowed,type)) return fail('UNSUPPORTED_TYPE');
  if (Object.keys(c).some(k=>!allowed[type].includes(k))) return fail('UNSUPPORTED_CONSTRAINT');
  const matches = v => type==='integer' ? Number.isSafeInteger(v) : type==='number' ? typeof v==='number' && Number.isFinite(v) : typeof v===type;
  if (!matches(value)) return fail('TYPE_MISMATCH');
  for (const [low,high,actual] of [['minimum','maximum',value],['minLength','maxLength',typeof value==='string'?Array.from(value).length:0]]) {
    for (const k of [low,high]) if (Object.hasOwn(c,k) && (!Number.isFinite(c[k]) || (k.endsWith('Length') && (!Number.isSafeInteger(c[k]) || c[k]<0)))) return fail('INVALID_BOUND');
    if (Object.hasOwn(c,low) && Object.hasOwn(c,high) && c[low]>c[high]) return fail('INCONSISTENT_BOUNDS');
    if (Object.hasOwn(c,low) && actual<c[low] || Object.hasOwn(c,high) && actual>c[high]) return fail('OUT_OF_RANGE');
  }
  if (Object.hasOwn(c,'enum')) {
    if (!Array.isArray(c.enum) || !c.enum.length || !Array.from(c.enum).every(matches)) return fail('INVALID_ENUM');
    if (!c.enum.includes(value)) return fail('VALUE_NOT_ALLOWED');
  }
  return {valid:true,activationAuthorized:false};
}
