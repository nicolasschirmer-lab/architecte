// Pure policy prototype. Context must originate from a trusted Citadel adapter.
export function authorizeChange(entry, request, context) {
  const deny = reason => ({ allowed: false, reason, activationAuthorized: false });
  if (!entry || !request || !context || context.verified !== true) return deny('UNVERIFIED');
  if (typeof context.tenant !== 'string' || !context.tenant || request.tenant !== context.tenant ||
      request.application !== context.application || entry.application !== context.application ||
      request.key !== entry.key || request.version !== entry.version) return deny('SCOPE_MISMATCH');
  const permissions = context.permissions;
  if (!Array.isArray(permissions) || !Array.isArray(context.denials)) return deny('INVALID_PERMISSIONS');
  const permission = 'parameter:' + entry.key + ':propose';
  if (context.denials.includes(permission) || !permissions.includes(permission)) return deny('PERMISSION_DENIED');
  const rules = { P1: ['CLIENT','CLIENT_SELF'], P2: ['CLIENT','CLIENT_ADMIN'],
    P3: [null,'EDITOR_APPROVAL'], P4: ['EDITOR','EDITOR_ONLY'] };
  if (!Object.hasOwn(rules,entry.class)) return deny('UNKNOWN_CLASS');
  const [owner,approval] = rules[entry.class];
  if ((owner && entry.owner !== owner) || entry.approval !== approval) return deny('INVALID_CATALOG');
  if (entry.class === 'P4' && context.actorType !== 'EDITOR') return deny('EDITOR_ONLY');
  if (entry.class === 'P2' && !permissions.includes('parameter:admin')) return deny('ADMIN_REQUIRED');
  if (!['CLIENT','EDITOR'].includes(context.actorType)) return deny('UNKNOWN_ACTOR');
  return { allowed: true, reason: 'PROPOSAL_ONLY', approvalRequired: approval, activationAuthorized: false };
}
