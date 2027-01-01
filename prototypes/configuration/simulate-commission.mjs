// Illustrative flat commission only, not a production factoring calculation.
// Amounts in euro cents; rates in basis points (100 bps = 1%).
export function simulateCommission({volumeCents,currentBps,proposedBps}={}) {
  if (![volumeCents,currentBps,proposedBps].every(Number.isSafeInteger) ||
      volumeCents<0 || currentBps<0 || proposedBps<0 ||
      currentBps>10000 || proposedBps>10000) {
    return {valid:false,reason:'INVALID_INPUT',activationAuthorized:false};
  }
  const calculate = bps => (BigInt(volumeCents)*BigInt(bps)+5000n)/10000n;
  const before=calculate(currentBps), after=calculate(proposedBps);
  return {valid:true,model:'FLAT_COMMISSION_V1',currency:'EUR',
    currentCommissionCents:before.toString(),proposedCommissionCents:after.toString(),
    deltaCents:(after-before).toString(),rateDeltaBps:proposedBps-currentBps,
    activationAuthorized:false,qualification:'NO_GO',
    limitations:['NO_TAX','NO_TIERS','NO_MINIMUM_FEE','NO_CONTRACT_RULES']};
}
