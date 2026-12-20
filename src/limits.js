/** Shared by the helper (what it hands out) and the probe (what it accepts). */
// More checks than one owner's Kuma plausibly holds: a probe refuses a bigger answer, so the
// helper never hands one out.
export const MAX_CHECKS = 500;
