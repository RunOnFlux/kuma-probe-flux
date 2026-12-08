/**
 * What the probe and the helper ask the Flux network, over the public API (HTTPS) and, for a node's
 * own location, that node's FluxOS API.
 *
 * A location entry's `ip` is "a.b.c.d" or, on a UPnP node, "a.b.c.d:<FluxOS API port>"; the API
 * port defaults to 16127. Apps' ports are host ports, the same number on every node, and are chosen
 * at deploy (at random, again on a clash), so nothing here takes a port from the environment.
 */
const API = process.env.FLUX_API || 'https://api.runonflux.io';

async function getJson(url, timeoutMs = 10000) {
  const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  const body = await res.json();
  if (body.status && body.status !== 'success') throw new Error(`${url}: ${JSON.stringify(body.data).slice(0, 120)}`);
  return body.data ?? body;
}

export const splitIp = (entry) => {
  const [ip, port] = String(entry).split(':');
  return { ip, apiPort: Number(port) || 16127 };
};

/** Where an app runs now: [{ ip, apiPort }]. */
export async function locations(app) {
  const list = await getJson(`${API}/apps/location/${encodeURIComponent(app)}`);
  return (Array.isArray(list) ? list : []).map((l) => splitIp(l.ip));
}

/** The image of the probe and the helper; a component on it is the one that shows the key. */
export const isProbeImage = (repotag) => /(^|\/)kuma-probe(-flux)?(:|@|$)/.test(String(repotag || '').toLowerCase());

/** The registered spec: owner, and the public port of the app's kuma-probe component (or null). */
export async function spec(app) {
  const s = await getJson(`${API}/apps/appspecifications/${encodeURIComponent(app)}`);
  const probe = (s.compose || []).find((c) => isProbeImage(c.repotag));
  return { owner: s.owner, probePort: Number(probe?.ports?.[0]) || null };
}

/** A node's own idea of where it is: { countryCode, country, city }. */
export async function nodePlace({ ip, apiPort }) {
  const g = await getJson(`http://${ip}:${apiPort}/flux/geolocation`, 6000);
  return { countryCode: g.countryCode || '??', country: g.country || g.countryCode || 'Unknown', city: g.city || g.regionName || '' };
}

/** Kuma's public address on Flux, derived from the app name and never taken from the network. */
export const kumaPublicUrl = (kumaApp) => `https://${String(kumaApp).toLowerCase()}.app.runonflux.io`;
