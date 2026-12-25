// VPN 96 public API: peer-request validation only. Private keys are
// generated and kept on their own device/server and are refused here.
export function isWireGuardPublicKey(key) {
  return typeof key === "string" && /^[A-Za-z0-9+/]{43}=$/.test(key.trim());
}
export function validatePeerRequest(req, existing = []) {
  if (!req || typeof req !== "object") return { ok: false, reason: "missing" };
  for (const k of Object.keys(req)) {
    if (/private|secret|password|passphrase/i.test(k)) return { ok: false, reason: "private_material_refused" };
  }
  const name = String(req.name ?? "").trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(name)) return { ok: false, reason: "bad_name" };
  if (!isWireGuardPublicKey(req.publicKey)) return { ok: false, reason: "bad_public_key" };
  if (existing.some((p) => String(p.name).toLowerCase() === name)) return { ok: false, reason: "duplicate_name" };
  if (existing.some((p) => p.publicKey === req.publicKey)) return { ok: false, reason: "duplicate_key" };
  const ip = nextPeerIp(existing.map((p) => p.ip));
  return ip ? { ok: true, name, publicKey: req.publicKey, ip } : { ok: false, reason: "network_full" };
}
export function nextPeerIp(usedIps = []) {
  const used = new Set(usedIps);
  for (let i = 2; i <= 254; i++) {
    const ip = `10.96.0.${i}`;
    if (!used.has(ip)) return ip;
  }
  return null;
}
