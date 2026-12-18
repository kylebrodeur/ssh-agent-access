/**
 * A Durable Object style storage shim backed by a Map. The shape matches the
 * Cloudflare Durable Object storage surface (get/put/delete/list) so a test
 * can hand it to code written against a real Durable Object.
 */
export function memStorage() {
  const m = new Map();
  return {
    get: async (k) => m.get(k),
    put: async (k, v) => m.set(k, v),
    delete: async (k) => m.delete(k),
    list: async ({ prefix, limit }) => new Map([...m].filter(([k]) => k.startsWith(prefix)).slice(0, limit)),
  };
}
