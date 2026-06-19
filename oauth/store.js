// oauth/store.js
//
// Almacenamiento en memoria para fines didácticos / desarrollo.
// EN PRODUCCIÓN: reemplaza esto por una base de datos real (Postgres, Redis, etc.)
// Los Maps se pierden si reinicias el proceso.

const clients = new Map();          // client_id -> { client_id, redirect_uris, ... }
const authorizationCodes = new Map(); // code -> { client_id, redirect_uri, code_challenge, ... , expiresAt }
const refreshTokens = new Map();    // refresh_token -> { client_id, userId, scope }
const users = new Map();            // userId -> { id, username, passwordHash } (demo)

// --- Helpers de expiración ---
function isExpired(expiresAt) {
  return Date.now() > expiresAt;
}

function cleanupExpiredCodes() {
  for (const [code, data] of authorizationCodes.entries()) {
    if (isExpired(data.expiresAt)) authorizationCodes.delete(code);
  }
}
setInterval(cleanupExpiredCodes, 60_000).unref();

module.exports = {
  clients,
  authorizationCodes,
  refreshTokens,
  users,
  isExpired,
};
