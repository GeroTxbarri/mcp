// oauth/pkce.js
//
// Implementación de PKCE (Proof Key for Code Exchange, RFC 7636).
// PKCE es OBLIGATORIO en OAuth 2.1 / MCP para todos los clientes (incluso confidenciales).
//
// Flujo:
// 1. El cliente genera un `code_verifier` aleatorio (43-128 chars)
// 2. Calcula `code_challenge = BASE64URL(SHA256(code_verifier))`
// 3. Envía `code_challenge` en la petición de /authorize
// 4. Cuando intercambia el `code` por un token en /token, envía el `code_verifier` original
// 5. El servidor recalcula el hash y verifica que coincida con el challenge guardado

const crypto = require('crypto');

function base64UrlEncode(buffer) {
  return buffer
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function generateCodeChallenge(codeVerifier) {
  const hash = crypto.createHash('sha256').update(codeVerifier).digest();
  return base64UrlEncode(hash);
}

function verifyPKCE(codeVerifier, expectedChallenge, method = 'S256') {
  if (!codeVerifier || !expectedChallenge) return false;

  if (method === 'S256') {
    const computed = generateCodeChallenge(codeVerifier);
    return timingSafeEqual(computed, expectedChallenge);
  }

  // 'plain' existe en la spec pero está desaconsejado; lo soportamos solo
  // por compatibilidad, nunca lo uses si puedes evitarlo.
  if (method === 'plain') {
    return timingSafeEqual(codeVerifier, expectedChallenge);
  }

  return false;
}

function timingSafeEqual(a, b) {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function generateRandomToken(bytes = 32) {
  return base64UrlEncode(crypto.randomBytes(bytes));
}

module.exports = {
  generateCodeChallenge,
  verifyPKCE,
  generateRandomToken,
};
