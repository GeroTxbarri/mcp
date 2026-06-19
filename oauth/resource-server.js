// oauth/resource-server.js
//
// Middleware que protege las rutas del MCP server. Verifica el access_token
// (JWT) que viene en el header `Authorization: Bearer <token>`.
//
// Esto es lo que la spec llama "MCP server actuando como OAuth 2.1 Resource
// Server": solo VALIDA tokens, nunca los emite (eso lo hace authorization-server.js).

const jwt = require('jsonwebtoken');
const { JWT_SECRET, ISSUER } = require('./authorization-server');

const RESOURCE_URL = process.env.MCP_RESOURCE_URL || `${process.env.PUBLIC_BASE_URL || 'http://localhost:3000'}/mcp`;

function requireBearerAuth(req, res, next) {
  const authHeader = req.headers['authorization'];

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return send401(res, 'invalid_request', 'Falta el header Authorization: Bearer <token>');
  }

  const token = authHeader.slice('Bearer '.length).trim();

  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: ISSUER });

    // Validación de audience (RFC 8707): el token debe haber sido emitido
    // específicamente para ESTE recurso. Si alguien reusa un token emitido
    // para otro MCP server, lo rechazamos aquí.
    if (payload.aud !== RESOURCE_URL && payload.aud !== ISSUER) {
      return send401(res, 'invalid_token', 'Token no emitido para este recurso (audience mismatch)');
    }

    // Adjuntamos info del usuario/cliente autenticado al request, para que
    // tus tools del MCP puedan usarla (ej. para saber en nombre de quién actúan)
    req.auth = {
      userId: payload.sub,
      clientId: payload.client_id,
      scope: payload.scope,
    };

    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return send401(res, 'invalid_token', 'Token expirado');
    }
    return send401(res, 'invalid_token', 'Token inválido');
  }
}

function send401(res, error, description) {
  // El header WWW-Authenticate con el link a Protected Resource Metadata es
  // lo que le dice a Claude/ChatGPT DÓNDE ir a autenticarse. Sin esto, el
  // cliente no sabe cómo iniciar el flujo OAuth.
  res.set(
    'WWW-Authenticate',
    `Bearer realm="mcp", error="${error}", error_description="${description}", ` +
    `resource_metadata="${getBaseUrl()}/.well-known/oauth-protected-resource"`
  );
  return res.status(401).json({ error, error_description: description });
}

function getBaseUrl() {
  return process.env.PUBLIC_BASE_URL || 'http://localhost:3000';
}

module.exports = { requireBearerAuth };
