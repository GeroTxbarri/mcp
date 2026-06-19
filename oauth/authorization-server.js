// oauth/authorization-server.js
//
// Implementa el Authorization Server completo, sin librerías de terceros tipo
// Auth0/Okta. Expone:
//
//   POST /register     -> Dynamic Client Registration (RFC 7591)
//   GET  /authorize     -> pantalla de consentimiento + emisión de authorization code
//   POST /authorize     -> procesa el login/consentimiento del usuario
//   POST /token          -> intercambia code por access_token (o refresca con refresh_token)
//
// Nota sobre la spec MCP actual: la Dynamic Client Registration (RFC 7591) está
// "deprecated pero retenida por compatibilidad" en favor de Client ID Metadata
// Documents (CIMD). Igual la implementamos porque Claude/ChatGPT y la mayoría
// de clientes MCP en producción hoy todavía la usan ampliamente.

const express = require('express');
const jwt = require('jsonwebtoken');
const { clients, authorizationCodes, refreshTokens, users, isExpired } = require('./store');
const { verifyPKCE, generateRandomToken } = require('./pkce');

const router = express.Router();

// --- Configuración ---
// EN PRODUCCIÓN: guarda esto en variables de entorno, nunca hardcodeado.
const JWT_SECRET = process.env.JWT_SECRET || 'CAMBIA_ESTO_EN_PRODUCCION_' + generateRandomToken(16);
const ISSUER = process.env.OAUTH_ISSUER || 'http://localhost:3000';
const ACCESS_TOKEN_TTL = 60 * 60; // 1 hora, en segundos
const AUTH_CODE_TTL_MS = 60 * 1000; // 60 segundos (los codes deben vivir poco)

// Usuario demo. En un sistema real esto vendría de tu base de usuarios.
users.set('demo-user', { id: 'demo-user', username: 'demo', password: 'demo123' });

express.json();
router.use(express.urlencoded({ extended: true }));
router.use(express.json());

// ---------------------------------------------------------------------------
// 1. Dynamic Client Registration (RFC 7591)
//    Claude/ChatGPT llaman esto automáticamente la primera vez que se
//    conectan a tu MCP server, para obtener un client_id sin que tú tengas
//    que crearlo manualmente.
// ---------------------------------------------------------------------------
router.post('/register', (req, res) => {
  const { redirect_uris, client_name, token_endpoint_auth_method } = req.body;

  if (!Array.isArray(redirect_uris) || redirect_uris.length === 0) {
    return res.status(400).json({
      error: 'invalid_client_metadata',
      error_description: 'redirect_uris es requerido y debe ser un array no vacío',
    });
  }

  const client_id = generateRandomToken(16);
  // Como es un cliente "público" (corre en el dispositivo del usuario, ej. Claude
  // Desktop), normalmente NO se le asigna client_secret. Si quieres soportar
  // clientes confidenciales, genera uno aquí y exígelo en /token.
  const isPublicClient = token_endpoint_auth_method === 'none';

  const client = {
    client_id,
    client_secret: isPublicClient ? null : generateRandomToken(32),
    redirect_uris,
    client_name: client_name || 'Cliente sin nombre',
    token_endpoint_auth_method: isPublicClient ? 'none' : 'client_secret_post',
    created_at: Date.now(),
  };

  clients.set(client_id, client);

  res.status(201).json({
    client_id: client.client_id,
    client_secret: client.client_secret || undefined,
    redirect_uris: client.redirect_uris,
    client_name: client.client_name,
    token_endpoint_auth_method: client.token_endpoint_auth_method,
  });
});

// ---------------------------------------------------------------------------
// 2. Authorization endpoint
//    GET: muestra pantalla de login/consentimiento
//    POST: procesa la decisión del usuario y genera el authorization code
// ---------------------------------------------------------------------------
router.get('/authorize', (req, res) => {
  const {
    client_id,
    redirect_uri,
    response_type,
    code_challenge,
    code_challenge_method,
    state,
    scope,
    resource, // RFC 8707 - Resource Indicators, importante en MCP
  } = req.query;

  // Validaciones básicas obligatorias antes de mostrar nada al usuario
  const client = clients.get(client_id);
  if (!client) {
    return res.status(400).send('client_id inválido');
  }
  if (!client.redirect_uris.includes(redirect_uri)) {
    return res.status(400).send('redirect_uri no registrado para este cliente');
  }
  if (response_type !== 'code') {
    return res.status(400).send('Solo se soporta response_type=code');
  }
  if (!code_challenge || code_challenge_method !== 'S256') {
    // OAuth 2.1 exige PKCE con S256 siempre. Rechazamos 'plain' y ausencia de PKCE.
    return res.status(400).send('PKCE con S256 es obligatorio');
  }

  // Pantalla mínima de login + consentimiento.
  // EN PRODUCCIÓN: usa tu sistema real de auth (sesiones, cookies, hashing de
  // password con bcrypt/argon2, etc.) Esto es deliberadamente simple.
  res.send(`
    <html>
      <body style="font-family: sans-serif; max-width: 400px; margin: 60px auto;">
        <h2>Autorizar acceso</h2>
        <p><strong>${escapeHtml(client.client_name)}</strong> quiere acceder a tu cuenta en este MCP server.</p>
        <p>Scopes solicitados: <code>${escapeHtml(scope || 'default')}</code></p>
        <form method="POST" action="/authorize">
          <input type="hidden" name="client_id" value="${escapeHtml(client_id)}" />
          <input type="hidden" name="redirect_uri" value="${escapeHtml(redirect_uri)}" />
          <input type="hidden" name="code_challenge" value="${escapeHtml(code_challenge)}" />
          <input type="hidden" name="code_challenge_method" value="${escapeHtml(code_challenge_method)}" />
          <input type="hidden" name="state" value="${escapeHtml(state || '')}" />
          <input type="hidden" name="scope" value="${escapeHtml(scope || '')}" />
          <input type="hidden" name="resource" value="${escapeHtml(resource || '')}" />
          <label>Usuario: <input type="text" name="username" required /></label><br/><br/>
          <label>Contraseña: <input type="password" name="password" required /></label><br/><br/>
          <button type="submit" name="decision" value="allow">Autorizar</button>
          <button type="submit" name="decision" value="deny">Denegar</button>
        </form>
      </body>
    </html>
  `);
});

router.post('/authorize', (req, res) => {
  const {
    client_id,
    redirect_uri,
    code_challenge,
    code_challenge_method,
    state,
    scope,
    resource,
    username,
    password,
    decision,
  } = req.body;

  const redirectWithError = (error) => {
    const url = new URL(redirect_uri);
    url.searchParams.set('error', error);
    if (state) url.searchParams.set('state', state);
    return res.redirect(url.toString());
  };

  if (decision !== 'allow') {
    return redirectWithError('access_denied');
  }

  // Verificación de credenciales (demo). Sustituye por tu lógica real.
  const user = users.get('demo-user');
  if (!user || user.username !== username || user.password !== password) {
    return redirectWithError('access_denied');
  }

  const client = clients.get(client_id);
  if (!client || !client.redirect_uris.includes(redirect_uri)) {
    return redirectWithError('invalid_request');
  }

  // Generamos el authorization code, de un solo uso y vida muy corta
  const code = generateRandomToken(32);
  authorizationCodes.set(code, {
    client_id,
    redirect_uri,
    code_challenge,
    code_challenge_method,
    scope: scope || '',
    resource: resource || '',
    userId: user.id,
    expiresAt: Date.now() + AUTH_CODE_TTL_MS,
    used: false,
  });

  const url = new URL(redirect_uri);
  url.searchParams.set('code', code);
  if (state) url.searchParams.set('state', state);
  res.redirect(url.toString());
});

// ---------------------------------------------------------------------------
// 3. Token endpoint
//    Intercambia: authorization_code -> access_token + refresh_token
//    También soporta: refresh_token -> nuevo access_token
// ---------------------------------------------------------------------------
router.post('/token', (req, res) => {
  const { grant_type } = req.body;

  if (grant_type === 'authorization_code') {
    return handleAuthorizationCodeGrant(req, res);
  }
  if (grant_type === 'refresh_token') {
    return handleRefreshTokenGrant(req, res);
  }

  return res.status(400).json({
    error: 'unsupported_grant_type',
    error_description: 'Solo se soportan authorization_code y refresh_token',
  });
});

function handleAuthorizationCodeGrant(req, res) {
  const { code, redirect_uri, client_id, code_verifier, resource } = req.body;

  const stored = authorizationCodes.get(code);

  if (!stored || stored.used) {
    return res.status(400).json({ error: 'invalid_grant', error_description: 'Code inválido o ya usado' });
  }
  if (isExpired(stored.expiresAt)) {
    authorizationCodes.delete(code);
    return res.status(400).json({ error: 'invalid_grant', error_description: 'Code expirado' });
  }
  if (stored.client_id !== client_id || stored.redirect_uri !== redirect_uri) {
    return res.status(400).json({ error: 'invalid_grant', error_description: 'client_id o redirect_uri no coinciden' });
  }

  // Verificación PKCE: esto es lo que impide que un atacante que interceptó
  // el `code` (ej. vía logs, historial del navegador) pueda canjearlo, porque
  // no tiene el `code_verifier` original que solo conoce el cliente legítimo.
  const pkceValid = verifyPKCE(code_verifier, stored.code_challenge, stored.code_challenge_method);
  if (!pkceValid) {
    return res.status(400).json({ error: 'invalid_grant', error_description: 'code_verifier inválido' });
  }

  // Marca el code como usado (de un solo uso, RFC 6749 §4.1.2)
  stored.used = true;
  authorizationCodes.delete(code);

  const tokens = issueTokens({
    clientId: client_id,
    userId: stored.userId,
    scope: stored.scope,
    resource: resource || stored.resource,
  });

  res.json(tokens);
}

function handleRefreshTokenGrant(req, res) {
  const { refresh_token, client_id, resource } = req.body;

  const stored = refreshTokens.get(refresh_token);
  if (!stored || stored.client_id !== client_id) {
    return res.status(400).json({ error: 'invalid_grant', error_description: 'refresh_token inválido' });
  }

  // Rotación de refresh tokens: invalidamos el viejo y emitimos uno nuevo.
  // Esto limita el daño si un refresh_token se filtra.
  refreshTokens.delete(refresh_token);

  const tokens = issueTokens({
    clientId: client_id,
    userId: stored.userId,
    scope: stored.scope,
    resource: resource || stored.resource,
  });

  res.json(tokens);
}

function issueTokens({ clientId, userId, scope, resource }) {
  // El access_token es un JWT firmado. Incluimos `aud` (audience) con el
  // `resource` para cumplir RFC 8707 — esto es CRÍTICO en MCP: evita que un
  // token emitido para tu servidor A sea reutilizable contra un servidor B.
  const accessToken = jwt.sign(
    {
      sub: userId,
      client_id: clientId,
      scope,
      aud: resource || ISSUER,
    },
    JWT_SECRET,
    {
      issuer: ISSUER,
      expiresIn: ACCESS_TOKEN_TTL,
    }
  );

  const refreshToken = generateRandomToken(32);
  refreshTokens.set(refreshToken, { client_id: clientId, userId, scope, resource });

  return {
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: ACCESS_TOKEN_TTL,
    refresh_token: refreshToken,
    scope,
  };
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

module.exports = { router, JWT_SECRET, ISSUER };
