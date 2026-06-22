// oauth/authorization-server.js
//
// Implementa el Authorization Server completo, sin librerías de terceros tipo
// Auth0/Okta. Expone:
//
//   POST /register     -> Dynamic Client Registration (RFC 7591)
//   GET  /authorize     -> pantalla de consentimiento + emisión de authorization code
//   POST /authorize     -> procesa el login/consentimiento del usuario
//   POST /token          -> intercambia code por access_token (o refresca con refresh_token)

const express = require('express');
const jwt = require('jsonwebtoken');
const Client = require('../models/Client');
const AuthorizationCode = require('../models/AuthorizationCode');
const RefreshToken = require('../models/RefreshToken');
const User = require('../models/User');
const { verifyPKCE, generateRandomToken } = require('./pkce');

const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET || 'CAMBIA_ESTO_EN_PRODUCCION_' + generateRandomToken(16);
const ISSUER = process.env.OAUTH_ISSUER || process.env.PUBLIC_BASE_URL || 'http://localhost:3000';
const ACCESS_TOKEN_TTL = 60 * 60;     // 1 hora, en segundos
const AUTH_CODE_TTL_MS = 60 * 1000;   // 60 segundos

router.use(express.urlencoded({ extended: true }));
router.use(express.json());

// ---------------------------------------------------------------------------
// 1. Dynamic Client Registration (RFC 7591)
// ---------------------------------------------------------------------------
router.post('/register', async (req, res) => {
  const { redirect_uris, client_name, token_endpoint_auth_method } = req.body;

  if (!Array.isArray(redirect_uris) || redirect_uris.length === 0) {
    return res.status(400).json({
      error: 'invalid_client_metadata',
      error_description: 'redirect_uris es requerido y debe ser un array no vacío',
    });
  }

  const client_id = generateRandomToken(16);
  const isPublicClient = token_endpoint_auth_method === 'none';

  const client = await Client.create({
    client_Id: client_id,
    client_secret: isPublicClient ? null : generateRandomToken(32),
    redirect_uris,
    client_name: client_name || 'Cliente sin nombre',
    token_endpoint_auth_method: isPublicClient ? 'none' : 'client_secret_post',
  });

  res.status(201).json({
    client_id: client.client_Id,
    client_secret: client.client_secret || undefined,
    redirect_uris: client.redirect_uris,
    client_name: client.client_name,
    token_endpoint_auth_method: client.token_endpoint_auth_method,
  });
});

// ---------------------------------------------------------------------------
// 2. Authorization endpoint
// ---------------------------------------------------------------------------
router.get('/authorize', async (req, res) => {
  const {
    client_id,
    redirect_uri,
    response_type,
    code_challenge,
    code_challenge_method,
    state,
    scope,
    resource,
  } = req.query;

  const client = await Client.findOne({ client_Id: client_id });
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
    return res.status(400).send('PKCE con S256 es obligatorio');
  }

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

router.post('/authorize', async (req, res) => {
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

  const user = await User.findOne({ username });
  if (!user || user.passwordHash !== password) {
    return redirectWithError('access_denied');
  }

  const client = await Client.findOne({ client_Id: client_id });
  if (!client || !client.redirect_uris.includes(redirect_uri)) {
    return redirectWithError('invalid_request');
  }

  const code = generateRandomToken(32);
  await AuthorizationCode.create({
    code,
    client_id,
    redirect_uri,
    code_challenge,
    code_challenge_method,
    scope: scope || '',
    resource: resource || '',
    userId: user.id,
    expiresAt: new Date(Date.now() + AUTH_CODE_TTL_MS),
  });

  const url = new URL(redirect_uri);
  url.searchParams.set('code', code);
  if (state) url.searchParams.set('state', state);
  res.redirect(url.toString());
});

// ---------------------------------------------------------------------------
// 3. Token endpoint
// ---------------------------------------------------------------------------
router.post('/token', async (req, res) => {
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

async function handleAuthorizationCodeGrant(req, res) {
  const { code, redirect_uri, client_id, code_verifier, resource } = req.body;

  const stored = await AuthorizationCode.findOne({ code });

  if (!stored || stored.used) {
    return res.status(400).json({ error: 'invalid_grant', error_description: 'Code inválido o ya usado' });
  }
  if (stored.expiresAt < new Date()) {
    await AuthorizationCode.deleteOne({ code });
    return res.status(400).json({ error: 'invalid_grant', error_description: 'Code expirado' });
  }
  if (stored.client_id !== client_id || stored.redirect_uri !== redirect_uri) {
    return res.status(400).json({ error: 'invalid_grant', error_description: 'client_id o redirect_uri no coinciden' });
  }

  const pkceValid = verifyPKCE(code_verifier, stored.code_challenge, stored.code_challenge_method);
  if (!pkceValid) {
    return res.status(400).json({ error: 'invalid_grant', error_description: 'code_verifier inválido' });
  }

  await AuthorizationCode.deleteOne({ code });

  const tokens = await issueTokens({
    clientId: client_id,
    userId: stored.userId,
    scope: stored.scope,
    resource: resource || stored.resource,
  });

  res.json(tokens);
}

async function handleRefreshTokenGrant(req, res) {
  const { refresh_token, client_id, resource } = req.body;

  const stored = await RefreshToken.findOne({ token: refresh_token });
  if (!stored || stored.client_id !== client_id) {
    return res.status(400).json({ error: 'invalid_grant', error_description: 'refresh_token inválido' });
  }

  await RefreshToken.deleteOne({ token: refresh_token });

  const tokens = await issueTokens({
    clientId: client_id,
    userId: stored.userId,
    scope: stored.scope,
    resource: resource || stored.resource,
  });

  res.json(tokens);
}

async function issueTokens({ clientId, userId, scope, resource }) {
  const accessToken = jwt.sign(
    {
      sub: userId,
      client_id: clientId,
      scope,
      aud: (resource || ISSUER).replace(/\/+$/, ''),
    },
    JWT_SECRET,
    {
      issuer: ISSUER,
      expiresIn: ACCESS_TOKEN_TTL,
    }
  );

  const refreshToken = generateRandomToken(32);
  await RefreshToken.create({ token: refreshToken, client_id: clientId, userId, scope, resource });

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
