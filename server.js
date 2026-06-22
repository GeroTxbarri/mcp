// server.js
//
// MCP server REAL usando el SDK oficial (@modelcontextprotocol/sdk), no
// JSON-RPC hecho a mano. El OAuth que ya construimos (oauth/) se conecta
// como middleware de Express, exactamente igual que con cualquier API REST.
//
// Estructura:
//  - Endpoints .well-known (descubrimiento OAuth)
//  - Rutas del Authorization Server (/register, /authorize, /token)
//  - Endpoint /mcp protegido por requireBearerAuth, servido por el SDK de MCP

require('dotenv').config();
const mongoose = require('mongoose');

const express = require('express');
const { randomUUID } = require('node:crypto');
const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');
const { StreamableHTTPServerTransport } = require('@modelcontextprotocol/sdk/server/streamableHttp.js');
const { isInitializeRequest } = require('@modelcontextprotocol/sdk/types.js');
const { z } = require('zod');

const cors = require('cors');
const { router: oauthRouter } = require('./oauth/authorization-server');
const { requireBearerAuth } = require('./oauth/resource-server');
const User = require('./models/User');

const app = express();
const PORT = process.env.PORT || 3000;
const BASE_URL = process.env.PUBLIC_BASE_URL || `http://localhost:${PORT}`;

app.use(cors());
app.use(express.json());
app.use((req, res, next) => { console.log(req.method, req.url); next(); });

// ---------------------------------------------------------------------------
// Metadata OAuth (igual que antes)
// ---------------------------------------------------------------------------
const protectedResourceMetadata = (req, res) => {
  res.json({
    resource: BASE_URL,
    authorization_servers: [BASE_URL],
    bearer_methods_supported: ['header'],
    _v: 'NEW',
  });
};

app.get(/^\/\.well-known\/oauth-protected-resource(\/.*)?$/, protectedResourceMetadata);

app.get('/.well-known/oauth-authorization-server', (req, res) => {
  res.json({
    issuer: BASE_URL,
    authorization_endpoint: `${BASE_URL}/authorize`,
    token_endpoint: `${BASE_URL}/token`,
    registration_endpoint: `${BASE_URL}/register`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
  });
});

app.use('/', oauthRouter);

// ---------------------------------------------------------------------------
// Construcción del MCP server real con el SDK oficial
// ---------------------------------------------------------------------------
function createMcpServer() {
  const server = new McpServer({ name: 'demo-oauth-mcp-server', version: '1.0.0' });

  // Tool de ejemplo: usa la identidad inyectada por el middleware OAuth.
  server.registerTool(
    'whoami',
    {
      title: 'Quién soy',
      description: 'Devuelve la identidad del usuario autenticado vía OAuth en este request',
      inputSchema: {},
    },
    async (_args, extra) => {
      const auth = extra?.authInfo || {};
      return {
        content: [
          {
            type: 'text',
            text: `Autenticado como userId=${auth.userId}, clientId=${auth.clientId}, scope=${auth.scope || '(ninguno)'}`,
          },
        ],
      };
    }
  );

  // Otra tool de ejemplo, con input, para mostrar el patrón típico
  server.registerTool(
    'sumar',
    {
      title: 'Sumar dos números',
      description: 'Suma dos números y devuelve el resultado',
      inputSchema: { a: z.number(), b: z.number() },
    },
    async ({ a, b }) => {
      return {
        content: [{ type: 'text', text: `${a} + ${b} = ${a + b}` }],
      };
    }
  );

  return server;
}

// ---------------------------------------------------------------------------
// Transporte HTTP del SDK, con sesiones (mcp-session-id) y protegido por OAuth
// ---------------------------------------------------------------------------
const transports = {}; // sessionId -> transport

app.post('/mcp', requireBearerAuth, async (req, res) => {
  const sessionId = req.headers['mcp-session-id'];
  let transport;

  if (sessionId && transports[sessionId]) {
    transport = transports[sessionId];
  } else if (!sessionId && isInitializeRequest(req.body)) {
    // Nueva sesión: creamos transport + server juntos
    transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (newSessionId) => {
        transports[newSessionId] = transport;
      },
    });

    transport.onclose = () => {
      if (transport.sessionId) delete transports[transport.sessionId];
    };

    const server = createMcpServer();
    await server.connect(transport);
  } else {
    return res.status(400).json({
      jsonrpc: '2.0',
      error: { code: -32000, message: 'Sesión inválida o falta initialize' },
      id: null,
    });
  }

  // req.auth viene del middleware requireBearerAuth (oauth/resource-server.js).
  // Lo inyectamos como `authInfo` para que las tools lo reciban en `extra`.
  await transport.handleRequest(req, res, req.body, { authInfo: req.auth });
});

// GET y DELETE son parte del protocolo Streamable HTTP (notificaciones server->client y cierre de sesión)
app.get('/mcp', requireBearerAuth, async (req, res) => {
  const sessionId = req.headers['mcp-session-id'];
  const transport = transports[sessionId];
  if (!transport) return res.status(400).send('Sesión inválida');
  await transport.handleRequest(req, res);
});

app.delete('/mcp', requireBearerAuth, async (req, res) => {
  const sessionId = req.headers['mcp-session-id'];
  const transport = transports[sessionId];
  if (!transport) return res.status(400).send('Sesión inválida');
  await transport.handleRequest(req, res);
});

async function start() {
  await mongoose.connect(process.env.MONGODB_URI);
  console.log('Conectado a MongoDB');

  // Crea el usuario demo si no existe todavía
  const exists = await User.findOne({ username: 'demo' });
  if (!exists) {
    await User.create({ username: 'demo', passwordHash: 'demo123', role: 'doctor' });
    console.log('Usuario demo creado');
  }

  app.listen(PORT, () => {
    console.log(`MCP server (SDK real) con OAuth corriendo en ${BASE_URL}`);
    console.log(`  - MCP endpoint (protegido): ${BASE_URL}/mcp`);
    console.log(`  - Protected Resource Metadata: ${BASE_URL}/.well-known/oauth-protected-resource`);
  });
}

start().catch((err) => {
  console.error('Error al iniciar el servidor:', err);
  process.exit(1);
});
