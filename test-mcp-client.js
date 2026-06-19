// test-mcp-client.js
//
// Simula un cliente MCP REAL (como Claude/ChatGPT) usando el SDK oficial:
// 1. Hace el flujo OAuth completo a mano (igual que antes) para obtener un access_token
// 2. Usa el Client del SDK + StreamableHTTPClientTransport para hablar MCP de verdad
// 3. Llama initialize, tools/list y tools/call

const crypto = require('crypto');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { StreamableHTTPClientTransport } = require('@modelcontextprotocol/sdk/client/streamableHttp.js');

const BASE_URL = 'http://localhost:3000';
const REDIRECT_URI = 'http://localhost:9999/callback';

function base64UrlEncode(buf) {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function getAccessTokenViaOAuth() {
  // --- Registro dinámico ---
  const regRes = await fetch(`${BASE_URL}/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      redirect_uris: [REDIRECT_URI],
      client_name: 'Test MCP Client (SDK real)',
      token_endpoint_auth_method: 'none',
    }),
  });
  const client = await regRes.json();

  // --- PKCE ---
  const codeVerifier = base64UrlEncode(crypto.randomBytes(32));
  const codeChallenge = base64UrlEncode(crypto.createHash('sha256').update(codeVerifier).digest());

  // --- Autorización (simulando login + consentimiento del usuario) ---
  const authPostRes = await fetch(`${BASE_URL}/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    redirect: 'manual',
    body: new URLSearchParams({
      client_id: client.client_id,
      redirect_uri: REDIRECT_URI,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      state: 'abc',
      scope: 'mcp:tools',
      resource: `${BASE_URL}/mcp`,
      username: 'demo',
      password: 'demo123',
      decision: 'allow',
    }),
  });
  const location = authPostRes.headers.get('location');
  const code = new URL(location).searchParams.get('code');

  // --- Intercambio por tokens ---
  const tokenRes = await fetch(`${BASE_URL}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: client.client_id,
      code_verifier: codeVerifier,
      resource: `${BASE_URL}/mcp`,
    }),
  });
  const tokens = await tokenRes.json();
  return tokens.access_token;
}

async function main() {
  console.log('--- Paso 1: obteniendo access_token vía OAuth ---');
  const accessToken = await getAccessTokenViaOAuth();
  console.log('access_token obtenido:', accessToken.slice(0, 25) + '...\n');

  console.log('--- Paso 2: conectando al MCP server con el SDK oficial ---');
  const transport = new StreamableHTTPClientTransport(new URL(`${BASE_URL}/mcp`), {
    requestInit: {
      headers: { Authorization: `Bearer ${accessToken}` },
    },
  });

  const client = new Client({ name: 'test-client', version: '1.0.0' });
  await client.connect(transport);
  console.log('Conectado e inicializado correctamente.\n');

  console.log('--- Paso 3: tools/list ---');
  const toolsList = await client.listTools();
  console.log(toolsList.tools.map((t) => `- ${t.name}: ${t.description}`).join('\n'));

  console.log('\n--- Paso 4: tools/call -> whoami ---');
  const whoamiResult = await client.callTool({ name: 'whoami', arguments: {} });
  console.log(whoamiResult.content[0].text);

  console.log('\n--- Paso 5: tools/call -> sumar(3, 4) ---');
  const sumResult = await client.callTool({ name: 'sumar', arguments: { a: 3, b: 4 } });
  console.log(sumResult.content[0].text);

  await client.close();
  console.log('\nTodo OK. Cliente desconectado.');
}

main().catch((err) => {
  console.error('ERROR:', err);
  process.exit(1);
});
