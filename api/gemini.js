// Função serverless da Vercel: proxy seguro para a API do Gemini.
// A chave fica na variável de ambiente GEMINI_API_KEY (nunca vai para o navegador).
// Só atende usuários logados no Firebase (valida o token do usuário).

const crypto = require('node:crypto');

const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || 'finai-app-ac091';
const CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
const ALLOWED_MODELS = new Set(['gemini-3-flash-preview', 'gemini-2.5-flash']);
const MAX_BODY_BYTES = 3.5 * 1024 * 1024; // ~3,5 MB (fotos/prints reduzidos no app; o limite da Vercel é 4,5 MB)
const MAX_OUTPUT_TOKENS = 16384;
const LIMIT_MAX = Number(process.env.RATE_LIMIT_MAX || 30); // chamadas por usuário
const LIMIT_WINDOW_MS = 60 * 60 * 1000; // por hora

let certCache = { certs: null, expiresAt: 0 };
const usage = new Map(); // uid -> { count, resetAt } (limite "melhor esforço" por instância)

async function getCerts() {
  if (certCache.certs && Date.now() < certCache.expiresAt) return certCache.certs;
  const r = await fetch(CERTS_URL);
  if (!r.ok) throw new Error('Não foi possível obter os certificados do Google');
  const m = (r.headers.get('cache-control') || '').match(/max-age=(\d+)/);
  const ttl = (m ? Number(m[1]) : 3600) * 1000;
  certCache = { certs: await r.json(), expiresAt: Date.now() + ttl };
  return certCache.certs;
}

const b64u = (s) => Buffer.from(s, 'base64url');

// Valida o ID token do Firebase (RS256) sem precisar de bibliotecas externas.
async function verifyIdToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new Error('token malformado');

  const header = JSON.parse(b64u(parts[0]).toString('utf8'));
  const payload = JSON.parse(b64u(parts[1]).toString('utf8'));
  if (header.alg !== 'RS256') throw new Error('algoritmo inválido');

  const pem = (await getCerts())[header.kid];
  if (!pem) throw new Error('chave desconhecida');

  const valid = crypto
    .createVerify('RSA-SHA256')
    .update(parts[0] + '.' + parts[1])
    .verify(pem, b64u(parts[2]));
  if (!valid) throw new Error('assinatura inválida');

  const now = Math.floor(Date.now() / 1000);
  if (payload.aud !== PROJECT_ID) throw new Error('projeto incorreto');
  if (payload.iss !== 'https://securetoken.google.com/' + PROJECT_ID) throw new Error('emissor incorreto');
  if (!payload.sub) throw new Error('sem usuário');
  if (payload.exp <= now) throw new Error('token expirado');
  if (payload.iat > now + 300) throw new Error('token do futuro');
  return payload.sub;
}

function fail(res, httpStatus, message, status) {
  return res.status(httpStatus).json({ error: { message, status: status || 'FINAI_ERROR' } });
}

function checkRateLimit(uid) {
  const now = Date.now();
  const entry = usage.get(uid);
  if (!entry || now > entry.resetAt) {
    usage.set(uid, { count: 1, resetAt: now + LIMIT_WINDOW_MS });
    return true;
  }
  entry.count += 1;
  return entry.count <= LIMIT_MAX;
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'POST') return fail(res, 405, 'Método não permitido.');

  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    return fail(res, 500, 'A variável GEMINI_API_KEY não está configurada na Vercel.');
  }

  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  let uid;
  try {
    uid = await verifyIdToken(token);
  } catch (e) {
    return fail(res, 401, 'Sessão inválida. Saia e entre novamente no FinAI.');
  }

  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch (e) { body = null; }
  }
  if (!body || typeof body !== 'object') return fail(res, 400, 'Requisição inválida.');
  if (JSON.stringify(body).length > MAX_BODY_BYTES) return fail(res, 413, 'Requisição grande demais.');

  const { model, payload } = body;
  if (!ALLOWED_MODELS.has(model)) return fail(res, 400, 'Modelo não permitido.');
  if (!payload || !Array.isArray(payload.contents)) return fail(res, 400, 'Conteúdo inválido.');

  if (!checkRateLimit(uid)) {
    return fail(
      res,
      429,
      `Você atingiu o limite de ${LIMIT_MAX} usos da IA por hora. Tente novamente mais tarde.`,
      'FINAI_RATE_LIMIT'
    );
  }

  // Só limita (teto) o tamanho da resposta; não força um valor quando o app não pede.
  const gc = payload.generationConfig || {};
  if (gc.maxOutputTokens) {
    payload.generationConfig = { ...gc, maxOutputTokens: Math.min(Number(gc.maxOutputTokens) || MAX_OUTPUT_TOKENS, MAX_OUTPUT_TOKENS) };
  }

  try {
    const upstream = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey },
        body: JSON.stringify(payload),
      }
    );
    const text = await upstream.text();
    res.status(upstream.status).setHeader('Content-Type', 'application/json').send(text);
  } catch (e) {
    return fail(res, 502, 'Falha ao falar com o Google Gemini.');
  }
};
