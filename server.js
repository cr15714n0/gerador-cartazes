const express = require('express');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 80;

// Diretório persistente para modelos cadastrados (monte um Volume em /app/data no Easypanel)
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const MODELOS_DIR = path.join(DATA_DIR, 'modelos');
const MODELOS_META = path.join(DATA_DIR, 'modelos.json');
fs.mkdirSync(MODELOS_DIR, { recursive: true });

function lerModelos() {
  try {
    if (!fs.existsSync(MODELOS_META)) return [];
    const raw = fs.readFileSync(MODELOS_META, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (err) {
    console.error('Erro ao ler modelos:', err);
    return [];
  }
}

function salvarModelos(lista) {
  fs.writeFileSync(MODELOS_META, JSON.stringify(lista, null, 2), 'utf8');
}

// Configurações via Variáveis de Ambiente (com fallback seguro padrão)
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'cartazes2026';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// Armazenamento de sessões ativas em memória
const activeSessions = new Map();

// Limpeza de sessões expiradas a cada 30 minutos
setInterval(() => {
  const now = Date.now();
  for (const [token, data] of activeSessions.entries()) {
    if (data.expiresAt < now) {
      activeSessions.delete(token);
    }
  }
}, 30 * 60 * 1000);

// Headers de segurança HTTP
app.use(
  helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false
  })
);

app.use(express.json({ limit: '25mb' }));
app.use(express.urlencoded({ extended: true, limit: '25mb' }));
app.use(cookieParser(SESSION_SECRET));
app.use('/assets', express.static(path.join(__dirname, 'public', 'assets')));

// Rate Limiter: Máximo de 5 tentativas de login a cada 15 minutos por IP
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: 'Muitas tentativas incorretas. Por segurança, tente novamente em 15 minutos.'
  }
});

// Comparação segura contra Timing Attacks
function timingSafeCompare(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

// Middleware de Autenticação Server-Side
function requireAuth(req, res, next) {
  const sessionToken = req.signedCookies.cartazes_session;
  if (!sessionToken) {
    if (req.path.startsWith('/api/')) {
      return res.status(401).json({ success: false, message: 'Sessão expirada.' });
    }
    return res.redirect('/login');
  }

  const session = activeSessions.get(sessionToken);
  if (!session || session.expiresAt < Date.now()) {
    if (sessionToken) activeSessions.delete(sessionToken);
    res.clearCookie('cartazes_session');
    if (req.path.startsWith('/api/')) {
      return res.status(401).json({ success: false, message: 'Sessão expirada.' });
    }
    return res.redirect('/login');
  }

  session.expiresAt = Date.now() + 7 * 24 * 60 * 60 * 1000;
  req.user = session.user;
  next();
}

// Rota pública de login
app.get('/login', (req, res) => {
  const sessionToken = req.signedCookies.cartazes_session;
  if (sessionToken && activeSessions.has(sessionToken)) {
    return res.redirect('/');
  }
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

// Endpoint seguro de Login (com Rate Limit)
app.post('/api/login', loginLimiter, (req, res) => {
  const { username, password, remember } = req.body;

  const validUser = timingSafeCompare(username || '', ADMIN_USER);
  const validPass = timingSafeCompare(password || '', ADMIN_PASSWORD);

  if (validUser && validPass) {
    const sessionToken = crypto.randomBytes(32).toString('hex');
    const sessionDuration = remember ? 30 * 24 * 60 * 60 * 1000 : 24 * 60 * 60 * 1000;

    activeSessions.set(sessionToken, {
      user: ADMIN_USER,
      expiresAt: Date.now() + sessionDuration
    });

    res.cookie('cartazes_session', sessionToken, {
      httpOnly: true,
      signed: true,
      sameSite: 'lax',
      secure: req.secure || req.headers['x-forwarded-proto'] === 'https',
      maxAge: sessionDuration
    });

    return res.json({ success: true, user: ADMIN_USER });
  }

  return res.status(401).json({
    success: false,
    message: 'Usuário ou senha incorretos.'
  });
});

// Endpoint de Logout
app.post('/api/logout', (req, res) => {
  const sessionToken = req.signedCookies.cartazes_session;
  if (sessionToken) {
    activeSessions.delete(sessionToken);
  }
  res.clearCookie('cartazes_session');
  res.json({ success: true });
});

// Endpoint para verificar usuário logado
app.get('/api/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

// Servir imagens de modelos customizados apenas para usuários autenticados
app.use('/uploads/modelos', requireAuth, express.static(MODELOS_DIR));

// Listar modelos personalizados salvos no servidor
app.get('/api/modelos', requireAuth, (req, res) => {
  res.json({ success: true, modelos: lerModelos() });
});

// Cadastrar novo modelo personalizado
app.post('/api/modelos', requireAuth, (req, res) => {
  try {
    const { nome, formatoBase, imagemBase64 } = req.body || {};
    const nomeLimpo = typeof nome === 'string' ? nome.trim() : '';

    if (!nomeLimpo || nomeLimpo.length > 60) {
      return res.status(400).json({ success: false, message: 'Informe um nome válido para o modelo (máximo 60 caracteres).' });
    }

    const formatosValidos = ['a4', 'a4_land', '2a5', 'a3'];
    if (!formatosValidos.includes(formatoBase)) {
      return res.status(400).json({ success: false, message: 'Formato base inválido.' });
    }

    if (typeof imagemBase64 !== 'string') {
      return res.status(400).json({ success: false, message: 'Imagem do modelo não enviada.' });
    }

    const match = imagemBase64.match(/^data:image\/(png|jpeg|jpg|webp);base64,(.+)$/i);
    if (!match) {
      return res.status(400).json({ success: false, message: 'Formato de imagem inválido. Use PNG, JPG ou WEBP.' });
    }

    const extRaw = match[1].toLowerCase();
    const ext = extRaw === 'jpeg' ? 'jpg' : extRaw;
    const buffer = Buffer.from(match[2], 'base64');

    if (buffer.length === 0 || buffer.length > 15 * 1024 * 1024) {
      return res.status(400).json({ success: false, message: 'Imagem inválida ou maior que 15 MB.' });
    }

    const id = `custom_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const filename = `${id}.${ext}`;
    fs.writeFileSync(path.join(MODELOS_DIR, filename), buffer);

    const novoModelo = {
      id,
      nome: nomeLimpo,
      formatoBase,
      imagem: `/uploads/modelos/${filename}`,
      criadoEm: new Date().toISOString()
    };

    const modelos = lerModelos();
    modelos.push(novoModelo);
    salvarModelos(modelos);

    return res.status(201).json({ success: true, modelo: novoModelo });
  } catch (err) {
    console.error('Erro ao salvar modelo:', err);
    return res.status(500).json({ success: false, message: 'Erro interno ao salvar modelo.' });
  }
});

// Excluir modelo personalizado
app.delete('/api/modelos/:id', requireAuth, (req, res) => {
  try {
    const { id } = req.params;
    if (!/^custom_[a-zA-Z0-9_-]+$/.test(id)) {
      return res.status(400).json({ success: false, message: 'ID de modelo inválido.' });
    }

    const modelos = lerModelos();
    const idx = modelos.findIndex((m) => m.id === id);
    if (idx === -1) {
      return res.status(404).json({ success: false, message: 'Modelo não encontrado.' });
    }

    const [removido] = modelos.splice(idx, 1);
    salvarModelos(modelos);

    if (removido && removido.imagem) {
      const filePath = path.join(MODELOS_DIR, path.basename(removido.imagem));
      if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
      }
    }

    return res.json({ success: true });
  } catch (err) {
    console.error('Erro ao excluir modelo:', err);
    return res.status(500).json({ success: false, message: 'Erro interno ao excluir modelo.' });
  }
});

// Rota Protegida: O arquivo app.html NUNCA é entregue sem login
app.get('/', requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'private', 'app.html'));
});

// Redireciona qualquer rota desconhecida
app.use((req, res) => {
  res.redirect('/login');
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`[Servidor Seguro Ativo] Porta ${PORT}`);
});
