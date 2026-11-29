
import express from 'express';
import multer from 'multer';
import OpenAI from 'openai';
import dotenv from 'dotenv';
import fs from 'node:fs/promises';
import path from 'node:path';
import mammoth from 'mammoth';
import AdmZip from 'adm-zip';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

dotenv.config();
const app = express();
const upload = multer({ dest: 'tmp/', limits: { fileSize: 20 * 1024 * 1024 } });
const __dirname = path.dirname(fileURLToPath(import.meta.url));
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));

function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function signature(expiry) {
  return crypto.createHmac('sha256', process.env.SESSION_SECRET || process.env.APP_PASSWORD || 'revipro-local-secret').update(String(expiry)).digest('hex');
}

function validCookie(req) {
  const raw = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('revipro_auth='));
  if (!raw) return false;
  const token = decodeURIComponent(raw.slice('revipro_auth='.length));
  const [expiry, sig] = token.split('.');
  if (!expiry || !sig || !/^\d+$/.test(expiry) || Number(expiry) < Date.now()) return false;
  return safeEqual(sig, signature(expiry));
}

app.get('/health', (_req, res) => res.json({ ok: true }));

app.get('/login', (_req, res) => res.type('html').send(`<!doctype html><html lang="fr"><meta name="viewport" content="width=device-width,initial-scale=1"><meta charset="utf-8"><title>Connexion · RéviPro</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f6fa;font-family:-apple-system,BlinkMacSystemFont,sans-serif;color:#18243a}.box{background:white;padding:28px;border-radius:22px;width:min(340px,calc(100% - 56px));box-shadow:0 8px 30px #172b4d12}h1{font-size:24px;margin:0 0 8px}p{color:#718096;font-size:14px}input,button{box-sizing:border-box;width:100%;padding:14px;border-radius:12px;font:inherit}input{border:1px solid #dce2ec;margin:12px 0}button{border:0;background:#2456ad;color:white;font-weight:700}</style><div class="box"><h1>📘 RéviPro</h1><p>Entre ton mot de passe personnel pour accéder à tes révisions.</p><form method="post" action="/login"><input name="password" type="password" placeholder="Mot de passe" autocomplete="current-password" required autofocus><button>Ouvrir mon espace</button></form></div></html>`));

app.post('/login', (req, res) => {
  const expected = process.env.APP_PASSWORD;
  if (!expected) return res.status(503).send('Configuration incomplète : APP_PASSWORD doit être défini.');
  if (!safeEqual(req.body.password || '', expected)) return res.status(401).redirect('/login');
  const expiry = String(Date.now() + 30 * 24 * 60 * 60 * 1000);
  const secure = req.secure || req.headers['x-forwarded-proto'] === 'https';
  res.cookie('revipro_auth', `${expiry}.${signature(expiry)}`, { httpOnly: true, sameSite: 'strict', secure, maxAge: 30 * 24 * 60 * 60 * 1000, path: '/' });
  res.redirect('/');
});

app.use((req, res, next) => {
  if (!process.env.APP_PASSWORD || !process.env.SESSION_SECRET) return res.status(503).send('Configuration incomplète : définis APP_PASSWORD et SESSION_SECRET.');
  if (req.path === '/login' || validCookie(req)) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Session expirée. Recharge la page et reconnecte-toi.' });
  return res.redirect('/login');
});

app.use(express.static(path.join(__dirname, 'public'), { etag: true, maxAge: '1h' }));

app.post('/api/generate', upload.single('file'), async (req, res) => {
  let remoteFileId;
  try {
    if (!process.env.OPENAI_API_KEY) return res.status(503).json({ error: 'La clé API OpenAI doit être configurée sur l’hébergement.' });

    const { subject = 'Autre', chapter = 'Chapitre sans titre', kind = 'both', level = 'Complet', cardCount = '20', course = '' } = req.body;
    if (!req.file && !String(course).trim()) return res.status(400).json({ error: 'Ajoute un cours ou importe un fichier.' });

    let extractedText = String(course).trim();
    let pdfUpload = false;

    if (req.file) {
      const ext = path.extname(req.file.originalname).toLowerCase();
      if (ext === '.docx') {
        const parsed = await mammoth.extractRawText({ path: req.file.path });
        extractedText = parsed.value;
      } else if (ext === '.pptx') {
        const zip = new AdmZip(req.file.path);
        const slides = zip.getEntries().filter(e => /^ppt\/slides\/slide[0-9]+\.xml$/.test(e.entryName)).sort((a,b) => a.entryName.localeCompare(b.entryName, undefined, {numeric:true}));
        extractedText = slides.map((slide, i) => `Diapositive ${i+1}: ` + slide.getData().toString('utf8').replace(/<a:t>(.*?)<\/a:t>/g, '$1').replace(/<[^>]+>/g, ' ')).join('\n');
      } else if (['.txt','.md'].includes(ext)) {
        extractedText = await fs.readFile(req.file.path, 'utf8');
      } else if (ext === '.pdf') {
        pdfUpload = true;
      } else {
        return res.status(400).json({ error: 'Format non pris en charge. Utilise PDF, DOCX, PPTX, TXT ou MD.' });
      }
    }

    if (!pdfUpload && !extractedText.trim()) return res.status(400).json({ error: 'Aucun texte lisible dans ce document.' });
    if (extractedText.length > 180000) return res.status(413).json({ error: 'Cours trop volumineux. Découpe-le en plusieurs chapitres.' });

    const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
    const task = `Tu es un professeur expérimenté de classes préparatoires commerciales françaises, notamment ECT. Tu travailles exclusivement à partir du cours fourni : n'invente aucun fait, chiffre, date, article de loi ou exemple. Signale les passages ambigus ou incomplets.\nMatière : ${subject}\nChapitre : ${chapter}\nType demandé : ${kind}\nNiveau de détail : ${level}\nNombre de flashcards : ${cardCount}\n\nRends UNIQUEMENT un JSON valide, sans balises Markdown, avec exactement cette structure : {"title":"...","notes":"...","flashcards":[{"question":"...","answer":"..."}],"warnings":["..."]}.\nPour notes : Markdown clair et structuré, avec définitions, notions, mécanismes expliqués simplement, exemples présents dans le cours, chiffres/dates/articles à retenir et récapitulatif. Niveau ${level}.\nPour flashcards : exactement ${cardCount} cartes si le cours contient assez de matière, sinon moins. Questions précises et réponses autonomes. Pas de doublons. Si kind vaut fiche, flashcards doit être []. Si kind vaut flashcards, notes doit être une chaîne vide. Si kind vaut both, crée les deux. Le contenu doit être en français.`;

    let input;
    let sourceText = String(course || '');

    if (req.file) {
      const ext = path.extname(req.file.originalname).toLowerCase();
      if (ext === '.pdf') {
        const stream = await fs.open(req.file.path).then(h => h.createReadStream());
        const uploaded = await client.files.create({ file: stream, purpose: 'user_data' });
        remoteFileId = uploaded.id;
        input = [{ role: 'user', content: [{ type: 'input_file', file_id: uploaded.id }, { type: 'input_text', text: task }] }];
      } else if (ext === '.docx') {
        const extracted = await mammoth.extractRawText({ path: req.file.path });
        sourceText = extracted.value;
      } else if (ext === '.pptx') {
        const zip = new AdmZip(req.file.path);
        const slides = zip.getEntries().filter(e => /^ppt\/slides\/slide\d+\.xml$/.test(e.entryName)).sort((a,b) => Number(a.entryName.match(/slide(\d+)/)[1]) - Number(b.entryName.match(/slide(\d+)/)[1]));
        sourceText = slides.map(slide => slide.getData().toString('utf8').replace(/<a:t>([\s\S]*?)<\/a:t>/g, '$1').replace(/<[^>]+>/g, ' ').replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&#39;/g,"'")).join('\n\n');
      } else if (['.txt', '.md'].includes(ext)) {
        sourceText = await fs.readFile(req.file.path, 'utf8');
      } else {
        return res.status(400).json({ error: 'Format non pris en charge. Utilise PDF, DOCX, PPTX, TXT ou MD.' });
      }
    }

    if (!input) input = `${task}\n\nCOURS À TRANSFORMER :\n${sourceText}`;

    const response = await client.responses.create({
      model: process.env.OPENAI_MODEL || 'gpt-4.1-mini',
      instructions: 'Produis un support de révision pédagogique, fiable et fidèle au document. Réponds uniquement avec le JSON demandé.',
      input
    });

    let data;
    try {
      const raw = response.output_text || '{}';
      data = JSON.parse(raw.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, ''));
    } catch {
      data = { title: chapter, notes: response.output_text || '', flashcards: [], warnings: ['Le format structuré n’a pas pu être interprété. Le texte brut est affiché.'] };
    }

    res.json({ ...data, output: data.notes || '' });
  } catch (err) {
    console.error('Generation error:', err?.message || err);
    res.status(500).json({ error: 'La génération a échoué. Vérifie la configuration API et réessaie.' });
  } finally {
    if (req.file) await fs.unlink(req.file.path).catch(() => {});
    if (remoteFileId && process.env.OPENAI_API_KEY) {
      try { await new OpenAI({ apiKey: process.env.OPENAI_API_KEY }).files.delete(remoteFileId); } catch {}
    }
  }
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`RéviPro disponible sur le port ${port}`));
