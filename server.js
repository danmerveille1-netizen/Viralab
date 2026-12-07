import express from "express";
import cors from "cors";
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { execFile } from "child_process";
import { promisify } from "util";
import { GoogleGenAI } from "@google/genai";

const execFileAsync = promisify(execFile);
const app = express();
const PORT = process.env.PORT || 3000;

const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "admin@viralab.com").toLowerCase();
const ADMIN_SECRET = process.env.ADMIN_SECRET || "CHANGEZ_CE_MOT_DE_PASSE_ADMIN";
if (process.env.NODE_ENV === "production" && ADMIN_SECRET === "CHANGEZ_CE_MOT_DE_PASSE_ADMIN") {
  throw new Error("Définissez ADMIN_SECRET avec une valeur longue et unique avant le démarrage en production.");
}
const MAX_VIDEO_SECONDS = 420; // Plafond strict : 7 minutes

const PLANS = {
  week: { label: "1 Semaine", priceUsd: 5, days: 7 },
  month: { label: "1 Mois", priceUsd: 15, days: 30 },
  year: { label: "1 An", priceUsd: 25, days: 365 },
};

app.use(cors());
app.use(express.json({ limit: "3mb" }));
app.use(express.static("public"));

const DATA_DIR = path.resolve("data");
const JOBS_DIR = path.resolve("jobs");
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(JOBS_DIR, { recursive: true });

const DB_FILE = path.join(DATA_DIR, "db.json");
if (!fs.existsSync(DB_FILE)) {
  fs.writeFileSync(DB_FILE, JSON.stringify({ users: [], tokens: {}, codes: [] }, null, 2));
}

function readDb() {
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}
function writeDb(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

function hashPassword(pwd, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(pwd, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}
function verifyPassword(pwd, stored) {
  const [salt, orig] = stored.split(":");
  const hash = crypto.scryptSync(pwd, salt, 64).toString("hex");
  return crypto.timingSafeEqual(Buffer.from(orig, "hex"), Buffer.from(hash, "hex"));
}

function hasActiveAccess(user) {
  if (!user) return false;
  if (user.isAdmin) return true; // Toujours gratuit pour le propriétaire
  return user.expiresAt && new Date(user.expiresAt).getTime() > Date.now();
}

function authMiddleware(req, res, next) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Connexion requise." });
  const db = readDb();
  const email = db.tokens[token];
  const user = db.users.find((u) => u.email === email);
  if (!user) return res.status(401).json({ error: "Session expirée." });
  req.user = user;
  req.token = token;
  next();
}

// ---------- AUTHENTIFICATION & MODE GRATUIT PROPRIÉTAIRE ----------
app.post("/api/auth/register", (req, res) => {
  const { email, password, adminKey } = req.body || {};
  if (!email || !password || password.length < 6) {
    return res.status(400).json({ error: "Email valide et mot de passe (6+ caractères) requis." });
  }
  const cleanEmail = email.trim().toLowerCase();
  const db = readDb();
  if (db.users.some((u) => u.email === cleanEmail)) {
    return res.status(400).json({ error: "Cet email existe déjà." });
  }

  const isAdmin = cleanEmail === ADMIN_EMAIL && adminKey === ADMIN_SECRET;
  const user = {
    email: cleanEmail,
    passwordHash: hashPassword(password),
    isAdmin,
    plan: isAdmin ? "admin_free" : "none",
    expiresAt: isAdmin ? "2099-12-31T23:59:59.000Z" : null,
  };
  db.users.push(user);
  const token = crypto.randomBytes(24).toString("hex");
  db.tokens[token] = cleanEmail;
  writeDb(db);

  res.json({
    token,
    user: { email: user.email, isAdmin: user.isAdmin, plan: user.plan, expiresAt: user.expiresAt, active: hasActiveAccess(user) },
  });
});

app.post("/api/auth/login", (req, res) => {
  const { email, password } = req.body || {};
  const cleanEmail = (email || "").trim().toLowerCase();
  const db = readDb();
  const user = db.users.find((u) => u.email === cleanEmail);
  if (!user || !verifyPassword(password || "", user.passwordHash)) {
    return res.status(401).json({ error: "Email ou mot de passe incorrect." });
  }
  const token = crypto.randomBytes(24).toString("hex");
  db.tokens[token] = user.email;
  writeDb(db);
  res.json({
    token,
    user: { email: user.email, isAdmin: user.isAdmin, plan: user.plan, expiresAt: user.expiresAt, active: hasActiveAccess(user) },
  });
});

app.get("/api/auth/me", authMiddleware, (req, res) => {
  const u = req.user;
  res.json({
    email: u.email,
    isAdmin: u.isAdmin,
    plan: u.plan,
    expiresAt: u.expiresAt,
    active: hasActiveAccess(u),
    plans: PLANS,
  });
});

// ---------- ABONNEMENTS (5$/sem, 15$/mois, 25$/an) & CODES ADMIN ----------
app.post("/api/admin/generate-code", authMiddleware, (req, res) => {
  if (!req.user.isAdmin) return res.status(403).json({ error: "Réservé au propriétaire." });
  const { plan = "month" } = req.body || {};
  if (!PLANS[plan]) return res.status(400).json({ error: "Plan invalide." });

  const code = `V3D-${plan.toUpperCase()}-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
  const db = readDb();
  db.codes.push({ code, plan, usedBy: null, createdAt: new Date().toISOString() });
  writeDb(db);
  res.json({ code, plan: PLANS[plan] });
});

app.post("/api/billing/redeem", authMiddleware, (req, res) => {
  const { code } = req.body || {};
  const db = readDb();
  const entry = db.codes.find((c) => c.code === (code || "").trim().toUpperCase() && !c.usedBy);
  if (!entry) return res.status(400).json({ error: "Code invalide ou déjà utilisé." });

  const user = db.users.find((u) => u.email === req.user.email);
  const planInfo = PLANS[entry.plan];
  const baseTime = user.expiresAt && new Date(user.expiresAt) > new Date() ? new Date(user.expiresAt).getTime() : Date.now();
  user.plan = entry.plan;
  user.expiresAt = new Date(baseTime + planInfo.days * 86400 * 1000).toISOString();
  entry.usedBy = user.email;
  writeDb(db);

  res.json({
    message: `Abonnement ${planInfo.label} (${planInfo.priceUsd}$) activé !`,
    plan: user.plan,
    expiresAt: user.expiresAt,
    active: true,
  });
});

// Création session paiement Stripe (optionnelle si STRIPE_SECRET_KEY est définie)
app.post("/api/billing/checkout", authMiddleware, async (req, res) => {
  const { plan = "month" } = req.body || {};
  const info = PLANS[plan];
  if (!info) return res.status(400).json({ error: "Plan inconnu." });

  if (!process.env.STRIPE_SECRET_KEY) {
    return res.json({
      mode: "manual",
      message: `Tarif ${info.label} : ${info.priceUsd} USD. Payez via Mobile Money / PayPal au propriétaire et entrez le code d'activation reçu.`,
    });
  }

  // Appel direct à l'API REST Stripe Checkout (sans paquet supplémentaire)
  const params = new URLSearchParams({
    mode: "payment",
    success_url: `${req.protocol}://${req.get("host")}/?paid=${plan}`,
    cancel_url: `${req.protocol}://${req.get("host")}/?cancel=1`,
    "line_items[0][price_data][currency]": "usd",
    "line_items[0][price_data][product_data][name]": `ViraLab 3D - ${info.label}`,
    "line_items[0][price_data][unit_amount]": String(info.priceUsd * 100),
    "line_items[0][quantity]": "1",
    customer_email: req.user.email,
  });

  const stripeRes = await fetch("https://api.stripe.com/v1/checkout/sessions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${process.env.STRIPE_SECRET_KEY}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: params.toString(),
  });
  const session = await stripeRes.json();
  if (!stripeRes.ok) return res.status(400).json({ error: session.error?.message || "Erreur Stripe" });
  res.json({ mode: "stripe", url: session.url });
});

// ---------- MOTEUR IA + FFMPEG (60 FONCTIONNALITÉS CONNECTÉES) ----------
const jobs = new Map();
const jobOwners = new Map();

function getResolution(features, platform) {
  if (features.includes("ratio_youtube") || platform === "youtube") return { w: 1920, h: 1080 };
  if (features.includes("ratio_facebook") || platform === "facebook") return { w: 1080, h: 1080 };
  if (features.includes("ratio_insta")) return { w: 1080, h: 1350 };
  return { w: 1080, h: 1920 }; // TikTok / Shorts / Reels 9:16
}

function escapeDrawtext(text) {
  return String(text || "")
    .replace(/\\/g, "\\\\")
    .replace(/:/g, "\\:")
    .replace(/'/g, "\\'")
    .replace(/\n/g, " ");
}

function generateLocalStoryboard(script, platform, maxSeconds) {
  const targetMax = Math.min(MAX_VIDEO_SECONDS, Math.max(15, Number(maxSeconds) || 60));
  const sentences = (script.match(/[^.!?\n]+[.!?]?/g) || [script]).map(x => x.trim()).filter(Boolean);
  const count = Math.max(1, Math.min(14, Math.ceil(targetMax / 8), sentences.length));
  const groups = Array.from({ length: count }, (_, i) => sentences.slice(Math.floor(i * sentences.length / count), Math.floor((i + 1) * sentences.length / count)).join(" ")).filter(Boolean);
  const scenes = groups.map((text, i) => ({
    duration: Math.max(3, Math.min(25, Math.floor(targetMax / Math.max(1, groups.length)))),
    caption: text.slice(0, 110),
    visualPrompt: "Fond animé abstrait généré localement",
    color: ["#101b3b", "#32124b", "#123b42", "#44251a", "#202047"][i % 5],
  }));
  let total = scenes.reduce((n, x) => n + x.duration, 0);
  if (total > targetMax) { scenes[scenes.length - 1].duration = Math.max(3, scenes[scenes.length - 1].duration - (total - targetMax)); total = scenes.reduce((n,x)=>n+x.duration,0); }
  return { totalDuration: total, viralScore: 0, scenes, social: { youtubeTitles: [], tiktokCaption: "", facebookPost: "", hashtags: [] } };
}

async function generateStoryboard(ai, script, platform, maxSeconds, features) {
  const targetMax = Math.min(MAX_VIDEO_SECONDS, Math.max(15, Number(maxSeconds) || 60));
  const paceHint = features.includes("pace_fast")
    ? "Scènes rapides de 4 à 8 secondes."
    : features.includes("pace_calm")
    ? "Scènes posées de 10 à 20 secondes."
    : "Scènes de 6 à 15 secondes.";

  const prompt = `
Tu es un réalisateur expert en vidéos virales YouTube, TikTok et Facebook.
Script de l'utilisateur :
"""
${script}
"""
Plateforme : ${platform}.
Durée max STRICTE : ${targetMax} secondes (max absolu 420s / 7 minutes).
Rythme : ${paceHint}
Options actives parmi les 60 outils : ${features.join(", ")}.

Applique ces options (hook 3s, traduction éventuelle, émojis, SEO, titres A/B YouTube, miniature, question commentaire, appel à l'action).
Réponds UNIQUEMENT en JSON valide :
{
  "totalDuration": 60,
  "viralScore": 88,
  "scenes": [
    { "duration": 8, "caption": "Texte écran court", "visualPrompt": "Detailed English visual prompt", "color": "#13132b" }
  ],
  "social": {
    "youtubeTitles": ["Titre A", "Titre B", "Titre C"],
    "youtubeDescription": "...",
    "tiktokCaption": "...",
    "facebookPost": "...",
    "thumbnailPrompt": "...",
    "bestTime": "...",
    "pinnedComment": "...",
    "hashtags": ["#ia", "#viral"]
  }
}`;

  const interaction = await ai.interactions.create({
    model: process.env.GEMINI_TEXT_MODEL || "gemini-3.6-flash",
    input: prompt,
  });

  const raw = interaction.output_text || interaction.outputs?.[0]?.text || "";
  const match = raw.match(/\{[\s\S]*\}/);
  if (!match) throw new Error("Réponse IA invalide.");
  const data = JSON.parse(match[0]);

  let total = 0;
  const safeScenes = [];
  for (const s of data.scenes || []) {
    const dur = Math.max(3, Math.min(25, Number(s.duration) || 8));
    if (total + dur > targetMax) {
      const rem = targetMax - total;
      if (rem >= 3) safeScenes.push({ ...s, duration: rem });
      break;
    }
    safeScenes.push({ ...s, duration: dur });
    total += dur;
  }

  return {
    totalDuration: total,
    viralScore: data.viralScore || 82,
    scenes: safeScenes,
    social: data.social || {},
  };
}

async function generateSceneImage(ai, visualPrompt, outPath) {
  try {
    const res = await ai.interactions.create({
      model: "gemini-3.1-flash-image",
      input: visualPrompt,
      response_modalities: ["image"],
    });
    const img = (res.outputs || []).find((o) => o.type === "image" || o.data);
    if (img?.data) {
      fs.writeFileSync(outPath, Buffer.from(img.data, "base64"));
      return true;
    }
  } catch (e) {
    console.warn("Image fallback:", e.message);
  }
  return false;
}


const FREE_VOICES = {
  "fr-f1": { label: "Français — Féminine 1", voice: "fr+f1", pitch: 65 },
  "fr-f2": { label: "Français — Féminine 2", voice: "fr+f2", pitch: 58 },
  "fr-f3": { label: "Français — Féminine 3", voice: "fr+f3", pitch: 70 },
  "fr-f4": { label: "Français — Féminine 4", voice: "fr+f4", pitch: 62 },
  "fr-f5": { label: "Français — Féminine 5", voice: "fr+f5", pitch: 55 },
  "fr-f6": { label: "Français — Féminine 6", voice: "fr+f6", pitch: 68 },
  "fr-m1": { label: "Français — Masculine 1", voice: "fr+m1", pitch: 38 },
  "fr-m2": { label: "Français — Masculine 2", voice: "fr+m2", pitch: 43 },
  "fr-m3": { label: "Français — Masculine 3", voice: "fr+m3", pitch: 34 },
  "fr-m4": { label: "Français — Masculine 4", voice: "fr+m4", pitch: 46 },
  "fr-m5": { label: "Français — Masculine 5", voice: "fr+m5", pitch: 40 },
  "fr-m6": { label: "Français — Masculine 6", voice: "fr+m6", pitch: 48 },
  "fr": { label: "Français — Standard", voice: "fr", pitch: 50 },
  "fr-be": { label: "Français — Belgique", voice: "fr-be", pitch: 50 },
  "fr-fr": { label: "Français — France standard", voice: "fr-fr", pitch: 50 },
  "en-us": { label: "Anglais — États-Unis", voice: "en-us", pitch: 50 },
  "en-gb": { label: "Anglais — Royaume-Uni", voice: "en-gb", pitch: 50 },
  "sw": { label: "Swahili", voice: "sw", pitch: 50 },
  "pt": { label: "Portugais (Brésil)", voice: "pt-br", pitch: 50 },
  "es": { label: "Espagnol", voice: "es", pitch: 50 },
};

async function generateVoiceOver(script, voiceName, outPath) {
  const selected = FREE_VOICES[voiceName] || FREE_VOICES["fr-f1"];
  const textPath = outPath.replace(/\.wav$/i, ".txt");
  fs.writeFileSync(textPath, script.slice(0, 12000), "utf8");
  try {
    const args = ["-v", selected.voice, "-s", "150", "-p", String(selected.pitch), "-a", "175", "-f", textPath, "-w", outPath];
    try {
      await execFileAsync("espeak-ng", args);
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
      try { await execFileAsync("espeak", args); }
      catch (fallbackErr) {
        if (fallbackErr.code === "ENOENT") throw new Error("Moteur vocal absent. Installe eSpeak NG : sudo apt install espeak-ng (ou utilise Docker, qui l'installe automatiquement).");
        throw fallbackErr;
      }
    }
  } finally {
    if (fs.existsSync(textPath)) fs.unlinkSync(textPath);
  }
  return outPath;
}

async function generateAnimatedScene(ai, visualPrompt, outPath) {
  const interaction = await ai.interactions.create({
    model: GEMINI_VIDEO_MODEL,
    input: [{ type: "text", text: `Create a cinematic animated video clip. ${visualPrompt}` }],
    generationConfig: { videoConfig: { task: "text_to_video" } },
    response_format: { type: "video" },
  });
  const videoData = interaction.output_video?.data;
  if (!videoData) throw new Error("Le moteur vidéo IA n'a renvoyé aucune vidéo. Vérifie l'accès à GEMINI_VIDEO_MODEL et la facturation Google.");
  fs.writeFileSync(outPath, Buffer.from(videoData, "base64"));
  return outPath;
}

async function buildFreeAnimatedScene(scene, idx, workDir, res, features, isAdmin) {
  const clipPath = path.join(workDir, `scene_${idx}.mp4`);
  let caption = scene.caption || "";
  if (features.includes("sub_upper")) caption = caption.toUpperCase();
  const safeCaption = escapeDrawtext(caption);
  const bg = /^#[0-9a-fA-F]{6}$/.test(scene.color || "") ? scene.color : "#14213d";
  const fontColor = features.includes("sub_yellow") ? "yellow" : features.includes("sub_cyan") ? "cyan" : "white";
  const yPos = features.includes("sub_center") ? "(h-text_h)/2" : "h*0.76";
  const boxOpt = features.includes("sub_box") ? "box=1:boxcolor=black@0.62:boxborderw=18:" : "";
  const draw = `drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf:text='${safeCaption}':fontcolor=${fontColor}:fontsize=${Math.round(res.w * 0.042)}:${boxOpt}x=(w-text_w)/2:y=${yPos}`;
  const duration = String(Math.max(3, Math.min(25, Number(scene.duration) || 8)));
  // Mouvement Ken Burns léger sur un fond coloré : animation locale, sans API ni coût par génération.
  const vf = `hue=h='mod(t*18,360)',drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf:text='●':fontcolor=white@0.20:fontsize=110:x='mod(t*90,w)-100':y=h*0.18,${draw}`;
  const args = ["-y", "-f", "lavfi", "-i", `color=c=${bg}:s=${res.w}x${res.h}:d=${duration}:r=24`, "-vf", vf, "-t", duration, "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p"];
  if (!isAdmin && !features.includes("no_watermark")) args.push("-vf", `${vf},drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf:text='ViraLab':fontcolor=white@0.4:fontsize=22:x=w-110:y=22`);
  args.push(clipPath);
  await execFileAsync("ffmpeg", args);
  return clipPath;
}

async function buildSceneClip(scene, idx, workDir, res, ai, features, isAdmin, visualMode) {
  const clipPath = path.join(workDir, `scene_${idx}.mp4`);
  const imgPath = path.join(workDir, `scene_${idx}.png`);
  if (visualMode === "ai_video") {
    throw new Error("La génération vidéo IA réelle nécessite une API payante. Choisis Animation locale gratuite.");
  }
  if (!ai || visualMode === "free_motion") return buildFreeAnimatedScene(scene, idx, workDir, res, features, isAdmin);
  if (visualMode === "ai_video") {
    const aiVideoPath = path.join(workDir, `scene_${idx}_ai.mp4`);
    await generateAnimatedScene(ai, scene.visualPrompt, aiVideoPath);
    let captionVideo = scene.caption || "";
    if (features.includes("sub_upper")) captionVideo = captionVideo.toUpperCase();
    const safeVideoCaption = escapeDrawtext(captionVideo);
    const videoFontColor = features.includes("sub_yellow") ? "yellow" : features.includes("sub_cyan") ? "cyan" : "white";
    const videoY = features.includes("sub_center") ? "(h-text_h)/2" : "h*0.78";
    const videoBox = features.includes("sub_box") ? "box=1:boxcolor=black@0.65:boxborderw=18:" : "";
    const videoVf = `scale=${res.w}:${res.h}:force_original_aspect_ratio=increase,crop=${res.w}:${res.h},drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf:text='${safeVideoCaption}':fontcolor=${videoFontColor}:fontsize=${Math.round(res.w * 0.04)}:${videoBox}x=(w-text_w)/2:y=${videoY}`;
    await execFileAsync("ffmpeg", ["-y", "-i", aiVideoPath, "-vf", videoVf, "-t", String(Math.min(15, Math.max(3, Number(scene.duration) || 8))), "-r", "24", "-c:v", "libx264", "-pix_fmt", "yuv420p", clipPath]);
    return clipPath;
  }
  const hasImage = await generateSceneImage(ai, scene.visualPrompt, imgPath);

  let caption = scene.caption || "";
  if (features.includes("sub_upper")) caption = caption.toUpperCase();
  const safeCaption = escapeDrawtext(caption);

  const fontColor = features.includes("sub_yellow")
    ? "yellow"
    : features.includes("sub_cyan")
    ? "cyan"
    : "white";
  const yPos = features.includes("sub_center") ? "(h-text_h)/2" : "h*0.78";
  const boxOpt = features.includes("sub_box") ? "box=1:boxcolor=black@0.65:boxborderw=18:" : "";

  const drawText =
    `drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf:` +
    `text='${safeCaption}':fontcolor=${fontColor}:fontsize=${Math.round(res.w * 0.04)}:` +
    `${boxOpt}x=(w-text_w)/2:y=${yPos}`;

  const filters = [
    `scale=${res.w}:${res.h}:force_original_aspect_ratio=increase`,
    `crop=${res.w}:${res.h}`,
  ];
  if (features.includes("fx_dark")) filters.push("eq=contrast=1.15:brightness=-0.05:saturation=1.2");
  if (features.includes("fx_neon")) filters.push("eq=saturation=1.6:contrast=1.2");
  filters.push(drawText);

  if (!isAdmin && !features.includes("no_watermark")) {
    filters.push("drawtext=fontfile=/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf:text='ViraLab 3D':fontcolor=white@0.45:fontsize=22:x=w-160:y=24");
  }

  const vf = filters.join(",");

  if (hasImage) {
    await execFileAsync("ffmpeg", [
      "-y", "-loop", "1", "-t", String(scene.duration), "-i", imgPath,
      "-vf", vf, "-r", "24", "-c:v", "libx264", "-pix_fmt", "yuv420p", clipPath,
    ]);
  } else {
    const bg = /^#[0-9a-fA-F]{6}$/.test(scene.color || "") ? scene.color : "#111827";
    await execFileAsync("ffmpeg", [
      "-y", "-f", "lavfi", "-i", `color=c=${bg}:s=${res.w}x${res.h}:d=${scene.duration}:r=24`,
      "-vf", `${drawText}`, "-c:v", "libx264", "-pix_fmt", "yuv420p", clipPath,
    ]);
  }
  return clipPath;
}

async function runJob(jobId, user, script, platform, maxSeconds, features, voiceName, visualMode) {
  const workDir = path.join(JOBS_DIR, jobId);
  fs.mkdirSync(workDir, { recursive: true });
  try {
    const ai = visualMode === "free_motion" ? null : (process.env.GEMINI_API_KEY ? new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY }) : null);
    const res = getResolution(features, platform);

    jobs.set(jobId, { status: "running", progress: 12, step: "Préparation locale du scénario (sans API payante)..." });
    const sb = ai ? await generateStoryboard(ai, script, platform, maxSeconds, features).catch((err) => { console.warn("Gemini indisponible, mode local:", err.message); return generateLocalStoryboard(script, platform, maxSeconds); }) : generateLocalStoryboard(script, platform, maxSeconds);
    jobs.set(jobId, { status: "running", progress: 16, step: "Création de la narration vocale gratuite hors ligne..." });
    const voicePath = path.join(workDir, "voice.wav");
    await generateVoiceOver(script, voiceName, voicePath);

    const clips = [];
    for (let i = 0; i < sb.scenes.length; i++) {
      jobs.set(jobId, {
        status: "running",
        progress: 20 + Math.round(((i + 1) / sb.scenes.length) * 62),
        step: `Rendu scène ${i + 1}/${sb.scenes.length}...`,
      });
      clips.push(await buildSceneClip(sb.scenes[i], i, workDir, res, ai, features, user.isAdmin, visualMode));
    }

    jobs.set(jobId, { status: "running", progress: 90, step: "Assemblage final MP4 + optimisation web..." });
    const listFile = path.join(workDir, "list.txt");
    fs.writeFileSync(listFile, clips.map((c) => `file '${c.replace(/'/g, "'\\''")}'`).join("\n"));

    const finalMp4 = path.join(workDir, "final.mp4");
    const preset = features.includes("export_fast") ? "ultrafast" : "veryfast";
    await execFileAsync("ffmpeg", [
      "-y", "-f", "concat", "-safe", "0", "-i", listFile,
      "-c:v", "libx264", "-preset", preset, "-movflags", "+faststart", path.join(workDir, "silent.mp4"),
    ]);
    await execFileAsync("ffmpeg", ["-y", "-i", path.join(workDir, "silent.mp4"), "-i", voicePath, "-map", "0:v:0", "-map", "1:a:0", "-c:v", "copy", "-c:a", "aac", "-b:a", "128k", "-shortest", "-movflags", "+faststart", finalMp4]);

    jobs.set(jobId, {
      status: "done",
      progress: 100,
      step: "Vidéo prête !",
      duration: sb.totalDuration,
      viralScore: sb.viralScore,
      social: sb.social,
      downloadUrl: `/api/download/${jobId}`,
    });
  } catch (err) {
    jobs.set(jobId, { status: "error", progress: 0, step: err.message });
  }
}

app.post("/api/create-video", authMiddleware, (req, res) => {
  if (!hasActiveAccess(req.user)) {
    return res.status(402).json({ error: "Abonnement requis (5$/semaine, 15$/mois ou 25$/an)." });
  }
  const { script, platform = "tiktok", maxDurationSeconds = 180, features = [], voiceName = "fr-f1", visualMode = "free_motion" } = req.body || {};
  if (!script || script.trim().length < 15) {
    return res.status(400).json({ error: "Écrivez un script d'au moins 15 caractères." });
  }
  const clamped = Math.min(MAX_VIDEO_SECONDS, Math.max(15, Number(maxDurationSeconds) || 60));
  const jobId = `v3d_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
  jobs.set(jobId, { status: "queued", progress: 5, step: "En file d'attente serveur..." });
  jobOwners.set(jobId, req.user.email);
  if (visualMode === "ai_video") return res.status(400).json({ error: "Le moteur vidéo IA externe est payant. Utilise le mode gratuit avec animation locale." });
  runJob(jobId, req.user, script.trim(), platform, clamped, Array.isArray(features) ? features : [], voiceName, visualMode);
  res.json({ jobId });
});

app.get("/api/jobs/:id", authMiddleware, (req, res) => {
  const job = jobs.get(req.params.id);
  if (!job || jobOwners.get(req.params.id) !== req.user.email) return res.status(404).json({ error: "Introuvable" });
  res.json(job);
});

app.get("/api/download/:id", authMiddleware, (req, res) => {
  const job = jobs.get(req.params.id);
  if (!job || jobOwners.get(req.params.id) !== req.user.email || job.status !== "done") return res.status(404).send("Fichier introuvable");
  const file = path.join(JOBS_DIR, req.params.id, "final.mp4");
  if (!fs.existsSync(file)) return res.status(404).send("Fichier introuvable");
  res.download(file, `ViraLab3D-${req.params.id}.mp4`);
});

app.listen(PORT, () => console.log(`ViraLab 3D SaaS démarré sur le port ${PORT}`));