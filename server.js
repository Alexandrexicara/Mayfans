const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const { z } = require("zod");

const app = express();
const PORT = process.env.PORT || 3000;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false } });
app.set("trust proxy", 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({ origin: (process.env.CORS_ORIGIN || "*").split(",").map(s => s.trim()), credentials: false }));
app.use(express.json({ limit: "1mb" }));
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false }));

const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const tokenFor = user => jwt.sign({ sub: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: "7d" });
const auth = asyncRoute(async (req,res,next) => {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Faça login para continuar." });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    const { rows } = await pool.query("SELECT id,email,display_name,role,created_at FROM users WHERE id=$1", [payload.sub]);
    if (!rows[0]) return res.status(401).json({ error: "Sessão inválida." });
    req.user = rows[0]; next();
  } catch { return res.status(401).json({ error: "Sessão inválida ou expirada." }); }
});
const role = name => (req,res,next) => req.user.role === name ? next() : res.status(403).json({ error: "Acesso não autorizado." });

app.get("/api/health", asyncRoute(async (_req,res) => {
  await pool.query("SELECT 1");
  res.json({ status: "ok", service: "myfans-api", database: "connected" });
}));

app.post("/api/auth/register", asyncRoute(async (req,res) => {
  const data = z.object({ email:z.string().email().max(254), password:z.string().min(10).max(100), displayName:z.string().trim().min(2).max(60), role:z.enum(["creator","fan"]), birthDate:z.string().regex(/^\d{4}-\d{2}-\d{2}$/), acceptedTerms:z.literal(true), ageConfirmed:z.literal(true) }).parse(req.body);
  const birth = new Date(data.birthDate + "T00:00:00Z");
  const cutoff = new Date(); cutoff.setUTCFullYear(cutoff.getUTCFullYear()-18);
  if (Number.isNaN(birth.getTime()) || birth > cutoff) return res.status(400).json({ error: "A plataforma exige idade mínima de 18 anos." });
  const passwordHash = await bcrypt.hash(data.password, 12);
  try {
    const { rows } = await pool.query("INSERT INTO users(email,password_hash,display_name,role,birth_date,terms_accepted_at) VALUES($1,$2,$3,$4,$5,NOW()) RETURNING id,email,display_name,role,created_at", [data.email.toLowerCase(),passwordHash,data.displayName,data.role,data.birthDate]);
    const user=rows[0];
    if (user.role === "creator") await pool.query("INSERT INTO creator_profiles(user_id,slug,bio) VALUES($1,$2,'')", [user.id, user.display_name.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"").replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"") + "-" + user.id.slice(0,6)]);
    res.status(201).json({ user, token: tokenFor(user) });
  } catch (e) { if (e.code === "23505") return res.status(409).json({ error: "Este e-mail já está cadastrado." }); throw e; }
}));

app.post("/api/auth/login", asyncRoute(async (req,res) => {
  const data = z.object({ email:z.string().email(), password:z.string().min(1) }).parse(req.body);
  const { rows } = await pool.query("SELECT id,email,password_hash,display_name,role,created_at FROM users WHERE email=$1", [data.email.toLowerCase()]);
  if (!rows[0] || !(await bcrypt.compare(data.password, rows[0].password_hash))) return res.status(401).json({ error: "E-mail ou senha incorretos." });
  const { password_hash, ...user } = rows[0];
  res.json({ user, token: tokenFor(user) });
}));
app.get("/api/me", auth, (req,res) => res.json({ user:req.user }));

app.get("/api/creators", asyncRoute(async (_req,res) => {
  const { rows } = await pool.query(`SELECT u.id,u.display_name,p.slug,p.bio,p.avatar_url,p.cover_url,p.monthly_price_cents,p.is_verified,
    (SELECT COUNT(*) FROM subscriptions s WHERE s.creator_id=u.id AND s.status='active')::int AS subscribers
    FROM users u JOIN creator_profiles p ON p.user_id=u.id WHERE u.status='active' ORDER BY p.is_verified DESC,u.created_at DESC LIMIT 60`);
  res.json({ creators:rows });
}));
app.get("/api/creators/:slug", asyncRoute(async (req,res) => {
  const { rows } = await pool.query(`SELECT u.id,u.display_name,p.slug,p.bio,p.avatar_url,p.cover_url,p.monthly_price_cents,p.is_verified
    FROM users u JOIN creator_profiles p ON p.user_id=u.id WHERE p.slug=$1 AND u.status='active'`, [req.params.slug]);
  if (!rows[0]) return res.status(404).json({ error:"Criador não encontrado." });
  res.json({ creator:rows[0] });
}));
app.patch("/api/creator/profile", auth, role("creator"), asyncRoute(async (req,res) => {
  const data=z.object({ bio:z.string().max(1000).optional(), monthlyPriceCents:z.number().int().min(500).max(1000000).optional(), avatarUrl:z.string().url().max(2000).optional(), coverUrl:z.string().url().max(2000).optional() }).parse(req.body);
  const fields=[], values=[]; let i=1;
  for (const [key,col] of [["bio","bio"],["monthlyPriceCents","monthly_price_cents"],["avatarUrl","avatar_url"],["coverUrl","cover_url"]]) if (data[key] !== undefined) { fields.push(col+"=$"+i++); values.push(data[key]); }
  if (!fields.length) return res.status(400).json({error:"Nenhuma alteração enviada."});
  values.push(req.user.id);
  const { rows }=await pool.query("UPDATE creator_profiles SET "+fields.join(",")+",updated_at=NOW() WHERE user_id=$"+i+" RETURNING *",values);
  res.json({profile:rows[0]});
}));
app.get("/api/posts", asyncRoute(async (req,res) => {
  const userId = req.headers.authorization ? (()=>{try{return jwt.verify(req.headers.authorization.replace(/^Bearer\s+/i,""),process.env.JWT_SECRET).sub}catch{return null}})() : null;
  const { rows } = await pool.query(`SELECT p.id,p.caption,p.visibility,p.created_at,u.display_name,cp.slug,
    CASE WHEN p.visibility='public' OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=p.creator_id AND s.subscriber_id=$1 AND s.status='active') OR p.creator_id=$1 THEN p.media_url ELSE NULL END AS media_url,
    CASE WHEN p.visibility='public' OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=p.creator_id AND s.subscriber_id=$1 AND s.status='active') OR p.creator_id=$1 THEN true ELSE false END AS can_view
    FROM posts p JOIN users u ON u.id=p.creator_id JOIN creator_profiles cp ON cp.user_id=u.id
    WHERE p.status='published' ORDER BY p.created_at DESC LIMIT 50`,[userId]);
  res.json({posts:rows});
}));
app.post("/api/posts", auth, role("creator"), asyncRoute(async (req,res) => {
  const data=z.object({ caption:z.string().trim().min(1).max(3000), visibility:z.enum(["public","subscribers"]), mediaUrl:z.string().url().max(2000).optional() }).parse(req.body);
  const { rows }=await pool.query("INSERT INTO posts(creator_id,caption,visibility,media_url) VALUES($1,$2,$3,$4) RETURNING id,caption,visibility,created_at",[req.user.id,data.caption,data.visibility,data.mediaUrl||null]);
  res.status(201).json({post:rows[0]});
}));
app.post("/api/subscriptions/request", auth, role("fan"), asyncRoute(async (req,res) => {
  const data=z.object({creatorId:z.string().uuid()}).parse(req.body);
  if (data.creatorId===req.user.id) return res.status(400).json({error:"Não é possível assinar o próprio perfil."});
  const {rows}=await pool.query("SELECT monthly_price_cents FROM creator_profiles WHERE user_id=$1",[data.creatorId]);
  if (!rows[0]) return res.status(404).json({error:"Criador não encontrado."});
  const result=await pool.query(`INSERT INTO subscriptions(creator_id,subscriber_id,status,price_cents) VALUES($1,$2,'pending_payment',$3)
    ON CONFLICT(creator_id,subscriber_id) DO UPDATE SET status='pending_payment',price_cents=EXCLUDED.price_cents,updated_at=NOW()
    RETURNING id,status,price_cents`,[data.creatorId,req.user.id,rows[0].monthly_price_cents]);
  res.status(202).json({subscription:result.rows[0],message:"Solicitação registrada. A assinatura só será ativada após confirmação real do pagamento pelo provedor."});
}));
app.get("/api/admin/summary",auth,role("admin"),asyncRoute(async (_req,res)=>{
  const [users,creators,posts,pending]=await Promise.all([
    pool.query("SELECT COUNT(*)::int AS total FROM users"),
    pool.query("SELECT COUNT(*)::int AS total FROM users WHERE role='creator'"),
    pool.query("SELECT COUNT(*)::int AS total FROM posts"),
    pool.query("SELECT COUNT(*)::int AS total FROM subscriptions WHERE status='pending_payment'")
  ]);
  res.json({users:users.rows[0].total,creators:creators.rows[0].total,posts:posts.rows[0].total,pendingPayments:pending.rows[0].total});
}));
app.post("/api/admin/bootstrap",rateLimit({windowMs:3600000,limit:5}),asyncRoute(async(req,res)=>{
  if (!process.env.ADMIN_BOOTSTRAP_TOKEN || req.headers["x-bootstrap-token"]!==process.env.ADMIN_BOOTSTRAP_TOKEN) return res.status(403).json({error:"Bootstrap não autorizado."});
  const d=z.object({email:z.string().email(),password:z.string().min(14).max(100),displayName:z.string().min(2).max(60)}).parse(req.body);
  const hash=await bcrypt.hash(d.password,12);
  const {rows}=await pool.query(`INSERT INTO users(email,password_hash,display_name,role,birth_date,terms_accepted_at)
    VALUES($1,$2,$3,'admin','1990-01-01',NOW()) ON CONFLICT(email) DO UPDATE SET role='admin' RETURNING id,email,display_name,role`,[d.email.toLowerCase(),hash,d.displayName]);
  res.status(201).json({user:rows[0]});
}));
app.use((err,_req,res,_next)=>{
  if (err instanceof z.ZodError) return res.status(400).json({error:"Dados inválidos.",details:err.issues.map(i=>({field:i.path.join("."),message:i.message}))});
  console.error(err);
  res.status(500).json({error:"Erro interno. Consulte os logs do servidor."});
});
app.listen(PORT,()=>console.log("MyFans API listening on "+PORT));
