const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const { z } = require("zod");
const { v2: cloudinary } = require("cloudinary");

const app = express();
const PORT = process.env.PORT || 3000;
cloudinary.config({ cloud_name:process.env.CLOUDINARY_CLOUD_NAME,api_key:process.env.CLOUDINARY_API_KEY,api_secret:process.env.CLOUDINARY_API_SECRET });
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
    CASE WHEN p.visibility='public' OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=p.creator_id AND s.subscriber_id=$1 AND s.status='active') OR p.creator_id=$1 THEN p.media_asset_id ELSE NULL END AS media_asset_id,
    CASE WHEN p.visibility='public' OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=p.creator_id AND s.subscriber_id=$1 AND s.status='active') OR p.creator_id=$1 THEN true ELSE false END AS can_view
    FROM posts p JOIN users u ON u.id=p.creator_id JOIN creator_profiles cp ON cp.user_id=u.id
    WHERE p.status='published' ORDER BY p.created_at DESC LIMIT 50`,[userId]);
  res.json({posts:rows});
}));
app.post("/api/posts", auth, role("creator"), asyncRoute(async (req,res) => {
  const data=z.object({ caption:z.string().trim().min(1).max(3000), visibility:z.enum(["public","subscribers"]), mediaUrl:z.string().url().max(2000).optional(),mediaAssetId:z.string().uuid().optional() }).parse(req.body);
  if(data.mediaAssetId){const asset=await pool.query("SELECT id FROM media_assets WHERE id=$1 AND owner_id=$2",[data.mediaAssetId,req.user.id]);if(!asset.rowCount)return res.status(403).json({error:"Arquivo não pertence a este criador."});}
  const { rows }=await pool.query("INSERT INTO posts(creator_id,caption,visibility,media_url,media_asset_id) VALUES($1,$2,$3,$4,$5) RETURNING id,caption,visibility,created_at,media_asset_id",[req.user.id,data.caption,data.visibility,data.mediaUrl||null,data.mediaAssetId||null]);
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

const crypto = require("crypto");
const isMember = async (creatorId, fanId) => {
  const q=await pool.query("SELECT 1 FROM subscriptions WHERE creator_id=$1 AND subscriber_id=$2 AND status='active' LIMIT 1",[creatorId,fanId]);
  return q.rowCount>0;
};
const cloudinaryReady = () => Boolean(process.env.CLOUDINARY_CLOUD_NAME && process.env.CLOUDINARY_API_KEY && process.env.CLOUDINARY_API_SECRET);
app.get("/api/creator/subscribers",auth,role("creator"),asyncRoute(async(req,res)=>{
 const {rows}=await pool.query("SELECT u.id,u.display_name FROM subscriptions s JOIN users u ON u.id=s.subscriber_id WHERE s.creator_id=$1 AND s.status='active' ORDER BY u.display_name",[req.user.id]);
 res.json({subscribers:rows});
}));
app.get("/api/messages/:userId",auth,asyncRoute(async(req,res)=>{
  const other=req.params.userId;
  if(other===req.user.id) return res.status(400).json({error:"Conversa inválida."});
  const peer=await pool.query("SELECT id,role FROM users WHERE id=$1 AND status='active'",[other]);
  if(!peer.rows[0]) return res.status(404).json({error:"Usuário não encontrado."});
  const creatorId=req.user.role==="creator"?req.user.id:other;
  const fanId=req.user.role==="fan"?req.user.id:other;
  if(peer.rows[0].role===req.user.role || !(await isMember(creatorId,fanId))) return res.status(403).json({error:"Mensagens disponíveis entre criador e assinante ativo."});
  await pool.query("UPDATE messages SET read_at=NOW() WHERE sender_id=$1 AND recipient_id=$2 AND read_at IS NULL",[other,req.user.id]);
  const {rows}=await pool.query("SELECT id,sender_id,recipient_id,body,read_at,created_at FROM messages WHERE (sender_id=$1 AND recipient_id=$2) OR (sender_id=$2 AND recipient_id=$1) ORDER BY created_at ASC LIMIT 200",[req.user.id,other]);
  res.json({messages:rows});
}));
app.post("/api/messages/:userId",auth,asyncRoute(async(req,res)=>{
  const other=req.params.userId;
  const data=z.object({body:z.string().trim().min(1).max(5000)}).parse(req.body);
  const peer=await pool.query("SELECT id,role FROM users WHERE id=$1 AND status='active'",[other]);
  if(!peer.rows[0] || peer.rows[0].role===req.user.role) return res.status(404).json({error:"Destinatário inválido."});
  const creatorId=req.user.role==="creator"?req.user.id:other, fanId=req.user.role==="fan"?req.user.id:other;
  if(!(await isMember(creatorId,fanId))) return res.status(403).json({error:"É necessário ter assinatura ativa para trocar mensagens."});
  const {rows}=await pool.query("INSERT INTO messages(sender_id,recipient_id,body) VALUES($1,$2,$3) RETURNING id,sender_id,recipient_id,body,created_at",[req.user.id,other,data.body]);
  res.status(201).json({message:rows[0]});
}));
app.get("/api/calendar",auth,asyncRoute(async(req,res)=>{
  const creatorId=req.user.role==="creator"?req.user.id:req.query.creatorId;
  if(!creatorId) return res.status(400).json({error:"Informe o criador."});
  const {rows}=await pool.query(`SELECT e.id,e.creator_id,e.title,e.description,e.starts_at,e.ends_at,e.event_type,e.visibility
    FROM creator_events e WHERE e.creator_id=$1 AND (e.visibility='public' OR $2='creator' OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=e.creator_id AND s.subscriber_id=$3 AND s.status='active'))
    AND e.starts_at >= NOW()-INTERVAL '30 days' ORDER BY e.starts_at LIMIT 100`,[creatorId,req.user.role,req.user.id]);
  res.json({events:rows});
}));
app.post("/api/calendar",auth,role("creator"),asyncRoute(async(req,res)=>{
  const d=z.object({title:z.string().trim().min(2).max(160),description:z.string().max(2000).optional(),startsAt:z.string().datetime(),endsAt:z.string().datetime().optional(),eventType:z.enum(["post","live","call","other"]).default("post"),visibility:z.enum(["public","subscribers"]).default("subscribers")}).parse(req.body);
  const {rows}=await pool.query("INSERT INTO creator_events(creator_id,title,description,starts_at,ends_at,event_type,visibility) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *",[req.user.id,d.title,d.description||"",d.startsAt,d.endsAt||null,d.eventType,d.visibility]);
  res.status(201).json({event:rows[0]});
}));
app.delete("/api/calendar/:id",auth,role("creator"),asyncRoute(async(req,res)=>{
  const q=await pool.query("DELETE FROM creator_events WHERE id=$1 AND creator_id=$2",[req.params.id,req.user.id]);
  if(!q.rowCount) return res.status(404).json({error:"Evento não encontrado."});
  res.json({deleted:true});
}));
app.post("/api/media/sign",auth,role("creator"),asyncRoute(async(req,res)=>{
  if(!cloudinaryReady()) return res.status(503).json({error:"Cloudinary ainda não foi configurado no Render."});
  const d=z.object({resourceType:z.enum(["image","video"]).default("image")}).parse(req.body||{});
  const timestamp=Math.floor(Date.now()/1000), folder="myfans/"+req.user.id;
  const deliveryType="authenticated";
  const params="folder="+folder+"&timestamp="+timestamp+"&type="+deliveryType;
  const signature=crypto.createHash("sha1").update(params+process.env.CLOUDINARY_API_SECRET).digest("hex");
  res.json({cloudName:process.env.CLOUDINARY_CLOUD_NAME,apiKey:process.env.CLOUDINARY_API_KEY,timestamp,folder,resourceType:d.resourceType,deliveryType,signature});
}));
app.post("/api/media/complete",auth,role("creator"),asyncRoute(async(req,res)=>{
  if(!cloudinaryReady()) return res.status(503).json({error:"Cloudinary ainda não foi configurado."});
  const d=z.object({publicId:z.string().min(1).max(500),secureUrl:z.string().url().max(2000),version:z.string().regex(/^\d+$/),signature:z.string().regex(/^[a-f0-9]{40}$/),resourceType:z.enum(["image","video"])}).parse(req.body);
  const expected=crypto.createHash("sha1").update("public_id="+d.publicId+"&version="+d.version+process.env.CLOUDINARY_API_SECRET).digest("hex");
  if(!crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(d.signature))) return res.status(400).json({error:"Assinatura de mídia inválida."});
  if(!d.publicId.startsWith("myfans/"+req.user.id+"/")) return res.status(403).json({error:"Arquivo não pertence a este criador."});
  const {rows}=await pool.query("INSERT INTO media_assets(owner_id,public_id,secure_url,resource_type) VALUES($1,$2,$3,$4) RETURNING id,public_id,secure_url,resource_type,created_at",[req.user.id,d.publicId,d.secureUrl,d.resourceType]);
  res.status(201).json({asset:{id:rows[0].id,resourceType:rows[0].resource_type,createdAt:rows[0].created_at}});
}));
app.get("/api/media/:id/delivery",auth,asyncRoute(async(req,res)=>{
 if(!process.env.CLOUDINARY_AUTH_TOKEN_KEY)return res.status(503).json({error:"Configure CLOUDINARY_AUTH_TOKEN_KEY para liberar mídia privada com validade curta."});
 const {rows}=await pool.query("SELECT ma.id,ma.owner_id,ma.public_id,ma.resource_type,p.creator_id,p.visibility FROM media_assets ma LEFT JOIN posts p ON p.media_asset_id=ma.id AND p.status='published' WHERE ma.id=$1",[req.params.id]);
 const asset=rows[0];if(!asset)return res.status(404).json({error:"Mídia não encontrada."});
 let allowed=asset.owner_id===req.user.id;
 if(!allowed&&asset.creator_id){allowed=asset.visibility==="public"||(asset.visibility==="subscribers"&&await isMember(asset.creator_id,req.user.id));}
 if(!allowed)return res.status(403).json({error:"Você não tem acesso a esta mídia."});
 const url=cloudinary.url(asset.public_id,{secure:true,sign_url:true,type:"authenticated",resource_type:asset.resource_type,auth_token:{key:process.env.CLOUDINARY_AUTH_TOKEN_KEY,duration:300}});
 res.json({url,expiresIn:300});
}));
app.post("/api/calls",auth,asyncRoute(async(req,res)=>{
  const d=z.object({creatorId:z.string().uuid()}).parse(req.body);
  const creator=await pool.query("SELECT id,role FROM users WHERE id=$1 AND status='active'",[d.creatorId]);
  if(!creator.rows[0] || creator.rows[0].role!=="creator" || req.user.role!=="fan") return res.status(400).json({error:"Chamada deve ser solicitada a um criador."});
  if(!(await isMember(d.creatorId,req.user.id))) return res.status(403).json({error:"É necessária uma assinatura ativa."});
  const {rows}=await pool.query("INSERT INTO call_sessions(creator_id,fan_id) VALUES($1,$2) RETURNING id,creator_id,fan_id,status,created_at",[d.creatorId,req.user.id]);
  res.status(201).json({call:rows[0]});
}));
app.get("/api/calls",auth,asyncRoute(async(req,res)=>{
 const field=req.user.role==="creator"?"creator_id":"fan_id";
 const {rows}=await pool.query("SELECT c.id,c.creator_id,c.fan_id,c.status,c.created_at,u.display_name AS other_name FROM call_sessions c JOIN users u ON u.id=CASE WHEN c.creator_id=$1 THEN c.fan_id ELSE c.creator_id END WHERE c."+field+"=$1 AND c.status IN ('requested','accepted','live') ORDER BY c.created_at DESC LIMIT 50",[req.user.id]);
 res.json({calls:rows});
}));
app.get("/api/calls/ice-config",auth,(req,res)=>{
 const servers=[{urls:"stun:stun.l.google.com:19302"},{urls:"stun:stun1.l.google.com:19302"}];
 if(process.env.TURN_URLS && process.env.TURN_USERNAME && process.env.TURN_CREDENTIAL) servers.push({urls:process.env.TURN_URLS.split(",").map(x=>x.trim()).filter(Boolean),username:process.env.TURN_USERNAME,credential:process.env.TURN_CREDENTIAL});
 res.json({iceServers:servers,turnConfigured:servers.length>2});
});
app.get("/api/calls/:id",auth,asyncRoute(async(req,res)=>{
  const {rows}=await pool.query("SELECT * FROM call_sessions WHERE id=$1 AND (creator_id=$2 OR fan_id=$2)",[req.params.id,req.user.id]);
  if(!rows[0]) return res.status(404).json({error:"Chamada não encontrada."});
  res.json({call:rows[0]});
}));
app.patch("/api/calls/:id",auth,asyncRoute(async(req,res)=>{
  const d=z.object({status:z.enum(["accepted","rejected","ended","live"]),offer:z.any().optional(),answer:z.any().optional()}).parse(req.body);
  const {rows}=await pool.query("SELECT * FROM call_sessions WHERE id=$1 AND (creator_id=$2 OR fan_id=$2)",[req.params.id,req.user.id]);
  const c=rows[0]; if(!c) return res.status(404).json({error:"Chamada não encontrada."});
  if(d.status==="accepted" && req.user.id!==c.creator_id) return res.status(403).json({error:"Somente o criador pode aceitar."});
  const update=await pool.query("UPDATE call_sessions SET status=$1,offer=COALESCE($2,offer),answer=COALESCE($3,answer),updated_at=NOW() WHERE id=$4 RETURNING *",[d.status,d.offer?JSON.stringify(d.offer):null,d.answer?JSON.stringify(d.answer):null,req.params.id]);
  res.json({call:update.rows[0]});
}));
app.post("/api/calls/:id/signals",auth,asyncRoute(async(req,res)=>{
  const c=await pool.query("SELECT id FROM call_sessions WHERE id=$1 AND (creator_id=$2 OR fan_id=$2) AND status IN ('accepted','live')",[req.params.id,req.user.id]);
  if(!c.rowCount) return res.status(404).json({error:"Chamada ativa não encontrada."});
  const d=z.object({payload:z.record(z.any())}).parse(req.body);
  const {rows}=await pool.query("INSERT INTO call_signals(call_id,sender_id,payload) VALUES($1,$2,$3) RETURNING id,created_at",[req.params.id,req.user.id,JSON.stringify(d.payload)]);
  res.status(201).json({signal:rows[0]});
}));
app.get("/api/calls/:id/signals",auth,asyncRoute(async(req,res)=>{
  const c=await pool.query("SELECT id FROM call_sessions WHERE id=$1 AND (creator_id=$2 OR fan_id=$2)",[req.params.id,req.user.id]);
  if(!c.rowCount) return res.status(404).json({error:"Chamada não encontrada."});
  const after=Math.max(0,Number(req.query.after)||0);
  const {rows}=await pool.query("SELECT id,sender_id,payload,created_at FROM call_signals WHERE call_id=$1 AND sender_id<>$2 AND id>$3 ORDER BY id LIMIT 100",[req.params.id,req.user.id,after]);
  res.json({signals:rows});
}));


app.get("/api/lives",auth,asyncRoute(async(req,res)=>{
 const {rows}=await pool.query(`SELECT l.id,l.creator_id,l.title,l.description,l.visibility,l.started_at,u.display_name,
  (SELECT COUNT(*)::int FROM live_participants p WHERE p.live_id=l.id AND p.last_seen_at>NOW()-INTERVAL '2 minutes') AS viewers
  FROM live_sessions l JOIN users u ON u.id=l.creator_id WHERE l.status='live' AND (l.visibility='public' OR l.creator_id=$1 OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=l.creator_id AND s.subscriber_id=$1 AND s.status='active'))
  ORDER BY l.started_at DESC LIMIT 50`,[req.user.id]);
 res.json({lives:rows});
}));
app.post("/api/lives",auth,role("creator"),asyncRoute(async(req,res)=>{
 const d=z.object({title:z.string().trim().min(3).max(160),description:z.string().max(1000).optional(),visibility:z.enum(["public","subscribers"]).default("subscribers")}).parse(req.body);
 const {rows}=await pool.query("INSERT INTO live_sessions(creator_id,title,description,visibility) VALUES($1,$2,$3,$4) RETURNING id,creator_id,title,description,visibility,status,started_at",[req.user.id,d.title,d.description||"",d.visibility]);
 await pool.query("INSERT INTO live_participants(live_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING",[rows[0].id,req.user.id]);
 res.status(201).json({live:rows[0]});
}));
app.post("/api/lives/:id/join",auth,asyncRoute(async(req,res)=>{
 const {rows}=await pool.query("SELECT * FROM live_sessions WHERE id=$1 AND status='live'",[req.params.id]);
 const live=rows[0]; if(!live)return res.status(404).json({error:"Transmissão não encontrada ou encerrada."});
 if(live.creator_id!==req.user.id && live.visibility!=="public" && !(await isMember(live.creator_id,req.user.id)))return res.status(403).json({error:"Assinatura ativa necessária para assistir."});
 const count=await pool.query("SELECT COUNT(*)::int AS n FROM live_participants WHERE live_id=$1",[live.id]); if(live.creator_id!==req.user.id && count.rows[0].n>=6)return res.status(409).json({error:"Esta transmissão atingiu o limite de 5 espectadores simultâneos."});
 await pool.query("INSERT INTO live_participants(live_id,user_id) VALUES($1,$2) ON CONFLICT(live_id,user_id) DO UPDATE SET last_seen_at=NOW()",[live.id,req.user.id]);
 res.json({live:{id:live.id,creatorId:live.creator_id,title:live.title,visibility:live.visibility}});
}));
app.get("/api/lives/:id/participants",auth,role("creator"),asyncRoute(async(req,res)=>{
 const owner=await pool.query("SELECT 1 FROM live_sessions WHERE id=$1 AND creator_id=$2 AND status='live'",[req.params.id,req.user.id]);
 if(!owner.rowCount)return res.status(404).json({error:"Transmissão ativa não encontrada."});
 const {rows}=await pool.query("SELECT p.user_id,u.display_name FROM live_participants p JOIN users u ON u.id=p.user_id WHERE p.live_id=$1 AND p.user_id<>$2 AND p.last_seen_at>NOW()-INTERVAL '2 minutes'",[req.params.id,req.user.id]);
 res.json({participants:rows});
}));
app.post("/api/lives/:id/signals",auth,asyncRoute(async(req,res)=>{
 const member=await pool.query("SELECT 1 FROM live_participants WHERE live_id=$1 AND user_id=$2",[req.params.id,req.user.id]);
 if(!member.rowCount)return res.status(403).json({error:"Entre na transmissão antes de conectar."});
 const d=z.object({recipientId:z.string().uuid(),payload:z.record(z.any())}).parse(req.body);
 const target=await pool.query("SELECT 1 FROM live_participants WHERE live_id=$1 AND user_id=$2",[req.params.id,d.recipientId]);
 if(!target.rowCount)return res.status(404).json({error:"Participante não encontrado na transmissão."});
 const {rows}=await pool.query("INSERT INTO live_signals(live_id,sender_id,recipient_id,payload) VALUES($1,$2,$3,$4) RETURNING id",[req.params.id,req.user.id,d.recipientId,JSON.stringify(d.payload)]);
 res.status(201).json({signal:rows[0]});
}));
app.get("/api/lives/:id/signals",auth,asyncRoute(async(req,res)=>{
 const member=await pool.query("SELECT 1 FROM live_participants WHERE live_id=$1 AND user_id=$2",[req.params.id,req.user.id]);
 if(!member.rowCount)return res.status(403).json({error:"Entre na transmissão antes de consultar sinais."});
 await pool.query("UPDATE live_participants SET last_seen_at=NOW() WHERE live_id=$1 AND user_id=$2",[req.params.id,req.user.id]);
 const after=Math.max(0,Number(req.query.after)||0);
 const {rows}=await pool.query("SELECT id,sender_id,payload FROM live_signals WHERE live_id=$1 AND recipient_id=$2 AND id>$3 ORDER BY id LIMIT 200",[req.params.id,req.user.id,after]);
 res.json({signals:rows});
}));
app.post("/api/lives/:id/leave",auth,asyncRoute(async(req,res)=>{
 await pool.query("DELETE FROM live_participants WHERE live_id=$1 AND user_id=$2",[req.params.id,req.user.id]);
 res.json({left:true});
}));
app.patch("/api/lives/:id/end",auth,role("creator"),asyncRoute(async(req,res)=>{
 const q=await pool.query("UPDATE live_sessions SET status='ended',ended_at=NOW() WHERE id=$1 AND creator_id=$2 AND status='live'",[req.params.id,req.user.id]);
 if(!q.rowCount)return res.status(404).json({error:"Transmissão ativa não encontrada."});
 res.json({ended:true});
}));

app.use((err,_req,res,_next)=>{
  if (err instanceof z.ZodError) return res.status(400).json({error:"Dados inválidos.",details:err.issues.map(i=>({field:i.path.join("."),message:i.message}))});
  console.error(err);
  res.status(500).json({error:"Erro interno. Consulte os logs do servidor."});
});
app.listen(PORT,()=>console.log("MyFans API listening on "+PORT));
