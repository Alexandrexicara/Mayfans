const express = require("express");
const crypto = require("crypto");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const { z } = require("zod");
const { v2: cloudinary } = require("cloudinary");
const multer = require("multer");

const app = express();
const PORT = process.env.PORT || 3000;
cloudinary.config({ cloud_name:process.env.CLOUDINARY_CLOUD_NAME,api_key:process.env.CLOUDINARY_API_KEY,api_secret:process.env.CLOUDINARY_API_SECRET });
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false } });
app.set("trust proxy", 1);
app.use(helmet({
 crossOriginResourcePolicy:{policy:"cross-origin"},
 contentSecurityPolicy:{directives:{
  scriptSrc:["'self'","https://download.agora.io"],
  connectSrc:["'self'","https:","wss:"],
  mediaSrc:["'self'","blob:"],
  workerSrc:["'self'","blob:"]
 }}
}));
app.use(cors({ origin: (process.env.CORS_ORIGIN || "*").split(",").map(s => s.trim()), credentials: false }));
app.use(express.json({ limit: "1mb", verify:(req,_res,buf)=>{if(req.originalUrl.startsWith("/api/payments/stripe/webhook"))req.rawBody=Buffer.from(buf)} }));
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false }));

const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const identityUpload = multer({storage:multer.memoryStorage(),limits:{fileSize:8*1024*1024},fileFilter:(_req,file,cb)=>cb(null,["image/jpeg","image/png","image/webp"].includes(file.mimetype))});
const tokenFor = user => jwt.sign({ sub: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: "7d" });
const auth = asyncRoute(async (req,res,next) => {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Faça login para continuar." });
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    const { rows } = await pool.query("SELECT id,email,display_name,avatar_url,cover_url,role,status,created_at,verification_status,admin_access_granted FROM users WHERE id=$1", [payload.sub]);
    if (!rows[0]) return res.status(401).json({ error: "Sessão inválida." });
    req.user = rows[0];
    if (rows[0].status !== "active") return res.status(403).json({error:"Esta conta está suspensa. Contate a administração."});
    // Contas com documento enviado podem usar imediatamente as áreas comuns da plataforma.
    // Operações que publicam/distribuem conteúdo, expõem conteúdo privado ou movimentam dinheiro
    // continuam exigindo identidade aprovada.
    const identityRestricted = [
      /^\/api\/posts(?:\/|$)/,
      /^\/api\/media(?:\/|$)/,
      /^\/api\/messages(?:\/|$)/,
      /^\/api\/calls(?:\/|$)/,
      /^\/api\/lives(?:\/|$)/,
      /^\/api\/creator\/subscribers(?:\/|$)/,
      /^\/api\/creator\/mercadopago(?:\/|$)/,
      /^\/api\/payments(?:\/|$)/,
      /^\/api\/payouts(?:\/|$)/,
      /^\/api\/content-purchases(?:\/|$)/,
      /^\/api\/subscriptions(?:\/|$)/
    ].some(pattern => pattern.test(req.path));
    if (rows[0].role !== "admin" && rows[0].verification_status !== "approved" && identityRestricted) {
      return res.status(403).json({
        error: "Sua conta já pode usar as áreas comuns do MyFans. Para publicar conteúdo, acessar recursos privados ou movimentar pagamentos, conclua a verificação de identidade e idade.",
        verificationStatus: rows[0].verification_status,
        identityRequired: true
      });
    }
    next();
  } catch { return res.status(401).json({ error: "Sessão inválida ou expirada." }); }
});
const role = name => (req,res,next) => req.user.role === name ? next() : res.status(403).json({ error: "Acesso não autorizado." });
const allowRoles = (...names) => (req,res,next) => names.includes(req.user.role) ? next() : res.status(403).json({ error: "Acesso não autorizado." });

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
    const { rows } = await pool.query("INSERT INTO users(email,password_hash,display_name,role,birth_date,terms_accepted_at,verification_status) VALUES($1,$2,$3,$4,$5,NOW(),'pending') RETURNING id,email,display_name,role,created_at,verification_status", [data.email.toLowerCase(),passwordHash,data.displayName,data.role,data.birthDate]);
    const user=rows[0];
    if (user.role === "creator") await pool.query("INSERT INTO creator_profiles(user_id,slug,bio) VALUES($1,$2,'')", [user.id, user.display_name.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"").replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"") + "-" + user.id.slice(0,6)]);
    res.status(201).json({ user, token: tokenFor(user), verificationRequired:true });
  } catch (e) { if (e.code === "23505") return res.status(409).json({ error: "Este e-mail já está cadastrado." }); throw e; }
}));

app.post("/api/auth/login", asyncRoute(async (req,res) => {
  const data = z.object({ email:z.string().email(), password:z.string().min(1) }).parse(req.body);
  const { rows } = await pool.query("SELECT id,email,password_hash,display_name,avatar_url,cover_url,role,created_at,verification_status,admin_access_granted FROM users WHERE email=$1", [data.email.toLowerCase()]);
  if (!rows[0] || !(await bcrypt.compare(data.password, rows[0].password_hash))) return res.status(401).json({ error: "E-mail ou senha incorretos." });
  const { password_hash, ...user } = rows[0];
  res.json({ user, token: tokenFor(user), verificationRequired:user.verification_status!=="approved" });
}));
app.get("/api/me", auth, (req,res) => res.json({ user:req.user }));

app.patch("/api/profile",auth,asyncRoute(async(req,res)=>{
 const d=z.object({displayName:z.string().trim().min(2).max(60),email:z.string().email().max(254)}).strict().parse(req.body);
 try{const {rows}=await pool.query("UPDATE users SET display_name=$1,email=$2 WHERE id=$3 RETURNING id,email,display_name,avatar_url,role,status,created_at,verification_status,admin_access_granted",[d.displayName,d.email.toLowerCase(),req.user.id]);res.json({user:rows[0],token:tokenFor(rows[0])});}
 catch(e){if(e.code==="23505")return res.status(409).json({error:"Este e-mail já está em uso."});throw e;}
}));
app.patch("/api/profile/password",auth,asyncRoute(async(req,res)=>{
 const d=z.object({currentPassword:z.string().min(1),newPassword:z.string().min(10).max(100)}).strict().parse(req.body);
 const q=await pool.query("SELECT password_hash FROM users WHERE id=$1",[req.user.id]);
 if(!q.rows[0]||!(await bcrypt.compare(d.currentPassword,q.rows[0].password_hash)))return res.status(400).json({error:"A senha atual está incorreta."});
 await pool.query("UPDATE users SET password_hash=$1 WHERE id=$2",[await bcrypt.hash(d.newPassword,12),req.user.id]);res.json({updated:true});
}));
app.post("/api/profile/avatar/sign",auth,asyncRoute(async(req,res)=>{
 if(!cloudinaryReady())return res.status(503).json({error:"Cloudinary não configurado no servidor."});
 const timestamp=Math.floor(Date.now()/1000),folder="myfans/"+req.user.id+"/avatar",params="folder="+folder+"&timestamp="+timestamp+"&type=upload",signature=crypto.createHash("sha1").update(params+process.env.CLOUDINARY_API_SECRET).digest("hex");
 res.json({cloudName:process.env.CLOUDINARY_CLOUD_NAME,apiKey:process.env.CLOUDINARY_API_KEY,timestamp,folder,deliveryType:"upload",signature});
}));
app.post("/api/profile/avatar/complete",auth,asyncRoute(async(req,res)=>{
 if(!cloudinaryReady())return res.status(503).json({error:"Cloudinary não configurado."});
 const d=z.object({publicId:z.string().min(1).max(500),secureUrl:z.string().url().max(2000),version:z.string().min(1).max(20),signature:z.string().regex(/^[a-f0-9]{40}$/)}).strict().parse(req.body);
 const expected=crypto.createHash("sha1").update("public_id="+d.publicId+"&version="+d.version+process.env.CLOUDINARY_API_SECRET).digest("hex");
 if(!crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(d.signature)))return res.status(400).json({error:"Assinatura de imagem inválida."});
 if(!d.publicId.startsWith("myfans/"+req.user.id+"/avatar/"))return res.status(403).json({error:"Imagem não pertence a esta conta."});
 const {rows}=await pool.query("UPDATE users SET avatar_url=$1,avatar_public_id=$2 WHERE id=$3 RETURNING avatar_url",[d.secureUrl,d.publicId,req.user.id]);if(req.user.role==="creator")await pool.query("UPDATE creator_profiles SET avatar_url=$1,updated_at=NOW() WHERE user_id=$2",[d.secureUrl,req.user.id]);res.json({avatarUrl:rows[0].avatar_url});
}));



app.post("/api/profile/cover/sign",auth,allowRoles("creator","admin"),asyncRoute(async(req,res)=>{
 if(!cloudinaryReady())return res.status(503).json({error:"Cloudinary não configurado no servidor."});
 const d=z.object({creatorId:z.string().uuid().optional()}).strict().parse(req.body||{});
 let targetId=req.user.id;
 if(req.user.role==="admin"&&d.creatorId){const target=await pool.query("SELECT id FROM users WHERE id=$1 AND role='creator' AND status='active'",[d.creatorId]);if(!target.rows[0])return res.status(404).json({error:"Criador ativo não encontrado."});targetId=target.rows[0].id}
 else if(req.user.role==="creator"&&d.creatorId&&d.creatorId!==req.user.id)return res.status(403).json({error:"Criadores só podem alterar a própria capa."});
 const timestamp=Math.floor(Date.now()/1000),folder="myfans/"+targetId+"/cover",params="folder="+folder+"&timestamp="+timestamp+"&type=upload",signature=crypto.createHash("sha1").update(params+process.env.CLOUDINARY_API_SECRET).digest("hex");
 res.json({cloudName:process.env.CLOUDINARY_CLOUD_NAME,apiKey:process.env.CLOUDINARY_API_KEY,timestamp,folder,deliveryType:"upload",signature,creatorId:req.user.role==="admin"?targetId:undefined});
}));
app.post("/api/profile/cover/complete",auth,allowRoles("creator","admin"),asyncRoute(async(req,res)=>{
 if(!cloudinaryReady())return res.status(503).json({error:"Cloudinary não configurado."});
 const d=z.object({publicId:z.string().min(1).max(500),secureUrl:z.string().url().max(2000),version:z.string().min(1).max(20),signature:z.string().regex(/^[a-f0-9]{40}$/),creatorId:z.string().uuid().optional()}).strict().parse(req.body);
 const expected=crypto.createHash("sha1").update("public_id="+d.publicId+"&version="+d.version+process.env.CLOUDINARY_API_SECRET).digest("hex");
 if(!crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(d.signature)))return res.status(400).json({error:"Assinatura de imagem inválida."});
 let targetId=req.user.id;
 if(req.user.role==="admin"&&d.creatorId){const target=await pool.query("SELECT id FROM users WHERE id=$1 AND role='creator' AND status='active'",[d.creatorId]);if(!target.rows[0])return res.status(404).json({error:"Criador ativo não encontrado."});targetId=target.rows[0].id}
 else if(req.user.role==="creator"&&d.creatorId&&d.creatorId!==req.user.id)return res.status(403).json({error:"Criadores só podem alterar a própria capa."});
 if(!d.publicId.startsWith("myfans/"+targetId+"/cover/"))return res.status(403).json({error:"Imagem não pertence ao perfil selecionado."});
 let rows;
 if(req.user.role==="creator"||d.creatorId){({rows}=await pool.query("UPDATE creator_profiles SET cover_url=$1,cover_public_id=$2,updated_at=NOW() WHERE user_id=$3 RETURNING cover_url",[d.secureUrl,d.publicId,targetId]));if(!rows[0])return res.status(404).json({error:"Perfil de criador não encontrado."})}
 else{({rows}=await pool.query("UPDATE users SET cover_url=$1,cover_public_id=$2 WHERE id=$3 RETURNING cover_url",[d.secureUrl,d.publicId,req.user.id]));if(!rows[0])return res.status(404).json({error:"Conta administrativa não encontrada."})}
 res.json({coverUrl:rows[0].cover_url,creatorId:d.creatorId||null});
}));
app.get("/api/creators", asyncRoute(async (_req,res) => {
  const { rows } = await pool.query(`SELECT u.id,u.display_name,p.slug,p.bio,COALESCE(NULLIF(p.avatar_url,''),u.avatar_url) AS avatar_url,COALESCE(NULLIF(p.cover_url,''),u.cover_url) AS cover_url,p.monthly_price_cents,p.call_price_cents,p.is_verified,
    EXISTS(SELECT 1 FROM creator_mp_accounts mpa WHERE mpa.creator_id=u.id) AS mp_connected,
    (SELECT COUNT(*) FROM subscriptions s WHERE s.creator_id=u.id AND s.status='active')::int AS subscribers
    FROM users u JOIN creator_profiles p ON p.user_id=u.id WHERE u.status='active' ORDER BY p.is_verified DESC,u.created_at DESC LIMIT 60`);
  res.json({ creators:rows });
}));
app.get("/api/favorites",auth,allowRoles("fan","admin"),asyncRoute(async(req,res)=>{
 const {rows}=await pool.query(`SELECT u.id,u.display_name,p.slug,p.bio,COALESCE(NULLIF(p.avatar_url,''),u.avatar_url) AS avatar_url,COALESCE(NULLIF(p.cover_url,''),u.cover_url) AS cover_url,p.monthly_price_cents,p.call_price_cents,p.is_verified,f.created_at AS favorited_at FROM creator_favorites f JOIN users u ON u.id=f.creator_id JOIN creator_profiles p ON p.user_id=u.id WHERE f.user_id=$1 AND u.status='active' ORDER BY f.created_at DESC`,[req.user.id]);
 res.json({favorites:rows});
}));
app.post("/api/favorites/:creatorId",auth,allowRoles("fan","admin"),asyncRoute(async(req,res)=>{
 const creator=await pool.query("SELECT u.id FROM users u JOIN creator_profiles p ON p.user_id=u.id WHERE u.id=$1 AND u.role='creator' AND u.status='active'",[req.params.creatorId]);
 if(!creator.rows[0])return res.status(404).json({error:"Criador não encontrado."});
 if(creator.rows[0].id===req.user.id)return res.status(400).json({error:"Não é possível favoritar o próprio perfil."});
 await pool.query("INSERT INTO creator_favorites(user_id,creator_id) VALUES($1,$2) ON CONFLICT(user_id,creator_id) DO NOTHING",[req.user.id,req.params.creatorId]);
 res.status(201).json({favorited:true,creatorId:req.params.creatorId});
}));
app.delete("/api/favorites/:creatorId",auth,allowRoles("fan","admin"),asyncRoute(async(req,res)=>{
 await pool.query("DELETE FROM creator_favorites WHERE user_id=$1 AND creator_id=$2",[req.user.id,req.params.creatorId]);
 res.json({favorited:false,creatorId:req.params.creatorId});
}));
app.get("/api/creators/:slug", asyncRoute(async (req,res) => {
  const { rows } = await pool.query(`SELECT u.id,u.display_name,p.slug,p.bio,COALESCE(NULLIF(p.avatar_url,''),u.avatar_url) AS avatar_url,COALESCE(NULLIF(p.cover_url,''),u.cover_url) AS cover_url,p.monthly_price_cents,p.is_verified
    FROM users u JOIN creator_profiles p ON p.user_id=u.id WHERE p.slug=$1 AND u.status='active'`, [req.params.slug]);
  if (!rows[0]) return res.status(404).json({ error:"Criador não encontrado." });
  res.json({ creator:rows[0] });
}));
app.get("/api/creator/profile",auth,role("creator"),asyncRoute(async(req,res)=>{const q=await pool.query("SELECT bio,monthly_price_cents,call_price_cents,avatar_url,cover_url FROM creator_profiles WHERE user_id=$1",[req.user.id]);res.json({profile:q.rows[0]||null})}));
app.patch("/api/creator/profile", auth, role("creator"), asyncRoute(async (req,res) => {
  const data=z.object({ bio:z.string().max(1000).optional(), monthlyPriceCents:z.number().int().min(500).max(1000000).optional(), callPriceCents:z.number().int().min(0).max(100000000).refine(v=>v===0||v>=100).optional(), avatarUrl:z.string().url().max(2000).optional(), coverUrl:z.string().url().max(2000).optional() }).parse(req.body);
  const fields=[], values=[]; let i=1;
  for (const [key,col] of [["bio","bio"],["monthlyPriceCents","monthly_price_cents"],["callPriceCents","call_price_cents"],["avatarUrl","avatar_url"],["coverUrl","cover_url"]]) if (data[key] !== undefined) { fields.push(col+"=$"+i++); values.push(data[key]); }
  if (!fields.length) return res.status(400).json({error:"Nenhuma alteração enviada."});
  values.push(req.user.id);
  const { rows }=await pool.query("UPDATE creator_profiles SET "+fields.join(",")+",updated_at=NOW() WHERE user_id=$"+i+" RETURNING *",values);
  res.json({profile:rows[0]});
}));
app.get("/api/posts", asyncRoute(async (req,res) => {
  const userId = req.headers.authorization ? (()=>{try{return jwt.verify(req.headers.authorization.replace(/^Bearer\s+/i,""),process.env.JWT_SECRET).sub}catch{return null}})() : null;
  const { rows } = await pool.query(`SELECT p.id,p.caption,p.visibility,p.price_cents,p.created_at,u.id AS creator_id,u.display_name,cp.slug,
    cover.public_id AS cover_public_id,cover.resource_type AS cover_resource_type,
    EXISTS(SELECT 1 FROM creator_mp_accounts mpa WHERE mpa.creator_id=p.creator_id) AS creator_mp_connected,
    CASE WHEN (p.price_cents=0 AND (p.visibility='public' OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=p.creator_id AND s.subscriber_id=$1 AND s.status='active'))) OR p.creator_id=$1 OR EXISTS(SELECT 1 FROM content_purchases cpur WHERE cpur.post_id=p.id AND cpur.buyer_id=$1 AND cpur.status='paid') THEN p.media_url ELSE NULL END AS media_url,
    CASE WHEN (p.price_cents=0 AND (p.visibility='public' OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=p.creator_id AND s.subscriber_id=$1 AND s.status='active'))) OR p.creator_id=$1 OR EXISTS(SELECT 1 FROM content_purchases cpur WHERE cpur.post_id=p.id AND cpur.buyer_id=$1 AND cpur.status='paid') THEN p.media_asset_id ELSE NULL END AS media_asset_id,
    CASE WHEN (p.price_cents=0 AND (p.visibility='public' OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=p.creator_id AND s.subscriber_id=$1 AND s.status='active'))) OR p.creator_id=$1 OR EXISTS(SELECT 1 FROM content_purchases cpur WHERE cpur.post_id=p.id AND cpur.buyer_id=$1 AND cpur.status='paid') THEN original.resource_type ELSE NULL END AS media_resource_type,
    CASE WHEN (p.price_cents=0 AND (p.visibility='public' OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=p.creator_id AND s.subscriber_id=$1 AND s.status='active'))) OR p.creator_id=$1 OR EXISTS(SELECT 1 FROM content_purchases cpur WHERE cpur.post_id=p.id AND cpur.buyer_id=$1 AND cpur.status='paid') THEN true ELSE false END AS can_view
    FROM posts p JOIN users u ON u.id=p.creator_id JOIN creator_profiles cp ON cp.user_id=u.id
    LEFT JOIN media_assets cover ON cover.id=p.cover_asset_id AND cover.is_public_preview=TRUE
    LEFT JOIN media_assets original ON original.id=p.media_asset_id
    WHERE p.status='published' ORDER BY p.created_at DESC`,[userId]);
  res.json({posts:rows.map(p=>{const owns=p.creator_id===userId,canView=Boolean(p.can_view)&&(owns||Boolean(p.creator_mp_connected));return {...p,media_url:canView?p.media_url:null,media_asset_id:canView?p.media_asset_id:null,media_resource_type:canView?p.media_resource_type:null,can_view:canView,creator_mp_connected:Boolean(p.creator_mp_connected),cover_url:p.cover_public_id&&cloudinaryReady()?cloudinary.url(p.cover_public_id,{secure:true,type:"upload",resource_type:p.cover_resource_type||"image"}):null}})});
}));
app.post("/api/posts", auth, role("creator"), asyncRoute(async (req,res) => {
  const data=z.object({ caption:z.string().trim().min(1).max(3000), visibility:z.enum(["public","subscribers"]), priceCents:z.number().int().min(0).max(100000000).refine(v=>v===0||v>=100,"O preço avulso mínimo é R$ 1,00."), mediaUrl:z.string().url().max(2000).optional(),mediaAssetId:z.string().uuid().optional(),coverAssetId:z.string().uuid().optional() }).parse(req.body);
  if(data.coverAssetId&&!data.mediaAssetId)return res.status(400).json({error:"A capa precisa estar vinculada a um arquivo original."});
  if(data.mediaAssetId){const asset=await pool.query("SELECT id FROM media_assets WHERE id=$1 AND owner_id=$2 AND is_public_preview=FALSE",[data.mediaAssetId,req.user.id]);if(!asset.rowCount)return res.status(403).json({error:"Arquivo original não pertence a este criador."});}
  if(data.coverAssetId){const cover=await pool.query("SELECT id FROM media_assets WHERE id=$1 AND owner_id=$2 AND is_public_preview=TRUE AND resource_type='image'",[data.coverAssetId,req.user.id]);if(!cover.rowCount)return res.status(403).json({error:"A capa deve ser uma imagem enviada por este criador."});}
  const { rows }=await pool.query("INSERT INTO posts(creator_id,caption,visibility,price_cents,media_url,media_asset_id,cover_asset_id) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,caption,visibility,price_cents,created_at,media_asset_id,cover_asset_id",[req.user.id,data.caption,data.visibility,data.priceCents,data.mediaUrl||null,data.mediaAssetId||null,data.coverAssetId||null]);
  res.status(201).json({post:rows[0]});
}));
app.post("/api/subscriptions/request", auth, role("fan"), asyncRoute(async (req,res) => {
  const data=z.object({creatorId:z.string().uuid()}).parse(req.body);
  if (data.creatorId===req.user.id) return res.status(400).json({error:"Não é possível assinar o próprio perfil."});
  const {rows}=await pool.query("SELECT monthly_price_cents FROM creator_profiles WHERE user_id=$1",[data.creatorId]);
  if (!rows[0]) return res.status(404).json({error:"Criador não encontrado."});
  const connected=await pool.query("SELECT 1 FROM creator_mp_accounts WHERE creator_id=$1",[data.creatorId]);
  if(!connected.rowCount)return res.status(409).json({error:"Este criador ainda não conectou o Mercado Pago. O perfil permanece visível, mas assinaturas e acesso a conteúdo estão indisponíveis."});
  const result=await pool.query(`INSERT INTO subscriptions(creator_id,subscriber_id,status,price_cents) VALUES($1,$2,'pending_payment',$3)
    ON CONFLICT(creator_id,subscriber_id) DO UPDATE SET status='pending_payment',price_cents=EXCLUDED.price_cents,updated_at=NOW()
    RETURNING id,status,price_cents`,[data.creatorId,req.user.id,rows[0].monthly_price_cents]);
  res.status(202).json({subscription:result.rows[0],message:"Solicitação registrada. A assinatura só será ativada após confirmação real do pagamento pelo provedor."});
}));
app.get("/api/admin/summary",auth,role("admin"),asyncRoute(async (_req,res)=>{
  const [users,creators,fans,posts,pending,approved,revenue,payouts]=await Promise.all([
    pool.query("SELECT COUNT(*)::int AS total FROM users"),
    pool.query("SELECT COUNT(*)::int AS total FROM users WHERE role='creator'"),
    pool.query("SELECT COUNT(*)::int AS total FROM users WHERE role='fan'"),
    pool.query("SELECT COUNT(*)::int AS total FROM posts WHERE status='published'"),
    pool.query("SELECT COUNT(*)::int AS total FROM subscriptions WHERE status='pending_payment'"),
    pool.query("SELECT COUNT(*)::int AS total FROM payment_transactions WHERE status='approved'"),
    pool.query("SELECT COALESCE(SUM(amount_cents),0)::bigint AS total FROM payment_transactions WHERE status='approved'"),
    pool.query("SELECT COUNT(*)::int AS total FROM payout_requests WHERE status IN ('requested','processing')")
  ]);
  res.json({users:users.rows[0].total,creators:creators.rows[0].total,fans:fans.rows[0].total,posts:posts.rows[0].total,pendingPayments:pending.rows[0].total,approvedPayments:approved.rows[0].total,approvedRevenueCents:Number(revenue.rows[0].total),pendingPayouts:payouts.rows[0].total});
}));

app.get("/api/admin/commission",auth,role("admin"),asyncRoute(async(_req,res)=>{const percent=await mpCommissionPercent();res.json({commissionPercent:percent,min:0,max:50})}));
app.patch("/api/admin/commission",auth,role("admin"),asyncRoute(async(req,res)=>{const d=z.object({commissionPercent:z.number().min(0).max(50)}).strict().parse(req.body);await pool.query("INSERT INTO platform_settings(key,value,updated_at) VALUES('commission_percent',$1::text,NOW()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=NOW()",[String(d.commissionPercent)]);res.json({updated:true,commissionPercent:d.commissionPercent})}));
app.get("/api/admin/users",auth,role("admin"),asyncRoute(async(_req,res)=>{const q=await pool.query("SELECT id,email,display_name,role,status,verification_status,admin_access_granted,created_at FROM users ORDER BY created_at DESC LIMIT 1000");res.json({users:q.rows})}));

app.delete("/api/admin/users/:id",auth,role("admin"),asyncRoute(async(req,res)=>{
 if(req.params.id===req.user.id)return res.status(400).json({error:"O administrador não pode excluir a própria conta."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const found=await client.query("SELECT id,role FROM users WHERE id=$1 FOR UPDATE",[req.params.id]);
  if(!found.rowCount||found.rows[0].role==="admin"){await client.query("ROLLBACK");return res.status(404).json({error:"Conta não encontrada ou protegida."});}
  const cloudAssets=await client.query("SELECT public_id,resource_type,CASE WHEN is_public_preview THEN 'upload' ELSE 'authenticated' END AS delivery_type FROM media_assets WHERE owner_id=$1 UNION ALL SELECT document_public_id,'image','authenticated' FROM identity_reviews WHERE user_id=$1 UNION ALL SELECT avatar_public_id,'image','upload' FROM users WHERE id=$1 AND avatar_public_id IS NOT NULL",[req.params.id]);
  const financial=await client.query("SELECT COALESCE((SELECT jsonb_agg(to_jsonb(t)-'user_id') FROM payment_transactions t WHERE t.user_id=$1 OR t.creator_id=$1),'[]'::jsonb) AS transactions,COALESCE((SELECT jsonb_agg(jsonb_build_object('amount_cents',p.amount_cents,'status',p.status,'created_at',p.created_at)) FROM payout_requests p WHERE p.creator_id=$1),'[]'::jsonb) AS payouts,COALESCE((SELECT jsonb_agg(jsonb_build_object('amount_cents',c.amount_cents,'commission_cents',c.commission_cents,'status',c.status,'created_at',c.created_at)) FROM content_purchases c WHERE c.buyer_id=$1 OR c.creator_id=$1),'[]'::jsonb) AS purchases",[req.params.id]);
  await client.query("INSERT INTO deleted_account_audit(former_user_id,former_role,financial_records) VALUES($1,$2,$3::jsonb)",[req.params.id,found.rows[0].role,JSON.stringify(financial.rows[0])]);
  await client.query("DELETE FROM content_purchases WHERE buyer_id=$1 OR creator_id=$1",[req.params.id]);
  await client.query("DELETE FROM site_promotions WHERE media_asset_id IN (SELECT id FROM media_assets WHERE owner_id=$1)",[req.params.id]);
  await client.query("DELETE FROM users WHERE id=$1",[req.params.id]);
  await client.query("COMMIT");if(cloudinaryReady())await Promise.allSettled(cloudAssets.rows.map(a=>cloudinary.uploader.destroy(a.public_id,{resource_type:a.resource_type,type:a.delivery_type})));res.json({deleted:true,message:"Conta excluída definitivamente. Mídias e documentos foram enviados para remoção, e o histórico financeiro essencial foi arquivado."});
 }catch(e){await client.query("ROLLBACK");throw e;}finally{client.release();}
}));

app.patch("/api/admin/users/:id",auth,role("admin"),asyncRoute(async(req,res)=>{const d=z.object({status:z.enum(["active","suspended"])}).strict().parse(req.body);if(req.params.id===req.user.id)return res.status(400).json({error:"Você não pode suspender sua própria conta."});const q=await pool.query("UPDATE users SET status=$1 WHERE id=$2 AND role<>'admin' RETURNING id,status",[d.status,req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Conta não encontrada ou protegida."});res.json({updated:true,user:q.rows[0]})}));
app.patch("/api/admin/users/:id/access",auth,role("admin"),asyncRoute(async(req,res)=>{const d=z.object({enabled:z.boolean()}).strict().parse(req.body);const q=await pool.query("UPDATE users SET admin_access_granted=$1 WHERE id=$2 AND role='creator' RETURNING id,email,verification_status,admin_access_granted",[d.enabled,req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Conta de criador não encontrada."});res.json({updated:true,user:q.rows[0],message:d.enabled?"Acesso manual liberado. A identidade continua pendente e funções financeiras permanecem bloqueadas.":"Liberação manual revogada."})}));
app.get("/api/admin/posts",auth,role("admin"),asyncRoute(async(_req,res)=>{const q=await pool.query("SELECT p.id,p.caption,p.visibility,p.status,p.created_at,u.display_name FROM posts p JOIN users u ON u.id=p.creator_id ORDER BY p.created_at DESC LIMIT 500");res.json({posts:q.rows})}));
app.patch("/api/admin/posts/:id",auth,role("admin"),asyncRoute(async(req,res)=>{const d=z.object({status:z.enum(["removed","published"])}).strict().parse(req.body);const q=await pool.query("UPDATE posts SET status=$1 WHERE id=$2 RETURNING id,status",[d.status,req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Publicação não encontrada."});res.json({updated:true})}));
app.get("/api/admin/payments",auth,role("admin"),asyncRoute(async(_req,res)=>{const q=await pool.query("SELECT t.id,t.user_id,t.creator_id,t.amount_cents,t.provider,t.payment_method,t.status,t.metadata,t.created_at,u.display_name AS payer_name,c.display_name AS creator_name FROM payment_transactions t LEFT JOIN users u ON u.id=t.user_id LEFT JOIN users c ON c.id=t.creator_id ORDER BY t.created_at DESC LIMIT 1000");res.json({payments:q.rows})}));

app.get("/api/admin/mercadopago/oauth-attempts",auth,role("admin"),asyncRoute(async(_req,res)=>{
 await pool.query(`UPDATE mercadopago_oauth_attempts SET status='failed',stage='authorization_timeout',failure_code='callback_not_received',failure_message='Nenhum retorno do Mercado Pago foi recebido em 10 minutos; o provedor não informou a causa.',finished_at=NOW() WHERE status='started' AND started_at<NOW()-INTERVAL '10 minutes'`);
 const q=await pool.query(`SELECT a.id,a.creator_id AS user_id,u.display_name,u.email,a.status,a.stage,a.failure_code,a.failure_message,a.provider_error_code,a.provider_http_status,a.started_at,a.finished_at FROM mercadopago_oauth_attempts a LEFT JOIN users u ON u.id=a.creator_id ORDER BY a.started_at DESC LIMIT 200`);
 res.json({attempts:q.rows});
}));

app.get("/api/admin/payouts",auth,role("admin"),asyncRoute(async(_req,res)=>{const q=await pool.query("SELECT p.id,p.creator_id,p.amount_cents,p.pix_key,p.status,p.created_at,u.display_name FROM payout_requests p JOIN users u ON u.id=p.creator_id ORDER BY p.created_at DESC LIMIT 500");res.json({payouts:q.rows})}));
app.patch("/api/admin/payouts/:id",auth,role("admin"),asyncRoute(async(req,res)=>{const d=z.object({status:z.enum(["processing","paid","rejected"])}).strict().parse(req.body);const q=await pool.query("UPDATE payout_requests SET status=$1,updated_at=NOW() WHERE id=$2 RETURNING id,status",[d.status,req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Solicitação de saque não encontrada."});res.json({updated:true,payout:q.rows[0]})}));

app.get("/api/site-promotions",asyncRoute(async(_req,res)=>{
 const {rows}=await pool.query("SELECT p.id,p.title,p.description,p.placement,p.link_url,p.sort_order,m.public_id,m.resource_type FROM site_promotions p JOIN media_assets m ON m.id=p.media_asset_id WHERE p.is_active=TRUE ORDER BY p.sort_order ASC,p.created_at DESC");
 res.json({promotions:rows.map(p=>({...p,media_url:cloudinaryReady()?cloudinary.url(p.public_id,{secure:true,type:"upload",resource_type:p.resource_type}):null}))});
}));
app.get("/api/admin/promotions",auth,role("admin"),asyncRoute(async(_req,res)=>{
 const {rows}=await pool.query("SELECT p.id,p.title,p.description,p.placement,p.link_url,p.is_active,p.sort_order,p.media_asset_id,m.resource_type,m.public_id FROM site_promotions p JOIN media_assets m ON m.id=p.media_asset_id ORDER BY p.created_at DESC");res.json({promotions:rows});
}));
app.post("/api/admin/promotions/media/sign",auth,role("admin"),asyncRoute(async(req,res)=>{
 if(!cloudinaryReady())return res.status(503).json({error:"Configure o Cloudinary no Render antes de enviar imagens e vídeos."});
 const d=z.object({resourceType:z.enum(["image","video"]).default("image")}).parse(req.body||{}),timestamp=Math.floor(Date.now()/1000),folder="myfans/site-promotions/"+req.user.id,deliveryType="upload",params="folder="+folder+"&timestamp="+timestamp+"&type="+deliveryType,signature=crypto.createHash("sha1").update(params+process.env.CLOUDINARY_API_SECRET).digest("hex");
 res.json({cloudName:process.env.CLOUDINARY_CLOUD_NAME,apiKey:process.env.CLOUDINARY_API_KEY,timestamp,folder,resourceType:d.resourceType,deliveryType,signature});
}));
app.post("/api/admin/promotions/media/complete",auth,role("admin"),asyncRoute(async(req,res)=>{
 if(!cloudinaryReady())return res.status(503).json({error:"Cloudinary não configurado."});
 const d=z.object({publicId:z.string().min(1).max(500),secureUrl:z.string().url().max(2000),version:z.string().regex(/^\d+$/),signature:z.string().regex(/^[a-f0-9]{40}$/),resourceType:z.enum(["image","video"])}).parse(req.body),expected=crypto.createHash("sha1").update("public_id="+d.publicId+"&version="+d.version+process.env.CLOUDINARY_API_SECRET).digest("hex");
 if(!crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(d.signature)))return res.status(400).json({error:"Assinatura de mídia inválida."});
 if(!d.publicId.startsWith("myfans/site-promotions/"+req.user.id+"/"))return res.status(403).json({error:"Arquivo não pertence à administração."});
 const {rows}=await pool.query("INSERT INTO media_assets(owner_id,public_id,secure_url,resource_type) VALUES($1,$2,$3,$4) RETURNING id,resource_type",[req.user.id,d.publicId,d.secureUrl,d.resourceType]);res.status(201).json({asset:{id:rows[0].id,resourceType:rows[0].resource_type}});
}));
app.post("/api/admin/promotions",auth,role("admin"),asyncRoute(async(req,res)=>{
 const d=z.object({mediaAssetId:z.string().uuid(),title:z.string().trim().min(2).max(160),description:z.string().max(500).optional(),placement:z.enum(["header","hero","sidebar_left","sidebar_right","footer"]),linkUrl:z.string().url().max(2000).optional().or(z.literal("")),sortOrder:z.number().int().min(0).max(999).default(0)}).parse(req.body),asset=await pool.query("SELECT id FROM media_assets WHERE id=$1 AND owner_id=$2",[d.mediaAssetId,req.user.id]);
 if(!asset.rowCount)return res.status(404).json({error:"Mídia administrativa não encontrada."});
 const {rows}=await pool.query("INSERT INTO site_promotions(media_asset_id,title,description,placement,link_url,sort_order) VALUES($1,$2,$3,$4,$5,$6) RETURNING *",[d.mediaAssetId,d.title,d.description||"",d.placement,d.linkUrl||null,d.sortOrder]);res.status(201).json({promotion:rows[0]});
}));
app.patch("/api/admin/promotions/:id",auth,role("admin"),asyncRoute(async(req,res)=>{
 const d=z.object({title:z.string().trim().min(2).max(160).optional(),description:z.string().max(500).optional(),placement:z.enum(["header","hero","sidebar_left","sidebar_right","footer"]).optional(),linkUrl:z.string().url().max(2000).nullable().optional(),isActive:z.boolean().optional(),sortOrder:z.number().int().min(0).max(999).optional()}).strict().parse(req.body),fields=[],values=[];
 for(const [key,col] of [["title","title"],["description","description"],["placement","placement"],["linkUrl","link_url"],["isActive","is_active"],["sortOrder","sort_order"]])if(d[key]!==undefined){values.push(d[key]);fields.push(col+"=$"+values.length)}
 if(!fields.length)return res.status(400).json({error:"Nenhuma alteração informada."});values.push(req.params.id);const q=await pool.query("UPDATE site_promotions SET "+fields.join(",")+",updated_at=NOW() WHERE id=$"+values.length+" RETURNING id",values);if(!q.rowCount)return res.status(404).json({error:"Divulgação não encontrada."});res.json({updated:true});
}));
app.delete("/api/admin/promotions/:id",auth,role("admin"),asyncRoute(async(req,res)=>{const q=await pool.query("DELETE FROM site_promotions WHERE id=$1 RETURNING id",[req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Divulgação não encontrada."});res.json({deleted:true})}));

app.post("/api/admin/bootstrap",rateLimit({windowMs:3600000,limit:5}),asyncRoute(async(req,res)=>{
  if (!process.env.ADMIN_BOOTSTRAP_TOKEN || req.headers["x-bootstrap-token"]!==process.env.ADMIN_BOOTSTRAP_TOKEN) return res.status(403).json({error:"Bootstrap não autorizado."});
  const d=z.object({email:z.string().email(),password:z.string().min(14).max(100),displayName:z.string().min(2).max(60)}).parse(req.body);
  const hash=await bcrypt.hash(d.password,12);
  const {rows}=await pool.query(`INSERT INTO users(email,password_hash,display_name,role,birth_date,terms_accepted_at)
    VALUES($1,$2,$3,'admin','1990-01-01',NOW()) ON CONFLICT(email) DO UPDATE SET role='admin' RETURNING id,email,display_name,role`,[d.email.toLowerCase(),hash,d.displayName]);
  res.status(201).json({user:rows[0]});
}));

const crypto = require("crypto");
const { RtcTokenBuilder, Role: AgoraRole } = require("./lib/agora/src/RtcTokenBuilder2");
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
  const d=z.object({resourceType:z.enum(["image","video"]).default("image"),purpose:z.enum(["original","cover"]).default("original")}).parse(req.body||{});
  if(d.purpose==="cover"&&d.resourceType!=="image")return res.status(400).json({error:"A capa deve ser uma imagem."});
  const timestamp=Math.floor(Date.now()/1000), folder=d.purpose==="cover"?"myfans/"+req.user.id+"/covers":"myfans/"+req.user.id;
  const deliveryType=d.purpose==="cover"?"upload":"authenticated";
  const params="folder="+folder+"&timestamp="+timestamp+"&type="+deliveryType;
  const signature=crypto.createHash("sha1").update(params+process.env.CLOUDINARY_API_SECRET).digest("hex");
  res.json({cloudName:process.env.CLOUDINARY_CLOUD_NAME,apiKey:process.env.CLOUDINARY_API_KEY,timestamp,folder,resourceType:d.resourceType,deliveryType,signature});
}));
app.post("/api/media/complete",auth,role("creator"),asyncRoute(async(req,res)=>{
  if(!cloudinaryReady()) return res.status(503).json({error:"Cloudinary ainda não foi configurado."});
  const d=z.object({publicId:z.string().min(1).max(500),secureUrl:z.string().url().max(2000),version:z.string().regex(/^\d+$/),signature:z.string().regex(/^[a-f0-9]{40}$/),resourceType:z.enum(["image","video"]),purpose:z.enum(["original","cover"]).default("original")}).parse(req.body);
  if(d.purpose==="cover"&&d.resourceType!=="image")return res.status(400).json({error:"A capa deve ser uma imagem."});
  const expected=crypto.createHash("sha1").update("public_id="+d.publicId+"&version="+d.version+process.env.CLOUDINARY_API_SECRET).digest("hex");
  if(!crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(d.signature))) return res.status(400).json({error:"Assinatura de mídia inválida."});
  const expectedFolder=d.purpose==="cover"?"myfans/"+req.user.id+"/covers/":"myfans/"+req.user.id+"/";
  if(!d.publicId.startsWith(expectedFolder)) return res.status(403).json({error:"Arquivo não pertence a este criador ou finalidade."});
  const isPreview=d.purpose==="cover";
  const {rows}=await pool.query("INSERT INTO media_assets(owner_id,public_id,secure_url,resource_type,is_public_preview) VALUES($1,$2,$3,$4,$5) RETURNING id,public_id,secure_url,resource_type,created_at",[req.user.id,d.publicId,d.secureUrl,d.resourceType,isPreview]);
  res.status(201).json({asset:{id:rows[0].id,resourceType:rows[0].resource_type,createdAt:rows[0].created_at}});
}));
app.get("/api/media/:id/delivery",auth,asyncRoute(async(req,res)=>{
 const {rows}=await pool.query("SELECT ma.id,ma.owner_id,ma.public_id,ma.resource_type,ma.is_public_preview,p.creator_id,p.visibility FROM media_assets ma LEFT JOIN posts p ON p.media_asset_id=ma.id AND p.status='published' WHERE ma.id=$1",[req.params.id]);
 const asset=rows[0];if(!asset)return res.status(404).json({error:"Mídia não encontrada."});
 if(asset.is_public_preview)return res.status(400).json({error:"Esta é uma capa pública; não é o arquivo original."});
	 if(!process.env.CLOUDINARY_AUTH_TOKEN_KEY)return res.status(503).json({error:"Configure CLOUDINARY_AUTH_TOKEN_KEY para liberar mídia privada com validade curta."});
	 let allowed=asset.owner_id===req.user.id;
	 if(!allowed&&asset.creator_id){const connected=await pool.query("SELECT 1 FROM creator_mp_accounts WHERE creator_id=$1",[asset.creator_id]);if(!connected.rowCount)return res.status(403).json({error:"O criador ainda não conectou o Mercado Pago; a publicação está visível, mas o conteúdo ainda não está liberado."});}
	 if(!allowed&&asset.creator_id){const post=await pool.query("SELECT id,price_cents,visibility FROM posts WHERE media_asset_id=$1 AND creator_id=$2 AND status='published'",[asset.id,asset.creator_id]);if(post.rows[0]){const p=post.rows[0];allowed=(Number(p.price_cents||0)===0&&(p.visibility==="public"||(p.visibility==="subscribers"&&await isMember(asset.creator_id,req.user.id))))||Boolean((await pool.query("SELECT 1 FROM content_purchases WHERE post_id=$1 AND buyer_id=$2 AND status='paid'",[p.id,req.user.id])).rowCount)}}
	 if(!allowed)return res.status(403).json({error:"Você não tem acesso a esta mídia."});
	 const url=cloudinary.url(asset.public_id,{secure:true,sign_url:true,type:"authenticated",resource_type:asset.resource_type,auth_token:{key:process.env.CLOUDINARY_AUTH_TOKEN_KEY,duration:300}});
 res.json({url,expiresIn:300});
}));

app.get("/api/agora/token",auth,asyncRoute(async(req,res)=>{
 const appId=String(process.env.AGORA_APP_ID||"").trim();
 const appCertificate=String(process.env.AGORA_APP_CERTIFICATE||"").trim();
 if(!appId||!appCertificate)return res.status(503).json({error:"A integração Agora ainda não está completa no servidor. Confira AGORA_APP_ID e AGORA_APP_CERTIFICATE no Render."});
 const kind=String(req.query.kind||"");
 const resourceId=String(req.query.id||"");
 if(!["call","live"].includes(kind)||!z.string().uuid().safeParse(resourceId).success)return res.status(400).json({error:"Sala de comunicação inválida."});
 let channelName,tokenRole=AgoraRole.PUBLISHER;
 if(kind==="call"){
  const q=await pool.query("SELECT * FROM call_sessions WHERE id=$1 AND (creator_id=$2 OR fan_id=$2)",[resourceId,req.user.id]);
  const call=q.rows[0];
  if(!call)return res.status(404).json({error:"Chamada não encontrada ou sem autorização."});
  if(!["accepted","live"].includes(call.status))return res.status(409).json({error:"A chamada ainda não foi aceite pelo criador."});
  if(Number(call.price_cents||0)>0){
   const paid=await pool.query("SELECT 1 FROM content_purchases WHERE call_id=$1 AND buyer_id=$2 AND status='paid' LIMIT 1",[resourceId,req.user.id]);
   if(!paid.rowCount)return res.status(402).json({error:"O pagamento da chamada ainda não foi confirmado."});
  }
  channelName="myfans_call_"+resourceId.replace(/-/g,"");
 }else{
  const q=await pool.query("SELECT id,creator_id,status FROM live_sessions WHERE id=$1 AND status='live'",[resourceId]);
  const live=q.rows[0];
  if(!live)return res.status(404).json({error:"A transmissão já terminou ou não existe."});
  const member=await pool.query("SELECT 1 FROM live_participants WHERE live_id=$1 AND user_id=$2",[resourceId,req.user.id]);
  if(!member.rowCount)return res.status(403).json({error:"Entre na transmissão antes de obter o token."});
  if(live.creator_id!==req.user.id)tokenRole=AgoraRole.SUBSCRIBER;
  channelName="myfans_live_"+resourceId.replace(/-/g,"");
 }
 const uid=(Number.parseInt(crypto.createHash("sha256").update(String(req.user.id)).digest("hex").slice(0,8),16)>>>0)||1;
 const token=RtcTokenBuilder.buildTokenWithUid(appId,appCertificate,channelName,uid,tokenRole,3600,3600);
 res.set("Cache-Control","no-store");
 res.json({appId,channel:channelName,token,uid,expiresIn:3600});
}));

app.post("/api/calls",auth,asyncRoute(async(req,res)=>{
  const d=z.object({creatorId:z.string().uuid(),mediaMode:z.enum(["audio","video"]).default("video")}).parse(req.body);
  const creator=await pool.query("SELECT id,role FROM users WHERE id=$1 AND status='active'",[d.creatorId]);
  if(!creator.rows[0] || creator.rows[0].role!=="creator" || req.user.role!=="fan") return res.status(400).json({error:"Chamada deve ser solicitada a um criador."});
  if(!(await isMember(d.creatorId,req.user.id))) return res.status(403).json({error:"É necessária uma assinatura ativa."});
  const profile=await pool.query("SELECT call_price_cents FROM creator_profiles WHERE user_id=$1",[d.creatorId]);const callPrice=Number(profile.rows[0]?.call_price_cents||0);const {rows}=await pool.query("INSERT INTO call_sessions(creator_id,fan_id,price_cents,media_mode) VALUES($1,$2,$3,$4) RETURNING id,creator_id,fan_id,price_cents,media_mode,status,created_at",[d.creatorId,req.user.id,callPrice,d.mediaMode]);
  res.status(201).json({call:rows[0]});
}));
app.get("/api/calls",auth,asyncRoute(async(req,res)=>{
 const field=req.user.role==="creator"?"creator_id":"fan_id";
 const {rows}=await pool.query("SELECT c.id,c.creator_id,c.fan_id,c.status,c.media_mode,c.created_at,u.display_name AS other_name FROM call_sessions c JOIN users u ON u.id=CASE WHEN c.creator_id=$1 THEN c.fan_id ELSE c.creator_id END WHERE c."+field+"=$1 AND c.status IN ('requested','accepted','live') ORDER BY c.created_at DESC LIMIT 50",[req.user.id]);
 res.json({calls:rows});
}));
app.get("/api/calls/ice-config",auth,(req,res)=>{
 // Free mode: STUN only. No media relay or metered TURN provider is contacted.
 res.json({iceServers:[{urls:"stun:stun.l.google.com:19302"},{urls:"stun:stun1.l.google.com:19302"}],turnConfigured:false,connectionMode:"direct"});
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
  if(d.status==="accepted" && req.user.id!==c.creator_id) return res.status(403).json({error:"Somente o criador pode aceitar."});if(d.status==="accepted"&&Number(c.price_cents||0)>0){const paid=await pool.query("SELECT 1 FROM content_purchases WHERE call_id=$1 AND status='paid'",[c.id]);if(!paid.rowCount)return res.status(402).json({error:"A chamada particular ainda não foi paga."});}
  const update=await pool.query("UPDATE call_sessions SET status=$1,offer=COALESCE($2,offer),answer=COALESCE($3,answer),updated_at=NOW() WHERE id=$4 RETURNING *",[d.status,d.offer?JSON.stringify(d.offer):null,d.answer?JSON.stringify(d.answer):null,req.params.id]);
  res.json({call:update.rows[0]});
}));
app.post("/api/calls/:id/signals",auth,asyncRoute(async(req,res)=>{
  const c=await pool.query("SELECT id,price_cents FROM call_sessions WHERE id=$1 AND (creator_id=$2 OR fan_id=$2) AND status IN ('accepted','live')",[req.params.id,req.user.id]);
  if(!c.rowCount) return res.status(404).json({error:"Chamada ativa não encontrada."});if(Number(c.rows[0].price_cents||0)>0){const paid=await pool.query("SELECT 1 FROM content_purchases WHERE call_id=$1 AND status='paid'",[req.params.id]);if(!paid.rowCount)return res.status(402).json({error:"Pagamento da chamada pendente."});}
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
 const {rows}=await pool.query(`SELECT l.id,l.creator_id,l.title,l.description,l.visibility,l.ticket_price_cents,l.started_at,u.display_name,
  (SELECT COUNT(*)::int FROM live_participants p WHERE p.live_id=l.id AND p.last_seen_at>NOW()-INTERVAL '2 minutes') AS viewers,
   EXISTS(SELECT 1 FROM content_purchases cpur WHERE cpur.live_id=l.id AND cpur.buyer_id=$1 AND cpur.status='paid') AS has_ticket
  FROM live_sessions l JOIN users u ON u.id=l.creator_id WHERE l.status='live' AND (l.visibility='public' OR l.creator_id=$1 OR EXISTS(SELECT 1 FROM subscriptions s WHERE s.creator_id=l.creator_id AND s.subscriber_id=$1 AND s.status='active'))
  ORDER BY l.started_at DESC LIMIT 50`,[req.user.id]);
 res.json({lives:rows});
}));
app.post("/api/lives",auth,role("creator"),asyncRoute(async(req,res)=>{
 const d=z.object({title:z.string().trim().min(3).max(160),description:z.string().max(1000).optional(),visibility:z.enum(["public","subscribers"]).default("subscribers"),ticketPriceCents:z.number().int().min(0).max(100000000).refine(v=>v===0||v>=100,"O ingresso mínimo é R$ 1,00.")}).parse(req.body);
 const {rows}=await pool.query("INSERT INTO live_sessions(creator_id,title,description,visibility,ticket_price_cents) VALUES($1,$2,$3,$4,$5) RETURNING id,creator_id,title,description,visibility,ticket_price_cents,status,started_at",[req.user.id,d.title,d.description||"",d.visibility,d.ticketPriceCents]);
 await pool.query("INSERT INTO live_participants(live_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING",[rows[0].id,req.user.id]);
 res.status(201).json({live:rows[0]});
}));
app.post("/api/lives/:id/join",auth,asyncRoute(async(req,res)=>{
	 const {rows}=await pool.query("SELECT * FROM live_sessions WHERE id=$1 AND status='live'",[req.params.id]);
	 const live=rows[0]; if(!live)return res.status(404).json({error:"Transmissão não encontrada ou encerrada."});
	 if(live.creator_id!==req.user.id){const connected=await pool.query("SELECT 1 FROM creator_mp_accounts WHERE creator_id=$1",[live.creator_id]);if(!connected.rowCount)return res.status(403).json({error:"O criador ainda não conectou o Mercado Pago; a live está visível, mas o acesso ainda não está liberado."});}
	 if(live.creator_id!==req.user.id && live.visibility!=="public" && !(await isMember(live.creator_id,req.user.id)))return res.status(403).json({error:"Assinatura ativa necessária para assistir."});
	  if(live.creator_id!==req.user.id && Number(live.ticket_price_cents||0)>0){const paid=await pool.query("SELECT 1 FROM content_purchases WHERE live_id=$1 AND buyer_id=$2 AND status='paid'",[live.id,req.user.id]);if(!paid.rowCount)return res.status(402).json({error:"Esta live exige ingresso. Compre o acesso antes de assistir.",ticketPriceCents:live.ticket_price_cents});}
 await pool.query("INSERT INTO live_participants(live_id,user_id) VALUES($1,$2) ON CONFLICT(live_id,user_id) DO UPDATE SET last_seen_at=NOW()",[live.id,req.user.id]);
 res.json({live:{id:live.id,creatorId:live.creator_id,title:live.title,visibility:live.visibility}});
}));

app.post("/api/lives/:id/heartbeat",auth,asyncRoute(async(req,res)=>{
 const q=await pool.query("UPDATE live_participants p SET last_seen_at=NOW() FROM live_sessions l WHERE p.live_id=$1 AND p.user_id=$2 AND l.id=p.live_id AND l.status='live' RETURNING p.live_id",[req.params.id,req.user.id]);
 if(!q.rowCount)return res.status(404).json({error:"Participação na live não encontrada."});
 res.json({ok:true});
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


// Mercado Pago — cobrança em duas etapas, sem split.
const mpBase="https://api.mercadopago.com";
const mpFrontend=()=>process.env.FRONTEND_URL||"https://myfans.netlify.app";
const mpCommissionPercent=async()=>{const q=await pool.query("SELECT value FROM platform_settings WHERE key='commission_percent'");const n=Number(q.rows[0]?.value??process.env.PLATFORM_COMMISSION_PERCENT??10);return Number.isFinite(n)&&n>=0&&n<=50?n:10};
const mpEncrypt=value=>{const key=crypto.createHash("sha256").update(process.env.MP_TOKEN_ENCRYPTION_KEY||"").digest();const iv=crypto.randomBytes(12),c=crypto.createCipheriv("aes-256-gcm",key,iv),data=Buffer.concat([c.update(value,"utf8"),c.final()]);return [iv.toString("base64"),c.getAuthTag().toString("base64"),data.toString("base64")].join(".")};
const mpDecrypt=value=>{const [iv,tag,data]=value.split("."),key=crypto.createHash("sha256").update(process.env.MP_TOKEN_ENCRYPTION_KEY||"").digest(),d=crypto.createDecipheriv("aes-256-gcm",key,Buffer.from(iv,"base64"));d.setAuthTag(Buffer.from(tag,"base64"));return Buffer.concat([d.update(Buffer.from(data,"base64")),d.final()]).toString("utf8")};
const mpRequest=async(path,token,options={})=>{const r=await fetch(mpBase+path,{...options,headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json",...(options.headers||{})}}),d=await r.json().catch(()=>({}));if(!r.ok){const e=new Error(d.message||d.error||"Falha ao comunicar com o Mercado Pago.");e.status=r.status;throw e}return d};
const mpCreatorAccessToken=async creatorId=>{const q=await pool.query("SELECT access_token_enc,refresh_token_enc,expires_at FROM creator_mp_accounts WHERE creator_id=$1",[creatorId]);if(!q.rows[0])throw new Error("Criador ainda não conectou o Mercado Pago.");const a=q.rows[0];if(!a.expires_at||new Date(a.expires_at).getTime()>Date.now()+60000)return mpDecrypt(a.access_token_enc);if(!a.refresh_token_enc)throw new Error("A autorização do Mercado Pago expirou. Reconecte sua conta.");const body={grant_type:"refresh_token",client_id:process.env.MP_CLIENT_ID,client_secret:process.env.MP_CLIENT_SECRET,refresh_token:mpDecrypt(a.refresh_token_enc)};const r=await fetch(mpBase+"/oauth/token",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}),t=await r.json().catch(()=>({}));if(!r.ok||!t.access_token)throw new Error("Não foi possível renovar a autorização Mercado Pago. Reconecte sua conta.");await pool.query("UPDATE creator_mp_accounts SET access_token_enc=$2,refresh_token_enc=$3,expires_at=NOW()+($4::text||' seconds')::interval,updated_at=NOW() WHERE creator_id=$1",[creatorId,mpEncrypt(t.access_token),t.refresh_token?mpEncrypt(t.refresh_token):a.refresh_token_enc,Number(t.expires_in||0)]);return t.access_token};
const mpCreatePreference=async({token,transactionId,title,amountCents,email,subscriptionId,stage})=>{
 const payload={items:[{id:transactionId,title,quantity:1,currency_id:"BRL",unit_price:Number((amountCents/100).toFixed(2))}],payer:email?{email}:undefined,external_reference:transactionId,notification_url:(process.env.BACKEND_URL||"https://mayfans.onrender.com").replace(/\/$/,"")+"/api/payments/mercadopago/webhook",back_urls:{success:mpFrontend()+"/?mp_payment=success&subscription_id="+subscriptionId+"&stage="+stage,pending:mpFrontend()+"/?mp_payment=pending&subscription_id="+subscriptionId+"&stage="+stage,failure:mpFrontend()+"/?mp_payment=failure&subscription_id="+subscriptionId+"&stage="+stage},auto_return:"approved",statement_descriptor:"MYFANS"};
 return mpRequest("/checkout/preferences",token,{method:"POST",body:JSON.stringify(payload)});
};

 // Stripe — cobrança exclusiva da comissão da plataforma. O pagamento do criador
 // continua sendo realizado pela conta Mercado Pago conectada pelo próprio criador.
 const stripeRequest=async(path,params)=>{
  if(!process.env.STRIPE_SECRET_KEY)throw new Error("Stripe não configurada no servidor: STRIPE_SECRET_KEY ausente.");
  const body=new URLSearchParams();for(const [key,value] of Object.entries(params))if(value!==undefined&&value!==null&&value!=="")body.set(key,String(value));
  const r=await fetch("https://api.stripe.com/v1/"+path,{method:"POST",headers:{Authorization:"Bearer "+process.env.STRIPE_SECRET_KEY,"Content-Type":"application/x-www-form-urlencoded"},body});
  const data=await r.json().catch(()=>({}));if(!r.ok){const e=new Error(data.error?.message||"Falha ao criar checkout Stripe.");e.status=r.status;throw e}return data;
 };
 const stripeCreateCheckout=async({transactionId,title,amountCents,email,subscriptionId,stage,purchaseId})=>{
  const base=mpFrontend().replace(/\\/$/,""),success=new URLSearchParams({stripe_payment:"success",stage});
  if(subscriptionId)success.set("subscription_id",subscriptionId);
  if(purchaseId)success.set("purchase_id",purchaseId);
  const cancel=new URLSearchParams({stripe_payment:"cancelled",stage});
  if(subscriptionId)cancel.set("subscription_id",subscriptionId);
  if(purchaseId)cancel.set("purchase_id",purchaseId);
  return stripeRequest("checkout/sessions",{
   mode:"payment",success_url:base+"/?"+success.toString(),cancel_url:base+"/?"+cancel.toString(),
   client_reference_id:transactionId,customer_email:email,
   "line_items[0][price_data][currency]":"brl",
   "line_items[0][price_data][product_data][name]":title,
   "line_items[0][price_data][unit_amount]":amountCents,
   "line_items[0][quantity]":1,
   "metadata[transaction_id]":transactionId,"metadata[stage]":stage,
   "metadata[subscription_id]":subscriptionId,"metadata[purchase_id]":purchaseId
  });
 };
 const stripeWebhookSignatureValid=req=>{
  const secret=process.env.STRIPE_WEBHOOK_SECRET,header=req.headers["stripe-signature"];
  if(!secret||!header||!req.rawBody)return false;
  const parts=header.split(",").map(x=>x.trim().split("=")),timestamp=parts.find(x=>x[0]==="t")?.[1],signatures=parts.filter(x=>x[0]==="v1").map(x=>x[1]);
  if(!timestamp||!signatures.length||Math.abs(Date.now()/1000-Number(timestamp))>300)return false;
  const expected=crypto.createHmac("sha256",secret).update(timestamp+".").update(req.rawBody).digest("hex");
  return signatures.some(sig=>{try{return sig.length===expected.length&&crypto.timingSafeEqual(Buffer.from(sig,"hex"),Buffer.from(expected,"hex"))}catch{return false}});
 };
 app.post("/api/payments/stripe/webhook",asyncRoute(async(req,res)=>{
  if(!stripeWebhookSignatureValid(req))return res.status(401).json({error:"Assinatura do webhook Stripe inválida."});
  const event=req.body;if(!event?.id||!event?.type)return res.status(400).json({error:"Evento Stripe inválido."});
  const supported=["checkout.session.completed","checkout.session.async_payment_succeeded","checkout.session.async_payment_failed","checkout.session.expired"];
  if(!supported.includes(event.type)){await pool.query("INSERT INTO payment_webhook_events(provider,event_id,processed_at) VALUES('stripe',$1,NOW()) ON CONFLICT(provider,event_id) DO NOTHING",[event.id]);return res.json({received:true,ignored:true})}
  const session=event.data?.object,transactionId=session?.metadata?.transaction_id;
  if(!transactionId)return res.status(202).json({received:true,matched:false});
  const txq=await pool.query("SELECT * FROM payment_transactions WHERE id=$1 AND provider='stripe'",[transactionId]),tx=txq.rows[0];
  if(!tx)return res.status(202).json({received:true,matched:false});
  if(Number(session.amount_total)!==Number(tx.amount_cents)||String(session.currency||"").toLowerCase()!=="brl")return res.status(400).json({error:"Valor ou moeda da sessão Stripe não confere com a transação."});
  const inserted=await pool.query("INSERT INTO payment_webhook_events(provider,event_id) VALUES('stripe',$1) ON CONFLICT(provider,event_id) DO NOTHING RETURNING id",[event.id]);
  if(!inserted.rowCount)return res.json({received:true,duplicate:true});
  let status="pending";
  if(event.type==="checkout.session.expired"||event.type==="checkout.session.async_payment_failed")status="cancelled";
  else if(session.payment_status==="paid"||event.type==="checkout.session.async_payment_succeeded")status="approved";
  await pool.query("UPDATE payment_transactions SET provider_reference=$2,status=$3,updated_at=NOW() WHERE id=$1",[tx.id,String(session.id||""),status]);
  const stage=tx.metadata?.stage;
  if(tx.subscription_id){
   if(stage==="platform_commission")await pool.query("UPDATE subscriptions SET platform_payment_status=$2,status=CASE WHEN $2='approved' THEN 'pending_payment' ELSE 'pending_payment' END,updated_at=NOW() WHERE id=$1",[tx.subscription_id,status]);
  }
  if(tx.metadata?.purchase_id){
   if(stage==="platform_content")await pool.query("UPDATE content_purchases SET platform_payment_status=$2,status='pending_payment',updated_at=NOW() WHERE id=$1",[tx.metadata.purchase_id,status]);
  }
  await pool.query("UPDATE payment_webhook_events SET processed_at=NOW() WHERE id=$1",[inserted.rows[0].id]);
  res.json({received:true,stage,status});
 }));

 // Checkout avulso de publicações e ingressos de lives.
 app.post("/api/payments/content/checkout",auth,role("fan"),asyncRoute(async(req,res)=>{
  if(!process.env.STRIPE_SECRET_KEY)return res.status(503).json({error:"Stripe da plataforma não configurada no servidor."});
  const d=z.object({kind:z.enum(["post","live","call"]),resourceId:z.string().uuid()}).parse(req.body);
  const q=await pool.query(d.kind==="post"?"SELECT id,creator_id,caption AS title,price_cents AS amount_cents,visibility FROM posts WHERE id=$1 AND status='published'":d.kind==="live"?"SELECT id,creator_id,title,ticket_price_cents AS amount_cents,visibility FROM live_sessions WHERE id=$1 AND status='live'":"SELECT id,creator_id,'Chamada particular' AS title,price_cents AS amount_cents,'subscribers' AS visibility FROM call_sessions WHERE id=$1 AND fan_id=$2 AND status='requested'",[d.resourceId,...(d.kind==="call"?[req.user.id]:[])]);
  const item=q.rows[0];if(!item)return res.status(404).json({error:"Conteúdo não encontrado."});
  if(item.creator_id===req.user.id)return res.status(400).json({error:"Você não pode comprar seu próprio conteúdo."});
  if(Number(item.amount_cents)<=0)return res.status(400).json({error:"Este conteúdo não tem cobrança avulsa."});
  const creatorAccount=await pool.query("SELECT 1 FROM creator_mp_accounts WHERE creator_id=$1",[item.creator_id]);if(!creatorAccount.rowCount)return res.status(409).json({error:"Este criador ainda não conectou o Mercado Pago. A publicação está visível, mas a compra e a entrega estão indisponíveis."});
  if(item.visibility==="subscribers"&&!(await isMember(item.creator_id,req.user.id)))return res.status(403).json({error:"Assinatura ativa necessária."});
  const field=d.kind==="post"?"post_id":d.kind==="live"?"live_id":"call_id";
  let purchase=(await pool.query("SELECT * FROM content_purchases WHERE "+field+"=$1 AND buyer_id=$2",[item.id,req.user.id])).rows[0];
  if(purchase?.status==="paid")return res.status(409).json({error:"Você já tem acesso a este conteúdo."});
  if(!purchase)purchase=(await pool.query("INSERT INTO content_purchases(buyer_id,creator_id,"+field+",amount_cents) VALUES($1,$2,$3,$4) RETURNING *",[req.user.id,item.creator_id,item.id,item.amount_cents])).rows[0];
  const commission=Math.round(Number(item.amount_cents)*(await mpCommissionPercent())/100);
  await pool.query("UPDATE content_purchases SET commission_cents=$2,updated_at=NOW() WHERE id=$1",[purchase.id,commission]);
  if(commission<=0)return res.status(400).json({error:"A comissão da plataforma precisa ser maior que zero para iniciar a cobrança Stripe."});
  const tx=(await pool.query("INSERT INTO payment_transactions(user_id,creator_id,provider,amount_cents,payment_method,metadata) VALUES($1,$2,'stripe',$3,'card',$4::jsonb) RETURNING id",[req.user.id,item.creator_id,commission,JSON.stringify({stage:"platform_content",purchase_id:purchase.id,kind:d.kind})])).rows[0];
  try{const session=await stripeCreateCheckout({transactionId:tx.id,title:"Comissão MyFans — "+item.title,amountCents:commission,email:req.user.email,purchaseId:purchase.id,stage:"platform_content"});await pool.query("UPDATE payment_transactions SET provider_reference=$2,metadata=metadata||$3::jsonb WHERE id=$1",[tx.id,session.id,JSON.stringify({checkout_url:session.url})]);await pool.query("UPDATE content_purchases SET platform_payment_transaction_id=$2 WHERE id=$1",[purchase.id,tx.id]);res.status(201).json({purchaseId:purchase.id,checkoutUrl:session.url,commissionCents:commission,contentCents:Number(item.amount_cents),provider:"stripe"})}catch(e){await pool.query("UPDATE payment_transactions SET status='rejected' WHERE id=$1",[tx.id]);throw e}
 }));
 app.post("/api/payments/content/:id/creator-checkout",auth,role("fan"),asyncRoute(async(req,res)=>{
  const p=(await pool.query("SELECT cp.*,u.display_name FROM content_purchases cp JOIN users u ON u.id=cp.creator_id WHERE cp.id=$1 AND cp.buyer_id=$2",[req.params.id,req.user.id])).rows[0];
  if(!p)return res.status(404).json({error:"Compra não encontrada."});if(p.status==="paid")return res.status(409).json({error:"Conteúdo já liberado."});if(p.platform_payment_status!=="approved")return res.status(409).json({error:"A comissão da plataforma ainda não foi confirmada."});
  const account=await pool.query("SELECT 1 FROM creator_mp_accounts WHERE creator_id=$1",[p.creator_id]);if(!account.rowCount)return res.status(409).json({error:"O criador ainda não conectou o Mercado Pago."});
  const prior=await pool.query("SELECT metadata->>'checkout_url' AS url FROM payment_transactions WHERE metadata->>'purchase_id'=$1 AND metadata->>'stage'='creator_content' AND status='pending' ORDER BY created_at DESC LIMIT 1",[p.id]);if(prior.rows[0]?.url)return res.json({checkoutUrl:prior.rows[0].url,purchaseId:p.id});
  const tx=(await pool.query("INSERT INTO payment_transactions(user_id,creator_id,provider,amount_cents,payment_method,metadata) VALUES($1,$2,'mercadopago',$3,'pix_or_card',$4::jsonb) RETURNING id",[req.user.id,p.creator_id,p.amount_cents,JSON.stringify({stage:"creator_content",purchase_id:p.id})])).rows[0];
  try{const pref=await mpCreatePreference({token:await mpCreatorAccessToken(p.creator_id),transactionId:tx.id,title:"Conteúdo MyFans — "+p.display_name,amountCents:p.amount_cents,email:req.user.email,subscriptionId:p.id,stage:"content_creator"});await pool.query("UPDATE payment_transactions SET metadata=metadata||$2::jsonb WHERE id=$1",[tx.id,JSON.stringify({checkout_url:pref.init_point})]);await pool.query("UPDATE content_purchases SET creator_payment_transaction_id=$2 WHERE id=$1",[p.id,tx.id]);res.status(201).json({purchaseId:p.id,checkoutUrl:pref.init_point})}catch(e){await pool.query("UPDATE payment_transactions SET status='rejected' WHERE id=$1",[tx.id]);throw e}
 }));
 app.get("/api/content-purchases/:id",auth,asyncRoute(async(req,res)=>{const q=await pool.query("SELECT id,status,platform_payment_status,creator_payment_status,call_id FROM content_purchases WHERE id=$1 AND buyer_id=$2",[req.params.id,req.user.id]);if(!q.rows[0])return res.status(404).json({error:"Compra não encontrada."});res.json({purchase:q.rows[0]})}));

const cleanMpOAuthDiagnostic=(value,max=400)=>{
 if(value===undefined||value===null)return null;
 const cleaned=String(value).replace(/[\u0000-\u001f\u007f]/g," ").replace(/\b(?:APP_USR|TEST|TG)-[A-Za-z0-9_-]+\b/gi,"[redigido]").replace(/\b[A-Fa-f0-9]{32,}\b/g,"[redigido]").replace(/\b[A-Za-z0-9_-]{40,}\b/g,"[redigido]").replace(/\s+/g," ").trim().slice(0,max);
 return cleaned||null;
};
const failMpOAuthAttempt=async({attemptId=null,creatorId=null,stage,failureCode,failureMessage,providerErrorCode=null,providerHttpStatus=null})=>{
 const message=cleanMpOAuthDiagnostic(failureMessage,500),providerCode=cleanMpOAuthDiagnostic(providerErrorCode,120);
 if(attemptId){
  await pool.query("UPDATE mercadopago_oauth_attempts SET status='failed',stage=$2,failure_code=$3,failure_message=$4,provider_error_code=$5,provider_http_status=$6,finished_at=NOW() WHERE id=$1",[attemptId,stage,failureCode,message,providerCode,providerHttpStatus]);
  return attemptId;
 }
 const q=await pool.query("INSERT INTO mercadopago_oauth_attempts(creator_id,status,stage,failure_code,failure_message,provider_error_code,provider_http_status,finished_at) VALUES($1,'failed',$2,$3,$4,$5,$6,NOW()) RETURNING id",[creatorId,stage,failureCode,message,providerCode,providerHttpStatus]);
 return q.rows[0]?.id||null;
};
const advanceMpOAuthAttempt=async(attemptId,stage)=>pool.query("UPDATE mercadopago_oauth_attempts SET stage=$2 WHERE id=$1 AND status='started'",[attemptId,stage]);

app.get("/api/payments/config",asyncRoute(async(_req,res)=>res.json({provider:"Stripe + Mercado Pago",platformProvider:"Stripe",creatorProvider:"Mercado Pago",twoStage:true,commissionPercent:await mpCommissionPercent(),platformConfigured:Boolean(process.env.STRIPE_SECRET_KEY&&process.env.STRIPE_WEBHOOK_SECRET),creatorOAuthConfigured:Boolean(process.env.MP_CLIENT_ID&&process.env.MP_CLIENT_SECRET&&process.env.MP_REDIRECT_URI)})));
app.get("/api/creator/mercadopago/status",auth,role("creator"),asyncRoute(async(req,res)=>{const q=await pool.query("SELECT mp_user_id,nickname,connected_at FROM creator_mp_accounts WHERE creator_id=$1",[req.user.id]);res.json({connected:Boolean(q.rows[0]),account:q.rows[0]||null})}));
app.get("/api/creator/mercadopago/connect",auth,role("creator"),asyncRoute(async(req,res)=>{
 const attempt=(await pool.query("INSERT INTO mercadopago_oauth_attempts(creator_id,stage) VALUES($1,'configuration_check') RETURNING id",[req.user.id])).rows[0];
 await pool.query(`UPDATE mercadopago_oauth_attempts a SET status='failed',stage='authorization_timeout',failure_code='callback_not_received',failure_message='Nenhum retorno do Mercado Pago foi recebido em 10 minutos; o provedor não informou a causa.',finished_at=NOW() FROM mercadopago_oauth_states s WHERE s.attempt_id=a.id AND s.expires_at<NOW() AND a.status='started'`);
 await pool.query("DELETE FROM mercadopago_oauth_states WHERE expires_at<NOW()-INTERVAL '1 day'");
 const missing=[!process.env.MP_CLIENT_ID&&"MP_CLIENT_ID",!process.env.MP_CLIENT_SECRET&&"MP_CLIENT_SECRET",!process.env.MP_REDIRECT_URI&&"MP_REDIRECT_URI",!process.env.MP_TOKEN_ENCRYPTION_KEY&&"MP_TOKEN_ENCRYPTION_KEY"].filter(Boolean);
 if(missing.length){await failMpOAuthAttempt({attemptId:attempt.id,stage:'configuration',failureCode:'server_configuration_missing',failureMessage:'Variáveis de OAuth ausentes no servidor: '+missing.join(', ')});return res.status(503).json({error:"A conexão do Mercado Pago não está configurada no servidor. Avise a administração."});}
 const raw=crypto.randomBytes(32).toString("hex"),hash=crypto.createHash("sha256").update(raw).digest("hex"),verifier=crypto.randomBytes(48).toString("base64url"),challenge=crypto.createHash("sha256").update(verifier).digest("base64url");
 try{
  await pool.query("INSERT INTO mercadopago_oauth_states(state_hash,creator_id,attempt_id,code_verifier_enc,expires_at) VALUES($1,$2,$3,$4,NOW()+INTERVAL '10 minutes')",[hash,req.user.id,attempt.id,mpEncrypt(verifier)]);
  await advanceMpOAuthAttempt(attempt.id,'authorization_redirect');
 }catch(e){await failMpOAuthAttempt({attemptId:attempt.id,stage:'state_creation',failureCode:'oauth_state_persistence_failed',failureMessage:'O backend não conseguiu preparar o estado seguro da tentativa.',providerErrorCode:e.code||null});throw e;}
 const url=new URL("https://auth.mercadopago.com/authorization");url.searchParams.set("client_id",process.env.MP_CLIENT_ID);url.searchParams.set("response_type","code");url.searchParams.set("platform_id","mp");url.searchParams.set("state",raw);url.searchParams.set("redirect_uri",process.env.MP_REDIRECT_URI);url.searchParams.set("code_challenge",challenge);url.searchParams.set("code_challenge_method","S256");res.json({url:url.toString()});
}));
app.get("/api/payments/mercadopago/oauth/callback",asyncRoute(async(req,res)=>{
 const code=String(req.query.code||""),rawState=String(req.query.state||""),stateHash=rawState?crypto.createHash("sha256").update(rawState).digest("hex"):"";
 const stateResult=stateHash?await pool.query("DELETE FROM mercadopago_oauth_states WHERE state_hash=$1 RETURNING creator_id,attempt_id,code_verifier_enc,expires_at",[stateHash]):{rows:[]};
 const state=stateResult.rows[0]||null;
 if(req.query.error){
  const providerError=cleanMpOAuthDiagnostic(req.query.error,120),description=cleanMpOAuthDiagnostic(req.query.error_description,400);
  await failMpOAuthAttempt({attemptId:state?.attempt_id||null,creatorId:state?.creator_id||null,stage:'authorization',failureCode:'provider_authorization_error',failureMessage:description||providerError||'O Mercado Pago recusou ou cancelou a autorização.',providerErrorCode:providerError});
  return res.redirect(mpFrontend()+"/?mp_connect=error");
 }
 if(!code&&!rawState)return res.status(400).send("Autorização Mercado Pago inválida.");
 if(!code||!rawState){
  await failMpOAuthAttempt({attemptId:state?.attempt_id||null,creatorId:state?.creator_id||null,stage:'callback',failureCode:'callback_missing_code_or_state',failureMessage:'O callback não trouxe os campos necessários para validar a autorização.'});
  return res.status(400).send("Autorização Mercado Pago inválida.");
 }
 if(!state){
  await failMpOAuthAttempt({stage:'state_validation',failureCode:'oauth_state_not_found',failureMessage:'O state recebido não corresponde a uma tentativa válida ou já expirou.'});
  return res.status(400).send("Estado OAuth expirado ou inválido. Volte ao MyFans e tente novamente.");
 }
 if(new Date(state.expires_at).getTime()<=Date.now()){
  await failMpOAuthAttempt({attemptId:state.attempt_id||null,creatorId:state.creator_id,stage:'state_validation',failureCode:'oauth_state_expired',failureMessage:'O retorno ocorreu depois do prazo de 10 minutos da tentativa.'});
  return res.status(400).send("Estado OAuth expirado ou inválido. Volte ao MyFans e tente novamente.");
 }
 const missing=[!process.env.MP_CLIENT_ID&&"MP_CLIENT_ID",!process.env.MP_CLIENT_SECRET&&"MP_CLIENT_SECRET",!process.env.MP_REDIRECT_URI&&"MP_REDIRECT_URI",!process.env.MP_TOKEN_ENCRYPTION_KEY&&"MP_TOKEN_ENCRYPTION_KEY"].filter(Boolean);
 if(missing.length){await failMpOAuthAttempt({attemptId:state.attempt_id||null,creatorId:state.creator_id,stage:'configuration',failureCode:'server_configuration_missing',failureMessage:'Variáveis de OAuth ausentes no servidor: '+missing.join(', ')});return res.status(503).send("A conexão do Mercado Pago não está configurada no servidor.");}
 const body={grant_type:"authorization_code",client_id:process.env.MP_CLIENT_ID,client_secret:process.env.MP_CLIENT_SECRET,code,redirect_uri:process.env.MP_REDIRECT_URI,code_verifier:mpDecrypt(state.code_verifier_enc)};
 let r,t;
 try{r=await fetch(mpBase+"/oauth/token",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});t=await r.json().catch(()=>({}));}
 catch(e){await failMpOAuthAttempt({attemptId:state.attempt_id||null,creatorId:state.creator_id,stage:'token_exchange',failureCode:'provider_unreachable',failureMessage:'O MyFans não conseguiu completar a solicitação ao endpoint OAuth do Mercado Pago.',providerErrorCode:e.name||null});return res.status(502).send("O Mercado Pago não concluiu a conexão da conta.");}
 if(!r.ok||!t.access_token){await failMpOAuthAttempt({attemptId:state.attempt_id||null,creatorId:state.creator_id,stage:'token_exchange',failureCode:'provider_rejected_token_exchange',failureMessage:cleanMpOAuthDiagnostic(t.error_description||t.message||t.error,400)||'O Mercado Pago recusou a troca do código OAuth.',providerErrorCode:t.error||t.error_code||null,providerHttpStatus:r.status});return res.status(502).send("O Mercado Pago não concluiu a conexão da conta.");}
 try{
  await pool.query("INSERT INTO creator_mp_accounts(creator_id,mp_user_id,nickname,access_token_enc,refresh_token_enc,expires_at,connected_at,updated_at) VALUES($1,$2,$3,$4,$5,CASE WHEN $6::bigint>0 THEN NOW()+($6::text||' seconds')::interval ELSE NULL END,NOW(),NOW()) ON CONFLICT(creator_id) DO UPDATE SET mp_user_id=EXCLUDED.mp_user_id,nickname=EXCLUDED.nickname,access_token_enc=EXCLUDED.access_token_enc,refresh_token_enc=EXCLUDED.refresh_token_enc,expires_at=EXCLUDED.expires_at,connected_at=NOW(),updated_at=NOW()",[state.creator_id,String(t.user_id),t.public_key||null,mpEncrypt(t.access_token),t.refresh_token?mpEncrypt(t.refresh_token):null,Number(t.expires_in||0)]);
 }catch(e){await failMpOAuthAttempt({attemptId:state.attempt_id||null,creatorId:state.creator_id,stage:'credential_persistence',failureCode:'creator_account_persistence_failed',failureMessage:'A autorização foi recebida, mas o backend não conseguiu gravar a conexão do criador.',providerErrorCode:e.code||null});throw e;}
 if(state.attempt_id)await pool.query("UPDATE mercadopago_oauth_attempts SET status='succeeded',stage='completed',failure_code=NULL,failure_message=NULL,provider_error_code=NULL,provider_http_status=NULL,finished_at=NOW() WHERE id=$1",[state.attempt_id]);
 else await pool.query("INSERT INTO mercadopago_oauth_attempts(creator_id,status,stage,started_at,finished_at) VALUES($1,'succeeded','completed',NOW(),NOW())",[state.creator_id]);
 res.redirect(mpFrontend()+"/?mp_connect=success");
}));
app.post("/api/payments/subscriptions/checkout",auth,role("fan"),asyncRoute(async(req,res)=>{
 if(!process.env.STRIPE_SECRET_KEY)return res.status(503).json({error:"Stripe da plataforma ainda não foi configurada no Render."});
 const d=z.object({creatorId:z.string().uuid()}).parse(req.body);if(d.creatorId===req.user.id)return res.status(400).json({error:"Não é possível assinar o próprio perfil."});
 const c=await pool.query("SELECT cp.monthly_price_cents,u.display_name FROM creator_profiles cp JOIN users u ON u.id=cp.user_id WHERE cp.user_id=$1 AND u.status='active'",[d.creatorId]);if(!c.rows[0])return res.status(404).json({error:"Criador não encontrado."});
 const connected=await pool.query("SELECT 1 FROM creator_mp_accounts WHERE creator_id=$1",[d.creatorId]);if(!connected.rowCount)return res.status(409).json({error:"Este criador ainda não conectou sua conta Mercado Pago."});
 const price=Number(c.rows[0].monthly_price_cents);if(price<500)return res.status(400).json({error:"Este criador ainda não definiu o preço mensal da assinatura."});const commission=Math.round(price*(await mpCommissionPercent())/100);
 const sub=await pool.query("INSERT INTO subscriptions(creator_id,subscriber_id,status,price_cents,commission_cents,platform_payment_status,creator_payment_status) VALUES($1,$2,'pending_payment',$3,$4,'pending','pending') ON CONFLICT(creator_id,subscriber_id) DO UPDATE SET status='pending_payment',price_cents=EXCLUDED.price_cents,commission_cents=EXCLUDED.commission_cents,platform_payment_status='pending',creator_payment_status='pending',platform_payment_transaction_id=NULL,creator_payment_transaction_id=NULL,updated_at=NOW() RETURNING id,price_cents,commission_cents",[d.creatorId,req.user.id,price,commission]);
 if(commission<=0)return res.status(400).json({error:"A comissão da plataforma precisa ser maior que zero para iniciar a cobrança Stripe."});
 const tx=await pool.query("INSERT INTO payment_transactions(user_id,creator_id,subscription_id,provider,amount_cents,payment_method,metadata) VALUES($1,$2,$3,'stripe',$4,'card',jsonb_build_object('stage','platform_commission')) RETURNING id",[req.user.id,d.creatorId,sub.rows[0].id,commission]);
 try{const session=await stripeCreateCheckout({transactionId:tx.rows[0].id,title:"Comissão MyFans — "+c.rows[0].display_name,amountCents:commission,email:req.user.email,subscriptionId:sub.rows[0].id,stage:"platform_commission"});await pool.query("UPDATE payment_transactions SET provider_reference=$2,metadata=metadata||$3::jsonb WHERE id=$1",[tx.rows[0].id,session.id,JSON.stringify({checkout_url:session.url})]);await pool.query("UPDATE subscriptions SET platform_payment_transaction_id=$2 WHERE id=$1",[sub.rows[0].id,tx.rows[0].id]);res.status(201).json({subscriptionId:sub.rows[0].id,stage:"platform_commission",commissionCents:commission,planCents:price,totalCents:commission+price,checkoutUrl:session.url,provider:"stripe"})}catch(e){await pool.query("UPDATE payment_transactions SET status='rejected' WHERE id=$1",[tx.rows[0].id]);throw e}
}));
app.post("/api/payments/subscriptions/:id/creator-checkout",auth,role("fan"),asyncRoute(async(req,res)=>{
 const q=await pool.query("SELECT s.*,u.display_name FROM subscriptions s JOIN users u ON u.id=s.creator_id WHERE s.id=$1 AND s.subscriber_id=$2",[req.params.id,req.user.id]);if(!q.rows[0])return res.status(404).json({error:"Assinatura não encontrada."});const s=q.rows[0];
 if(s.platform_payment_status!=="approved")return res.status(409).json({error:"A comissão da plataforma ainda não foi confirmada. Aguarde a confirmação do Mercado Pago."});if(s.status==="active")return res.status(409).json({error:"Esta assinatura já está ativa."});
 const a=await pool.query("SELECT 1 FROM creator_mp_accounts WHERE creator_id=$1",[s.creator_id]);if(!a.rows[0])return res.status(409).json({error:"O criador ainda não conectou o Mercado Pago."});
 const prior=await pool.query("SELECT metadata->>'checkout_url' AS url FROM payment_transactions WHERE subscription_id=$1 AND metadata->>'stage'='creator_plan' AND status='pending' ORDER BY created_at DESC LIMIT 1",[s.id]);if(prior.rows[0]?.url)return res.json({stage:"creator_plan",checkoutUrl:prior.rows[0].url});
 const tx=await pool.query("INSERT INTO payment_transactions(user_id,creator_id,subscription_id,provider,amount_cents,payment_method,metadata) VALUES($1,$2,$3,'mercadopago',$4, 'pix_or_card',jsonb_build_object('stage','creator_plan')) RETURNING id",[req.user.id,s.creator_id,s.id,s.price_cents]);
 try{const p=await mpCreatePreference({token:await mpCreatorAccessToken(s.creator_id),transactionId:tx.rows[0].id,title:"Assinatura MyFans — "+s.display_name,amountCents:s.price_cents,email:req.user.email,subscriptionId:s.id,stage:"creator"});await pool.query("UPDATE payment_transactions SET metadata=metadata||$2::jsonb WHERE id=$1",[tx.rows[0].id,JSON.stringify({preference_id:p.id,checkout_url:p.init_point})]);await pool.query("UPDATE subscriptions SET creator_payment_transaction_id=$2 WHERE id=$1",[s.id,tx.rows[0].id]);res.status(201).json({stage:"creator_plan",planCents:s.price_cents,checkoutUrl:p.init_point})}catch(e){await pool.query("UPDATE payment_transactions SET status='rejected' WHERE id=$1",[tx.rows[0].id]);throw e}
}));
app.get("/api/payments/subscriptions/:id",auth,asyncRoute(async(req,res)=>{const q=await pool.query("SELECT id,creator_id,subscriber_id,status,price_cents,commission_cents,platform_payment_status,creator_payment_status FROM subscriptions WHERE id=$1 AND (subscriber_id=$2 OR creator_id=$2)",[req.params.id,req.user.id]);if(!q.rows[0])return res.status(404).json({error:"Assinatura não encontrada."});res.json({subscription:q.rows[0]})}));
const mpValidWebhook=req=>{const secret=process.env.MP_WEBHOOK_SECRET,signature=req.headers["x-signature"]||"",requestId=req.headers["x-request-id"]||"";if(!secret||!signature||!requestId)return false;const parts=Object.fromEntries(signature.split(",").map(p=>p.trim().split("=").map(x=>x.trim()))),ts=parts.ts,v1=parts.v1,id=String(req.query["data.id"]||req.query.id||"").toLowerCase();if(!ts||!v1||!id)return false;const expected=crypto.createHmac("sha256",secret).update("id:"+id+";request-id:"+requestId+";ts:"+ts+";").digest("hex");return v1.length===expected.length&&crypto.timingSafeEqual(Buffer.from(v1),Buffer.from(expected))};
app.post("/api/payments/mercadopago/webhook",asyncRoute(async(req,res)=>{
 if(!mpValidWebhook(req))return res.status(401).json({error:"Assinatura de webhook inválida."});const pid=String(req.query["data.id"]||req.query.id||req.body?.data?.id||"");if(!pid)return res.status(400).json({error:"Identificador de pagamento ausente."});
 const ev=await pool.query("INSERT INTO payment_webhook_events(provider,event_id) VALUES('mercadopago',$1) ON CONFLICT(provider,event_id) DO NOTHING RETURNING id",["payment:"+pid+":"+String(req.body?.id||req.body?.action||Date.now())]);if(!ev.rowCount)return res.json({received:true,duplicate:true});
 let payment=null,tx=null,stage=null,token=process.env.MP_ACCESS_TOKEN;
 if(token){try{const p=await mpRequest("/v1/payments/"+encodeURIComponent(pid),token),q=await pool.query("SELECT * FROM payment_transactions WHERE id=$1 AND provider='mercadopago'",[String(p.external_reference||"")]);if(q.rows[0]){payment=p;tx=q.rows[0];stage=tx.metadata?.stage}}catch{}}
 if(!tx){const candidates=await pool.query("SELECT * FROM payment_transactions WHERE provider='mercadopago' AND metadata->>'stage'='creator_plan' AND status='pending' ORDER BY created_at DESC LIMIT 100");for(const item of candidates.rows){const a=await pool.query("SELECT access_token_enc FROM creator_mp_accounts WHERE creator_id=$1",[item.creator_id]);if(!a.rows[0])continue;try{const p=await mpRequest("/v1/payments/"+encodeURIComponent(pid),await mpCreatorAccessToken(item.creator_id));if(String(p.external_reference||"")===item.id){payment=p;tx=item;stage="creator_plan";token=null;break}}catch{}}}
 if(!tx||!payment){await pool.query("UPDATE payment_webhook_events SET processed_at=NOW() WHERE id=$1",[ev.rows[0].id]);return res.status(202).json({received:true,matched:false})}
 if(String(payment.currency_id)!=="BRL"||Number(payment.transaction_amount)!==Number((tx.amount_cents/100).toFixed(2)))return res.status(400).json({error:"Valor ou moeda do pagamento não confere."});
 const status=payment.status==="approved"?"approved":payment.status==="refunded"?"refunded":payment.status==="cancelled"?"cancelled":payment.status==="rejected"?"rejected":"pending";
 await pool.query("UPDATE payment_transactions SET provider_reference=$2,status=$3,updated_at=NOW() WHERE id=$1",[tx.id,String(payment.id),status]);
 if(status==="approved"&&tx.subscription_id){if(stage==="platform_commission")await pool.query("UPDATE subscriptions SET platform_payment_status='approved',updated_at=NOW() WHERE id=$1",[tx.subscription_id]);if(stage==="creator_plan")await pool.query("UPDATE subscriptions SET creator_payment_status='approved',status='active',updated_at=NOW() WHERE id=$1 AND platform_payment_status='approved'",[tx.subscription_id])}
  if(status==="approved"&&tx.metadata?.purchase_id){const purchaseId=tx.metadata.purchase_id;if(stage==="platform_content")await pool.query("UPDATE content_purchases SET platform_payment_status='approved',updated_at=NOW() WHERE id=$1",[purchaseId]);if(stage==="creator_content")await pool.query("UPDATE content_purchases SET creator_payment_status='approved',status='paid',updated_at=NOW() WHERE id=$1 AND platform_payment_status='approved'",[purchaseId])}
  else if(["refunded","cancelled","rejected"].includes(status)&&tx.metadata?.purchase_id){const purchaseId=tx.metadata.purchase_id;if(stage==="platform_content")await pool.query("UPDATE content_purchases SET platform_payment_status=$2,status='pending_payment',updated_at=NOW() WHERE id=$1",[purchaseId,status]);if(stage==="creator_content")await pool.query("UPDATE content_purchases SET creator_payment_status=$2,status=$2,updated_at=NOW() WHERE id=$1",[purchaseId,status])}
 else if(["refunded","cancelled","rejected"].includes(status)&&tx.subscription_id){if(stage==="platform_commission")await pool.query("UPDATE subscriptions SET platform_payment_status=$2,status='pending_payment',updated_at=NOW() WHERE id=$1",[tx.subscription_id,status]);if(stage==="creator_plan")await pool.query("UPDATE subscriptions SET creator_payment_status=$2,status='expired',updated_at=NOW() WHERE id=$1",[tx.subscription_id,status])}
 await pool.query("UPDATE payment_webhook_events SET processed_at=NOW() WHERE id=$1",[ev.rows[0].id]);res.json({received:true,stage,status});
}));

require("./identity-routes")({app,pool,auth,role,asyncRoute,z,crypto,cloudinary,cloudinaryReady});

app.use((err,_req,res,_next)=>{
  if (err instanceof z.ZodError) return res.status(400).json({error:"Dados inválidos.",details:err.issues.map(i=>({field:i.path.join("."),message:i.message}))});
  console.error(err);
  res.status(500).json({error:"Erro interno. Consulte os logs do servidor."});
});
pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_access_granted BOOLEAN NOT NULL DEFAULT FALSE").then(()=>pool.query("CREATE TABLE IF NOT EXISTS platform_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL,updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())")).then(()=>pool.query("INSERT INTO platform_settings(key,value) VALUES('commission_percent',$1) ON CONFLICT(key) DO NOTHING",[String(process.env.PLATFORM_COMMISSION_PERCENT||10)])).then(()=>{app.listen(PORT,()=>console.log("MyFans API listening on "+PORT));}).catch(error=>{console.error("MyFans database migration failed:",error);process.exit(1);});
