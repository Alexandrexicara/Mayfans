const multer = require("multer");
module.exports = function registerIdentityRoutes({app,pool,auth,role,asyncRoute,z,crypto,cloudinary,cloudinaryReady}) {
 const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:8*1024*1024},fileFilter:(_r,f,cb)=>cb(null,["image/jpeg","image/png","image/webp"].includes(f.mimetype))});
 const digits=v=>String(v||"").replace(/\D/g,"");
 function validCpf(v){const c=digits(v);if(c.length!==11||/^(\d)\1{10}$/.test(c))return false;const d=b=>{let s=0;for(let i=0;i<b.length;i++)s+=Number(b[i])*(b.length+1-i);const n=(s*10)%11;return n===10?0:n;};return d(c.slice(0,9))===Number(c[9])&&d(c.slice(0,10))===Number(c[10]);}
 function dateIso(v){if(!v)return "";const s=String(v).trim();if(/^\d{4}-\d{2}-\d{2}$/.test(s))return s;const m=s.match(/^(\d{2})[/. -](\d{2})[/. -](\d{4})$/);return m?m[3]+"-"+m[2]+"-"+m[1]:"";}
 async function nvidia(buffer,mime,kind){
  if(!process.env.NVIDIA_API_KEY)throw Object.assign(new Error("NVIDIA_API_KEY não configurada no Render."),{status:503});
  const image="data:"+mime+";base64,"+buffer.toString("base64"),model=process.env.NVIDIA_VISION_MODEL||"meta/llama-3.2-90b-vision-instruct";
  const r=await fetch("https://integrate.api.nvidia.com/v1/chat/completions",{method:"POST",headers:{"Authorization":"Bearer "+process.env.NVIDIA_API_KEY,"Content-Type":"application/json"},body:JSON.stringify({model,temperature:0,max_tokens:650,stream:false,messages:[{role:"user",content:[{type:"text",text:"Leia visualmente este documento brasileiro do tipo "+kind+". Não afirme autenticidade oficial, consulta à Receita Federal ou identidade do portador. Retorne somente JSON válido com document_readable (boolean), cpf (string|null), birth_date (string|null em DD/MM/AAAA), full_name (string|null), visible_tampering (boolean), confidence (number) e notes (string)."},{type:"image_url",image_url:{url:image}}]}]})});
  const data=await r.json().catch(()=>({}));if(!r.ok)throw Object.assign(new Error("Falha NVIDIA: "+(data.error?.message||r.statusText)),{status:502});
  let out=data.choices?.[0]?.message?.content;if(Array.isArray(out))out=out.map(x=>x.text||"").join("");if(typeof out!=="string")throw Object.assign(new Error("Resposta NVIDIA inválida."),{status:502});
  const a=out.indexOf("{"),b=out.lastIndexOf("}");if(a<0||b<a)throw Object.assign(new Error("NVIDIA não retornou JSON."),{status:502});return JSON.parse(out.slice(a,b+1));
 }
 app.get("/api/identity/status",auth,(req,res)=>res.json({status:req.user.verification_status}));
 app.post("/api/identity/submit",auth,upload.single("document"),asyncRoute(async(req,res)=>{
  if(req.user.role==="admin")return res.status(400).json({error:"Fluxo não destinado a administradores."});
  if(req.user.verification_status==="approved")return res.status(409).json({error:"Conta já verificada."});
  if(!req.file)return res.status(400).json({error:"Envie foto JPG, PNG ou WEBP de até 8 MB."});
  const d=z.object({cpf:z.string().min(11).max(18),documentType:z.enum(["rg","cnh","cpf","passport"]),birthDate:z.string().regex(/^\d{4}-\d{2}-\d{2}$/)}).parse(req.body),cpf=digits(d.cpf);
  if(!validCpf(cpf))return res.status(400).json({error:"CPF inválido."});
  const birth=new Date(d.birthDate+"T00:00:00Z"),cutoff=new Date();cutoff.setUTCFullYear(cutoff.getUTCFullYear()-18);if(Number.isNaN(birth.getTime())||birth>cutoff)return res.status(403).json({error:"Somente maiores de 18 anos podem se cadastrar."});
  const hash=crypto.createHash("sha256").update(cpf).digest("hex"),dupe=await pool.query("SELECT id FROM users WHERE cpf_hash=$1 AND id<>$2 LIMIT 1",[hash,req.user.id]);if(dupe.rowCount)return res.status(409).json({error:"CPF já vinculado a outra conta."});
  const ai=await nvidia(req.file.buffer,req.file.mimetype,d.documentType),aiCpf=digits(ai.cpf),aiBirth=dateIso(ai.birth_date);
  if(aiBirth&&new Date(aiBirth+"T00:00:00Z")>cutoff){await pool.query("UPDATE users SET verification_status='rejected' WHERE id=$1",[req.user.id]);return res.status(403).json({error:"Documento indica idade inferior a 18 anos. Cadastro bloqueado."});}
  if(ai.document_readable!==true||ai.visible_tampering===true||aiCpf!==cpf||aiBirth!==d.birthDate)return res.status(422).json({error:"NVIDIA não confirmou a leitura e correspondência. Envie foto nítida e confira CPF e nascimento.",analysis:{cpfMatched:aiCpf===cpf,birthDateMatched:aiBirth===d.birthDate,notes:String(ai.notes||"").slice(0,300)}});
  if(!cloudinaryReady())return res.status(503).json({error:"Cloudinary não configurado para armazenar documentos privados."});
  const stored=await new Promise((resolve,reject)=>cloudinary.uploader.upload_stream({folder:"myfans/identity/"+req.user.id,resource_type:"image",type:"authenticated",overwrite:true},(e,v)=>e?reject(e):resolve(v)).end(req.file.buffer));
  await pool.query("INSERT INTO identity_reviews(user_id,cpf_hash,document_type,document_public_id,ai_result,ai_confidence,status) VALUES($1,$2,$3,$4,$5,$6,'pending_review') ON CONFLICT(user_id) DO UPDATE SET cpf_hash=EXCLUDED.cpf_hash,document_type=EXCLUDED.document_type,document_public_id=EXCLUDED.document_public_id,ai_result=EXCLUDED.ai_result,ai_confidence=EXCLUDED.ai_confidence,status='pending_review',updated_at=NOW()",[req.user.id,hash,d.documentType,stored.public_id,JSON.stringify({full_name:ai.full_name,visible_tampering:ai.visible_tampering,notes:ai.notes}),Number(ai.confidence)||0]);
  await pool.query("UPDATE users SET cpf_hash=$1,verification_status='pending_review' WHERE id=$2",[hash,req.user.id]);res.status(202).json({status:"pending_review",message:"Leitura NVIDIA concluída. Conta bloqueada até revisão final de identidade."});
 }));
 app.get("/api/admin/identity-reviews",auth,role("admin"),asyncRoute(async(_q,res)=>{const q=await pool.query("SELECT r.user_id,u.display_name,u.email,u.birth_date,r.document_type,r.document_public_id,r.ai_result,r.ai_confidence,r.created_at FROM identity_reviews r JOIN users u ON u.id=r.user_id WHERE r.status='pending_review' ORDER BY r.created_at");res.json({reviews:q.rows.map(x=>({...x,document_url:cloudinary.url(x.document_public_id,{secure:true,sign_url:true,type:"authenticated"})}))});}));
 app.patch("/api/admin/identity-reviews/:userId",auth,role("admin"),asyncRoute(async(req,res)=>{const d=z.object({decision:z.enum(["approve","reject"])}).parse(req.body),status=d.decision==="approve"?"approved":"rejected",q=await pool.query("UPDATE identity_reviews SET status=$1,updated_at=NOW() WHERE user_id=$2 RETURNING user_id",[status,req.params.userId]);if(!q.rowCount)return res.status(404).json({error:"Verificação não encontrada."});await pool.query("UPDATE users SET verification_status=$1 WHERE id=$2",[status,req.params.userId]);res.json({updated:true,status});}));
};
