const multer = require("multer");

module.exports = function registerIdentityRoutes({ app, pool, auth, role, asyncRoute, z, crypto, cloudinary, cloudinaryReady }) {
  const MAX_FILE_SIZE = 8 * 1024 * 1024;
  const DEFAULT_CONFIDENCE = 0.7;
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: MAX_FILE_SIZE },
    fileFilter: (_req, file, callback) => {
      const allowed = ["image/jpeg", "image/png", "image/webp"].includes(file.mimetype);
      callback(allowed ? null : new Error("Envie uma imagem JPG, PNG ou WEBP."), allowed);
    },
  });

  const digits = (value) => String(value || "").replace(/\D/g, "");
  function validCpf(value) {
    const cpf = digits(value);
    if (cpf.length !== 11 || /^(\d)\1{10}$/.test(cpf)) return false;
    const digit = (base) => {
      let sum = 0;
      for (let index = 0; index < base.length; index += 1) sum += Number(base[index]) * (base.length + 1 - index);
      const result = (sum * 10) % 11;
      return result === 10 ? 0 : result;
    };
    return digit(cpf.slice(0, 9)) === Number(cpf[9]) && digit(cpf.slice(0, 10)) === Number(cpf[10]);
  }

  function dateIso(value) {
    if (!value) return "";
    const normalized = String(value).trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(normalized)) return normalized;
    const match = normalized.match(/^(\d{2})[/. -](\d{2})[/. -](\d{4})$/);
    return match ? `${match[3]}-${match[2]}-${match[1]}` : "";
  }

  function parseVisionContent(content) {
    const text = Array.isArray(content) ? content.map((part) => part.text || "").join("") : content;
    if (typeof text !== "string") throw Object.assign(new Error("Resposta NVIDIA inválida."), { status: 502 });
    const start = text.indexOf("{");
    const end = text.lastIndexOf("}");
    if (start < 0 || end < start) throw Object.assign(new Error("NVIDIA não retornou JSON."), { status: 502 });
    let result;
    try {
      result = JSON.parse(text.slice(start, end + 1));
    } catch {
      throw Object.assign(new Error("NVIDIA retornou JSON inválido."), { status: 502 });
    }
    const confidence = Number(result.confidence);
    if (typeof result.document_readable !== "boolean" || typeof result.visible_tampering !== "boolean" || !Number.isFinite(confidence) || confidence < 0 || confidence > 1) {
      throw Object.assign(new Error("NVIDIA não retornou todos os campos de avaliação exigidos."), { status: 502 });
    }
    return { ...result, confidence };
  }

  function evaluateDocument(result, expected) {
    const reasons = [];
    if (result.document_readable !== true) reasons.push("a imagem não ficou legível");
    if (result.document_type_matches !== true) reasons.push("não foi possível confirmar o tipo de documento selecionado");
    if (result.visible_tampering !== false) reasons.push("não foi possível descartar alterações visíveis na imagem");
    if (digits(result.cpf) !== expected.cpf) reasons.push("o CPF lido não corresponde ao informado");
    if (dateIso(result.birth_date) !== expected.birthDate) reasons.push("a data de nascimento lida não corresponde à informada");
    const minimum = Number(process.env.NVIDIA_VISION_MIN_CONFIDENCE || DEFAULT_CONFIDENCE);
    if (!Number.isFinite(minimum) || minimum < 0 || minimum > 1 || result.confidence < minimum) reasons.push("a confiança da leitura automática ficou abaixo do limite de segurança");
    return reasons;
  }

  const escapeHtml = (value) => String(value || "").replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]);

  async function sendIdentityEmail({ email, displayName, reason }) {
    const apiKey = process.env.RESEND_API_KEY;
    const from = process.env.IDENTITY_EMAIL_FROM;
    if (!apiKey || !from) return { sent: false, reason: "email_not_configured" };
    const frontendUrl = String(process.env.FRONTEND_URL || "https://mayfans.netlify.app").replace(/\/$/, "");
    const safeReason = escapeHtml(reason);
    const html = `<div style="font-family:Arial,sans-serif;line-height:1.6;color:#1c1c1c"><h2>Precisamos que você reenvie seu documento</h2><p>Olá, ${escapeHtml(displayName || "")}.</p><p>Não foi possível confirmar a documentação enviada para sua conta MyFans.</p><p><strong>Motivo:</strong> ${safeReason}</p><p>Entre na sua conta e envie uma nova foto nítida, completa e sem reflexos. Confira também se o CPF e a data de nascimento informados correspondem ao documento.</p><p><a href="${escapeHtml(frontendUrl)}">Acessar o MyFans e reenviar</a></p><p>Por segurança, não responda a esta mensagem com documentos anexados. Envie o documento somente pela área segura da sua conta.</p><p>Equipe MyFans</p></div>`;
    try {
      const response = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
        body: JSON.stringify({ from, to: [email], subject: "Ação necessária: reenvie seu documento de identidade", html }),
        signal: AbortSignal.timeout(15000),
      });
      if (!response.ok) {
        console.error("Falha no provedor de e-mail de identidade; HTTP", response.status);
        return { sent: false, reason: "provider_error" };
      }
      const data = await response.json().catch(() => ({}));
      return { sent: true, id: data.id || null };
    } catch {
      console.error("Falha de conexão ao enviar notificação de identidade.");
      return { sent: false, reason: "provider_unavailable" };
    }
  }

  async function nvidia(buffer, mime, kind) {
    if (!process.env.NVIDIA_API_KEY) throw Object.assign(new Error("NVIDIA_API_KEY não configurada no Render."), { status: 503 });
    if (process.env.NVIDIA_AI_ENTERPRISE_LICENSE !== "true") {
      throw Object.assign(new Error("A análise NVIDIA está bloqueada até a confirmação da configuração/licença aprovada para documentos pessoais reais."), { status: 503 });
    }
    const model = process.env.NVIDIA_VISION_MODEL || "nvidia/nemotron-3.5-super-vl-120b-a12b";
    let response;
    try {
      response = await fetch("https://integrate.api.nvidia.com/v1/chat/completions", {
        method: "POST",
        headers: { Authorization: `Bearer ${process.env.NVIDIA_API_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          model,
          temperature: 0,
          max_tokens: 800,
          stream: false,
          messages: [{
            role: "user",
            content: [
              { type: "text", text: `Leia visualmente este documento brasileiro do tipo ${kind}. Você só pode avaliar o que está visível na imagem; não afirme autenticidade oficial, consulta a bases governamentais nem que o portador é a pessoa retratada. Retorne somente JSON válido com document_readable (boolean), document_type_matches (boolean), cpf (string|null), birth_date (string|null em DD/MM/AAAA), full_name (string|null), visible_tampering (boolean), confidence (número de 0 a 1) e notes (string). Se algum campo estiver incerto, use false/null e confiança baixa.` },
              { type: "image_url", image_url: { url: `data:${mime};base64,${buffer.toString("base64")}`, detail: "high" } },
            ],
          }],
        }),
        signal: AbortSignal.timeout(30000),
      });
    } catch (error) {
      throw Object.assign(new Error(error.name === "TimeoutError" ? "A análise NVIDIA excedeu o tempo limite. Tente novamente." : "Não foi possível conectar à NVIDIA."), { status: 502 });
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw Object.assign(new Error(`Falha NVIDIA (HTTP ${response.status}). Tente novamente mais tarde.`), { status: 502 });
    return parseVisionContent(data.choices?.[0]?.message?.content);
  }

  function isValidCalendarDate(value) {
    const date = new Date(`${value}T00:00:00.000Z`);
    return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
  }

  Object.assign(module.exports, { validCpf, dateIso, parseVisionContent, evaluateDocument });

  app.get("/api/identity/status", auth, asyncRoute(async (req, res) => {
    const query = await pool.query("SELECT verification_status,identity_feedback,birth_date FROM users WHERE id=$1", [req.user.id]);
    if (!query.rowCount) return res.status(404).json({ error: "Conta não encontrada." });
    const user = query.rows[0];
    res.json({ status: user.verification_status, feedback: user.identity_feedback || null, birthDate: user.birth_date ? new Date(user.birth_date).toISOString().slice(0, 10) : null });
  }));

  app.post("/api/identity/submit", auth, upload.single("document"), asyncRoute(async (req, res) => {
    if (req.user.role === "admin") return res.status(400).json({ error: "Fluxo não destinado a administradores." });
    if (req.user.verification_status === "approved") return res.status(409).json({ error: "Conta já verificada." });
    if (req.user.verification_status === "pending_review") return res.status(409).json({ error: "Seu documento está aguardando revisão final. Aguarde a decisão antes de enviar outro." });
    if (!req.file) return res.status(400).json({ error: "Envie foto JPG, PNG ou WEBP de até 8 MB." });

    const input = z.object({ cpf: z.string().min(11).max(18), documentType: z.enum(["rg", "cnh", "cpf", "passport"]), birthDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/) }).strict().parse(req.body);
    const cpf = digits(input.cpf);
    if (!validCpf(cpf)) return res.status(400).json({ error: "CPF inválido." });
    if (!isValidCalendarDate(input.birthDate)) return res.status(400).json({ error: "Data de nascimento inválida." });
    const birth = new Date(`${input.birthDate}T00:00:00.000Z`);
    const cutoff = new Date();
    cutoff.setUTCFullYear(cutoff.getUTCFullYear() - 18);
    if (birth > cutoff) return res.status(403).json({ error: "Somente maiores de 18 anos podem se cadastrar." });

    const cpfHash = crypto.createHash("sha256").update(cpf).digest("hex");
    const duplicate = await pool.query("SELECT id FROM users WHERE cpf_hash=$1 AND id<>$2 LIMIT 1", [cpfHash, req.user.id]);
    if (duplicate.rowCount) return res.status(409).json({ error: "CPF já vinculado a outra conta." });

    // A aprovação automática depende de um resultado NVIDIA completo e aprovado em todas
    // as verificações locais. Se o provedor/licença estiver indisponível, falhar de forma
    // fechada e encaminhar para revisão manual; nunca aprovar apenas por receber arquivos.
    let result = null;
    let manualReviewReason = null;
    try {
      result = await nvidia(req.file.buffer, req.file.mimetype, input.documentType);
    } catch (error) {
      if (![502, 503].includes(Number(error.status))) throw error;
      manualReviewReason = "Pré-análise automática indisponível; revisão documental manual obrigatória.";
      console.warn("Identity submission routed to manual review:", error.message);
    }

    if (result) {
      const aiBirth = dateIso(result.birth_date);
      if (aiBirth && isValidCalendarDate(aiBirth) && new Date(`${aiBirth}T00:00:00.000Z`) > cutoff) {
        return res.status(403).json({ error: "A leitura automática indicou uma data que pode corresponder a menor de 18 anos. Confira os dados e envie nova imagem somente se essa leitura estiver errada; nenhuma conta será aprovada automaticamente." });
      }

      const reasons = evaluateDocument(result, { cpf, birthDate: input.birthDate });
      if (reasons.length) {
        const feedback = `A pré-análise automática não conseguiu confirmar seu documento porque ${reasons.join("; ")}. Envie uma nova foto nítida, completa e sem reflexos e confira os dados informados.`;
        await pool.query("UPDATE users SET verification_status='rejected',identity_feedback=$1 WHERE id=$2", [feedback, req.user.id]);
        const email = await sendIdentityEmail({ email: req.user.email, displayName: req.user.display_name, reason: feedback });
        return res.json({ status: "rejected", message: feedback, emailSent: email.sent });
      }
    }

    if (!cloudinaryReady()) return res.status(503).json({ error: "Cloudinary não configurado para armazenar documentos privados." });
    const previous = await pool.query("SELECT document_public_id FROM identity_reviews WHERE user_id=$1", [req.user.id]);
    const stored = await new Promise((resolve, reject) => {
      cloudinary.uploader.upload_stream({ folder: `myfans/identity/${req.user.id}`, resource_type: "image", type: "authenticated", overwrite: true }, (error, value) => error ? reject(error) : resolve(value)).end(req.file.buffer);
    });
    const finalStatus = result ? "approved" : "pending_review";
    const reviewMode = result ? "ai_auto_approved" : "admin_only";
    const aiResult = JSON.stringify(result
      ? { full_name: result.full_name || null, document_type_matches: result.document_type_matches, visible_tampering: result.visible_tampering, notes: String(result.notes || "").slice(0, 500), review_mode: reviewMode }
      : { review_mode: "admin_only", manual_review_required: true, reason: manualReviewReason });
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("INSERT INTO identity_reviews(user_id,cpf_hash,document_type,document_public_id,ai_result,ai_confidence,status) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(user_id) DO UPDATE SET cpf_hash=EXCLUDED.cpf_hash,document_type=EXCLUDED.document_type,document_public_id=EXCLUDED.document_public_id,ai_result=EXCLUDED.ai_result,ai_confidence=EXCLUDED.ai_confidence,status=EXCLUDED.status,updated_at=NOW()", [req.user.id, cpfHash, input.documentType, stored.public_id, aiResult, result ? result.confidence : 0, finalStatus]);
      await client.query("UPDATE users SET cpf_hash=$1,verification_status=$2,identity_feedback=NULL WHERE id=$3", [cpfHash, finalStatus, req.user.id]);
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      await cloudinary.uploader.destroy(stored.public_id, { resource_type: "image", type: "authenticated" }).catch(() => {});
      throw error;
    } finally {
      client.release();
    }
    const previousId = previous.rows[0]?.document_public_id;
    if (previousId && previousId !== stored.public_id) await cloudinary.uploader.destroy(previousId, { resource_type: "image", type: "authenticated" }).catch(() => {});
    res.status(finalStatus === "approved" ? 200 : 202).json({ status: finalStatus, message: result
      ? "Documento aprovado automaticamente nas verificações disponíveis. Sua conta está liberada para publicar; compras e entrega de conteúdo pago dependem da conexão Mercado Pago do criador."
      : "A análise automática está indisponível. Seu documento foi armazenado com segurança e seguirá para revisão manual; a conta permanece bloqueada para publicar até uma decisão.",
      reviewMode });
  }));

  app.get("/api/admin/identity-reviews", auth, role("admin"), asyncRoute(async (_req, res) => {
    const query = await pool.query("SELECT r.user_id,u.display_name,u.email,u.birth_date,r.document_type,r.document_public_id,r.ai_result,r.ai_confidence,r.created_at FROM identity_reviews r JOIN users u ON u.id=r.user_id WHERE r.status='pending_review' ORDER BY r.created_at");
    res.json({ reviews: query.rows.map((row) => ({ ...row, document_url: cloudinary.url(row.document_public_id, { secure: true, sign_url: true, type: "authenticated" }) })) });
  }));

  app.patch("/api/admin/identity-reviews/:userId", auth, role("admin"), asyncRoute(async (req, res) => {
    const input = z.object({ decision: z.enum(["approve", "reject"]), reason: z.string().trim().min(5).max(1000).optional() }).strict().parse(req.body);
    const status = input.decision === "approve" ? "approved" : "rejected";
    const feedback = status === "rejected" ? (input.reason || "Não foi possível aprovar a documentação enviada. Entre na sua conta e envie uma nova foto nítida, completa e sem reflexos.") : null;
    const client = await pool.connect();
    let account;
    try {
      await client.query("BEGIN");
      const current = await client.query("SELECT r.user_id,r.status,u.email,u.display_name FROM identity_reviews r JOIN users u ON u.id=r.user_id WHERE r.user_id=$1 FOR UPDATE OF r,u", [req.params.userId]);
      if (!current.rowCount) {
        await client.query("ROLLBACK");
        return res.status(404).json({ error: "Verificação não encontrada." });
      }
      if (current.rows[0].status !== "pending_review") {
        await client.query("ROLLBACK");
        return res.status(409).json({ error: "Esta revisão já foi concluída." });
      }
      account = current.rows[0];
      await client.query("UPDATE identity_reviews SET status=$1,updated_at=NOW() WHERE user_id=$2", [status, req.params.userId]);
      await client.query("UPDATE users SET verification_status=$1,identity_feedback=$2 WHERE id=$3", [status, feedback, req.params.userId]);
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
    const email = status === "rejected" ? await sendIdentityEmail({ email: account.email, displayName: account.display_name, reason: feedback }) : { sent: false, reason: "not_applicable" };
    res.json({ updated: true, status, emailSent: email.sent, emailReason: email.reason || null });
  }));
};
