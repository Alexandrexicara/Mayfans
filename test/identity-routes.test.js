const test = require("node:test");
const assert = require("node:assert/strict");
const Module = require("node:module");

const originalLoad = Module._load;
Module._load = function loadWithMulterStub(request, parent, isMain) {
  if (request === "multer") {
    const multer = () => ({ single: () => (_req, _res, next) => next?.() });
    multer.memoryStorage = () => ({});
    return multer;
  }
  return originalLoad.call(this, request, parent, isMain);
};
const registerIdentityRoutes = require("../identity-routes");
Module._load = originalLoad;

const routes = new Map();
const app = {
  get: (...args) => routes.set(`GET ${args[0]}`, args.at(-1)),
  post: (...args) => routes.set(`POST ${args[0]}`, args.at(-1)),
  patch: (...args) => routes.set(`PATCH ${args[0]}`, args.at(-1)),
};
const chain = () => ({ min() { return this; }, max() { return this; }, regex() { return this; }, trim() { return this; }, optional() { return this; } });
const z = { string: chain, enum: chain, object: () => ({ strict() { return this; }, parse(value) { return value; } }) };
registerIdentityRoutes({ app, pool: {}, auth: () => {}, role: () => () => {}, asyncRoute: (handler) => handler, z, crypto: require("node:crypto"), cloudinary: {}, cloudinaryReady: () => false });

const validRead = {
  document_readable: true,
  document_type_matches: true,
  cpf: "529.982.247-25",
  birth_date: "15/05/1990",
  visible_tampering: false,
  confidence: 0.92,
};

test("valida CPF e rejeita sequências inválidas", () => {
  assert.equal(registerIdentityRoutes.validCpf("529.982.247-25"), true);
  assert.equal(registerIdentityRoutes.validCpf("111.111.111-11"), false);
  assert.equal(registerIdentityRoutes.validCpf("123"), false);
});

test("normaliza datas ISO e brasileiras", () => {
  assert.equal(registerIdentityRoutes.dateIso("1990-05-15"), "1990-05-15");
  assert.equal(registerIdentityRoutes.dateIso("15/05/1990"), "1990-05-15");
  assert.equal(registerIdentityRoutes.dateIso(null), "");
});

test("faz parsing de JSON NVIDIA em string ou blocos", () => {
  const text = JSON.stringify(validRead);
  assert.deepEqual(registerIdentityRoutes.parseVisionContent(text), validRead);
  assert.deepEqual(registerIdentityRoutes.parseVisionContent([{ text }]), validRead);
  assert.throws(() => registerIdentityRoutes.parseVisionContent("sem json"), /JSON/);
  assert.throws(() => registerIdentityRoutes.parseVisionContent(JSON.stringify({ document_readable: true })), /campos de avaliação/);
});

test("aceita somente pré-análise completa, legível, coerente e acima do limiar", () => {
  process.env.NVIDIA_VISION_MIN_CONFIDENCE = "0.7";
  assert.deepEqual(registerIdentityRoutes.evaluateDocument(validRead, { cpf: "52998224725", birthDate: "1990-05-15" }), []);
  const weak = { ...validRead, confidence: 0.2, visible_tampering: true, document_type_matches: false, cpf: "00000000000" };
  const reasons = registerIdentityRoutes.evaluateDocument(weak, { cpf: "52998224725", birthDate: "1990-05-15" });
  assert.equal(reasons.length, 4);
  assert.ok(reasons.some((reason) => reason.includes("confiança")));
  assert.ok(reasons.some((reason) => reason.includes("CPF")));
});


test("persiste a reprovação automática e informa quando o e-mail não está configurado", async () => {
  const saved = { api: process.env.NVIDIA_API_KEY, license: process.env.NVIDIA_AI_ENTERPRISE_LICENSE, resend: process.env.RESEND_API_KEY, from: process.env.IDENTITY_EMAIL_FROM, fetch: global.fetch };
  process.env.NVIDIA_API_KEY = "test-key";
  process.env.NVIDIA_AI_ENTERPRISE_LICENSE = "true";
  delete process.env.RESEND_API_KEY;
  delete process.env.IDENTITY_EMAIL_FROM;
  const ai = { ...validRead, cpf: "11111111111" };
  global.fetch = async () => ({ ok: true, json: async () => ({ choices: [{ message: { content: JSON.stringify(ai) } }] }) });
  const queries = [];
  const pool = { query: async (sql) => { queries.push(sql); return queries.length === 1 ? { rowCount: 0, rows: [] } : { rowCount: 1, rows: [] }; } };
  const handlerApp = {
    get: (...args) => routes.set(`GET ${args[0]}`, args.at(-1)),
    post: (...args) => routes.set(`POST ${args[0]}`, args.at(-1)),
    patch: (...args) => routes.set(`PATCH ${args[0]}`, args.at(-1)),
  };
  registerIdentityRoutes({ app: handlerApp, pool, auth: () => {}, role: () => () => {}, asyncRoute: (handler) => handler, z, crypto: require("node:crypto"), cloudinary: {}, cloudinaryReady: () => false });
  const response = { code: 200, status(code) { this.code = code; return this; }, json(body) { this.body = body; return this; } };
  try {
    await routes.get("POST /api/identity/submit")({
      user: { id: "user-1", email: "fan@example.test", display_name: "Pessoa", role: "fan", verification_status: "pending" },
      body: { cpf: "529.982.247-25", documentType: "rg", birthDate: "1990-05-15" },
      file: { mimetype: "image/jpeg", buffer: Buffer.from("synthetic image") },
    }, response);
    assert.equal(response.code, 200);
    assert.equal(response.body.status, "rejected");
    assert.equal(response.body.emailSent, false);
    assert.match(response.body.message, /CPF lido não corresponde/);
    assert.ok(queries[1].includes("identity_feedback"));
  } finally {
    global.fetch = saved.fetch;
    for (const [key, value] of Object.entries({ NVIDIA_API_KEY: saved.api, NVIDIA_AI_ENTERPRISE_LICENSE: saved.license, RESEND_API_KEY: saved.resend, IDENTITY_EMAIL_FROM: saved.from })) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
  }
});

test("rejeição administrativa é transacional e informa que a entrega de e-mail não ocorreu", async () => {
  const saved = { resend: process.env.RESEND_API_KEY, from: process.env.IDENTITY_EMAIL_FROM };
  delete process.env.RESEND_API_KEY;
  delete process.env.IDENTITY_EMAIL_FROM;
  const statements = [];
  const client = {
    query: async (sql) => {
      statements.push(sql);
      if (sql.startsWith("SELECT r.user_id")) return { rowCount: 1, rows: [{ user_id: "user-2", status: "pending_review", email: "person@example.test", display_name: "Pessoa" }] };
      return { rowCount: 1, rows: [] };
    },
    release() {},
  };
  const pool = { connect: async () => client };
  const handlerApp = {
    get: (...args) => routes.set(`GET ${args[0]}`, args.at(-1)),
    post: (...args) => routes.set(`POST ${args[0]}`, args.at(-1)),
    patch: (...args) => routes.set(`PATCH ${args[0]}`, args.at(-1)),
  };
  registerIdentityRoutes({ app: handlerApp, pool, auth: () => {}, role: () => () => {}, asyncRoute: (handler) => handler, z, crypto: require("node:crypto"), cloudinary: {}, cloudinaryReady: () => false });
  const response = { status(code) { this.code = code; return this; }, json(body) { this.body = body; return this; } };
  try {
    await routes.get("PATCH /api/admin/identity-reviews/:userId")({ body: { decision: "reject" }, params: { userId: "user-2" } }, response);
    assert.equal(response.body.status, "rejected");
    assert.equal(response.body.emailSent, false);
    assert.ok(statements.includes("BEGIN"));
    assert.ok(statements.includes("COMMIT"));
  } finally {
    for (const [key, value] of Object.entries({ RESEND_API_KEY: saved.resend, IDENTITY_EMAIL_FROM: saved.from })) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
  }
});
