const test = require("node:test");
const assert = require("node:assert/strict");
const { getHeaderPreviewImageUrl } = require("../share-preview");

test("usa a imagem ativa do cabeçalho e prepara cartão 1200x630 em JPEG", async () => {
  let query;
  let cloudinaryArgs;
  const url = await getHeaderPreviewImageUrl({
    pool: { query: async (sql) => { query = sql; return { rows: [{ public_id: "myfans/site-promotions/header" }] }; } },
    cloudinary: { url: (...args) => { cloudinaryArgs = args; return "https://res.cloudinary.com/example/image/upload/c_fill,g_auto,h_630,w_1200,f_jpg/header.jpg"; } },
    cloudinaryReady: () => true,
  });
  assert.match(query, /p\.placement = 'header'/);
  assert.match(query, /p\.is_active = TRUE/);
  assert.match(query, /m\.resource_type = 'image'/);
  assert.equal(url, "https://res.cloudinary.com/example/image/upload/c_fill,g_auto,h_630,w_1200,f_jpg/header.jpg");
  assert.deepEqual(cloudinaryArgs, ["myfans/site-promotions/header", {
    secure: true,
    type: "upload",
    resource_type: "image",
    format: "jpg",
    transformation: [{ width: 1200, height: 630, crop: "fill", gravity: "auto" }],
  }]);
});

test("retorna null quando não existe imagem de cabeçalho ativa", async () => {
  const url = await getHeaderPreviewImageUrl({
    pool: { query: async () => ({ rows: [] }) },
    cloudinary: { url: () => { throw new Error("não deveria gerar URL"); } },
    cloudinaryReady: () => true,
  });
  assert.equal(url, null);
});

test("não consulta banco nem Cloudinary quando Cloudinary não está configurado", async () => {
  const url = await getHeaderPreviewImageUrl({
    pool: { query: async () => { throw new Error("não deveria consultar banco"); } },
    cloudinary: { url: () => { throw new Error("não deveria gerar URL"); } },
    cloudinaryReady: () => false,
  });
  assert.equal(url, null);
});
