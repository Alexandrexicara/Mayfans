# MyFans

Plataforma de comunidade e assinaturas para criadores, com identidade preta, roxa e rosa e acesso exclusivo para maiores de 18 anos.

## Infraestrutura
- Frontend: https://myfans-c6a5.netlify.app
- Backend: https://mayfans.onrender.com
- Banco: Neon PostgreSQL
- Código: https://github.com/Alexandrexicara/Mayfans

## Implementado no código
- Cadastro/login, validação 18+, senha com bcrypt e sessão JWT.
- Perfis, feed e publicações.
- Calendário de eventos do criador.
- Mensagens privadas entre criador e assinante ativo.
- Upload de imagens/vídeos no Cloudinary pelo estúdio do criador.
- Upload configurado para entrega autenticada; autorização da mídia verificada no backend.
- Chamadas individuais com captura de câmera/microfone, controles e sinalização WebRTC.
- Salas de live com captura de câmera/microfone, transmissão WebRTC direta e até cinco espectadores simultâneos.
- Tabelas iniciais para transações, eventos de webhook e pedidos de saque.
- Verificação de sintaxe JavaScript antes de iniciar o serviço.

## Variáveis do Render
Já existentes: `DATABASE_URL`, `DATABASE_SSL`, `JWT_SECRET`, `CORS_ORIGIN`, `ADMIN_BOOTSTRAP_TOKEN`.

Cloudinary:
- `CLOUDINARY_CLOUD_NAME`
- `CLOUDINARY_API_KEY`
- `CLOUDINARY_API_SECRET`
- `CLOUDINARY_AUTH_TOKEN_KEY` — chave de autenticação de entrega configurada na segurança do Cloudinary.

Chamadas e lives:
- `TURN_URLS`
- `TURN_USERNAME`
- `TURN_CREDENTIAL`

STUN público é usado como fallback inicial. TURN é recomendado para redes com NAT/firewall restritivo. Sem TURN, algumas chamadas podem não conectar.

## Limitações que ainda precisam de configuração/validação
- Cloudinary: configurar entrega autenticada e a chave de token; testar upload e links temporários. Não liberar conteúdo pago antes de validar que URLs sem autorização não abrem.
- Chamadas/lives: testar em dois dispositivos e redes diferentes; configurar TURN. A live é P2P em malha, limitada a cinco espectadores e não substitui infraestrutura de streaming escalável/CDN.
- Mercado Pago: fluxo de assinatura em duas cobranças independentes — comissão da plataforma e, após confirmação, pagamento integral ao criador conectado por OAuth. O conteúdo só é liberado após webhook autenticado confirmar ambas as cobranças.
- O checkout permite Pix e cartão na preferência do Mercado Pago. A recorrência automática, reembolsos administrativos e saques ainda não estão implementados; a cobrança de assinatura atual é por ciclo manual.
- A verificação documental faz pré-análise visual via NVIDIA e exige revisão humana final. E-mails de rejeição dependem da configuração do Resend; a IA não atesta autenticidade oficial nem identidade biométrica.

## Verificação documental de identidade

O serviço de visão da NVIDIA faz somente uma pré-análise de legibilidade, tipo de documento e correspondência de CPF/data de nascimento; ele não autentica documentos em bases oficiais e não prova que o portador é a pessoa retratada. Toda aprovação final permanece com um administrador. Configure `NVIDIA_API_KEY`, `NVIDIA_VISION_MODEL` e `NVIDIA_VISION_MIN_CONFIDENCE`. O código bloqueia o envio de documentos reais enquanto `NVIDIA_AI_ENTERPRISE_LICENSE=true` não estiver explicitamente configurado após confirmação de licença/uso apropriada.

Rejeições automáticas ou administrativas mostram o motivo ao usuário e permitem novo envio. O e-mail de orientação usa Resend e requer `RESEND_API_KEY` e `IDENTITY_EMAIL_FROM` (remetente verificado); sem esses valores, a plataforma registra a decisão e informa que o e-mail não foi enviado. Nunca envie documentos anexados por e-mail.

## Rotas principais adicionadas
- `GET|POST /api/messages/:userId`
- `GET|POST /api/calendar`, `DELETE /api/calendar/:id`
- `POST /api/media/sign`, `POST /api/media/complete`, `GET /api/media/:id/delivery`
- `GET|POST /api/calls`, `PATCH /api/calls/:id`, `GET /api/calls/ice-config`, `POST|GET /api/calls/:id/signals`
- `GET|POST /api/lives`, `POST /api/lives/:id/join`, `GET|POST /api/lives/:id/signals`, `PATCH /api/lives/:id/end`

## Publicação
O Render executa `npm start`, que aplica `schema.sql` e verifica a sintaxe de `server.js` e `app.js` antes de iniciar. Confirmar o deploy e testar os fluxos reais antes de abrir ao público.


## Mercado Pago — configuração obrigatória no Render
- `MP_ACCESS_TOKEN`: token de produção da conta Mercado Pago da plataforma.
- `MP_CLIENT_ID` e `MP_CLIENT_SECRET`: credenciais da aplicação Mercado Pago com OAuth para conectar contas de criadores.
- `MP_REDIRECT_URI`: `https://mayfans.onrender.com/api/payments/mercadopago/oauth/callback` (deve coincidir exatamente com a URL cadastrada na aplicação Mercado Pago).
- `MP_WEBHOOK_SECRET`: assinatura secreta de Webhooks da aplicação Mercado Pago.
- `MP_TOKEN_ENCRYPTION_KEY`: segredo aleatório forte para criptografar tokens OAuth dos criadores no banco.
- `PLATFORM_COMMISSION_PERCENT`: comissão percentual da plataforma (padrão 10).
- `FRONTEND_URL`: `https://myfans-c6a5.netlify.app`; `BACKEND_URL`: `https://mayfans.onrender.com`.

Rotas de pagamentos adicionadas: `GET /api/payments/config`, `GET /api/creator/mercadopago/connect`, `GET /api/creator/mercadopago/status`, `GET /api/payments/mercadopago/oauth/callback`, `POST /api/payments/subscriptions/checkout`, `POST /api/payments/subscriptions/:id/creator-checkout`, `GET /api/payments/subscriptions/:id` e `POST /api/payments/mercadopago/webhook`.


## Divulgações da página inicial gerenciadas pelo administrador
- O painel administrativo permite cadastrar banners, imagens e vídeos curtos e posicioná-los no cabeçalho, destaque central inicial, lateral esquerda, lateral direita ou rodapé.
- Cada divulgação aceita título, descrição, link opcional, ordem, ativação, pausa e exclusão.
- As mídias são enviadas para Cloudinary em pasta exclusiva da administração, com entrega autenticada e URLs temporárias.
- Requer `CLOUDINARY_CLOUD_NAME`, `CLOUDINARY_API_KEY`, `CLOUDINARY_API_SECRET` e `CLOUDINARY_AUTH_TOKEN_KEY` no Render. Sem essas quatro variáveis, o painel de upload informa que o serviço de mídia não está configurado.
- A tabela `site_promotions` é criada pela migração `schema.sql` no start do serviço.
