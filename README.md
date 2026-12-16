# MyFans

Plataforma de comunidade e monetização para criadores de conteúdo. Identidade visual preta, roxa e rosa. A plataforma é destinada exclusivamente a maiores de 18 anos.

## Infraestrutura
- Frontend: Netlify — https://myfans-c6a5.netlify.app
- Backend: Render — https://mayfans.onrender.com
- Banco: Neon PostgreSQL
- Repositório: https://github.com/Alexandrexicara/Mayfans

## Funcionalidades no código
- Cadastro e login com validação de idade, bcrypt e JWT.
- Perfis de criadores e feed público/para assinantes.
- Painel inicial do criador e painel administrativo.
- Banco com tabelas para usuários, perfis, publicações e assinaturas.
- Mensagens privadas entre criador e assinante ativo (consulta e envio via API).
- Calendário de criador com criação, listagem e exclusão de eventos; agenda visível conforme acesso.
- Preparação de upload assinado para Cloudinary e registro de mídia.
- Estrutura inicial de chamadas individuais com criação de sessão e sinalização WebRTC armazenada via API.
- Health check e migração automática do PostgreSQL.

## Rotas novas
- `GET /api/creator/subscribers`
- `GET|POST /api/messages/:userId`
- `GET|POST /api/calendar`
- `DELETE /api/calendar/:id`
- `POST /api/media/sign`
- `POST /api/media/complete`
- `POST /api/calls`
- `GET|PATCH /api/calls/:id`
- `GET|POST /api/calls/:id/signals`

## Variáveis no Render
Já existentes: `DATABASE_URL`, `DATABASE_SSL`, `JWT_SECRET`, `CORS_ORIGIN`, `ADMIN_BOOTSTRAP_TOKEN`.

Para mídia, configurar no Render:
- `CLOUDINARY_CLOUD_NAME`
- `CLOUDINARY_API_KEY`
- `CLOUDINARY_API_SECRET`

Não coloque valores reais de segredos no GitHub, no Netlify ou no frontend. Use somente Environment Variables do serviço backend no Render.

## O que ainda NÃO está pronto/validado
- Upload real pelo navegador integrado ao formulário de publicação (API de assinatura e confirmação já preparadas; falta ligar a interface e testar com conta Cloudinary).
- Chamadas de vídeo com interface WebRTC completa, captura de câmera/microfone, troca ICE e fallback TURN. A API de sessão/sinalização é apenas a base; não anuncie chamadas como disponíveis.
- Lives/streaming ao vivo.
- Cobrança Pix/cartão, webhooks de confirmação, renovação/cancelamento automático, comissão e saques.
- Notificações em tempo real, moderação, denúncias, verificação documental de identidade/idade e revisão jurídica.

## Testes obrigatórios antes de abrir ao público
1. Verificar `GET /api/health` no Render e a URL pública do Netlify.
2. Confirmar que a migração criou as novas tabelas no Neon.
3. Testar cadastro, login, permissões, calendário e mensagens com duas contas de teste.
4. Configurar as três variáveis Cloudinary no Render e testar upload de imagem e vídeo.
5. Implementar e testar WebRTC com STUN/TURN antes de liberar chamadas.
6. Integrar um provedor de pagamento e validar webhooks assinados antes de ativar assinaturas.

A assinatura continua pendente até confirmação real de pagamento. Não use dados ou pagamentos simulados em produção.
