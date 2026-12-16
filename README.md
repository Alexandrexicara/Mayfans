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
- Pagamentos: provedor ainda não selecionado. Pix, cartão, recorrência, webhooks assinados, comissões e saques não estão ativos. As tabelas de transação e saque são apenas a base de dados.
- Moderação, denúncias, verificação documental de identidade/idade, notificações e revisão jurídica ainda precisam ser concluídas.

## Rotas principais adicionadas
- `GET|POST /api/messages/:userId`
- `GET|POST /api/calendar`, `DELETE /api/calendar/:id`
- `POST /api/media/sign`, `POST /api/media/complete`, `GET /api/media/:id/delivery`
- `GET|POST /api/calls`, `PATCH /api/calls/:id`, `GET /api/calls/ice-config`, `POST|GET /api/calls/:id/signals`
- `GET|POST /api/lives`, `POST /api/lives/:id/join`, `GET|POST /api/lives/:id/signals`, `PATCH /api/lives/:id/end`

## Publicação
O Render executa `npm start`, que aplica `schema.sql` e verifica a sintaxe de `server.js` e `app.js` antes de iniciar. Confirmar o deploy e testar os fluxos reais antes de abrir ao público.
