# MyFans

Plataforma de comunidade e monetização para criadores de conteúdo.

## Identidade
- Marca: **MyFans**
- Repositório: `Alexandrexicara/Mayfans`
- Visual: preto, roxo e rosa

## Implementado no repositório
- [x] Landing page responsiva e interface mobile
- [x] Cadastro de criador e assinante com validação de idade 18+
- [x] Login com senha hash bcrypt e JWT
- [x] Perfil de criador editável
- [x] Feed público e publicações exclusivas para assinantes ativos
- [x] Solicitação de assinatura com estado pendente até confirmação real de pagamento
- [x] Painel inicial do criador
- [x] Resumo administrativo protegido por função
- [x] PostgreSQL schema e migração automática
- [x] Health check da API
- [x] Rate limit no login/cadastro, Helmet e validação Zod

## Infraestrutura
- Frontend: Netlify (configuração no netlify.toml)
- Backend: Render Blueprint `MyFans` (plano free no plano proposto)
- Banco: Neon PostgreSQL, projeto `myfans-platform`, região São Paulo (`aws-sa-east-1`)
- Repositório: GitHub

## Endpoints principais
- `GET /api/health`
- `POST /api/auth/register`
- `POST /api/auth/login`
- `GET /api/me`
- `GET /api/creators`
- `GET /api/creators/:slug`
- `PATCH /api/creator/profile`
- `GET /api/posts`
- `POST /api/posts`
- `POST /api/subscriptions/request`
- `GET /api/admin/summary`
- `POST /api/admin/bootstrap` (protegido por segredo de uso único)

## Ainda depende de integração/credenciais e testes
- Confirmação de pagamentos Pix/cartão por webhook do provedor
- Saques e repasses
- Armazenamento privado de mídia com URLs assinadas
- Mensagens em tempo real, notificações e lives
- Verificação de identidade/idade por provedor, moderação e denúncias
- Termos, privacidade e revisão jurídica antes de produção

**Não há pagamentos simulados:** a assinatura permanece pendente até webhook verificado de pagamento. Não publique para uso comercial antes de concluir os itens de segurança, mídia e pagamentos.
