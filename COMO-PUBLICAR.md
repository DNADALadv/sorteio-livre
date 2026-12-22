# Sorteio Livre — como colocar no ar com "Entrar com Instagram"

## 1. Criar o app na Meta (grátis, uma vez só)
1. Sua conta do Instagram precisa ser **Profissional** (Criador ou Empresa).
2. Acesse https://developers.facebook.com/apps → **Criar app** → caso de uso
   **"Gerenciar mensagens e conteúdo no Instagram"** → tipo **Empresa**.
3. No app: **Instagram → Configuração da API com login do Instagram**.
4. Em **"3. Configurar login de empresa do Instagram"** → **URIs de redirecionamento OAuth**, adicione:
   `https://SEU-SITE.onrender.com/auth/callback`
5. Copie o **ID do app do Instagram** e a **Chave secreta do app do Instagram** (mesma página).
6. Em **Funções do app → Funções → Testadores do Instagram**, adicione o @ da(s) conta(s) que vão
   fazer sorteio e aceite o convite no Instagram (Configurações → Apps e sites → Convites de testador).
   Enquanto o app estiver em "Desenvolvimento", só essas contas conseguem entrar — perfeito para uso próprio.
   (Para abrir para qualquer pessoa, é preciso enviar o app para análise da Meta e usar
   `https://SEU-SITE.onrender.com/privacidade` como política de privacidade.)

## 2. Render
- Web Service com este repositório, `startCommand: node server.js` (já está no `render.yaml`).
- Variáveis de ambiente: **IG_APP_ID** e **IG_APP_SECRET** (cole no painel do Render, em Environment).
- `SESSION_SECRET` é opcional (o render.yaml gera um automaticamente).

## 3. Usar
Abra o site → **Entrar com Instagram** → cole o link do post/reels → **Buscar comentários do link** → sortear.

## Rodar no PC
```
set IG_APP_ID=... & set IG_APP_SECRET=... & node server.js
```
(abre em http://localhost:3000 — para o login funcionar localmente, adicione
`http://localhost:3000/auth/callback`... a Meta só aceita https, então teste o login direto no Render.)
O `index.html` também funciona sozinho, com dois cliques, sem servidor (modo token manual / colar comentários).
