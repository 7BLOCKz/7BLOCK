# 7BLOCK SHARE HUB - Render API

This is the Node.js API backend. It provides shared PostgreSQL storage for accounts, projects, public likes/dislikes and comments/replies. Owner credentials are checked on the server, not in the HTML.

## Render setup
1. Upload this folder to a private GitHub repository.
2. On Render create a PostgreSQL database and a Web Service from that repository.
3. Build command: `npm install`
4. Start command: `npm start`
5. Add environment variables: `DATABASE_URL` (Render PostgreSQL **internal** URL), `JWT_SECRET` (long random value), `OWNER_EMAIL`, `OWNER_PASSWORD_HASH` (bcrypt hash).
6. Deploy. Check `https://YOUR-SERVICE.onrender.com/api/health`.

Generate an owner password hash locally with:
`node -e "const b=require('bcryptjs'); b.hash('YOUR-NEW-STRONG-PASSWORD',12).then(console.log)"`
Use your own password in the command; do not send it to anyone or commit it. Set the resulting hash as `OWNER_PASSWORD_HASH` in Render. Set `OWNER_EMAIL` to the matching email.

## API
- `POST /api/auth/signup` `{name,email,password}`
- `POST /api/auth/login` `{email,password}`
- `POST /api/auth/owner` `{email,password}`
- `GET /api/projects`
- `POST /api/projects` owner bearer token, `{name,description,link,image}`
- `PATCH /api/projects/:id` owner bearer token, same fields
- `DELETE /api/projects/:id` owner bearer token
- `POST /api/projects/:id/like` bearer token, `{value:1|-1|0}`
- `GET /api/projects/:id/comments`
- `POST /api/projects/:id/comments` bearer token, `{body,parentId?}`

The API is only the server side. The existing HTML must be updated to call these endpoints instead of localStorage. Keep the existing owner hash and local account logic out of production; never put `OWNER_PASSWORD_HASH`, database URL, or JWT secret in frontend HTML.
