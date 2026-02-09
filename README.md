## Installation

```bash
npm install @xepeng/auth
```

## Environment Variables

This package supports automatic configuration via environment variables (Vite `import.meta.env` or Node.js `process.env`).

| Variable                  | Description               | Default         |
| ------------------------- | ------------------------- | --------------- |
| `VITE_OAUTH_ENVIRONMENT`  | `production` or `staging` | `staging`       |
| `VITE_OAUTH_CLIENT_ID`    | Your OAuth Client ID      | Required        |
| `VITE_OAUTH_SECRET`       | Your OAuth Client Secret  | -               |
| `VITE_OAUTH_REDIRECT_URI` | Your OAuth Redirect URI   | Required        |
| `VITE_OAUTH_SCOPES`       | Space-separated scopes    | `profile email` |
| `VITE_OAUTH_BASE_URL`     | Override Auth UI URL      | Auto-set by env |
| `VITE_OAUTH_API_BASE_URL` | Override API Base URL     | Auto-set by env |

## Features

- OAuth 2.0 Authorization Code Flow with PKCE.
- Automatic State Management (LocalStorage, SessionStorage, Memory).
- Vue 3 Composable (`useOAuth`) built-in.
- Full TypeScript support.

## Usage

### Vue 3

```ts
import { useOAuth } from "@xepeng/auth";

const auth = useOAuth({
  clientId: "your-client-id",
  redirectUri: "your-redirect-uri",
  baseUrl: "https://staging-app.xepeng.com",
  apiBaseUrl: "https://staging-api.xepeng.com",
});

// Or using the environment option:
// Automatically reads from .env (VITE_OAUTH_CLIENT_ID, etc.)
const authWithEnv = useOAuth();

// Or override specific values
const authWithOverride = useOAuth({
  environment: "production",
});

// Use in template
// auth.login(), auth.logout(), auth.isAuthenticated
```

### Vanilla JS/TS

```ts
import { OAuthClient } from "@xepeng/auth";

const client = new OAuthClient({
  clientId: "your-client-id",
  redirectUri: "your-redirect-uri",
});

await client.getAuthorizationUrl();
```

## License

MIT
