/**
 * Core OAuth 2.0 PKCE Client for Xepeng
 */

export interface OAuthConfig {
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  baseUrl?: string;
  apiBaseUrl?: string;
  environment?: "production" | "staging";
  scopes?: string[];
  storage?: "memory" | "localStorage" | "sessionStorage";
  autoRefresh?: boolean;
  refreshBuffer?: number;
}

export class OAuthError extends Error {
  constructor(
    public message: string,
    public code?: string,
    public statusCode?: number,
  ) {
    super(message);
    this.name = "OAuthError";
  }
}

// Storage Adapters
export interface StorageAdapter {
  get(): any;
  set(value: any): void;
  clear(): void;
}

class MemoryStorage implements StorageAdapter {
  private data: any = null;
  get() {
    return this.data;
  }
  set(value: any) {
    this.data = value;
  }
  clear() {
    this.data = null;
  }
}

class LocalStorageAdapter implements StorageAdapter {
  constructor(private key: string) {}
  get() {
    if (typeof window === "undefined") return null;
    const data = localStorage.getItem(this.key);
    return data ? JSON.parse(data) : null;
  }
  set(value: any) {
    if (typeof window === "undefined") return;
    localStorage.setItem(this.key, JSON.stringify(value));
  }
  clear() {
    if (typeof window === "undefined") return;
    localStorage.removeItem(this.key);
  }
}

class SessionStorageAdapter implements StorageAdapter {
  constructor(private key: string) {}
  get() {
    if (typeof window === "undefined") return null;
    const data = sessionStorage.getItem(this.key);
    return data ? JSON.parse(data) : null;
  }
  set(value: any) {
    if (typeof window === "undefined") return;
    sessionStorage.setItem(this.key, JSON.stringify(value));
  }
  clear() {
    if (typeof window === "undefined") return;
    sessionStorage.removeItem(this.key);
  }
}

// PKCE Utilities
const CHARSET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
const CODE_VERIFIER_MIN_LENGTH = 43;
const CODE_VERIFIER_MAX_LENGTH = 128;

export function generateCodeVerifier(length = 64): string {
  if (length < CODE_VERIFIER_MIN_LENGTH || length > CODE_VERIFIER_MAX_LENGTH) {
    throw new Error(
      `Code verifier length must be between ${CODE_VERIFIER_MIN_LENGTH} and ${CODE_VERIFIER_MAX_LENGTH}`,
    );
  }
  const values = new Uint8Array(length);
  crypto.getRandomValues(values);
  return Array.from(values, (byte) => CHARSET[byte % CHARSET.length]).join("");
}

export async function generateCodeChallenge(
  codeVerifier: string,
): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(codeVerifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

export function generateState(): string {
  return generateCodeVerifier(43);
}

function getEnv(key: string): string | undefined {
  if (typeof window !== "undefined") {
    // Vite / Webpack 5+
    const metaEnv = (import.meta as any).env;
    if (metaEnv && metaEnv[key]) return metaEnv[key];
  }
  // Node.js
  if (typeof process !== "undefined" && process.env && process.env[key]) {
    return process.env[key];
  }
  return undefined;
}

// Client
export class OAuthClient {
  private storage: StorageAdapter;
  private refreshTimer: any = null;
  public config: Required<OAuthConfig>;

  constructor(config: Partial<OAuthConfig> = {}) {
    const env =
      config.environment || getEnv("VITE_OAUTH_ENVIRONMENT") || "staging";
    const isProd = env === "production";

    const defaults = {
      clientId: getEnv("VITE_OAUTH_CLIENT_ID") || "",
      clientSecret: getEnv("VITE_OAUTH_SECRET") || "",
      redirectUri: getEnv("VITE_OAUTH_REDIRECT_URI") || "",
      baseUrl: isProd
        ? "https://app.xepeng.com"
        : "https://staging-app.xepeng.com",
      apiBaseUrl: isProd
        ? "https://api.xepeng.com"
        : "https://staging-api.xepeng.com",
      scopes: (getEnv("VITE_OAUTH_SCOPES") || "profile email").split(" "),
      storage: "localStorage",
      autoRefresh: true,
      refreshBuffer: 300,
    };

    // Override URLs if specifically provided in env
    const envBaseUrl = getEnv("VITE_OAUTH_BASE_URL");
    const envApiBaseUrl = getEnv("VITE_OAUTH_API_BASE_URL");
    if (envBaseUrl) defaults.baseUrl = envBaseUrl;
    if (envApiBaseUrl) defaults.apiBaseUrl = envApiBaseUrl;

    this.config = Object.assign(defaults, config) as Required<OAuthConfig>;

    switch (this.config.storage) {
      case "localStorage":
        this.storage = new LocalStorageAdapter("xepeng_oauth_tokens");
        break;
      case "sessionStorage":
        this.storage = new SessionStorageAdapter("xepeng_oauth_tokens");
        break;
      default:
        this.storage = new MemoryStorage();
        break;
    }
  }

  async getAuthorizationUrl(): Promise<string> {
    const state = generateState();
    const codeVerifier = generateCodeVerifier(64);
    const codeChallenge = await generateCodeChallenge(codeVerifier);

    this.storeOAuthState(state, codeVerifier, codeChallenge);

    const params = new URLSearchParams({
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      response_type: "code",
      scope: this.config.scopes.join(" "),
      state,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
    });

    return `${this.config.baseUrl}/oauth/authorize?${params.toString()}`;
  }

  async handleCallback(callbackUrl: string): Promise<any> {
    const url = new URL(callbackUrl);
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    const error = url.searchParams.get("error");

    if (error)
      throw new OAuthError(
        url.searchParams.get("error_description") || error,
        error,
      );
    if (!code)
      throw new OAuthError(
        "No authorization code found in callback",
        "missing_code",
      );
    if (!state)
      throw new OAuthError(
        "No state parameter found in callback",
        "missing_state",
      );

    const storedState = this.retrieveOAuthState();
    if (!storedState)
      throw new OAuthError("No stored state found", "invalid_state");
    if (storedState.state !== state) {
      throw new OAuthError(`State mismatch!`, "invalid_state");
    }

    const result = await this.exchangeCodeForToken(
      code,
      storedState.codeVerifier,
    );

    // Cleanup temporary storage
    if (typeof window !== "undefined") {
      localStorage.removeItem("xepeng_oauth_code");
      localStorage.removeItem("xepeng_oauth_callback_state");
    }

    return result;
  }

  async exchangeCodeForToken(code: string, codeVerifier: string): Promise<any> {
    const response = await this.fetchToken({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.config.redirectUri,
      client_id: this.config.clientId,
      client_secret: this.config.clientSecret,
      code_verifier: codeVerifier,
    });
    await this.storeTokens(response);
    return response;
  }

  async getUserInfo(): Promise<any> {
    const tokens = this.getTokens();
    if (!tokens) throw new OAuthError("Not authenticated", "not_authenticated");

    const baseUrl = this.config.apiBaseUrl || this.config.baseUrl;
    const response = await fetch(`${baseUrl}/oauth/userinfo`, {
      headers: { Authorization: `Bearer ${tokens.accessToken}` },
    });

    if (!response.ok)
      throw new OAuthError(
        "Failed to fetch user info",
        "userinfo_failed",
        response.status,
      );
    return response.json();
  }

  isAuthenticated(): boolean {
    const tokens = this.storage.get();
    return tokens ? Date.now() < tokens.expiresAt : false;
  }

  getTokens() {
    return this.storage.get();
  }

  logout() {
    this.storage.clear();
    if (this.refreshTimer) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = null;
    }
    if (typeof window !== "undefined") {
      localStorage.removeItem("xepeng_oauth_state");
    }
  }

  private async fetchToken(params: Record<string, string>): Promise<any> {
    const body = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value) body.append(key, value);
    }

    const baseUrl = this.config.apiBaseUrl || this.config.baseUrl;
    const response = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new OAuthError(
        error.message || "Token request failed",
        error.error || "token_error",
        response.status,
      );
    }
    return response.json();
  }

  private async storeTokens(response: any) {
    const tokens = {
      accessToken: response.access_token,
      refreshToken: response.refresh_token,
      expiresAt: Date.now() + response.expires_in * 1000,
    };
    this.storage.set(tokens);
  }

  private storeOAuthState(
    state: string,
    codeVerifier: string,
    codeChallenge: string,
  ) {
    if (typeof window === "undefined") return;
    localStorage.setItem(
      "xepeng_oauth_state",
      JSON.stringify({ state, codeVerifier, codeChallenge }),
    );
  }

  private retrieveOAuthState() {
    if (typeof window === "undefined") return null;
    const data = localStorage.getItem("xepeng_oauth_state");
    localStorage.removeItem("xepeng_oauth_state");
    return data ? JSON.parse(data) : null;
  }
}

// Vue Composable
import { ref, computed, readonly } from "vue";

export function useOAuth(config: Partial<OAuthConfig> = {}) {
  const client = new OAuthClient(config);
  const isLoading = ref(false);
  const user = ref(null);
  const error = ref(null);
  const tokens = ref(client.getTokens());

  const isAuthenticated = computed(() => {
    return !!tokens.value && Date.now() < tokens.value.expiresAt;
  });

  async function login() {
    isLoading.value = true;
    error.value = null;
    try {
      const url = await client.getAuthorizationUrl();
      if (typeof window !== "undefined") window.location.href = url;
    } catch (e: any) {
      error.value = e.message;
    } finally {
      isLoading.value = false;
    }
  }

  async function handleCallback() {
    isLoading.value = true;
    error.value = null;
    try {
      if (typeof window !== "undefined") {
        await client.handleCallback(window.location.href);
        tokens.value = client.getTokens();
      }
    } catch (e: any) {
      error.value = e.message;
    } finally {
      isLoading.value = false;
    }
  }

  async function logout() {
    client.logout();
    tokens.value = null;
    user.value = null;
  }

  async function getUserInfo() {
    isLoading.value = true;
    try {
      user.value = await client.getUserInfo();
    } catch (e: any) {
      error.value = e.message;
    } finally {
      isLoading.value = false;
    }
  }

  return {
    isAuthenticated,
    isLoading: readonly(isLoading),
    user: readonly(user),
    error: readonly(error),
    login,
    handleCallback,
    logout,
    getUserInfo,
    client,
  };
}
