// 私有非私密 API 客户端。错误只回 {error:{code,data?}}，前端按 code 映射文案。
const TOKEN_KEY = 'qxoidc_token';

export function getToken(): string | null { return localStorage.getItem(TOKEN_KEY); }
export function setToken(t: string): void { localStorage.setItem(TOKEN_KEY, t); }
export function clearToken(): void { localStorage.removeItem(TOKEN_KEY); }

export class ApiError extends Error {
  constructor(public code: string, public data?: unknown) { super(code); }
}

async function req<T>(method: string, path: string, body?: unknown, raw?: BodyInit): Promise<T> {
  const h: Record<string, string> = {};
  const t = getToken();
  if (t) h['Authorization'] = `Bearer ${t}`;
  let payload: BodyInit | undefined = raw;
  if (body !== undefined && raw === undefined) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const r = await fetch(path, { method, headers: h, body: payload });
  if (r.status === 204) return undefined as T;
  const txt = await r.text();
  let json: unknown = undefined;
  try { json = txt ? JSON.parse(txt) : undefined; } catch { json = undefined; }
  if (!r.ok) {
    const e = (json as { error?: { code?: string; data?: unknown } } | undefined)?.error;
    throw new ApiError(e?.code ?? 'internal.error', e?.data);
  }
  return json as T;
}

export const api = {
  get: <T>(p: string) => req<T>('GET', p),
  post: <T>(p: string, b?: unknown) => req<T>('POST', p, b),
  put: <T>(p: string, b?: unknown) => req<T>('PUT', p, b),
  patch: <T>(p: string, b?: unknown) => req<T>('PATCH', p, b),
  del: <T>(p: string) => req<T>('DELETE', p),
  putRaw: <T>(p: string, b: BodyInit) => req<T>('PUT', p, undefined, b),
};

// ---- 类型 ----
export type Me = { id: string; username: string; nickname: string; email: string | null; is_admin: boolean;
  has_avatar: boolean; username_locked: boolean; username_changes: number; nickname_changes: number };
export type OAuthClient = { id: string; name: string; redirect_uris: string[]; client_secret?: string };
export type Policy = { user_id: { mode: string; random_len: number };
  username: { changeable: boolean; max_changes: number; window_secs: number };
  nickname: { changeable: boolean; max_changes: number; window_secs: number } };

export const avatarUrl = (id: string) => `/avatars/${encodeURIComponent(id)}`;
