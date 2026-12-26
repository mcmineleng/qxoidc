import { createSignal, createResource, Show } from 'solid-js';
import { A, Route, Router, useNavigate } from '@solidjs/router';
import { api, clearToken, getToken, Me } from '../api';
import Login from '../pages/Login';
import Register from '../pages/Register';
import Authorize from '../pages/Authorize';
import SelfProfile from '../pages/SelfProfile';
import AdminPanel from '../pages/AdminPanel';

function InitPage() {
  const [token, setToken] = createSignal('');
  const [user, setUser] = createSignal('');
  const [pass, setPass] = createSignal('');
  const [err, setErr] = createSignal<string | null>(null);
  const nav = useNavigate();
  return (
    <div class="mx-auto mt-16 max-w-sm rounded-lg border border-slate-200 bg-white p-5 shadow-sm">
      <h2 class="mb-4 text-base font-semibold">首次初始化</h2>
      <p class="mb-3 text-xs text-slate-500">inittoken 见服务端 stderr 日志</p>
      <div class="space-y-3">
        <input class="w-full rounded border px-3 py-2 text-sm" placeholder="inittoken" value={token()} onInput={(e) => setToken(e.currentTarget.value)} />
        <input class="w-full rounded border px-3 py-2 text-sm" placeholder="管理员用户名" value={user()} onInput={(e) => setUser(e.currentTarget.value)} />
        <input class="w-full rounded border px-3 py-2 text-sm" type="password" placeholder="管理员密码" value={pass()} onInput={(e) => setPass(e.currentTarget.value)} />
        <Show when={err()}><p class="text-sm text-rose-600">{err()}</p></Show>
        <button class="w-full rounded bg-slate-800 py-2 text-sm text-white" onClick={async () => {
          try { await api.post('/api/init', { token: token(), admin: { username: user(), password: pass() } }); nav('/login'); }
          catch (e) { setErr((e as { code?: string }).code ?? 'internal.error'); }
        }}>完成初始化</button>
      </div>
    </div>
  );
}

export default function App() {
  const [me, { refetch }] = createResource<Me | null>(async () => {
    if (!getToken()) return null;
    try { return await api.get<Me>('/api/users/me'); } catch { clearToken(); return null; }
  });
  const logout = async () => { try { await api.del('/api/sessions'); } catch { /* ignore */ } clearToken(); refetch(); };

  return (
    <div class="min-h-screen bg-slate-50 text-slate-900">
      <nav class="border-b border-slate-200 bg-white">
        <div class="mx-auto flex max-w-4xl items-center gap-4 px-4 py-3 text-sm">
          <A href="/" class="font-semibold">qxoidc</A>
          <Show when={me()} fallback={
            <>
              <A href="/login" class="text-slate-600">登录</A>
              <A href="/register" class="text-slate-600">注册</A>
            </>
          }>
            <>
              <A href="/me" class="text-slate-600">我的</A>
              <Show when={me()!.is_admin} fallback={null}>
                <A href="/admin" class="text-slate-600">管理面板</A>
              </Show>
              <button class="ml-auto text-slate-500" onClick={() => void logout()}>注销</button>
            </>
          </Show>
        </div>
      </nav>
      <Router>
        <Route path="/" component={() => <div class="p-8 text-center text-sm text-slate-500">qxoidc 身份服务</div>} />
        <Route path="/login" component={Login} />
        <Route path="/register" component={Register} />
        <Route path="/authorize" component={Authorize} />
        <Route path="/me" component={SelfProfile} />
        <Route path="/admin" component={AdminPanel} />
        <Route path="/init" component={InitPage} />
      </Router>
    </div>
  );
}
