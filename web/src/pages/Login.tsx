import { createSignal } from 'solid-js';
import { useNavigate, useSearchParams } from '@solidjs/router';
import { api, setToken } from '../api';
import { msg } from '../errcode';
import { Field, Button, Alert, Card } from '../components/ui';

export default function Login() {
  const [sp] = useSearchParams();
  const nav = useNavigate();
  const [user, setUser] = createSignal('');
  const [pass, setPass] = createSignal('');
  const [err, setErr] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);

  const submit = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api.post<{ token: string; is_admin: boolean }>('/api/sessions', { username: user(), password: pass() });
      setToken(r.token);
      const back = typeof sp.redirect === 'string' ? sp.redirect : null;
      nav(back ?? (r.is_admin ? '/admin' : '/me'), { replace: true });
    } catch (e) { setErr(msg((e as { code?: string }).code ?? 'internal.error')); }
    finally { setBusy(false); }
  };

  return (
    <div class="mx-auto mt-16 max-w-sm">
      <Card title="登录">
        <form class="space-y-3" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
          <Field label="用户名" value={user()} onInput={setUser} placeholder="用户名" />
          <Field label="密码" type="password" value={pass()} onInput={setPass} placeholder="密码" />
          <Alert code={err()} />
          <Button type="submit" busy={busy()}>登录</Button>
        </form>
        <p class="mt-4 text-center text-sm text-slate-500">
          还没有账号？<a class="text-slate-800 underline" href="/register">去注册</a>
        </p>
      </Card>
    </div>
  );
}
