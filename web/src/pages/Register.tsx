import { createSignal } from 'solid-js';
import { useNavigate } from '@solidjs/router';
import { api, setToken } from '../api';
import { msg } from '../errcode';
import { Field, Button, Alert, Card } from '../components/ui';

export default function Register() {
  const nav = useNavigate();
  const [user, setUser] = createSignal('');
  const [nick, setNick] = createSignal('');
  const [pass, setPass] = createSignal('');
  const [email, setEmail] = createSignal('');
  const [err, setErr] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);

  const submit = async () => {
    setBusy(true); setErr(null);
    try {
      await api.post('/api/users', { username: user(), password: pass(), nickname: nick() || undefined, email: email() || undefined });
      const r = await api.post<{ token: string }>('/api/sessions', { username: user(), password: pass() });
      setToken(r.token);
      nav('/me', { replace: true });
    } catch (e) { setErr(msg((e as { code?: string }).code ?? 'internal.error')); }
    finally { setBusy(false); }
  };

  return (
    <div class="mx-auto mt-16 max-w-sm">
      <Card title="注册">
        <form class="space-y-3" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
          <Field label="用户名" value={user()} onInput={setUser} />
          <Field label="昵称" value={nick()} onInput={setNick} />
          <Field label="邮箱（可选）" value={email()} onInput={setEmail} />
          <Field label="密码" type="password" value={pass()} onInput={setPass} />
          <Alert code={err()} />
          <Button type="submit" busy={busy()}>注册并登录</Button>
        </form>
      </Card>
    </div>
  );
}
