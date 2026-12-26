// 用户自助：改昵称/用户名/头像；查看并管理自己创建的 OAuth2 Client。
import { createSignal, For, Show, createResource } from 'solid-js';
import { api, avatarUrl, Me, OAuthClient } from '../api';
import { msg } from '../errcode';
import { Field, Button, Alert, Card, useConfirm } from '../components/ui';

export default function SelfProfile() {
  const [me, { refetch }] = createResource<Me>(() => api.get<Me>('/api/users/me'));
  const [clients, { refetch: refetchClients }] = createResource<OAuthClient[]>(() => api.get<OAuthClient[]>('/api/clients'));
  const [nick, setNick] = createSignal('');
  const [user, setUser] = createSignal('');
  const [err, setErr] = createSignal<string | null>(null);
  const [ok, setOk] = createSignal<string | null>(null);
  const [cName, setCName] = createSignal('');
  const [cUris, setCUris] = createSignal('');
  const confirm = useConfirm();

  const saveProfile = async () => {
    setErr(null); setOk(null);
    try {
      await api.patch('/api/users/me', { username: user() || undefined, nickname: nick() || undefined });
      setOk('已保存'); setUser(''); setNick(''); refetch();
    } catch (e) { setErr(msg((e as { code?: string }).code ?? 'internal.error')); }
  };

  const upload = async (f: File | undefined) => {
    if (!f) return;
    setErr(null);
    try { await api.putRaw('/api/avatar-raw', f as unknown as BodyInit); refetch(); }
    catch (e) { setErr(msg((e as { code?: string }).code ?? 'internal.error')); }
  };

  const addClient = async () => {
    setErr(null);
    try {
      await api.post('/api/clients', { name: cName(), redirect_uris: cUris().split('\n').map((s) => s.trim()).filter(Boolean) });
      setCName(''); setCUris(''); refetchClients();
    } catch (e) { setErr(msg((e as { code?: string }).code ?? 'internal.error')); }
  };

  const delClient = (id: string) => confirm.ask('确定删除这个应用？', () => { void api.del(`/api/clients/${encodeURIComponent(id)}`).then(refetchClients); });

  return (
    <div class="mx-auto max-w-3xl space-y-5 p-4">
      {confirm.node()}
      <Card title="个人信息">
        <Show when={me()} fallback={<p class="text-sm text-slate-500">加载中…</p>}>
          {(m) => (
            <div class="space-y-4">
              <div class="flex items-center gap-4">
                <img src={avatarUrl(m().id)} alt="头像" class="h-16 w-16 rounded-full bg-slate-100 object-cover" />
                <div>
                  <label class="cursor-pointer rounded border border-slate-300 px-3 py-1.5 text-sm">
                    上传头像
                    <input type="file" accept="image/png,image/jpeg,image/webp" class="hidden"
                      onChange={(e) => void upload(e.currentTarget.files?.[0])} />
                  </label>
                  <button class="ml-2 rounded border border-slate-300 px-3 py-1.5 text-sm" onClick={() => void api.del('/api/users/me/avatar').then(refetch)}>删除头像</button>
                </div>
              </div>
              <p class="text-xs text-slate-500">ID：<span class="font-mono">{m().id}</span>（不可更改）</p>
              <p class="text-sm text-slate-600">当前用户名：{m().username}{m().username_locked ? '（已锁定，不可改）' : `（本月已改 ${m().username_changes} 次）`}</p>
              <Field label="新用户名" value={user()} onInput={setUser} />
              <Field label="新昵称" value={nick()} onInput={setNick} placeholder={m().nickname} />
              <Alert code={err()} />
              <Show when={ok()}><p class="text-sm text-emerald-600">{ok()}</p></Show>
              <Button onClick={() => void saveProfile()}>保存</Button>
            </div>
          )}
        </Show>
      </Card>

      <Card title="我的 OAuth2 应用">
        <div class="space-y-3">
          <Field label="应用名称" value={cName()} onInput={setCName} />
          <label class="block">
            <span class="text-sm text-slate-600">回调地址（每行一个）</span>
            <textarea rows={3} value={cUris()} onInput={(e) => setCUris(e.currentTarget.value)}
              class="mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm font-mono" />
          </label>
          <Button onClick={() => void addClient()}>添加应用</Button>
        </div>
        <div class="mt-4 space-y-2">
          <For each={clients() ?? []}>
            {(c) => (
              <div class="rounded border border-slate-200 p-3 text-sm">
                <div class="flex justify-between">
                  <span class="font-medium">{c.name}</span>
                  <button class="text-rose-600" onClick={() => void delClient(c.id)}>删除</button>
                </div>
                <p class="text-xs text-slate-500">ID：<span class="font-mono">{c.id}</span></p>
                <Show when={c.client_secret}><p class="break-all text-xs text-slate-500">Secret：<span class="font-mono">{c.client_secret}</span></p></Show>
                <For each={c.redirect_uris}>{(u) => <p class="break-all font-mono text-xs text-slate-400">{u}</p>}</For>
              </div>
            )}
          </For>
        </div>
      </Card>
    </div>
  );
}
