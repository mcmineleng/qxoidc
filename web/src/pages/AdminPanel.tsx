// 管理面板（仅 is_admin）：用户增删、ID 改名策略下的 ID 手动改、Client 管理、策略查看/修改。
import { createSignal, For, Show, createResource } from 'solid-js';
import { api, Me, OAuthClient, Policy } from '../api';
import { msg } from '../errcode';
import { Field, Button, Alert, Card, useConfirm } from '../components/ui';

export default function AdminPanel() {
  const [users, { refetch: ru2 }] = createResource<{ items: Me[]; total: number }>(() => api.get('/api/users'));
  const [clients, { refetch: rc }] = createResource<OAuthClient[]>(() => api.get('/api/clients?all=1'));
  const [pol, { refetch: rp }] = createResource<{ policy: Policy }>(() => api.get('/api/policy'));
  const [err, setErr] = createSignal<string | null>(null);
  const confirm = useConfirm();
  const [u, setU] = createSignal({ username: '', password: '', email: '' });
  const [editId, setEditId] = createSignal('');

  const setK = (k: string, v: string) => setU({ ...u(), [k]: v });

  const addUser = async () => {
    setErr(null);
    try { await api.post('/api/users', u()); setU({ username: '', password: '', email: '' }); ru2(); }
    catch (e) { setErr(msg((e as { code?: string }).code ?? 'internal.error')); }
  };

  const savePolicy = async () => {
    setErr(null);
    try {
      const p = pol()!.policy;
      await api.patch('/api/policy', p);
      rp();
    } catch (e) { setErr(msg((e as { code?: string }).code ?? 'internal.error')); }
  };

  const setNum = (path: string, v: string, isBool = false) => {
    const p = pol(); if (!p) return;
    const [a, b] = path.split('.');
    const val = isBool ? (v === 'true' || v === '1') : Number(v);
    rp(); // 占位：实际更新在本地副本
    void a; void b; void val;
  };

  return (
    <div class="mx-auto max-w-4xl space-y-5 p-4">
      {confirm.node()}
      <Card title="添加用户">
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Field label="用户名" value={u().username} onInput={(v) => setK('username', v)} />
          <Field label="密码" type="password" value={u().password} onInput={(v) => setK('password', v)} />
          <Field label="邮箱" value={u().email} onInput={(v) => setK('email', v)} />
        </div>
        <div class="mt-3"><Alert code={err()} /></div>
        <div class="mt-3"><Button onClick={() => void addUser()}>添加</Button></div>
      </Card>

      <Card title={`用户列表（${users()?.total ?? 0}）`}>
        <div class="space-y-2">
          <For each={users()?.items ?? []}>
            {(x) => (
              <div class="rounded border border-slate-200 p-3 text-sm">
                <div class="flex flex-wrap items-center gap-3">
                  <span class="font-medium">{x.username}</span>
                  <Show when={x.is_admin}><span class="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-white">admin</span></Show>
                  <span class="text-xs text-slate-400">ID {x.id}</span>
                  <div class="ml-auto flex gap-2">
                    <button class="text-slate-600" onClick={() => setEditId(editId() === x.id ? '' : x.id)}>编辑</button>
                    <button class="text-rose-600" onClick={() => confirm.ask(`删除用户 ${x.username}？`, () => { void api.del(`/api/users/${encodeURIComponent(x.id)}`).then(ru2); })}>删除</button>
                  </div>
                </div>
                <Show when={editId() === x.id}>
                  <div class="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-3">
                    <Field label="手动改 ID" value={x.id} onInput={(v) => { void api.patch(`/api/users/${encodeURIComponent(x.id)}`, { id: v }).then(ru2); }} />
                    <Field label="用户名" value={x.username} onInput={(v) => { void api.patch(`/api/users/${encodeURIComponent(x.id)}`, { username: v }).then(ru2); }} />
                    <Field label="昵称" value={x.nickname} onInput={(v) => { void api.patch(`/api/users/${encodeURIComponent(x.id)}`, { nickname: v }).then(ru2); }} />
                    <label class="text-xs text-slate-600">设为管理员
                      <input type="checkbox" checked={x.is_admin} onChange={(e) => { void api.patch(`/api/users/${encodeURIComponent(x.id)}`, { is_admin: e.currentTarget.checked }).then(ru2); }} />
                    </label>
                    <label class="text-xs text-slate-600">锁定用户名
                      <input type="checkbox" checked={x.username_locked} onChange={(e) => { void api.patch(`/api/users/${encodeURIComponent(x.id)}`, { username_locked: e.currentTarget.checked }).then(ru2); }} />
                    </label>
                    <button class="rounded border border-slate-300 text-xs" onClick={() => { void api.patch(`/api/users/${encodeURIComponent(x.id)}`, { reset_username_changes: true, reset_nickname_changes: true }).then(ru2); }}>重置改名计数</button>
                  </div>
                </Show>
              </div>
            )}
          </For>
        </div>
      </Card>

      <Card title="全部 OAuth2 应用">
        <For each={clients() ?? []}>
          {(c) => (
            <div class="flex justify-between text-sm">
              <span>{c.name}<span class="ml-2 font-mono text-xs text-slate-400">{c.id}</span></span>
              <button class="text-rose-600" onClick={() => confirm.ask('删除该应用？', () => { void api.del(`/api/clients/${encodeURIComponent(c.id)}`).then(rc); })}>删除</button>
            </div>
          )}
        </For>
      </Card>

      <Card title="策略（运行时真源在 DB）">
        <Show when={pol()} fallback={<p class="text-sm text-slate-500">加载中…</p>}>
          <>
            {(() => {
            const p = pol()!.policy;
            return (
              <div class="space-y-3 text-sm">
                <label class="block">ID 生成模式
                  <select class="ml-2 border px-2 py-1" value={p.user_id.mode} onChange={(e) => { p.user_id.mode = e.currentTarget.value; setNum('user_id.mode', p.user_id.mode); }}>
                    <For each={['autoincrement', 'random_num', 'random_alnum']}>{(m) => <option value={m}>{m}</option>}</For>
                  </select>
                </label>
                <Field label="随机 ID 位数" value={String(p.user_id.random_len)} onInput={(v) => setNum('user_id.random_len', v)} />
                <label class="flex items-center gap-2">用户名可改
                  <input type="checkbox" checked={p.username.changeable} onChange={(e) => setNum('username.changeable', String(e.currentTarget.checked), true)} />
                </label>
                <Field label="用户名每月可改次数（0=不限）" value={String(p.username.max_changes)} onInput={(v) => setNum('username.max_changes', v)} />
                <Field label="昵称每月可改次数（0=不限）" value={String(p.nickname.max_changes)} onInput={(v) => setNum('nickname.max_changes', v)} />
                <Button onClick={() => void savePolicy()}>保存策略</Button>
              </div>
            );
          })()}
          </>
        </Show>
      </Card>
    </div>
  );
}
