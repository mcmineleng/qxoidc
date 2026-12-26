// OAuth2 授权同意页：展示 client 信息，用户同意后发码跳回 redirect_uri。
import { createSignal } from 'solid-js';
import { useSearchParams } from '@solidjs/router';
import { api, getToken } from '../api';
import { msg } from '../errcode';
import { Button, Alert } from '../components/ui';

export default function Authorize() {
  const [sp] = useSearchParams();
  const [err, setErr] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);

  const q = (k: string) => (typeof sp[k] === 'string' ? (sp[k] as string) : '');
  const cid = q('client_id');
  const ru = q('redirect_uri');
  const scope = q('scope') || 'openid';

  const allow = async () => {
    setBusy(true); setErr(null);
    try {
      if (!getToken()) { location.href = `/login?${new URLSearchParams(location.search.slice(1)).toString()}`; return; }
      const r = await api.post<{ code: string }>('/api/authorize/confirm', {
        client_id: cid, redirect_uri: ru, scope,
        code_challenge: q('code_challenge'), code_challenge_method: q('code_challenge_method'),
      });
      const sep = ru.includes('?') ? '&' : '?';
      location.href = `${ru}${sep}code=${encodeURIComponent(r.code)}${q('state') ? `&state=${encodeURIComponent(q('state'))}` : ''}`;
    } catch (e) { setErr(msg((e as { code?: string }).code ?? 'internal.error')); }
    finally { setBusy(false); }
  };

  const deny = () => {
    const sep = ru.includes('?') ? '&' : '?';
    location.href = `${ru}${sep}error=access_denied${q('state') ? `&state=${encodeURIComponent(q('state'))}` : ''}`;
  };

  return (
    <div class="mx-auto mt-16 max-w-md">
      <div class="rounded-lg border border-slate-200 bg-white p-5 shadow-sm">
        <h2 class="mb-3 text-base font-semibold">授权确认</h2>
        {/* 全部纯文本插值，禁止 innerHTML */}
        <p class="text-sm text-slate-600">应用 <span class="font-medium text-slate-900">{cid}</span> 请求访问你的账号信息。</p>
        <p class="mt-2 text-sm text-slate-600">回调地址：</p>
        <p class="break-all rounded bg-slate-50 px-2 py-1 text-xs text-slate-700">{ru}</p>
        <p class="mt-2 text-sm text-slate-600">权限范围：<span class="font-medium">{scope}</span></p>
        <div class="mt-5 space-y-2">
          <Alert code={err()} />
          <Button busy={busy()} onClick={() => void allow()}>同意授权</Button>
          <button class="w-full rounded bg-slate-200 py-2 text-sm" onClick={deny}>拒绝</button>
        </div>
      </div>
    </div>
  );
}
