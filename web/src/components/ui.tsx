// 通用 UI。所有用户可控内容一律用 {文本插值}，绝不碰 innerHTML。
import { JSX, Show, createSignal } from 'solid-js';

export function Field(props: { label: string; type?: string; value: string; onInput: (v: string) => void; placeholder?: string }) {
  return (
    <label class="block">
      <span class="text-sm text-slate-600">{props.label}</span>
      <input
        type={props.type ?? 'text'}
        value={props.value}
        placeholder={props.placeholder}
        onInput={(e) => props.onInput(e.currentTarget.value)}
        class="mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm focus:border-slate-500 focus:outline-none"
      />
    </label>
  );
}

export function Button(props: { children: JSX.Element; onClick?: () => void; type?: 'button' | 'submit'; busy?: boolean; danger?: boolean }) {
  return (
    <button
      type={props.type ?? 'button'}
      onClick={props.onClick}
      disabled={props.busy}
      class={`w-full rounded px-3 py-2 text-sm font-medium text-white disabled:opacity-60 ${
        props.danger ? 'bg-rose-600 hover:bg-rose-700' : 'bg-slate-800 hover:bg-slate-900'
      }`}
    >
      {props.children}
    </button>
  );
}

export function Alert(props: { code: string | null }) {
  return (
    <Show when={props.code}>
      {(c) => (
        <div class="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700" role="alert">
          {c()}
        </div>
      )}
    </Show>
  );
}

export function Card(props: { title: string; children: JSX.Element }) {
  return (
    <div class="rounded-lg border border-slate-200 bg-white p-5 shadow-sm">
      <h2 class="mb-4 text-base font-semibold">{props.title}</h2>
      {props.children}
    </div>
  );
}

// 确认弹窗（替代 confirm，纯文本渲染）
export function useConfirm() {
  const [msg, setMsg] = createSignal<string | null>(null);
  const [fn, setFn] = createSignal<(() => void) | null>(null);
  const ask = (m: string, f: () => void) => { setMsg(m); setFn(() => f); };
  const node = () => (
    <Show when={msg()}>
      <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4">
        <div class="w-full max-w-sm rounded-lg bg-white p-5">
          <p class="text-sm text-slate-700">{msg()}</p>
          <div class="mt-4 flex gap-2">
            <button class="flex-1 rounded bg-slate-200 py-2 text-sm" onClick={() => { setMsg(null); setFn(null); }}>取消</button>
            <button class="flex-1 rounded bg-rose-600 py-2 text-sm text-white" onClick={() => { fn()?.(); setMsg(null); setFn(null); }}>确定</button>
          </div>
        </div>
      </div>
    </Show>
  );
  return { ask, node };
}
