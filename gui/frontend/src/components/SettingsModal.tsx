import { AnimatePresence, motion } from "framer-motion";
import { useState } from "react";
import { api } from "../api";
import type { AnalysisInfo, CollectorStatus } from "../types";
import { Button, Dot } from "./ui";

export function SettingsModal({
  open,
  status,
  analysis,
  onClose,
  onUpdated,
  onAnalysisUpdated,
}: {
  open: boolean;
  status: CollectorStatus;
  analysis: AnalysisInfo;
  onClose: () => void;
  onUpdated: (s: CollectorStatus) => void;
  onAnalysisUpdated: (a: AnalysisInfo) => void;
}) {
  const [collector, setCollector] = useState(status.collector_path);
  const [interpreter, setInterpreter] = useState(status.interpreter?.join(" ") ?? "");
  const [provider, setProvider] = useState(analysis.provider_setting ?? "auto");
  const [apiKey, setApiKey] = useState("");
  const [baseUrl, setBaseUrl] = useState(analysis.base_url_setting ?? "");
  const [model, setModel] = useState(analysis.model_setting ?? "");
  const [maskPii, setMaskPii] = useState(analysis.mask_pii);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const save = async () => {
    setSaving(true);
    setErr(null);
    try {
      const interp = interpreter.trim() ? interpreter.trim().split(/\s+/) : null;
      const res = await api.updateSettings(
        collector.trim() || null,
        interp,
        apiKey.trim() || null,
        provider,
        baseUrl.trim(),
        model.trim(),
        maskPii
      );
      onUpdated(res.status);
      onAnalysisUpdated(res.analysis);
      onClose();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          onClick={onClose}
        >
          <motion.div
            className="w-full max-w-xl rounded-2xl border border-ink-600 bg-ink-800 p-6"
            initial={{ scale: 0.95, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            exit={{ scale: 0.95, opacity: 0 }}
            onClick={(e) => e.stopPropagation()}
          >
            <h2 className="font-mono text-sm uppercase tracking-[0.2em] text-slate-300">
              Collector settings
            </h2>
            <p className="mt-1 text-[12px] leading-relaxed text-slate-500">
              Point the GUI at the real FastIR collector. Default is{" "}
              <code className="text-slate-400">main.py</code> (Python 2). For a compiled binary, use a path
              to <code className="text-slate-400">fastIR_x64.exe</code> and leave the interpreter blank. To
              demo on any machine, use the bundled stub (see below).
            </p>

            <div className="mt-5 space-y-4">
              <Field label="Collector path">
                <input
                  value={collector}
                  onChange={(e) => setCollector(e.target.value)}
                  className="w-full rounded-lg border border-ink-600 bg-ink-900/60 px-3 py-2 font-mono text-xs text-slate-200 outline-none focus:border-acid/50"
                />
              </Field>
              <Field label="Interpreter (blank for .exe)">
                <input
                  value={interpreter}
                  onChange={(e) => setInterpreter(e.target.value)}
                  placeholder="py -2   ·   python2   ·   python"
                  className="w-full rounded-lg border border-ink-600 bg-ink-900/60 px-3 py-2 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-acid/50"
                />
              </Field>

              <button
                onClick={() => {
                  setCollector(status.collector_path.replace(/main\.py$/, "gui/backend/tests/stub_collector.py"));
                  setInterpreter("python");
                }}
                className="font-mono text-[11px] text-amber hover:underline"
              >
                ⚙ use bundled demo stub (python)
              </button>

              <div className="rounded-lg border border-ink-600/70 bg-ink-900/40 p-3">
                <div className="grid grid-cols-2 gap-y-1.5 font-mono text-[11px]">
                  <StatusRow ok={status.collector_found} label="collector found" />
                  <StatusRow ok={status.is_windows} label="windows host" />
                  <StatusRow ok={status.interpreter !== null || status.is_exe} label="interpreter ready" />
                  <StatusRow ok={status.is_admin} label="administrator" />
                </div>
                <div className="mt-2 border-t border-ink-600/60 pt-2 font-mono text-[10px] text-slate-500">
                  {status.notes.map((n, i) => (
                    <div key={i}>· {n}</div>
                  ))}
                </div>
              </div>

              <div className="border-t border-ink-600/60 pt-4 space-y-4">
                <Field label="AI provider (analysis)">
                  <select
                    value={provider}
                    onChange={(e) => setProvider(e.target.value)}
                    className="w-full rounded-lg border border-ink-600 bg-ink-900/60 px-3 py-2 font-mono text-xs text-slate-200 outline-none focus:border-acid/50"
                  >
                    <option value="auto">Auto (Anthropic → OpenAI → local)</option>
                    <option value="anthropic">Anthropic (Claude)</option>
                    <option value="openai">OpenAI</option>
                    <option value="local">Local LLM (Ollama / LM Studio / vLLM)</option>
                  </select>
                </Field>

                <Field
                  label={
                    provider === "openai"
                      ? "OpenAI API key"
                      : provider === "local"
                      ? "API key (optional for local servers)"
                      : "API key (Anthropic, or OpenAI when selected)"
                  }
                >
                  <input
                    type="password"
                    value={apiKey}
                    onChange={(e) => setApiKey(e.target.value)}
                    placeholder={
                      analysis.has_key
                        ? "•••••• (key already set — leave blank to keep)"
                        : provider === "openai"
                        ? "sk-…"
                        : provider === "local"
                        ? "usually not needed"
                        : "sk-ant-…"
                    }
                    className="w-full rounded-lg border border-ink-600 bg-ink-900/60 px-3 py-2 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-acid/50"
                  />
                </Field>

                {provider === "local" && (
                  <Field label="Base URL (OpenAI-compatible endpoint)">
                    <input
                      value={baseUrl}
                      onChange={(e) => setBaseUrl(e.target.value)}
                      placeholder="http://localhost:11434/v1 (Ollama default)"
                      className="w-full rounded-lg border border-ink-600 bg-ink-900/60 px-3 py-2 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-acid/50"
                    />
                  </Field>
                )}

                {(provider === "openai" || provider === "local") && (
                  <Field label="Model">
                    <input
                      value={model}
                      onChange={(e) => setModel(e.target.value)}
                      placeholder={provider === "local" ? "llama3.1 (must be pulled/loaded)" : "gpt-4o (default)"}
                      className="w-full rounded-lg border border-ink-600 bg-ink-900/60 px-3 py-2 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-acid/50"
                    />
                  </Field>
                )}

                <p className="mt-1 flex items-center gap-2 font-mono text-[11px] text-slate-500">
                  <Dot tone={analysis.ai_ready ? "ok" : "warn"} />
                  {analysis.ai_ready
                    ? `AI analysis ready — ${analysis.provider} / ${analysis.model}`
                    : analysis.sdk_installed
                    ? "No AI provider configured — analysis falls back to heuristic triage"
                    : `${analysis.provider === "anthropic" ? "anthropic" : "openai"} SDK not installed`}
                  . Env vars also work: ANTHROPIC_API_KEY, OPENAI_API_KEY, FASTIR_LLM_BASE_URL.
                </p>

                <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-ink-600/70 bg-ink-900/40 p-3">
                  <input
                    type="checkbox"
                    checked={maskPii}
                    onChange={(e) => setMaskPii(e.target.checked)}
                    className="mt-0.5 h-4 w-4 shrink-0 accent-acid"
                  />
                  <span className="text-[12px] leading-relaxed text-slate-400">
                    <span className="font-mono text-[11px] uppercase tracking-[0.14em] text-slate-300">
                      Mask client identifiers before cloud AI
                    </span>
                    <br />
                    Pseudonymizes usernames, hostnames, internal IPs, emails, SIDs and stray secrets
                    (e.g. <code className="text-slate-500">C:\Users\[user_1]</code>) so a cloud provider
                    never sees them; the report is un-masked locally. External IPs and domains stay
                    visible as IOCs. {provider === "local" ? (
                      <span className="text-amber">Not applied to local LLMs — no data leaves the host.</span>
                    ) : null}
                  </span>
                </label>
              </div>

              {err && <p className="font-mono text-[11px] text-danger">{err}</p>}
            </div>

            <div className="mt-6 flex justify-end gap-2">
              <Button variant="ghost" onClick={onClose}>
                Cancel
              </Button>
              <Button onClick={save} disabled={saving}>
                {saving ? "Saving…" : "Save & re-detect"}
              </Button>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1.5 block font-mono text-[11px] uppercase tracking-[0.18em] text-slate-500">
        {label}
      </span>
      {children}
    </label>
  );
}

function StatusRow({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span className="flex items-center gap-2 text-slate-400">
      <Dot tone={ok ? "ok" : "bad"} />
      {label}
    </span>
  );
}
