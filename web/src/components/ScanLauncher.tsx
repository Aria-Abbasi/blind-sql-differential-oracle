import { useMemo, useState, type FormEvent } from "react";

import type { ScanMode, ScanRequestBody, SandboxState, TemplateCatalogue } from "../types";
import { Pill } from "./Primitives";

interface Props {
  catalogue: TemplateCatalogue | null;
  busy: boolean;
  targetUrl: string;
  onTargetUrlChange: (value: string) => void;
  onSubmit: (body: ScanRequestBody) => void;
  sandbox: SandboxState | null;
  sandboxBusy: boolean;
  onSandboxStart: () => void;
  onSandboxStop: () => void;
}

const MODES: Array<{ value: ScanMode; label: string; hint: string }> = [
  { value: "both", label: "Both channels", hint: "timing + structural" },
  { value: "timing", label: "Timing", hint: "Welch test on interleaved samples" },
  { value: "boolean", label: "Boolean", hint: "token level response differential" },
];

export function ScanLauncher({
  catalogue,
  busy,
  targetUrl,
  onTargetUrlChange,
  onSubmit,
  sandbox,
  sandboxBusy,
  onSandboxStart,
  onSandboxStop,
}: Props) {
  const [param, setParam] = useState("q");
  const [method, setMethod] = useState<"GET" | "POST">("GET");
  const [mode, setMode] = useState<ScanMode>("both");
  const [samples, setSamples] = useState(20);
  const [alpha, setAlpha] = useState("0.001");
  const [minEffect, setMinEffect] = useState("10");
  const [maxPayloads, setMaxPayloads] = useState(4);
  const [encoding, setEncoding] = useState("raw");
  const [selectedTemplates, setSelectedTemplates] = useState<string[]>(["and_true"]);
  const [customPayloads, setCustomPayloads] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const templates = catalogue?.templates ?? [];
  const encodings = catalogue?.encodings ?? [];
  const customLines = useMemo(
    () => customPayloads.split("\n").map((line) => line.trim()).filter((line) => line !== ""),
    [customPayloads],
  );

  const toggleTemplate = (name: string): void => {
    setSelectedTemplates((current) =>
      current.includes(name) ? current.filter((item) => item !== name) : [...current, name],
    );
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    const url = targetUrl.trim();
    if (!/^https?:\/\/[^\s]+$/i.test(url)) {
      setFormError("Enter an absolute http:// or https:// URL.");
      return;
    }
    const sampleCount = Math.round(Number(samples));
    if (!Number.isFinite(sampleCount) || sampleCount < 6 || sampleCount > 200) {
      setFormError("Samples per arm must be between 6 and 200.");
      return;
    }
    const alphaValue = Number(alpha);
    if (!Number.isFinite(alphaValue) || alphaValue <= 0 || alphaValue >= 0.5) {
      setFormError("Alpha must be a probability between 0 and 0.5.");
      return;
    }
    const minEffectValue = Number(minEffect);
    if (!Number.isFinite(minEffectValue) || minEffectValue < 0) {
      setFormError("The minimum effect must be zero or more milliseconds.");
      return;
    }
    if (customLines.length === 0 && selectedTemplates.length === 0) {
      setFormError("Pick at least one template or paste a custom payload.");
      return;
    }
    const body: ScanRequestBody = {
      target_url: url,
      param: param.trim() === "" ? "q" : param.trim(),
      method,
      mode,
      samples: sampleCount,
      alpha: alphaValue,
      min_effect_ms: minEffectValue,
      templates: customLines.length > 0 ? [] : selectedTemplates,
      encodings: [encoding],
      max_payloads: Math.max(2, Math.min(64, Math.round(maxPayloads))),
      concurrency: 1,
    };
    if (customLines.length > 0) {
      body.payloads = customLines;
    }
    setFormError(null);
    onSubmit(body);
  };

  return (
    <section className="panel launcher" aria-labelledby="launcher-title">
      <div className="panel-head">
        <h2 id="launcher-title">New scan</h2>
        <div className="sandbox-controls">
          {sandbox?.running ? (
            <>
              <Pill tone="warn">sandbox {sandbox.port ?? ""}</Pill>
              <button
                type="button"
                className="button ghost"
                onClick={onSandboxStop}
                disabled={sandboxBusy}
              >
                Stop
              </button>
            </>
          ) : (
            <button
              type="button"
              className="button ghost"
              onClick={onSandboxStart}
              disabled={sandboxBusy || sandbox?.allow_sandbox === false}
              title={
                sandbox?.allow_sandbox === false
                  ? "Set ALLOW_SANDBOX=1 on the control plane to enable the local target"
                  : "Start the bundled vulnerable target on loopback"
              }
            >
              {sandboxBusy ? "Starting..." : "Start sandbox"}
            </button>
          )}
        </div>
      </div>

      <form onSubmit={handleSubmit} className="launcher-form">
        <label className="field wide">
          <span>Target URL</span>
          <input
            type="url"
            value={targetUrl}
            placeholder="http://127.0.0.1:8099/search"
            onChange={(event) => onTargetUrlChange(event.target.value)}
            spellCheck={false}
            required
          />
        </label>

        <label className="field">
          <span>Parameter</span>
          <input
            type="text"
            value={param}
            onChange={(event) => setParam(event.target.value)}
            spellCheck={false}
          />
        </label>

        <label className="field">
          <span>Method</span>
          <select value={method} onChange={(event) => setMethod(event.target.value as "GET" | "POST")}>
            <option value="GET">GET</option>
            <option value="POST">POST</option>
          </select>
        </label>

        <label className="field">
          <span>Samples per arm</span>
          <input
            type="number"
            min={6}
            max={200}
            value={samples}
            onChange={(event) => setSamples(Number(event.target.value))}
          />
        </label>

        <label className="field">
          <span>Alpha</span>
          <input
            type="number"
            min={0.0001}
            max={0.499}
            step={0.0001}
            value={alpha}
            onChange={(event) => setAlpha(event.target.value)}
          />
        </label>

        <label className="field">
          <span>Min effect (ms)</span>
          <input
            type="number"
            min={0}
            step={0.5}
            value={minEffect}
            onChange={(event) => setMinEffect(event.target.value)}
          />
        </label>

        <label className="field">
          <span>Max payloads</span>
          <input
            type="number"
            min={2}
            max={64}
            step={2}
            value={maxPayloads}
            onChange={(event) => setMaxPayloads(Number(event.target.value))}
          />
        </label>

        <label className="field">
          <span>Encoding</span>
          <select value={encoding} onChange={(event) => setEncoding(event.target.value)}>
            {encodings.map((item) => (
              <option key={item.name} value={item.name}>
                {item.name}
              </option>
            ))}
          </select>
        </label>

        <fieldset className="modes">
          <legend>Signal</legend>
          {MODES.map((item) => (
            <label key={item.value} className={"mode" + (mode === item.value ? " active" : "")}>
              <input
                type="radio"
                name="mode"
                value={item.value}
                checked={mode === item.value}
                onChange={() => setMode(item.value)}
              />
              <span className="mode-label">{item.label}</span>
              <span className="mode-hint">{item.hint}</span>
            </label>
          ))}
        </fieldset>

        <fieldset className="templates">
          <legend>Probe templates</legend>
          {templates.map((item) => (
            <label key={item.name} className="template-option">
              <input
                type="checkbox"
                checked={selectedTemplates.includes(item.name)}
                onChange={() => toggleTemplate(item.name)}
              />
              <span className="template-name">{item.name}</span>
              <span className="template-hint">{item.description}</span>
            </label>
          ))}
          {templates.length === 0 ? <p className="muted">Loading templates...</p> : null}
        </fieldset>

        <label className="field wide">
          <span>Custom payloads (one per line, replaces the template plan)</span>
          <textarea
            rows={3}
            value={customPayloads}
            onChange={(event) => setCustomPayloads(event.target.value)}
            placeholder="' AND 1=1 -- "
            spellCheck={false}
          />
        </label>

        {formError !== null ? (
          <p className="form-error" role="alert">
            {formError}
          </p>
        ) : null}

        <div className="launcher-actions">
          <button type="submit" className="button primary" disabled={busy}>
            {busy ? "Queueing..." : "Run scan"}
          </button>
          <p className="muted small">
            Only probe systems you own or have written permission to test.
          </p>
        </div>
      </form>
    </section>
  );
}
