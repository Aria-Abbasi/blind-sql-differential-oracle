import { useEffect, useState } from "react";

import { CheckIcon, CopyIcon } from "./Icons";

async function copyText(text: string): Promise<boolean> {
  if (navigator.clipboard !== undefined && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }
  const field = document.createElement("textarea");
  field.value = text;
  field.setAttribute("readonly", "true");
  field.style.position = "absolute";
  field.style.left = "-9999px";
  document.body.appendChild(field);
  field.select();
  let copied = false;
  try {
    copied = document.execCommand("copy");
  } catch {
    copied = false;
  }
  document.body.removeChild(field);
  return copied;
}

export function CurlBlock({ command }: { command: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");

  useEffect(() => {
    setState("idle");
  }, [command]);

  useEffect(() => {
    if (state === "idle") {
      return;
    }
    const timer = window.setTimeout(() => setState("idle"), 2000);
    return () => window.clearTimeout(timer);
  }, [state]);

  const handleCopy = async (): Promise<void> => {
    const copied = await copyText(command);
    setState(copied ? "copied" : "failed");
  };

  return (
    <div className="curl">
      <div className="curl-head">
        <h3>Reproduce with curl</h3>
        <button type="button" className="button ghost" onClick={() => void handleCopy()}>
          {state === "copied" ? <CheckIcon /> : <CopyIcon />}
          {state === "copied" ? "Copied" : state === "failed" ? "Select and copy" : "Copy"}
        </button>
      </div>
      <pre className="curl-body" tabIndex={0}>
        <code>{command}</code>
      </pre>
      <p className="curl-hint">
        Ten samples of the same payload: a conditional delay shows up as a second mode around the
        injected delay.
      </p>
    </div>
  );
}
