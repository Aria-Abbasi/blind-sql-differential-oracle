import { useEffect, useRef, useState } from "react";

import type { CurvePoint } from "../types";
import { formatPValue } from "../lib/format";

const HEIGHT = 220;
const PADDING = { top: 16, right: 16, bottom: 28, left: 56 };
const LINE_COLOR = "#7dd3a0";
const ALPHA_COLOR = "#f4a259";
const GRID_COLOR = "rgba(148, 163, 184, 0.16)";
const AXIS_COLOR = "#8b98ab";
const FONT = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
const Y_MAX = 6;

interface Props {
  points: CurvePoint[];
  alphaAdjusted: number;
}

function toY(pValue: number): number {
  if (!Number.isFinite(pValue) || pValue <= 0) {
    return Y_MAX;
  }
  const value = -Math.log10(pValue);
  return Math.min(Y_MAX, Math.max(0, value));
}

function draw(
  canvas: HTMLCanvasElement,
  cssWidth: number,
  points: CurvePoint[],
  alphaAdjusted: number,
): void {
  const context = canvas.getContext("2d");
  if (context === null) {
    return;
  }
  const ratio = window.devicePixelRatio > 0 ? window.devicePixelRatio : 1;
  canvas.width = Math.floor(cssWidth * ratio);
  canvas.height = Math.floor(HEIGHT * ratio);
  canvas.style.width = cssWidth + "px";
  canvas.style.height = HEIGHT + "px";
  context.setTransform(ratio, 0, 0, ratio, 0, 0);
  context.clearRect(0, 0, cssWidth, HEIGHT);
  context.font = FONT;

  const plotWidth = cssWidth - PADDING.left - PADDING.right;
  const plotHeight = HEIGHT - PADDING.top - PADDING.bottom;
  const toX = (index: number): number => {
    if (points.length <= 1) {
      return PADDING.left + plotWidth / 2;
    }
    return PADDING.left + (plotWidth * index) / (points.length - 1);
  };
  const scaleY = (value: number): number =>
    PADDING.top + plotHeight - (Math.min(Y_MAX, Math.max(0, value)) / Y_MAX) * plotHeight;

  const labels = ["1", "0.1", "0.01", "1e-3", "1e-4", "1e-5", "1e-6"];
  for (let step = 0; step <= Y_MAX; step += 1) {
    const y = scaleY(step);
    context.strokeStyle = GRID_COLOR;
    context.beginPath();
    context.moveTo(PADDING.left, y);
    context.lineTo(PADDING.left + plotWidth, y);
    context.stroke();
    context.fillStyle = AXIS_COLOR;
    const label = labels[step] ?? "";
    context.fillText(label, 8, y + 4);
  }

  if (alphaAdjusted > 0) {
    const y = scaleY(-Math.log10(alphaAdjusted));
    context.strokeStyle = ALPHA_COLOR;
    context.setLineDash([5, 4]);
    context.beginPath();
    context.moveTo(PADDING.left, y);
    context.lineTo(PADDING.left + plotWidth, y);
    context.stroke();
    context.setLineDash([]);
    context.fillStyle = ALPHA_COLOR;
    context.fillText("alpha/n", PADDING.left + plotWidth - 52, y - 5);
  }

  if (points.length === 0) {
    context.fillStyle = AXIS_COLOR;
    context.fillText("no interim looks recorded", PADDING.left, PADDING.top + plotHeight / 2);
    return;
  }

  context.strokeStyle = LINE_COLOR;
  context.lineWidth = 2;
  context.beginPath();
  points.forEach((point, index) => {
    const x = toX(index);
    const y = scaleY(toY(point.p_value));
    if (index === 0) {
      context.moveTo(x, y);
    } else {
      context.lineTo(x, y);
    }
  });
  context.stroke();

  points.forEach((point, index) => {
    const x = toX(index);
    const y = scaleY(toY(point.p_value));
    context.beginPath();
    context.arc(x, y, 3, 0, Math.PI * 2);
    context.fillStyle = LINE_COLOR;
    context.fill();
  });

  context.fillStyle = AXIS_COLOR;
  const first = points[0];
  const last = points[points.length - 1];
  if (first !== undefined) {
    context.fillText("n=" + String(first.n), PADDING.left, HEIGHT - 10);
  }
  if (last !== undefined) {
    const label = "n=" + String(last.n);
    context.fillText(label, PADDING.left + plotWidth - context.measureText(label).width, HEIGHT - 10);
  }
}

export function ConfidenceCurve({ points, alphaAdjusted }: Props) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [width, setWidth] = useState(640);

  useEffect(() => {
    const canvas = canvasRef.current;
    const parent = canvas?.parentElement;
    if (parent === null || parent === undefined) {
      return;
    }
    const observer = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (entry !== undefined) {
        setWidth(Math.max(320, Math.floor(entry.contentRect.width)));
      }
    });
    observer.observe(parent);
    setWidth(Math.max(320, Math.floor(parent.clientWidth)));
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (canvas === null) {
      return;
    }
    draw(canvas, width, points, alphaAdjusted);
  }, [points, alphaAdjusted, width]);

  const last = points[points.length - 1];

  return (
    <div className="curve">
      <div className="legend">
        <span className="legend-item">
          <span className="swatch curve" aria-hidden="true" /> -log10(p) per interim look
        </span>
        <span className="legend-item">
          <span className="swatch alpha" aria-hidden="true" /> Bonferroni threshold
        </span>
      </div>
      <canvas
        ref={canvasRef}
        className="canvas"
        aria-label="p-value against sample count"
        role="img"
      />
      <p className="muted small">
        {last === undefined
          ? "At least four samples per arm are needed for an interim look."
          : "At n=" +
            String(last.n) +
            " the p-value is " +
            formatPValue(last.p_value) +
            " against a corrected threshold of " +
            formatPValue(alphaAdjusted) +
            "."}
      </p>
    </div>
  );
}
