import { useEffect, useRef, useState } from "react";

import { mean, trimmedMean } from "../lib/stats";

const HEIGHT = 220;
const PADDING = { top: 14, right: 14, bottom: 26, left: 52 };
const BASELINE_COLOR = "#5aa9e6";
const PROBE_COLOR = "#f4a259";
const GRID_COLOR = "rgba(148, 163, 184, 0.16)";
const AXIS_COLOR = "#8b98ab";
const FONT = "11px ui-monospace, SFMono-Regular, Menlo, monospace";

interface Props {
  baseline: number[];
  probe: number[];
}

function silverman(values: number[]): number {
  const count = values.length;
  if (count < 2) {
    return 0.5;
  }
  const average = mean(values);
  const variance =
    values.reduce((total, value) => total + (value - average) * (value - average), 0) /
    (count - 1);
  const deviation = Math.sqrt(Math.max(variance, 0));
  return Math.max(0.05, 1.06 * deviation * Math.pow(count, -0.2));
}

function densityAt(sample: number, values: number[], bandwidth: number): number {
  let total = 0;
  for (const value of values) {
    const z = (sample - value) / bandwidth;
    total += Math.exp(-0.5 * z * z);
  }
  return total / (values.length * bandwidth * Math.sqrt(2 * Math.PI));
}

function draw(
  canvas: HTMLCanvasElement,
  cssWidth: number,
  baseline: number[],
  probe: number[],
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

  const plotWidth = cssWidth - PADDING.left - PADDING.right;
  const plotHeight = HEIGHT - PADDING.top - PADDING.bottom;
  const centre = PADDING.top + plotHeight / 2;

  context.font = FONT;
  context.fillStyle = AXIS_COLOR;

  const all = baseline.concat(probe).filter((value) => Number.isFinite(value));
  if (all.length === 0) {
    context.fillText("no samples recorded", PADDING.left, centre);
    return;
  }
  let low = Math.min(...all);
  let high = Math.max(...all);
  if (high - low < 0.5) {
    low -= 0.5;
    high += 0.5;
  }
  const pad = (high - low) * 0.06;
  low -= pad;
  high += pad;

  const toX = (value: number): number =>
    PADDING.left + ((value - low) / Math.max(high - low, 1e-9)) * plotWidth;

  context.strokeStyle = GRID_COLOR;
  context.lineWidth = 1;
  for (let step = 0; step <= 4; step += 1) {
    const value = low + ((high - low) * step) / 4;
    const x = toX(value);
    context.beginPath();
    context.moveTo(x, PADDING.top);
    context.lineTo(x, PADDING.top + plotHeight);
    context.stroke();
    context.fillStyle = AXIS_COLOR;
    const label = value.toFixed(1);
    const width = context.measureText(label).width;
    context.fillText(label, x - width / 2, HEIGHT - 8);
  }

  context.strokeStyle = "rgba(148, 163, 184, 0.42)";
  context.setLineDash([4, 4]);
  context.beginPath();
  context.moveTo(PADDING.left, centre);
  context.lineTo(PADDING.left + plotWidth, centre);
  context.stroke();
  context.setLineDash([]);

  const grid: number[] = [];
  for (let index = 0; index <= 96; index += 1) {
    grid.push(low + ((high - low) * index) / 96);
  }
  const baseBandwidth = silverman(baseline);
  const probeBandwidth = silverman(probe);
  const baseDensity = grid.map((value) => (baseline.length > 0 ? densityAt(value, baseline, baseBandwidth) : 0));
  const probeDensity = grid.map((value) => (probe.length > 0 ? densityAt(value, probe, probeBandwidth) : 0));
  const peak = Math.max(...baseDensity, ...probeDensity, 1e-9);
  const halfHeight = plotHeight / 2 - 8;

  const paintDensity = (values: number[], direction: -1 | 1, color: string): void => {
    if (values.length === 0) {
      return;
    }
    context.beginPath();
    context.moveTo(toX(grid[0] ?? low), centre);
    for (let index = 0; index < grid.length; index += 1) {
      const value = grid[index];
      const density = values[index];
      if (value === undefined || density === undefined) {
        continue;
      }
      context.lineTo(toX(value), centre + direction * (density / peak) * halfHeight);
    }
    const last = grid[grid.length - 1];
    context.lineTo(toX(last === undefined ? high : last), centre);
    context.closePath();
    context.fillStyle = color;
    context.fill();
    context.strokeStyle = color;
    context.lineWidth = 1.5;
    context.stroke();
  };

  paintDensity(baseDensity, -1, "rgba(90, 169, 230, 0.35)");
  paintDensity(probeDensity, 1, "rgba(244, 162, 89, 0.35)");

  const paintTicks = (values: number[], direction: -1 | 1, color: string): void => {
    let index = 0;
    for (const value of values) {
      if (!Number.isFinite(value)) {
        index += 1;
        continue;
      }
      const jitter = ((index * 0.6180339887498949) % 1) - 0.5;
      const x = toX(value);
      const y = centre + direction * (6 + Math.abs(jitter) * (halfHeight - 10));
      context.beginPath();
      context.arc(x, y, 2.1, 0, Math.PI * 2);
      context.fillStyle = color;
      context.fill();
      index += 1;
    }
  };

  paintTicks(baseline, -1, "rgba(90, 169, 230, 0.85)");
  paintTicks(probe, 1, "rgba(244, 162, 89, 0.85)");

  const paintMean = (values: number[], color: string): void => {
    if (values.length === 0) {
      return;
    }
    const average = trimmedMean(values);
    const x = toX(average);
    context.strokeStyle = color;
    context.lineWidth = 1.4;
    context.setLineDash([2, 3]);
    context.beginPath();
    context.moveTo(x, PADDING.top);
    context.lineTo(x, PADDING.top + plotHeight);
    context.stroke();
    context.setLineDash([]);
  };

  paintMean(baseline, BASELINE_COLOR);
  paintMean(probe, PROBE_COLOR);
}

export function ViolinPlot({ baseline, probe }: Props) {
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
    draw(canvas, width, baseline, probe);
  }, [baseline, probe, width]);

  return (
    <div className="violin">
      <div className="legend">
        <span className="legend-item">
          <span className="swatch baseline" aria-hidden="true" /> baseline (n={baseline.length})
        </span>
        <span className="legend-item">
          <span className="swatch probe" aria-hidden="true" /> probe (n={probe.length})
        </span>
      </div>
      <canvas ref={canvasRef} className="canvas" aria-label="Timing distribution of both arms" role="img" />
      <p className="muted small">
        Kernel density above the centre line is the baseline arm, below is the probe arm. Dots are
        individual requests; dashed lines mark the 10% trimmed means.
      </p>
    </div>
  );
}
