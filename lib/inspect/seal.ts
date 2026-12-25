import { CATEGORIES, type ReportModel } from "./report-model";
import type { Category } from "./types";

/**
 * The CertScope seal: a guilloche, the engraved line work of certificates and
 * banknotes, woven from one inspection. The hostname decides the weave, so a
 * name always gets the same pattern. The report decides where it breaks: each
 * ring is one category, read clockwise from the top, and every lost point
 * opens 1/100 of the ring.
 */

/** Integer coordinates with relative moves: fine line work without a heavy document. */
export const SEAL_SIZE = 4000;
const CENTER = SEAL_SIZE / 2;

/** Outer to inner, in collection order. */
const RINGS: Record<Category, { radius: number; amplitude: number }> = {
  dns: { radius: 1715, amplitude: 255 },
  tls: { radius: 1265, amplitude: 175 },
  http: { radius: 925, amplitude: 140 },
};
const STRANDS = 12;

export type SealCut = { id: string; path: string; severity: string };
export type SealRing = { category: Category; observed: boolean; weave: string; cuts: SealCut[] };

/** FNV-1a: small, stable across runtimes, and spread enough to vary the weave. */
function hash(value: string) {
  let state = 0x811c9dc5;
  for (let index = 0; index < value.length; index++) {
    state ^= value.charCodeAt(index);
    state = Math.imul(state, 0x01000193);
  }
  return state >>> 0;
}

type Point = [number, number];

function point(radius: number, turn: number): Point {
  const angle = turn * Math.PI * 2 - Math.PI / 2;
  return [Math.round(CENTER + radius * Math.cos(angle)), Math.round(CENTER + radius * Math.sin(angle))];
}

function line(points: Point[]) {
  return points.map(([x, y], index) => index === 0 ? `M${x} ${y}l` : `${x - points[index - 1][0]} ${y - points[index - 1][1]}`).join(" ");
}

/** The same points as a smooth curve: each one steers the line between two midpoints. */
function curve(points: Point[]) {
  let [x, y] = points[0];
  const pairs = points.slice(1, -1).map(([cx, cy], index) => {
    const [nx, ny] = points[index + 2];
    const mx = Math.round((cx + nx) / 2);
    const my = Math.round((cy + ny) / 2);
    const part = `${cx - x} ${cy - y} ${mx - x} ${my - y}`;
    [x, y] = [mx, my];
    return part;
  });
  const [endX, endY] = points[points.length - 1];
  return `M${points[0][0]} ${points[0][1]}q${pairs.join(" ")}l${endX - x} ${endY - y}`;
}

function arc(radius: number, from: number, to: number) {
  const steps = Math.max(2, Math.ceil((to - from) * 120));
  return line(Array.from({ length: steps + 1 }, (_, step) => point(radius, from + ((to - from) * step) / steps)));
}

function weave(host: string, category: Category, kept: number) {
  if (kept <= 0) return "";
  const { radius, amplitude } = RINGS[category];
  const seed = hash(`${category}:${host}`);
  const lobes = 9 + (seed % 10);
  const ripple = lobes * 2;
  const depth = 0.16 + ((seed >>> 9) % 5) * 0.05;
  const steps = Math.max(8, Math.ceil(kept * Math.max(130, ripple * 8)));
  const strands: string[] = [];
  for (let strand = 0; strand < STRANDS; strand++) {
    const phase = (strand / STRANDS) * Math.PI * 2;
    const points: Point[] = [];
    for (let step = 0; step <= steps; step++) {
      const turn = (kept * step) / steps;
      const angle = turn * Math.PI * 2;
      const wave = (1 - depth) * Math.sin(lobes * angle + phase) + depth * Math.sin(ripple * angle - phase);
      points.push(point(radius + amplitude * wave, turn));
    }
    strands.push(curve(points));
  }
  return strands.join("");
}

/** Without a model the seal is blank: the name's weave, whole, with nothing claimed about the host. */
export function buildSeal(host: string, model: ReportModel | null): SealRing[] {
  return CATEGORIES.map((category) => {
    const { radius } = RINGS[category];
    const item = model?.categories[category];
    if (item && !item.observed) return { category, observed: false, weave: arc(radius, 0, 1), cuts: [] };
    const cuts: SealCut[] = [];
    let top = 100;
    for (const deduction of item?.deductions ?? []) {
      const from = Math.max(0, top + deduction.scoreImpact);
      // A hairline gap on both sides keeps neighbouring cuts countable.
      if (from < top) cuts.push({ id: deduction.id, severity: deduction.severity, path: arc(radius, from / 100 + 0.004, Math.max(from / 100 + 0.006, top / 100 - 0.004)) });
      top = from;
    }
    return { category, observed: true, weave: weave(host, category, (item?.score ?? 100) / 100), cuts };
  });
}
