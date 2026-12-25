import type { DnsEvidence, HttpEvidence, TlsEvidence } from "./evidence";
export type Category = "dns" | "tls" | "http";
export type Severity = "critical" | "warning" | "info" | "good";
export type CollectorStatus = "ok" | "partial" | "failed";
export type CompletenessStatus = "complete" | "partial" | "failed";
export interface ProbeError { probe: string; message: string; }
export interface CollectorMeta { status: CollectorStatus; errors: ProbeError[]; }
export interface Completeness {
  status: CompletenessStatus;
  complete: number;
  total: number;
  collectors: Record<Category, CollectorStatus>;
  issues: string[];
}
export interface Finding { id:string; category:Category; severity:Severity; title:string; summary:string; evidence:string[]; remediation?:string; scoreImpact:number; }
export interface ScoreCap {
  limit: number;
  /** The critical finding that triggered the cap. */
  findingId: string;
  reason: string;
}
export interface InspectionScore {
  overall: number;
  /** The equal-weighted category average before any critical-finding cap. */
  uncapped: number;
  /** Present only when the cap actually lowered the overall score. */
  cap: ScoreCap | null;
  /** The aggregate loss from a perfect overall score, not the sum of category penalties. */
  deductions: number;
  categories: Record<Category, number>;
  /** True when at least one collector was partial or failed: the score may be too high. */
  provisional: boolean;
  /** Categories without any evidence. Their value of 100 is a starting point, not a result. */
  unassessed: Category[];
}
/** Wall-clock milliseconds per collector; TLS and HTTP run concurrently after DNS. */
export interface InspectionTimings { dnsMs: number; tlsMs: number; httpMs: number; totalMs: number; }
export interface InspectionResult { host:string; inspectedAt:string; addresses:string[]; completeness: Completeness; dns: DnsEvidence; tls: TlsEvidence; http: HttpEvidence; findings:Finding[]; score: InspectionScore; timings?: InspectionTimings; }
