export type MetricsEvent =
  | { name: "crypto_secure.reject"; code?: string; kind?: string }
  | { name: "crypto_secure.decrypt_ok" }
  | { name: "crypto_secure.session_open" }
  | { name: "crypto_secure.session_reject" }
  | { name: "crypto_secure.rate_limit" }
  | { name: "crypto_secure.replay_reject" };

export interface MetricsSink {
  emit(event: MetricsEvent): void;
}

export class InMemoryMetricsSink implements MetricsSink {
  public readonly counts: Record<string, number> = {};
  public readonly events: MetricsEvent[] = [];
  emit(event: MetricsEvent): void {
    this.counts[event.name] = (this.counts[event.name] ?? 0) + 1;
    this.events.push(event);
  }
}

/** Adapter shape compatible with OpenTelemetry Counter.add(1, attrs). */
export interface OtelLikeCounter { add(value: number, attrs?: Record<string, string>): void; }
export interface OtelLikeMeter { createCounter(name: string, opts?: { description?: string }): OtelLikeCounter; }

export class OtelMetricsSink implements MetricsSink {
  private counters = new Map<string, OtelLikeCounter>();
  constructor(private meter: OtelLikeMeter) {}
  emit(event: MetricsEvent): void {
    let c = this.counters.get(event.name);
    if (!c) { c = this.meter.createCounter(event.name); this.counters.set(event.name, c); }
    const attrs: Record<string, string> = {};
    if ("code" in event && event.code) attrs.code = event.code;
    if ("kind" in event && event.kind) attrs.kind = event.kind;
    c.add(1, attrs);
  }
}
