import { describe, expect, it } from "vitest";
import { EventEmitter } from "node:events";
import tls from "node:tls";
import { collectDns, type ResolverFactory, type ResolverLike } from "./dns";
import { InspectionAbortedError, withDeadline } from "./deadline";
import { requestOnce } from "./http";
import { collectTls, type TlsConnector } from "./tls";

const never = <T,>() => new Promise<T>(() => undefined);

describe("client disconnect cancellation", () => {
  it("rejects a pending deadline race immediately and runs the cleanup", async () => {
    const controller = new AbortController();
    let cleaned = false;
    const pending = withDeadline(never(), Date.now() + 10_000, () => { cleaned = true; }, "timed out", controller.signal);
    controller.abort();
    await expect(pending).rejects.toBeInstanceOf(InspectionAbortedError);
    expect(cleaned).toBe(true);
  });

  it("cancels DNS resolvers instead of recording a probe failure", async () => {
    const controller = new AbortController();
    let cancelled = 0;
    const resolverFactory: ResolverFactory = () => ({
      resolve4: never as unknown as ResolverLike["resolve4"],
      resolve6: never as unknown as ResolverLike["resolve6"],
      resolveMx: never as unknown as ResolverLike["resolveMx"],
      resolveNs: never as unknown as ResolverLike["resolveNs"],
      resolveTxt: never as unknown as ResolverLike["resolveTxt"],
      resolveCaa: never as unknown as ResolverLike["resolveCaa"],
      cancel: () => { cancelled += 1; },
    });
    const pending = collectDns("example.com", { resolverFactory, deadline: Date.now() + 10_000, signal: controller.signal });
    controller.abort();
    await expect(pending).rejects.toBeInstanceOf(InspectionAbortedError);
    expect(cancelled).toBeGreaterThanOrEqual(6);
  });

  it("destroys a TLS socket mid-handshake and stops trying further addresses", async () => {
    const controller = new AbortController();
    const attempted: string[] = [];
    let destroyed = 0;
    const connect: TlsConnector = ((options) => {
      attempted.push(String(options.host));
      const socket = new EventEmitter() as EventEmitter & { destroy: () => void };
      socket.destroy = () => { destroyed += 1; };
      queueMicrotask(() => controller.abort());
      return socket as unknown as ReturnType<typeof tls.connect>;
    }) as TlsConnector;
    await expect(collectTls("example.com", ["1.1.1.1", "2.2.2.2"], { connect, deadline: Date.now() + 10_000, signal: controller.signal }))
      .rejects.toBeInstanceOf(InspectionAbortedError);
    expect(attempted).toEqual(["1.1.1.1"]);
    expect(destroyed).toBe(1);
  });

  it("propagates cancellation through the HTTP address loop", async () => {
    const controller = new AbortController();
    const attempted: string[] = [];
    const pending = requestOnce(new URL("https://example.com/"), Date.now() + 10_000, {
      signal: controller.signal,
      resolve: async () => ({ addresses: ["1.1.1.1", "2.2.2.2"], families: { ipv4: { addresses: [], status: "ok" as const, error: null }, ipv6: { addresses: [], status: "absent" as const, error: null } }, _meta: { status: "ok" as const, partial: false, errors: [] } }),
      request: async (_url, address, _deadline, signal) => {
        attempted.push(address);
        controller.abort();
        if (signal?.aborted) throw new InspectionAbortedError();
        return {};
      },
    });
    await expect(pending).rejects.toBeInstanceOf(InspectionAbortedError);
    expect(attempted).toEqual(["1.1.1.1"]);
  });
});
