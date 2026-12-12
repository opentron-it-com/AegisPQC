import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";

export class ProbeUnreachableError extends Error {
  constructor(
    readonly host: string,
    readonly port: number,
    override readonly cause: "timeout" | "refused" | "dns" | "reset",
  ) {
    super(`probe unreachable: ${host}:${port} (${cause})`);
    this.name = "ProbeUnreachableError";
  }
}

interface RpcError { code: string; message: string; data?: { host: string; port: number; cause: ProbeUnreachableError["cause"] } }
interface Pending { resolve: (v: unknown) => void; reject: (e: Error) => void }

function toError(e: RpcError): Error {
  if (e.code === "PROBE_UNREACHABLE" && e.data) return new ProbeUnreachableError(e.data.host, e.data.port, e.data.cause);
  const err = new Error(`${e.code}: ${e.message}`);
  if (e.code === "CANCELLED") err.name = "AbortError"; // only produced by the Rust core's reply
  return err;
}

/** Newline-delimited JSON-RPC client for the shipped Rust core, multiplexed by id. */
export class RustHarness {
  private seq = 1;
  private readonly pending = new Map<number, Pending>();
  private stderr = "";

  private constructor(private readonly child: ChildProcessWithoutNullStreams) {
    createInterface({ input: child.stdout }).on("line", (l) => this.onLine(l));
    child.stderr.on("data", (d) => { this.stderr += String(d); });
    child.on("exit", (code, sig) =>
      this.failAll(new Error(`pqc-harness exited code=${code} signal=${sig}\n${this.stderr}`)));
  }

  static start(extraEnv: Record<string, string> = {}): RustHarness {
    const bin = process.env.PQC_HARNESS_BIN;
    if (!bin) throw new Error("PQC_HARNESS_BIN is required. Tests bind to the shipped Rust core only; there is no TypeScript fallback.");
    return new RustHarness(spawn(bin, ["--stdio"], { env: { ...process.env, ...extraEnv }, stdio: ["pipe", "pipe", "pipe"] }));
  }

  private onLine(line: string): void {
    let m: { id: number; result?: unknown; error?: RpcError };
    try { m = JSON.parse(line); } catch { this.failAll(new Error(`non-JSON line from harness: ${line}`)); return; }
    const p = this.pending.get(m.id);
    if (!p) return;
    this.pending.delete(m.id);
    if (m.error) p.reject(toError(m.error)); else p.resolve(m.result);
  }

  private failAll(e: Error): void {
    for (const p of this.pending.values()) p.reject(e);
    this.pending.clear();
  }

  call<T>(method: string, params: unknown = {}, signal?: AbortSignal): Promise<T> {
    const id = this.seq++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      this.child.stdin.write(JSON.stringify({ id, method, params }) + "\n");
      if (!signal) return;
      const cancel = () => {
        this.child.stdin.write(JSON.stringify({ cancel: id }) + "\n");
        // The core must answer CANCELLED; if it ignores the cancel the test fails, never passes hollowly.
        setTimeout(() => {
          if (this.pending.delete(id)) reject(new Error(`core ignored cancel for ${method} within 5s`));
        }, 5000).unref();
      };
      if (signal.aborted) cancel(); else signal.addEventListener("abort", cancel, { once: true });
    });
  }

  stop(): void { this.child.stdin.end(); this.child.kill(); }
}