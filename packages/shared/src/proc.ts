/**
 * Shared POSIX process-group isolated subprocess runner (W3E-09).
 * Spawns every child in its own process group (`detached: true`), enforces timeout & output caps,
 * settles cleanly on ENOENT/spawn errors, and reaps `-pgid` on EVERY settle path (normal exit, non-zero exit,
 * timeout, spawn error) so stdio-detached grandchildren never survive as orphans, signalling the group at most
 * once. `close` fires only after stdout/stderr drain, so reaping in `finish()` never truncates captured output.
 * Zero external dependencies.
 */
import { spawn } from "node:child_process";

export interface IsolatedSpawnOptions {
  cwd?: string;
  env?: Record<string, string | undefined>;
  input?: Buffer | string;
  timeoutMs: number;
  maxOutputBytes?: number;
  /** Optional streaming stdout sink; return `false` to abort and kill the process group as truncated. */
  onStdout?: (chunk: Buffer) => boolean | void;
}

export interface IsolatedSpawnResult {
  exitCode: number | null;
  timedOut: boolean;
  errorCode: string | null;
  stdout: string;
  stdoutBuf: Buffer;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
}

export async function spawnIsolatedGroup(
  cmd: string,
  args: readonly string[],
  opts: IsolatedSpawnOptions,
): Promise<IsolatedSpawnResult> {
  const maxBytes = opts.maxOutputBytes ?? 16 * 1024 * 1024;
  return await new Promise((resolvePromise) => {
    let settled = false;
    let timedOut = false;
    let stdoutTruncated = false;
    let stderrTruncated = false;
    let outBytes = 0;
    let errBytes = 0;
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];

    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(cmd, [...args], {
        cwd: opts.cwd,
        env: opts.env,
        detached: true,
        stdio: [opts.input !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
      });
    } catch (err) {
      resolvePromise({ exitCode: null, timedOut: false, errorCode: (err as NodeJS.ErrnoException)?.code ?? "SPAWN_ERROR", stdout: "", stdoutBuf: Buffer.alloc(0), stderr: "", stdoutTruncated: false, stderrTruncated: false });
      return;
    }

    // Signals -pgid at most once per call: the timeout kill and the settle-path kill must not both fire, since by
    // the second one the group may be gone and its PGID recycled. pid <= 0 would target the caller's own group, and
    // -1 (pid 1) would signal every process this UID may signal.
    let groupKilled = false;
    const killGroup = () => {
      if (groupKilled) return;
      groupKilled = true;
      const pid = child.pid;
      if (pid === undefined || !Number.isInteger(pid) || pid <= 1) return; // never spawned (e.g. ENOENT): nothing to reap
      try {
        process.kill(-pid, "SIGKILL");
      } catch (err) {
        // ESRCH: the group is already empty. Otherwise (EPERM / no process groups) fall back to the leader,
        // but only while it is unreaped: after exit its PID may be recycled by an unrelated process.
        if ((err as NodeJS.ErrnoException)?.code === "ESRCH") return;
        if (child.exitCode !== null || child.signalCode !== null) return;
        try {
          child.kill("SIGKILL");
        } catch {
          // already dead
        }
      }
    };

    const finish = (exitCode: number | null, errorCode: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (graceTimer) clearTimeout(graceTimer);
      killGroup();
      const stdoutBuf = Buffer.concat(outChunks);
      resolvePromise({ exitCode, timedOut, errorCode, stdout: stdoutBuf.toString("utf8"), stdoutBuf, stderr: Buffer.concat(errChunks).toString("utf8"), stdoutTruncated, stderrTruncated });
    };

    if (opts.input !== undefined && child.stdin) {
      child.stdin.on("error", () => {});
      child.stdin.end(opts.input);
    }

    child.stdout?.on("data", (d: Buffer) => {
      if (opts.onStdout) {
        if (stdoutTruncated) return;
        if (opts.onStdout(d) === false) { stdoutTruncated = true; killGroup(); }
      } else if (outBytes < maxBytes) {
        const rem = maxBytes - outBytes;
        const take = d.length <= rem ? d : d.subarray(0, rem);
        outChunks.push(take); outBytes += take.length;
        if (d.length > rem) stdoutTruncated = true;
      } else if (d.length > 0) stdoutTruncated = true;
    });
    child.stderr?.on("data", (d: Buffer) => {
      if (errBytes < maxBytes) {
        const rem = maxBytes - errBytes;
        const take = d.length <= rem ? d : d.subarray(0, rem);
        errChunks.push(take); errBytes += take.length;
        if (d.length > rem) stderrTruncated = true;
      } else if (d.length > 0) stderrTruncated = true;
    });

    let graceTimer: ReturnType<typeof setTimeout> | null = null;
    const timer = setTimeout(() => {
      timedOut = true;
      killGroup();
      graceTimer = setTimeout(() => finish(null, null), 150);
    }, opts.timeoutMs);

    child.on("error", (err: NodeJS.ErrnoException) => finish(null, err.code ?? "SPAWN_ERROR"));
    child.on("close", (code) => finish(code, null));
  });
}
