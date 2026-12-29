/**
 * Shared POSIX process-group isolated subprocess runner (W3E-09).
 * Spawns every child in its own process group (`detached: true`), enforces timeout & output caps,
 * settles cleanly on ENOENT/spawn errors, and reaps `-pgid` on BOTH timeout and normal exit so
 * detached grandchildren never survive as orphans. Zero external dependencies.
 */
import { spawn } from "node:child_process";

export interface IsolatedSpawnOptions {
  cwd?: string;
  env?: Record<string, string | undefined>;
  input?: Buffer | string;
  timeoutMs: number;
  maxOutputBytes?: number;
}

export interface IsolatedSpawnResult {
  exitCode: number | null;
  timedOut: boolean;
  errorCode: string | null;
  stdout: string;
  stdoutBuf: Buffer;
  stderr: string;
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
    let outBytes = 0;
    let errBytes = 0;
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];

    const child = spawn(cmd, [...args], {
      cwd: opts.cwd,
      env: opts.env,
      detached: true,
      stdio: [opts.input !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
    });

    const killGroup = () => {
      if (child.pid !== undefined) {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          try {
            child.kill("SIGKILL");
          } catch {
            // already dead
          }
        }
      }
    };

    const finish = (exitCode: number | null, errorCode: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      killGroup();
      const stdoutBuf = Buffer.concat(outChunks);
      resolvePromise({
        exitCode,
        timedOut,
        errorCode,
        stdout: stdoutBuf.toString("utf8"),
        stdoutBuf,
        stderr: Buffer.concat(errChunks).toString("utf8"),
      });
    };

    if (opts.input !== undefined && child.stdin) {
      child.stdin.on("error", () => {});
      child.stdin.end(opts.input);
    }

    child.stdout?.on("data", (d: Buffer) => {
      if (outBytes < maxBytes) {
        const take = d.subarray(0, maxBytes - outBytes);
        outChunks.push(take);
        outBytes += take.length;
      }
    });
    child.stderr?.on("data", (d: Buffer) => {
      if (errBytes < maxBytes) {
        const take = d.subarray(0, maxBytes - errBytes);
        errChunks.push(take);
        errBytes += take.length;
      }
    });

    const timer = setTimeout(() => {
      timedOut = true;
      killGroup();
    }, opts.timeoutMs);

    child.on("error", (err: NodeJS.ErrnoException) => {
      finish(null, err.code ?? "SPAWN_ERROR");
    });
    child.on("close", (code) => {
      finish(code, null);
    });
  });
}
