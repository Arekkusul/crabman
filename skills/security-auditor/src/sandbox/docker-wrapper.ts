import type Docker from "dockerode";
import type { DockerRunFlags, SandboxResult } from "../types.js";

const DEFAULT_IMAGE = "node:20-alpine";

/**
 * Demultiplex Docker container logs.
 * Docker streams have 8-byte frame headers: byte 0 = stream type (1=stdout, 2=stderr),
 * bytes 4-7 = payload length (big-endian uint32).
 * Falls back to treating entire buffer as stdout if no valid frames are found.
 */
export function demuxLogs(buffer: Buffer): { stdout: string; stderr: string } {
  let stdout = "";
  let stderr = "";
  let offset = 0;
  let parsedAny = false;

  while (offset + 8 <= buffer.length) {
    const streamType = buffer[offset];
    const payloadLength = buffer.readUInt32BE(offset + 4);

    if ((streamType !== 1 && streamType !== 2) || offset + 8 + payloadLength > buffer.length) {
      break;
    }

    const payload = buffer.slice(offset + 8, offset + 8 + payloadLength).toString("utf-8");
    if (streamType === 1) {
      stdout += payload;
    } else {
      stderr += payload;
    }

    offset += 8 + payloadLength;
    parsedAny = true;
  }

  // Fallback: if no valid frames parsed, treat entire buffer as stdout
  if (!parsedAny) {
    stdout = buffer.toString("utf-8");
    stderr = "";
  }

  return { stdout, stderr };
}

export interface DockerWrapperOptions {
  image?: string;
  dockerInstance?: Docker;
}

export class DockerNotAvailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DockerNotAvailableError";
  }
}

async function getDocker(instance?: Docker): Promise<Docker> {
  let docker: Docker;

  if (instance) {
    docker = instance;
  } else {
    try {
      const DockerModule = await import("dockerode");
      docker = new DockerModule.default();
    } catch (err) {
      throw new DockerNotAvailableError(
        "Docker SDK not available. Install dockerode: npm install dockerode",
      );
    }
  }

  // Verify Docker is running
  try {
    await docker.ping();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);

    if (msg.includes("EACCES") || msg.includes("permission denied")) {
      throw new DockerNotAvailableError(
        "Permission denied accessing Docker socket. Add your user to the docker group:\n" +
        "  sudo usermod -aG docker $USER && newgrp docker",
      );
    }

    throw new DockerNotAvailableError(
      "Docker daemon is not running. Start it with:\n" +
      "  sudo systemctl start docker\n" +
      "  # or: dockerd",
    );
  }

  return docker;
}

async function ensureImage(docker: Docker, image: string): Promise<void> {
  try {
    await docker.getImage(image).inspect();
  } catch {
    // Pull the image
    const stream = await docker.pull(image);
    await new Promise<void>((resolve, reject) => {
      docker.modem.followProgress(stream, (err: Error | null) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }
}

export async function runInSandbox(
  skillPath: string,
  flags: DockerRunFlags,
  options: DockerWrapperOptions = {},
): Promise<SandboxResult> {
  const image = options.image || DEFAULT_IMAGE;
  const docker = await getDocker(options.dockerInstance);

  await ensureImage(docker, image);

  // Build container config
  const binds = flags.volumes;
  const tmpfs: Record<string, string> = {};
  for (const [mount, opts] of Object.entries(flags.tmpfs)) {
    tmpfs[mount] = opts;
  }

  const hostConfig: Record<string, unknown> = {
    Binds: binds,
    NetworkMode: flags.network,
    Memory: parseMemoryLimit(flags.memory),
    NanoCpus: Math.floor(parseFloat(flags.cpus) * 1e9),
    PidsLimit: flags.pidsLimit,
    ReadonlyRootfs: flags.readOnly,
    Tmpfs: tmpfs,
    AutoRemove: false,
  };

  if (flags.capDrop && flags.capDrop.length > 0) {
    hostConfig.CapDrop = flags.capDrop;
  }
  if (flags.securityOpt && flags.securityOpt.length > 0) {
    hostConfig.SecurityOpt = flags.securityOpt;
  }

  const containerConfig: Record<string, unknown> = {
    Image: image,
    Cmd: ["node", "/skill/index.js"],
    Env: flags.env,
    HostConfig: hostConfig,
    AttachStdout: true,
    AttachStderr: true,
  };

  if (flags.user) {
    containerConfig.User = flags.user;
  }

  const container = await docker.createContainer(containerConfig as any);

  let timedOut = false;
  let stdout = "";
  let stderr = "";

  try {
    await container.start();

    // Set up timeout
    const timeoutPromise = new Promise<"timeout">((resolve) => {
      setTimeout(() => resolve("timeout"), flags.timeout * 1000);
    });

    const waitPromise = container.wait();

    const result = await Promise.race([waitPromise, timeoutPromise]);

    if (result === "timeout") {
      timedOut = true;
      try {
        await container.kill({ signal: "SIGKILL" });
      } catch {
        // Container may have already exited
      }
    }

    // Collect logs
    const logs = await container.logs({ stdout: true, stderr: true });
    const logBuffer = Buffer.isBuffer(logs) ? logs : Buffer.from(logs);

    // Docker multiplexes stdout/stderr with 8-byte frame headers
    const demuxed = demuxLogs(logBuffer);
    stdout = demuxed.stdout;
    stderr = demuxed.stderr;

    // Get exit code
    let exitCode = timedOut ? 137 : 0;
    if (!timedOut) {
      try {
        const inspectData = await container.inspect();
        exitCode = inspectData.State.ExitCode;
      } catch {
        exitCode = 1;
      }
    }

    // Get filesystem changes
    let filesystemChanges: string[] = [];
    try {
      const changes = await container.changes();
      if (changes) {
        filesystemChanges = changes.map(
          (c: { Path: string; Kind: number }) => `${c.Kind === 0 ? "M" : c.Kind === 1 ? "A" : "D"} ${c.Path}`,
        );
      }
    } catch {
      // Changes may not be available
    }

    return {
      exitCode,
      stdout,
      stderr,
      timedOut,
      filesystemChanges,
    };
  } finally {
    // Cleanup container
    try {
      await container.remove({ force: true });
    } catch {
      // Container may be already removed
    }
  }
}

function parseMemoryLimit(limit: string): number {
  const match = limit.match(/^(\d+)(m|g)$/i);
  if (!match) return 256 * 1024 * 1024; // default 256MB
  const value = parseInt(match[1], 10);
  const unit = match[2].toLowerCase();
  return unit === "g" ? value * 1024 * 1024 * 1024 : value * 1024 * 1024;
}

export async function isDockerAvailable(instance?: Docker): Promise<boolean> {
  try {
    await getDocker(instance);
    return true;
  } catch {
    return false;
  }
}
