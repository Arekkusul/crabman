import { describe, it, expect, vi } from "vitest";
import {
  DockerNotAvailableError,
  isDockerAvailable,
  runInSandbox,
  demuxLogs,
} from "../src/sandbox/docker-wrapper.js";
import type { DockerRunFlags } from "../src/types.js";

function defaultFlags(): DockerRunFlags {
  return {
    network: "none",
    memory: "256m",
    cpus: "0.5",
    pidsLimit: 64,
    readOnly: false,
    tmpfs: { "/tmp": "size=16m" },
    volumes: ["/test/skill:/skill:ro"],
    env: [],
    timeout: 30,
  };
}

// We test with mocked Docker since Docker may not be available in test env
describe("Docker Wrapper", () => {
  describe("DockerNotAvailableError", () => {
    it("should be an instance of Error", () => {
      const err = new DockerNotAvailableError("test");
      expect(err).toBeInstanceOf(Error);
      expect(err.name).toBe("DockerNotAvailableError");
      expect(err.message).toBe("test");
    });
  });

  describe("isDockerAvailable", () => {
    it("should return false when Docker ping fails", async () => {
      const mockDocker = {
        ping: vi.fn().mockRejectedValue(new Error("connect ENOENT")),
      } as any;

      const available = await isDockerAvailable(mockDocker);
      expect(available).toBe(false);
    });

    it("should return true when Docker ping succeeds", async () => {
      const mockDocker = {
        ping: vi.fn().mockResolvedValue("OK"),
      } as any;

      const available = await isDockerAvailable(mockDocker);
      expect(available).toBe(true);
    });
  });

  describe("runInSandbox", () => {
    it("should create container with correct config", async () => {
      const mockContainer = {
        start: vi.fn().mockResolvedValue(undefined),
        wait: vi.fn().mockResolvedValue({ StatusCode: 0 }),
        logs: vi.fn().mockResolvedValue(Buffer.from("output")),
        inspect: vi.fn().mockResolvedValue({ State: { ExitCode: 0 } }),
        changes: vi.fn().mockResolvedValue([]),
        remove: vi.fn().mockResolvedValue(undefined),
        kill: vi.fn().mockResolvedValue(undefined),
      };

      const mockImage = {
        inspect: vi.fn().mockResolvedValue({}),
      };

      const mockDocker = {
        ping: vi.fn().mockResolvedValue("OK"),
        createContainer: vi.fn().mockResolvedValue(mockContainer),
        getImage: vi.fn().mockReturnValue(mockImage),
      } as any;

      const flags = defaultFlags();
      const result = await runInSandbox("/test/skill", flags, {
        dockerInstance: mockDocker,
      });

      expect(mockDocker.createContainer).toHaveBeenCalledOnce();
      expect(result.exitCode).toBe(0);
      expect(result.timedOut).toBe(false);
      expect(result.stdout).toBe("output");
    });

    it("should handle container timeout with SIGKILL", async () => {
      vi.useFakeTimers();

      const mockContainer = {
        start: vi.fn().mockResolvedValue(undefined),
        wait: vi.fn().mockReturnValue(new Promise(() => {})), // Never resolves
        logs: vi.fn().mockResolvedValue(Buffer.from("")),
        inspect: vi.fn().mockResolvedValue({ State: { ExitCode: 137 } }),
        changes: vi.fn().mockResolvedValue([]),
        remove: vi.fn().mockResolvedValue(undefined),
        kill: vi.fn().mockResolvedValue(undefined),
      };

      const mockImage = {
        inspect: vi.fn().mockResolvedValue({}),
      };

      const mockDocker = {
        ping: vi.fn().mockResolvedValue("OK"),
        createContainer: vi.fn().mockResolvedValue(mockContainer),
        getImage: vi.fn().mockReturnValue(mockImage),
      } as any;

      const flags = { ...defaultFlags(), timeout: 30 };
      const resultPromise = runInSandbox("/test/skill", flags, {
        dockerInstance: mockDocker,
      });

      // Advance timers past the timeout
      await vi.advanceTimersByTimeAsync(30000);

      const result = await resultPromise;

      expect(result.timedOut).toBe(true);
      expect(result.exitCode).toBe(137);
      expect(mockContainer.kill).toHaveBeenCalledWith({ signal: "SIGKILL" });

      vi.useRealTimers();
    });

    it("should cleanup container on error", async () => {
      const mockContainer = {
        start: vi.fn().mockRejectedValue(new Error("start failed")),
        remove: vi.fn().mockResolvedValue(undefined),
      };

      const mockImage = {
        inspect: vi.fn().mockResolvedValue({}),
      };

      const mockDocker = {
        ping: vi.fn().mockResolvedValue("OK"),
        createContainer: vi.fn().mockResolvedValue(mockContainer),
        getImage: vi.fn().mockReturnValue(mockImage),
      } as any;

      await expect(
        runInSandbox("/test/skill", defaultFlags(), { dockerInstance: mockDocker }),
      ).rejects.toThrow("start failed");

      expect(mockContainer.remove).toHaveBeenCalledWith({ force: true });
    });

    it("should pull image if not available locally", async () => {
      const mockContainer = {
        start: vi.fn().mockResolvedValue(undefined),
        wait: vi.fn().mockResolvedValue({ StatusCode: 0 }),
        logs: vi.fn().mockResolvedValue(Buffer.from("")),
        inspect: vi.fn().mockResolvedValue({ State: { ExitCode: 0 } }),
        changes: vi.fn().mockResolvedValue([]),
        remove: vi.fn().mockResolvedValue(undefined),
      };

      const mockImage = {
        inspect: vi.fn().mockRejectedValue(new Error("no such image")),
      };

      const mockStream = {};
      const mockDocker = {
        ping: vi.fn().mockResolvedValue("OK"),
        createContainer: vi.fn().mockResolvedValue(mockContainer),
        getImage: vi.fn().mockReturnValue(mockImage),
        pull: vi.fn().mockResolvedValue(mockStream),
        modem: {
          followProgress: vi.fn((_stream: any, onFinished: (err: Error | null) => void) => {
            onFinished(null);
          }),
        },
      } as any;

      await runInSandbox("/test/skill", defaultFlags(), {
        dockerInstance: mockDocker,
      });

      expect(mockDocker.pull).toHaveBeenCalledWith("node:20-alpine");
    });

    it("should collect filesystem changes", async () => {
      const mockContainer = {
        start: vi.fn().mockResolvedValue(undefined),
        wait: vi.fn().mockResolvedValue({ StatusCode: 0 }),
        logs: vi.fn().mockResolvedValue(Buffer.from("done")),
        inspect: vi.fn().mockResolvedValue({ State: { ExitCode: 0 } }),
        changes: vi.fn().mockResolvedValue([
          { Path: "/tmp/output.txt", Kind: 1 },
          { Path: "/skill/config.json", Kind: 0 },
          { Path: "/tmp/old.log", Kind: 2 },
        ]),
        remove: vi.fn().mockResolvedValue(undefined),
      };

      const mockImage = {
        inspect: vi.fn().mockResolvedValue({}),
      };

      const mockDocker = {
        ping: vi.fn().mockResolvedValue("OK"),
        createContainer: vi.fn().mockResolvedValue(mockContainer),
        getImage: vi.fn().mockReturnValue(mockImage),
      } as any;

      const result = await runInSandbox("/test/skill", defaultFlags(), {
        dockerInstance: mockDocker,
      });

      expect(result.filesystemChanges).toEqual([
        "A /tmp/output.txt",
        "M /skill/config.json",
        "D /tmp/old.log",
      ]);
    });

    it("should throw DockerNotAvailableError for permission denied", async () => {
      const mockDocker = {
        ping: vi.fn().mockRejectedValue(new Error("connect EACCES /var/run/docker.sock")),
      } as any;

      await expect(
        runInSandbox("/test/skill", defaultFlags(), { dockerInstance: mockDocker }),
      ).rejects.toThrow(DockerNotAvailableError);
    });

    it("should throw DockerNotAvailableError when daemon not running", async () => {
      const mockDocker = {
        ping: vi.fn().mockRejectedValue(new Error("connect ENOENT")),
      } as any;

      await expect(
        runInSandbox("/test/skill", defaultFlags(), { dockerInstance: mockDocker }),
      ).rejects.toThrow(DockerNotAvailableError);
    });
  });

  describe("demuxLogs", () => {
    it("should demultiplex Docker stdout/stderr frames", () => {
      // Build a multiplexed buffer: stdout frame + stderr frame
      // Frame header: [stream_type, 0, 0, 0, size(4 bytes big-endian)]
      const stdoutPayload = Buffer.from("hello from stdout");
      const stderrPayload = Buffer.from("error from stderr");

      const stdoutHeader = Buffer.alloc(8);
      stdoutHeader[0] = 1; // stdout
      stdoutHeader.writeUInt32BE(stdoutPayload.length, 4);

      const stderrHeader = Buffer.alloc(8);
      stderrHeader[0] = 2; // stderr
      stderrHeader.writeUInt32BE(stderrPayload.length, 4);

      const buffer = Buffer.concat([stdoutHeader, stdoutPayload, stderrHeader, stderrPayload]);
      const result = demuxLogs(buffer);

      expect(result.stdout).toBe("hello from stdout");
      expect(result.stderr).toBe("error from stderr");
    });

    it("should fall back to treating entire buffer as stdout for plain text", () => {
      const plainText = Buffer.from("just plain text output");
      const result = demuxLogs(plainText);

      expect(result.stdout).toBe("just plain text output");
      expect(result.stderr).toBe("");
    });
  });
});
