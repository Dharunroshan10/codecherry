import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

let cachedDockerAvailable: boolean | null = null;

export async function isDockerSandboxAvailable(): Promise<boolean> {
  if (process.env.ENABLE_DOCKER_SANDBOX !== 'true') return false;
  if (cachedDockerAvailable !== null) return cachedDockerAvailable;
  try {
    await execFileAsync('docker', ['info', '--format', '{{.ServerVersion}}'], {
      timeout: 3000,
    });
    cachedDockerAvailable = true;
  } catch {
    cachedDockerAvailable = false;
  }
  return cachedDockerAvailable;
}

export interface IsolatedRunResult {
  stdout: string;
  stderr: string;
  isolated: boolean;
}

/**
 * Executes a scanner command inside an ephemeral, network-isolated, read-only container
 * with strict CPU, memory, PID, and capability quotas when Docker sandbox is enabled.
 */
export async function runInDockerSandbox(
  workspaceDir: string,
  containerCommand: string[],
  timeoutMs = 30_000,
): Promise<IsolatedRunResult> {
  const image = process.env.SANDBOX_IMAGE || 'codecherry-sandbox:latest';
  const args = [
    'run',
    '--rm',
    '--network=none',
    '--read-only',
    '--tmpfs', '/tmp:rw,noexec,nosuid,size=64m',
    '--cpus=1',
    '--memory=512m',
    '--pids-limit=64',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true',
    '-v', `${workspaceDir}:/workspace:ro`,
    '-w', '/workspace',
    image,
    ...containerCommand,
  ];

  const { stdout, stderr } = await execFileAsync('docker', args, {
    timeout: timeoutMs,
    maxBuffer: 8 * 1024 * 1024,
  });

  return { stdout, stderr, isolated: true };
}
