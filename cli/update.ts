import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, type BigIntStats } from 'node:fs';
import { chmod, copyFile, link, lstat, mkdir, mkdtemp, readFile, realpath, rename, rm, rmdir, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { isSea } from 'node:sea';
import { promisify } from 'node:util';
import { compareReleaseVersions, compatibility, isReleaseVersion, version } from './version.ts';

type Mode = 'check' | 'install' | 'rollback';
type Receipt = { version: string; previous?: { version: string; digest: string } };

const run = promisify(execFile);
const repo = 'AaronFaby/darkband';
const host = 'github.com';

function releaseTag(tag: unknown): tag is string {
  return typeof tag === 'string' && isReleaseVersion(tag);
}

function stableTag(tag: unknown): tag is string {
  return releaseTag(tag) && !tag.includes('-');
}

async function github(workspace: string, args: string[], failure: string): Promise<string> {
  try {
    const { stdout } = await run('gh', args, {
      cwd: workspace,
      env: { ...process.env, GH_HOST: host, GH_PROMPT_DISABLED: '1', GH_NO_UPDATE_NOTIFIER: '1' },
      timeout: 300_000,
    });
    return stdout.trim();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new Error('Install the GitHub CLI (gh) and run gh auth login --hostname github.com');
    }
    throw new Error(failure);
  }
}

async function publishedTag(workspace: string, previous?: string): Promise<string> {
  const endpoint = previous ? `tags/${previous}` : 'latest';
  const stdout = await github(workspace, [
    'api', '--hostname', host, `repos/${repo}/releases/${endpoint}`, '--jq', '{tag_name, draft, prerelease}',
  ], previous ? `Could not find the published Darkband release ${previous} on GitHub`
    : 'Could not find a published stable Darkband release on GitHub. Check gh auth status --hostname github.com');
  const release = parseRelease(stdout);
  if (!releaseTag(release?.tag_name) || release.draft !== false
    || (previous ? release.tag_name !== previous : release.prerelease !== false || !stableTag(release.tag_name))) {
    throw new Error('GitHub did not return the expected published Darkband release');
  }
  return release.tag_name;
}

function parseRelease(stdout: string): { tag_name?: unknown; draft?: unknown; prerelease?: unknown } | null {
  try { return JSON.parse(stdout); }
  catch { return null; }
}

async function sha256(path: string): Promise<string> {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

async function versionOf(executable: string, workspace: string): Promise<{ version: string; compatibility: number }> {
  try {
    const { stdout } = await run(executable, ['--version', '--json'], {
      cwd: workspace,
      env: { PATH: workspace, HOME: workspace, XDG_STATE_HOME: workspace, TMPDIR: workspace },
      timeout: 10_000,
    });
    const metadata = JSON.parse(stdout);
    if (releaseTag(metadata?.version) && Number.isSafeInteger(metadata.compatibility) && metadata.compatibility > 0) {
      return metadata;
    }
  } catch {
    // Subprocess errors can include output from the executable.
  }
  throw new Error('Could not read the Darkband executable version and compatibility generation');
}

async function verifiedExecutable(workspace: string, tag: string, platform: string): Promise<string> {
  const ref = `refs/tags/${tag}`;
  const commit = await github(workspace, ['api', '--hostname', host, `repos/${repo}/commits/${ref}`, '--jq', '.sha'],
    `Could not resolve the Darkband release tag ${tag}`);
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new Error(`Invalid commit digest for Darkband release ${tag}`);

  const archive = `darkband-${tag}-${platform}.tar.gz`;
  await github(workspace, ['release', 'download', tag, '--repo', `${host}/${repo}`, '--dir', workspace,
    '--pattern', archive, '--pattern', 'SHA256SUMS'], `Could not download Darkband release ${tag} for ${platform}`);
  const archivePath = join(workspace, archive);
  await github(workspace, ['attestation', 'verify', archivePath, '--hostname', host, '--repo', repo,
    '--signer-workflow', `${host}/${repo}/.github/workflows/release.yml`, '--source-ref', ref, '--source-digest', commit,
    '--deny-self-hosted-runners'], `Could not verify the GitHub attestation for Darkband release ${tag}`);

  const checksums = (await readFile(join(workspace, 'SHA256SUMS'), 'utf8')).split('\n');
  const digest = await sha256(archivePath);
  if (!checksums.includes(`${digest}  ${archive}`) && !checksums.includes(`${digest} *${archive}`)) {
    throw new Error(`Archive SHA-256 mismatch for Darkband release ${tag}`);
  }
  try {
    await run('tar', ['-xzf', archivePath, '-C', workspace, '--', 'darkband'], {
      env: { PATH: process.env.PATH },
      timeout: 60_000,
    });
  } catch {
    throw new Error(`Could not extract the verified Darkband executable for ${tag}`);
  }
  const executable = join(workspace, 'darkband');
  if (!(await lstat(executable)).isFile()) throw new Error('The verified archive must contain a regular Darkband executable');
  await chmod(executable, 0o700);
  return executable;
}

function updatePrefix(executable: string): string {
  return join(dirname(executable), `.${basename(executable)}.update`);
}

function receiptPath(executable: string, stats: BigIntStats): string {
  return `${updatePrefix(executable)}-${stats.dev}-${stats.ino}-${stats.birthtimeNs}.json`;
}

async function readReceipt(path: string, installed: string): Promise<Receipt | undefined> {
  let receipt: Receipt;
  try {
    receipt = JSON.parse(await readFile(path, 'utf8'));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
    throw new Error(`Could not read the Darkband rollback receipt at ${path}`);
  }
  if (receipt?.version !== installed) throw new Error('The installed Darkband version changed. Retry from the installed executable');
  const previous = receipt.previous;
  if (previous !== undefined && (!releaseTag(previous?.version) || compareReleaseVersions(installed, previous.version) <= 0
    || typeof previous.digest !== 'string' || !/^[0-9a-f]{64}$/.test(previous.digest))) {
    throw new Error('The Darkband rollback receipt is invalid');
  }
  return receipt;
}

async function replaceExecutable(executable: string, candidate: string, original: BigIntStats,
  installed: string, next: string, receipt: Receipt | undefined, rollback: boolean): Promise<void> {
  const prefix = updatePrefix(executable);
  const lock = `${prefix}-lock`;
  try {
    await mkdir(lock, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    throw new Error(`A Darkband update is locked at ${lock}. Remove the empty lock directory only after confirming no update is running`);
  }
  try {
    const current = await lstat(executable, { bigint: true });
    if (current.dev !== original.dev || current.ino !== original.ino || current.ctimeNs !== original.ctimeNs) {
      throw new Error('The installed Darkband executable changed during the update. Retry from the installed executable');
    }
    const staging = await mkdtemp(`${prefix}-`);
    try {
      const staged = join(staging, 'darkband');
      await copyFile(candidate, staged);
      await chmod(staged, Number(current.mode & 0o777n));
      const nextReceipt: Receipt = { version: next };
      if (!rollback) nextReceipt.previous = { version: installed, digest: await sha256(executable) };

      const draftReceipt = join(staging, 'receipt.json');
      await writeFile(draftReceipt, JSON.stringify(nextReceipt), { mode: 0o600 });
      const newReceiptPath = receiptPath(executable, await lstat(staged, { bigint: true }));
      // Associate the receipt with the new inode before making it the installed executable.
      await link(draftReceipt, newReceiptPath);
      try {
        await rename(staged, executable);
      } catch (error) {
        await unlink(newReceiptPath);
        throw error;
      }
      const previousReceipt = receiptPath(executable, original);
      if (receipt) await unlink(previousReceipt).catch(() => {
        console.error(`Installed Darkband ${next}. Could not remove the previous rollback receipt at ${previousReceipt}`);
      });
    } finally {
      await rm(staging, { recursive: true, force: true });
    }
  } finally {
    await rmdir(lock);
  }
}

export async function updateRelease(mode: Mode, installed: string, executable?: string): Promise<void> {
  if (mode !== 'check' && (!releaseTag(installed) || !executable)) {
    throw new Error('Self-updates require a versioned standalone Darkband release');
  }
  const platform = `${process.platform === 'darwin' ? 'macos' : process.platform}-${process.arch}`;
  if (!['linux-x64', 'linux-arm64', 'macos-arm64'].includes(platform)) {
    throw new Error('Darkband standalone releases require macOS arm64 or Linux x64/arm64');
  }

  const workspace = await mkdtemp(join(tmpdir(), 'darkband-update-'));
  try {
    const target = mode === 'check' ? undefined : await realpath(executable!);
    const original = target ? await lstat(target, { bigint: true }) : undefined;
    if (original && !original.isFile()) throw new Error('Darkband self-updates require a regular executable file');
    const receipt = target && original ? await readReceipt(receiptPath(target, original), installed) : undefined;
    const previous = mode === 'rollback' ? receipt?.previous : undefined;
    if (mode === 'rollback' && !previous) throw new Error('No previous Darkband release is available for rollback');

    const tag = await publishedTag(workspace, previous?.version);
    if (!previous && releaseTag(installed)) {
      const order = compareReleaseVersions(tag, installed);
      if (order <= 0) {
        console.log(order === 0 ? `Darkband ${installed} is the latest stable release.`
          : `Installed Darkband ${installed} is newer than the latest stable release ${tag}.`);
        return;
      }
    }
    const candidate = await verifiedExecutable(workspace, tag, platform);
    if (previous && previous.digest !== await sha256(candidate)) {
      throw new Error('The previous Darkband executable digest differs from the verified rollback release');
    }
    const metadata = await versionOf(candidate, workspace);
    if (metadata.version !== tag) throw new Error(`The verified Darkband executable does not match release ${tag}`);
    if (metadata.compatibility !== compatibility) {
      const message = `Darkband ${tag} uses compatibility generation ${metadata.compatibility}, installed generation ${compatibility}. See the release notes for a manual upgrade.`;
      if (mode !== 'check') throw new Error(message);
      console.log(message);
      return;
    }
    if (!target || !original) {
      const method = releaseTag(installed) ? 'Run darkband update to install it.' : 'Install the verified standalone release to enable self-updates.';
      console.log(`Darkband ${tag} is available and compatible. ${method}`);
      return;
    }
    await replaceExecutable(target, candidate, original, installed, tag, receipt, mode === 'rollback');
    console.log(`Darkband ${previous ? 'rolled back' : 'updated'} from ${installed} to ${tag}.`);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
}

export async function update(mode: Mode): Promise<void> {
  await updateRelease(mode, version, isSea() ? process.execPath : undefined);
}
