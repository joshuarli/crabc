import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";

interface Release {
  id: number;
}

interface Octokit {
  rest: {
    repos: {
      createRelease(params: {
        owner: string;
        repo: string;
        tag_name: string;
        target_commitish: string;
        name: string;
        body: string;
        prerelease: boolean;
        draft: boolean;
      }): Promise<{ data: Release }>;
      updateRelease(params: {
        owner: string;
        repo: string;
        release_id: number;
        draft: boolean;
      }): Promise<unknown>;
      deleteRelease(params: { owner: string; repo: string; release_id: number }): Promise<unknown>;
      uploadReleaseAsset(params: {
        owner: string;
        repo: string;
        release_id: number;
        name: string;
        data: string;
        headers: Record<string, string>;
      }): Promise<unknown>;
    };
  };
}

interface Context {
  repo: { owner: string; repo: string };
  sha: string;
}

interface Core {
  info(message: string): void;
}

export async function publish({ github, context, core, directory }: {
  github: Octokit;
  context: Context;
  core: Core;
  directory: string;
}): Promise<string> {
  const names = (await readdir(directory)).sort();
  if (!names.includes("SHA256SUMS") || !names.some((name) => name.endsWith(".tar.xz"))) {
    throw new Error(`${directory} holds no verified product archives`);
  }
  const tag = `release-${context.sha}`;
  const { data: release } = await github.rest.repos.createRelease({
    ...context.repo,
    tag_name: tag,
    target_commitish: context.sha,
    name: tag,
    body: `Static and dynamic Crabc sysroots and the Crabc unwinder for x86_64 and aarch64 Linux, built at ${context.sha}.`,
    prerelease: true,
    draft: true,
  });
  try {
    for (const name of names) {
      const data = await readFile(join(directory, name));
      await github.rest.repos.uploadReleaseAsset({
        ...context.repo,
        release_id: release.id,
        name,
        data: data as unknown as string,
        headers: { "content-type": "application/octet-stream", "content-length": String(data.length) },
      });
      core.info(`uploaded ${name}`);
    }
  } catch (error) {
    await github.rest.repos.deleteRelease({ ...context.repo, release_id: release.id });
    throw error;
  }
  await github.rest.repos.updateRelease({ ...context.repo, release_id: release.id, draft: false });
  return tag;
}
