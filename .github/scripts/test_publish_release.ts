import { strict as assert } from "node:assert";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { publish } from "./publish_release.ts";

const context = { repo: { owner: "joshuarli", repo: "crabc" }, sha: "a".repeat(40) };
const core = { info() {} };

function recorder() {
  const calls: { method: string; params: Record<string, unknown> }[] = [];
  const github = {
    rest: {
      repos: {
        async createRelease(params: Record<string, unknown>) {
          calls.push({ method: "createRelease", params });
          return { data: { id: 7 } };
        },
        async uploadReleaseAsset(params: Record<string, unknown>) {
          calls.push({ method: "uploadReleaseAsset", params });
          return {};
        },
      },
    },
  };
  return { calls, github };
}

async function directory(names: string[]): Promise<string> {
  const path = await mkdtemp(join(tmpdir(), "crabc-release-"));
  for (const name of names) {
    await writeFile(join(path, name), name);
  }
  return path;
}

test("publishes a prerelease tagged with the commit and uploads every file in order", async () => {
  const { calls, github } = recorder();
  const names = ["crabc-static-x86_64-unknown-linux-musl.tar.xz", "SHA256SUMS", "crabc-static-x86_64-unknown-linux-musl.tar.xz.sha256"];
  const tag = await publish({ github: github as never, context, core, directory: await directory(names) });
  assert.equal(tag, `release-${context.sha}`);
  assert.equal(calls[0].method, "createRelease");
  assert.equal(calls[0].params.tag_name, tag);
  assert.equal(calls[0].params.target_commitish, context.sha);
  assert.equal(calls[0].params.prerelease, true);
  assert.deepEqual(calls.slice(1).map((call) => [call.params.release_id, call.params.name]),
    [...names].sort().map((name) => [7, name]));
});

test("refuses a directory without verified archives and creates no release", async () => {
  const { calls, github } = recorder();
  await assert.rejects(publish({ github: github as never, context, core, directory: await directory(["notes.txt"]) }));
  await assert.rejects(publish({ github: github as never, context, core,
    directory: await directory(["crabc-static-x86_64-unknown-linux-musl.tar.xz"]) }));
  assert.deepEqual(calls, []);
});
