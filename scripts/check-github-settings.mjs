#!/usr/bin/env node
// Checks the GitHub repository settings argus relies on (see AGENTS.md) via
// the REST API, read-only. Prints PASS/FAIL per setting; exit 1 on any FAIL.
//
//   node scripts/check-github-settings.mjs [owner/repo]
//
// Token: read from GITHUB_TOKEN, else from the file GITHUB_TOKEN_FILE (default
// ~/.config/argus/github-token, chmod 600). Never pass it on a command line
// that gets logged. Fine-grained, this repository only, all Read-only:
// Administration (settings); optional, for the findings section: Actions,
// Code scanning alerts, Dependabot alerts, Secret scanning alerts, Repository
// security advisories. Without a token only public data is checked. The token
// is never printed.
// Not exposed by the API, check in the UI: Malware alerts, commit comments.

import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const repo = process.argv[2] ?? "vhschlenker/argus";
function readToken() {
  if (process.env.GITHUB_TOKEN?.trim()) return process.env.GITHUB_TOKEN.trim();
  const file = process.env.GITHUB_TOKEN_FILE ?? join(homedir(), ".config", "argus", "github-token");
  try {
    return readFileSync(file, "utf8").trim() || undefined;
  } catch {
    return undefined;
  }
}
const token = readToken();
const base = `https://api.github.com/repos/${repo}`;
let failures = 0;
let unknown = 0;

async function api(path) {
  const res = await fetch(`${base}${path}`, {
    headers: {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

function check(label, actual, expected) {
  if (actual === undefined) {
    unknown++;
    console.log(`  ??   ${label}: not reported (needs a token with Administration: read, or not in the API)`);
  } else if (actual === expected) {
    console.log(`  PASS ${label}: ${JSON.stringify(actual)}`);
  } else {
    failures++;
    console.log(`  FAIL ${label}: ${JSON.stringify(actual)}, want ${JSON.stringify(expected)}`);
  }
}

console.log(`Repository ${repo} (${token ? "authenticated" : "anonymous: public settings only"})`);

const { body: r } = await api("");
// REST hides merge settings unless the token has contents:write (GitHub API
// docs). GraphQL exposes the same fields; try it with the read-only token.
if (token && r.allow_squash_merge === undefined) {
  const [owner, name] = repo.split("/");
  const res = await fetch("https://api.github.com/graphql", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      query: `query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) {
        mergeCommitAllowed squashMergeAllowed rebaseMergeAllowed squashMergeCommitTitle
        squashMergeCommitMessage autoMergeAllowed deleteBranchOnMerge } }`,
      variables: { owner, name },
    }),
  });
  const g = (await res.json())?.data?.repository;
  if (g) {
    Object.assign(r, {
      allow_merge_commit: g.mergeCommitAllowed,
      allow_squash_merge: g.squashMergeAllowed,
      allow_rebase_merge: g.rebaseMergeAllowed,
      squash_merge_commit_title: g.squashMergeCommitTitle,
      squash_merge_commit_message: g.squashMergeCommitMessage,
      allow_auto_merge: g.autoMergeAllowed,
      delete_branch_on_merge: g.deleteBranchOnMerge,
    });
  }
}
console.log("General");
check("wiki", r.has_wiki, false);
check("discussions", r.has_discussions, false);
console.log("Pull requests (one-line commits: squash with PR title only)");
check("allow merge commits", r.allow_merge_commit, false);
check("allow squash merging", r.allow_squash_merge, true);
check("allow rebase merging", r.allow_rebase_merge, false);
check("squash commit title", r.squash_merge_commit_title, "PR_TITLE");
check("squash commit message", r.squash_merge_commit_message, "BLANK");
check("allow auto-merge", r.allow_auto_merge, false);
check("delete head branches", r.delete_branch_on_merge, true);

console.log("Advanced Security");
const sa = r.security_and_analysis ?? {};
check("secret scanning", sa.secret_scanning?.status, "enabled");
check("push protection", sa.secret_scanning_push_protection?.status, "enabled");
check("Dependabot security updates", sa.dependabot_security_updates?.status, "enabled");
const pvr = await api("/private-vulnerability-reporting");
check("private vulnerability reporting", pvr.status === 200 ? pvr.body.enabled : undefined, true);
if (token) {
  const alerts = await api("/vulnerability-alerts"); // 204 = enabled, 404 = disabled
  check("Dependabot alerts", alerts.status === 204 ? true : alerts.status === 404 ? false : undefined, true);
  const cs = await api("/code-scanning/default-setup");
  // Advanced setup (codeql.yml) must not be shadowed by default setup.
  check("CodeQL default setup (must stay off)", cs.status === 200 ? cs.body.state : undefined, "not-configured");
  const ir = await api("/immutable-releases");
  check("release immutability", ir.status === 200 ? ir.body.enabled : undefined, true);
}

if (token) {
  console.log("Actions");
  const perms = await api("/actions/permissions");
  check("allowed actions", perms.body?.allowed_actions, "selected");
  check("require SHA pinning", perms.body?.sha_pinning_required, true);
  const sel = await api("/actions/permissions/selected-actions");
  if (sel.status === 200) {
    const want = ["actions/*", "docker/*", "aquasecurity/*", "github/codeql-action/*", "zizmorcore/*"];
    const have = new Set(sel.body.patterns_allowed ?? []);
    const missing = want.filter((p) => !have.has(p));
    check("allowed patterns cover CI", missing.length === 0 ? "all present" : `missing ${missing.join(", ")}`, "all present");
    check("all verified creators allowed (should be off)", sel.body.verified_allowed, false);
  }
  const wf = await api("/actions/permissions/workflow");
  check("default GITHUB_TOKEN permissions", wf.body?.default_workflow_permissions, "read");
  check("Actions may approve PRs", wf.body?.can_approve_pull_request_reviews, false);
  const fork = await api("/actions/permissions/fork-pr-contributor-approval");
  check("fork PR approval", fork.status === 200 ? fork.body.approval_policy : undefined, "all_external_contributors");
}

console.log("Branch rules on main");
const { body: rules } = await api("/rules/branches/main");
const types = new Set((Array.isArray(rules) ? rules : []).map((x) => x.type));
check("deletion blocked", types.has("deletion"), true);
check("force pushes blocked", types.has("non_fast_forward"), true);

console.log("Findings (informational; ?? = permission not granted)");
async function openCount(label, path) {
  const res = await api(path);
  if (res.status !== 200 || !Array.isArray(res.body)) {
    console.log(`  ??   ${label}: not available (HTTP ${res.status})`);
    return;
  }
  const n = res.body.length;
  console.log(`  ${n === 0 ? "OK  " : "WARN"} ${label}: ${n}${n === 100 ? "+" : ""} open`);
}
if (token) {
  await openCount("code scanning alerts", "/code-scanning/alerts?state=open&per_page=100");
  await openCount("Dependabot alerts", "/dependabot/alerts?state=open&per_page=100");
  await openCount("secret scanning alerts", "/secret-scanning/alerts?state=open&per_page=100");
  await openCount("private vulnerability reports (triage)", "/security-advisories?state=triage&per_page=100");
}
const runs = await api("/actions/runs?branch=main&per_page=4");
for (const run of runs.body?.workflow_runs ?? []) {
  const ok = run.conclusion === "success";
  console.log(`  ${ok ? "OK  " : "WARN"} ${run.name} ${run.head_sha.slice(0, 7)}: ${run.status}/${run.conclusion ?? "-"} (${run.created_at})`);
}

console.log(`\n${failures} FAIL, ${unknown} not reported. Check in the UI: Malware alerts (Advanced Security), commit comments (General).`);
process.exit(failures > 0 ? 1 : 0);
