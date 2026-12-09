#!/usr/bin/env node
/**
 * Jenkins MCP Server (stdio) for Claude Desktop.
 *
 * Tools:
 *   Read-only : list_jobs, get_job, list_failed_jobs, get_build_log,
 *               troubleshoot_job, watch_build, list_plugins
 *   Actions   : trigger_build
 *   Approval  : create_job, delete_job, install_plugin
 *
 * IMPORTANT: stdout is reserved for the MCP protocol. Log only to stderr.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import crypto from "node:crypto";

// ---------------------------------------------------------------- config
const JENKINS_URL = (process.env.JENKINS_URL || "").replace(/\/+$/, "");
const JENKINS_USER = process.env.JENKINS_USER || "";
const JENKINS_API_TOKEN = process.env.JENKINS_API_TOKEN || "";
const APPROVAL_MODE = (process.env.APPROVAL_MODE || "auto").toLowerCase(); // auto | elicit | token
const MAX_LOG_CHARS = 60_000;

if (process.env.JENKINS_INSECURE_TLS === "true") {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
}

const log = (...a) => console.error("[jenkins-mcp]", ...a);

if (!JENKINS_URL || !JENKINS_USER || !JENKINS_API_TOKEN) {
  log("Missing JENKINS_URL, JENKINS_USER or JENKINS_API_TOKEN environment variable.");
  process.exit(1);
}

// ---------------------------------------------------------------- Jenkins client
class JenkinsClient {
  constructor(base, user, token) {
    this.base = base;
    this.auth = "Basic " + Buffer.from(`${user}:${token}`).toString("base64");
    this.crumb = null;
    this.crumbAt = 0;
    this.cookie = null;
  }

  /** "folder/sub/job" -> "/job/folder/job/sub/job/job" */
  jobPath(name) {
    return name
      .split("/")
      .filter(Boolean)
      .map((s) => `/job/${encodeURIComponent(s)}`)
      .join("");
  }

  async getCrumb(force = false) {
    if (!force && this.crumb && Date.now() - this.crumbAt < 5 * 60_000) return this.crumb;
    try {
      const res = await fetch(`${this.base}/crumbIssuer/api/json`, {
        headers: { Authorization: this.auth },
      });
      if (!res.ok) {
        this.crumb = null; // CSRF protection disabled or not available
        return null;
      }
      const data = await res.json();
      const setCookie = res.headers.getSetCookie?.() ?? [];
      this.cookie = setCookie.map((c) => c.split(";")[0]).join("; ") || null;
      this.crumb = { field: data.crumbRequestField, value: data.crumb };
      this.crumbAt = Date.now();
      return this.crumb;
    } catch (e) {
      log("crumb fetch failed:", e.message);
      return null;
    }
  }

  async request(path, { method = "GET", headers = {}, body, as = "json", retry = true } = {}) {
    const h = { Authorization: this.auth, ...headers };
    if (method !== "GET") {
      const crumb = await this.getCrumb();
      if (crumb) {
        h[crumb.field] = crumb.value;
        if (this.cookie) h.Cookie = this.cookie;
      }
    }
    const res = await fetch(this.base + path, { method, headers: h, body, redirect: "manual" });

    if (res.status === 403 && method !== "GET" && retry) {
      const text = await res.text();
      if (/crumb/i.test(text)) {
        await this.getCrumb(true);
        return this.request(path, { method, headers, body, as, retry: false });
      }
      throw new Error(`403 Forbidden on ${method} ${path}. Check the user's permissions. ${text.slice(0, 200)}`);
    }
    // Jenkins answers many successful POSTs with a 302 redirect
    if (res.status >= 400) {
      const text = await res.text().catch(() => "");
      throw new Error(`HTTP ${res.status} on ${method} ${path}: ${text.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").slice(0, 400)}`);
    }
    if (as === "response") return res;
    if (as === "text") return res.text();
    if (res.status === 302 || res.status === 201 || res.status === 204) return null;
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  }

  // ---- jobs
  async listJobs(folder = "") {
    const base = folder ? this.jobPath(folder) : "";
    const tree = "jobs[name,fullName,url,color,_class,description]";
    const data = await this.request(`${base}/api/json?tree=${encodeURIComponent(tree)}`);
    return data?.jobs ?? [];
  }

  async getJob(name) {
    const tree =
      "name,fullName,url,description,buildable,color,inQueue,_class," +
      "lastBuild[number,result,url],lastSuccessfulBuild[number],lastFailedBuild[number]," +
      "healthReport[description,score]";
    return this.request(`${this.jobPath(name)}/api/json?tree=${encodeURIComponent(tree)}`);
  }

  async getBuild(name, selector) {
    const tree =
      "number,result,building,timestamp,duration,url,description," +
      "actions[causes[shortDescription],parameters[name,value]]," +
      "changeSet[items[msg,commitId,author[fullName]]],changeSets[items[msg,commitId,author[fullName]]]";
    return this.request(`${this.jobPath(name)}/${selector}/api/json?tree=${encodeURIComponent(tree)}`);
  }

  async consoleText(name, selector) {
    return this.request(`${this.jobPath(name)}/${selector}/consoleText`, { as: "text" });
  }

  async progressiveLog(name, selector, start) {
    const res = await this.request(
      `${this.jobPath(name)}/${selector}/logText/progressiveText?start=${start}`,
      { as: "response" }
    );
    const text = await res.text();
    return {
      text,
      size: Number(res.headers.get("x-text-size") ?? start),
      more: res.headers.get("x-more-data") === "true",
    };
  }

  async createJob(fullName, configXml) {
    const parts = fullName.split("/").filter(Boolean);
    const leaf = parts.pop();
    const parent = parts.length ? this.jobPath(parts.join("/")) : "";
    await this.request(`${parent}/createItem?name=${encodeURIComponent(leaf)}`, {
      method: "POST",
      headers: { "Content-Type": "application/xml; charset=utf-8" },
      body: configXml,
    });
  }

  async deleteJob(name) {
    await this.request(`${this.jobPath(name)}/doDelete`, { method: "POST" });
  }

  async triggerBuild(name, params) {
    const hasParams = params && Object.keys(params).length > 0;
    const qs = hasParams ? "?" + new URLSearchParams(params).toString() : "";
    const path = `${this.jobPath(name)}/${hasParams ? "buildWithParameters" : "build"}${qs}`;
    const res = await this.request(path, { method: "POST", as: "response" });
    return res.headers.get("location") || null;
  }

  // ---- plugins
  async listPlugins() {
    const tree = "plugins[shortName,longName,version,enabled,active,hasUpdate]";
    const data = await this.request(`/pluginManager/api/json?depth=1&tree=${encodeURIComponent(tree)}`);
    return data?.plugins ?? [];
  }

  async installPlugin(shortName) {
    const xml = `<jenkins><install plugin="${shortName}@latest"/></jenkins>`;
    await this.request(`/pluginManager/installNecessaryPlugins`, {
      method: "POST",
      headers: { "Content-Type": "text/xml; charset=utf-8" },
      body: xml,
    });
  }
}

const jenkins = new JenkinsClient(JENKINS_URL, JENKINS_USER, JENKINS_API_TOKEN);

// ---------------------------------------------------------------- helpers
const text = (t) => ({ content: [{ type: "text", text: typeof t === "string" ? t : JSON.stringify(t, null, 2) }] });
const fail = (t) => ({ isError: true, content: [{ type: "text", text: String(t) }] });
const xmlEscape = (s) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tail = (s, n = MAX_LOG_CHARS) => (s.length > n ? "...[truncated]...\n" + s.slice(-n) : s);

function pipelineConfigXml(script, description = "") {
  return `<?xml version='1.1' encoding='UTF-8'?>
<flow-definition plugin="workflow-job">
  <description>${xmlEscape(description)}</description>
  <keepDependencies>false</keepDependencies>
  <definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition" plugin="workflow-cps">
    <script>${xmlEscape(script)}</script>
    <sandbox>true</sandbox>
  </definition>
  <triggers/>
  <disabled>false</disabled>
</flow-definition>`;
}

// Known failure signatures -> likely cause + suggested fix
const FAILURE_PATTERNS = [
  { re: /OutOfMemoryError|Java heap space|GC overhead limit/i, cause: "Out of memory", fix: "Increase heap (e.g. -Xmx / MAVEN_OPTS) or agent memory; check for memory-hungry tests." },
  { re: /Authentication failed|Permission denied \(publickey\)|Could not read from remote repository|terminal prompts disabled/i, cause: "Git/SCM credentials problem", fix: "Verify the credentials ID on the job, SSH key permissions, and that the agent can reach the repo." },
  { re: /Could not resolve dependencies|Could not transfer artifact|401 Unauthorized|status: 401|status code: 403/i, cause: "Dependency / artifact repository access failure", fix: "Check Maven settings.xml, Artifactory credentials and repo URL; confirm the token has not expired." },
  { re: /COMPILATION ERROR|cannot find symbol|error: .* expected|BUILD FAILURE/i, cause: "Compilation / build failure", fix: "Read the first ERROR lines for the file and line number; recent commits are listed below." },
  { re: /Tests run:.*(Failures|Errors): [1-9]|FAILED.*test|AssertionError/i, cause: "Test failures", fix: "Look at the failing test names; check whether they are flaky or tied to the latest commits." },
  { re: /command not found|not found: |No such file or directory/i, cause: "Missing tool or file on the agent", fix: "Install the tool on the agent / use a Docker agent, or fix the path or workspace checkout." },
  { re: /Cannot connect to the Docker daemon|docker: |permission denied while trying to connect to the Docker/i, cause: "Docker not available to the agent", fix: "Start Docker on the agent and add the jenkins user to the docker group." },
  { re: /Connection refused|Connection timed out|UnknownHostException|Could not resolve host|Read timed out/i, cause: "Network / DNS issue", fix: "Check agent network access, proxies, firewall rules and the target service health." },
  { re: /npm ERR!|ERESOLVE|yarn error/i, cause: "Node/npm dependency failure", fix: "Check lockfile consistency, registry access and Node version on the agent." },
  { re: /No such DSL method|MissingMethodException|WorkflowScript: \d+:|groovy\.lang\./i, cause: "Pipeline (Groovy/Jenkinsfile) error", fix: "A step is misspelled or its plugin is missing; check the plugin list and Jenkinsfile syntax." },
  { re: /No space left on device/i, cause: "Disk full on the agent", fix: "Clean workspaces / old builds, or expand the disk." },
  { re: /script returned exit code (\d+)/i, cause: "A shell step exited non-zero", fix: "The failing command is just above this line in the log." },
  { re: /Aborted by|Timeout has been exceeded|Sending interrupt signal/i, cause: "Build aborted or timed out", fix: "Check the timeout() setting, hung processes, or whether a user aborted it." },
  { re: /There are no nodes with the label|offline|Waiting for next available executor/i, cause: "No available agent", fix: "Bring the agent online or fix the label expression." },
];

function analyzeLog(logText) {
  const findings = [];
  for (const p of FAILURE_PATTERNS) {
    const m = logText.match(p.re);
    if (m) findings.push({ cause: p.cause, evidence: m[0].slice(0, 200), suggestion: p.fix });
  }
  const errorLines = logText
    .split("\n")
    .filter((l) => /\b(ERROR|FATAL|Exception|FAILED|FAILURE)\b/.test(l))
    .slice(0, 25);
  return { findings, errorLines };
}

// ---------------------------------------------------------------- approval gate
const pending = new Map(); // token -> { fingerprint, expires }

function fingerprint(action, args) {
  return crypto.createHash("sha256").update(action + JSON.stringify(args)).digest("hex");
}

/**
 * Returns { approved: true } or { approved: false, response } (response is the tool result to return).
 * - elicit mode: shows an approval dialog in the client (needs client elicitation support)
 * - token mode: first call returns a preview + one-time token, second call must echo the token
 * - auto: elicit when the client supports it, otherwise token
 */
async function requireApproval(server, { action, args, preview, approvalToken }) {
  const supportsElicit = !!server.server.getClientCapabilities()?.elicitation;
  const mode = APPROVAL_MODE === "auto" ? (supportsElicit ? "elicit" : "token") : APPROVAL_MODE;

  if (mode === "elicit") {
    if (!supportsElicit) {
      return { approved: false, response: fail("APPROVAL_MODE=elicit but this client does not support elicitation. Use APPROVAL_MODE=token.") };
    }
    try {
      const r = await server.server.elicitInput({
        message: `Jenkins approval required\n\nAction: ${action}\n\n${preview}\n\nApprove this action?`,
        requestedSchema: {
          type: "object",
          properties: { approve: { type: "boolean", title: "Approve", description: "Tick to approve" } },
          required: ["approve"],
        },
      });
      if (r.action === "accept" && r.content?.approve === true) return { approved: true };
      return { approved: false, response: text(`Action "${action}" was NOT approved by the user. Nothing was changed.`) };
    } catch (e) {
      return { approved: false, response: fail(`Approval prompt failed: ${e.message}`) };
    }
  }

  // token mode
  const fp = fingerprint(action, args);
  if (approvalToken) {
    const p = pending.get(approvalToken);
    pending.delete(approvalToken);
    if (p && p.fingerprint === fp && p.expires > Date.now()) return { approved: true };
    return { approved: false, response: fail("Invalid or expired approval token (or the arguments changed). Request a new approval.") };
  }
  const token = crypto.randomBytes(8).toString("hex");
  pending.set(token, { fingerprint: fp, expires: Date.now() + 5 * 60_000 });
  return {
    approved: false,
    response: text(
      `APPROVAL REQUIRED for: ${action}\n\n${preview}\n\n` +
        `Show this to the user and ask for an explicit yes/no. Only if the user says yes, call this tool again ` +
        `with the SAME arguments plus approvalToken="${token}" (valid 5 minutes, single use). Never approve on the user's behalf.`
    ),
  };
}

// ---------------------------------------------------------------- server + tools
const server = new McpServer(
  { name: "jenkins-mcp-server", version: "1.0.0" },
  { capabilities: { logging: {} } }
);

const approvalTokenSchema = z
  .string()
  .optional()
  .describe("One-time token from a previous APPROVAL REQUIRED response. Only use after the user explicitly approved.");

server.registerTool(
  "list_jobs",
  {
    title: "List Jenkins jobs",
    description: "List jobs (optionally inside a folder) with their status colour. blue=success, red=failed, yellow=unstable, notbuilt, disabled.",
    inputSchema: { folder: z.string().optional().describe("Folder path like 'team/backend'. Empty = root.") },
  },
  async ({ folder }) => {
    try {
      const jobs = await jenkins.listJobs(folder);
      return text(jobs.map((j) => ({ name: j.fullName || j.name, status: j.color, type: j._class?.split(".").pop(), url: j.url })));
    } catch (e) {
      return fail(e.message);
    }
  }
);

server.registerTool(
  "get_job",
  {
    title: "Get job details",
    description: "Details of one job: health, last build, last success and last failure.",
    inputSchema: { name: z.string().describe("Job name or folder path, e.g. 'my-app' or 'team/my-app'") },
  },
  async ({ name }) => {
    try {
      return text(await jenkins.getJob(name));
    } catch (e) {
      return fail(e.message);
    }
  }
);

server.registerTool(
  "list_failed_jobs",
  {
    title: "List failed jobs",
    description: "Find jobs whose last build failed (red) or is unstable (yellow).",
    inputSchema: { folder: z.string().optional() },
  },
  async ({ folder }) => {
    try {
      const jobs = await jenkins.listJobs(folder);
      const bad = jobs.filter((j) => /^(red|yellow)/.test(j.color || ""));
      return text(
        bad.length
          ? bad.map((j) => ({ name: j.fullName || j.name, status: j.color, url: j.url }))
          : "No failed or unstable jobs found at this level."
      );
    } catch (e) {
      return fail(e.message);
    }
  }
);

server.registerTool(
  "get_build_log",
  {
    title: "Get build console log",
    description: "Console output of a build (tail). Use build='lastFailedBuild' to see the latest failure.",
    inputSchema: {
      name: z.string(),
      build: z.string().default("lastBuild").describe("Build number or lastBuild / lastFailedBuild / lastSuccessfulBuild"),
      maxChars: z.number().int().min(500).max(200000).default(20000),
    },
  },
  async ({ name, build, maxChars }) => {
    try {
      const t = await jenkins.consoleText(name, build);
      return text(tail(t, maxChars));
    } catch (e) {
      return fail(e.message);
    }
  }
);

server.registerTool(
  "troubleshoot_job",
  {
    title: "Troubleshoot a failed job",
    description:
      "Collects everything needed to diagnose a failed build: build metadata, trigger cause, commits since the last success, " +
      "pattern-matched likely root causes, error lines and the log tail. Use the result to explain the failure and propose a fix.",
    inputSchema: {
      name: z.string(),
      build: z.string().default("lastFailedBuild").describe("Build number or lastFailedBuild"),
    },
  },
  async ({ name, build }) => {
    try {
      const job = await jenkins.getJob(name);
      const info = await jenkins.getBuild(name, build);
      const logText = await jenkins.consoleText(name, build);
      const { findings, errorLines } = analyzeLog(logText);

      let commitsSinceSuccess = [];
      const lastOk = job.lastSuccessfulBuild?.number;
      if (lastOk && info.number > lastOk) {
        for (let n = lastOk + 1; n <= info.number && n <= lastOk + 15; n++) {
          try {
            const b = await jenkins.getBuild(name, String(n));
            const items = [...(b.changeSet?.items ?? []), ...(b.changeSets?.flatMap((c) => c.items ?? []) ?? [])];
            commitsSinceSuccess.push(...items.map((i) => ({ build: n, commit: i.commitId?.slice(0, 8), author: i.author?.fullName, message: i.msg })));
          } catch {
            /* build may have been discarded */
          }
        }
      }

      const causes = (info.actions ?? []).flatMap((a) => a.causes ?? []).map((c) => c.shortDescription);
      return text({
        job: job.fullName || job.name,
        health: job.healthReport?.[0]?.description,
        build: { number: info.number, result: info.result, durationMs: info.duration, url: info.url, startedBy: causes },
        lastSuccessfulBuild: lastOk ?? null,
        commitsSinceLastSuccess: commitsSinceSuccess,
        likelyCauses: findings.length ? findings : "No known failure signature matched; read the log tail.",
        errorLines,
        logTail: tail(logText, 8000),
      });
    } catch (e) {
      return fail(e.message);
    }
  }
);

server.registerTool(
  "trigger_build",
  {
    title: "Trigger a build",
    description: "Start a build of a job, optionally with parameters. Returns the queue URL.",
    inputSchema: { name: z.string(), parameters: z.record(z.string()).optional() },
  },
  async ({ name, parameters }) => {
    try {
      const queue = await jenkins.triggerBuild(name, parameters);
      return text(`Build queued for ${name}. Queue item: ${queue ?? "n/a"}. Use watch_build to follow it.`);
    } catch (e) {
      return fail(e.message);
    }
  }
);

server.registerTool(
  "watch_build",
  {
    title: "Watch a build in real time",
    description:
      "Streams the console output of a running build as live log/progress notifications, polling Jenkins until it finishes " +
      "or the timeout is reached. Returns the final result and the last lines of output.",
    inputSchema: {
      name: z.string(),
      build: z.string().default("lastBuild").describe("Build number or lastBuild"),
      timeoutSeconds: z.number().int().min(5).max(600).default(120),
      pollSeconds: z.number().int().min(1).max(30).default(2),
    },
  },
  async ({ name, build, timeoutSeconds, pollSeconds }, extra) => {
    try {
      const progressToken = extra?._meta?.progressToken;
      const deadline = Date.now() + timeoutSeconds * 1000;
      let offset = 0;
      let all = "";
      let tickCount = 0;
      let more = true;

      while (more && Date.now() < deadline) {
        const chunk = await jenkins.progressiveLog(name, build, offset);
        offset = chunk.size;
        more = chunk.more;
        if (chunk.text) {
          all += chunk.text;
          tickCount++;
          await server.sendLoggingMessage({ level: "info", logger: "jenkins", data: chunk.text.slice(-2000) }).catch(() => {});
          if (progressToken !== undefined) {
            await extra
              .sendNotification({
                method: "notifications/progress",
                params: { progressToken, progress: tickCount, message: chunk.text.split("\n").filter(Boolean).slice(-1)[0] ?? "" },
              })
              .catch(() => {});
          }
        }
        if (more) await sleep(pollSeconds * 1000);
      }

      const info = await jenkins.getBuild(name, build);
      const finished = !more && !info.building;
      return text(
        `${finished ? "FINISHED" : "STILL RUNNING (timeout reached)"} - build #${info.number}, result: ${info.result ?? "in progress"}\n` +
          `URL: ${info.url}\n\n--- last output ---\n${tail(all, 6000)}`
      );
    } catch (e) {
      return fail(e.message);
    }
  }
);

server.registerTool(
  "create_job",
  {
    title: "Create a Jenkins job (requires approval)",
    description:
      "Create a job. Provide EITHER pipelineScript (creates a Pipeline job) OR configXml (raw Jenkins config.xml). " +
      "Requires explicit user approval before anything is created.",
    inputSchema: {
      name: z.string().describe("Job name, or 'folder/jobName' to create inside a folder"),
      pipelineScript: z.string().optional().describe("Jenkinsfile content for a Pipeline job"),
      configXml: z.string().optional().describe("Full config.xml for any job type"),
      description: z.string().optional(),
      approvalToken: approvalTokenSchema,
    },
  },
  async ({ name, pipelineScript, configXml, description, approvalToken }) => {
    try {
      if (!!pipelineScript === !!configXml) return fail("Provide exactly one of pipelineScript or configXml.");
      const xml = configXml ?? pipelineConfigXml(pipelineScript, description ?? "");
      if (!xml.trim().startsWith("<")) return fail("configXml does not look like XML.");

      const gate = await requireApproval(server, {
        action: `CREATE job "${name}"`,
        args: { name, xml },
        approvalToken,
        preview: `Job name: ${name}\nType: ${configXml ? "custom config.xml" : "Pipeline"}\n\nDefinition:\n${(pipelineScript ?? xml).slice(0, 1500)}`,
      });
      if (!gate.approved) return gate.response;

      await jenkins.createJob(name, xml);
      return text(`Job "${name}" created: ${JENKINS_URL}${jenkins.jobPath(name)}/`);
    } catch (e) {
      return fail(e.message);
    }
  }
);

server.registerTool(
  "delete_job",
  {
    title: "Delete a Jenkins job (requires approval)",
    description: "Permanently delete a job and its build history. Requires explicit user approval.",
    inputSchema: { name: z.string(), approvalToken: approvalTokenSchema },
  },
  async ({ name, approvalToken }) => {
    try {
      const job = await jenkins.getJob(name); // fail early if it does not exist
      const gate = await requireApproval(server, {
        action: `DELETE job "${name}"`,
        args: { name },
        approvalToken,
        preview: `Job: ${job.fullName || name}\nLast build: ${job.lastBuild ? "#" + job.lastBuild.number + " (" + job.lastBuild.result + ")" : "none"}\nThis permanently deletes the job and all its build history.`,
      });
      if (!gate.approved) return gate.response;

      await jenkins.deleteJob(name);
      return text(`Job "${name}" deleted.`);
    } catch (e) {
      return fail(e.message);
    }
  }
);

server.registerTool(
  "list_plugins",
  {
    title: "List installed plugins",
    description: "List installed plugins, their versions and whether updates are available.",
    inputSchema: { filter: z.string().optional().describe("Case-insensitive substring filter") },
  },
  async ({ filter }) => {
    try {
      let plugins = await jenkins.listPlugins();
      if (filter) plugins = plugins.filter((p) => (p.shortName + p.longName).toLowerCase().includes(filter.toLowerCase()));
      return text(plugins.map((p) => ({ id: p.shortName, name: p.longName, version: p.version, active: p.active, updateAvailable: p.hasUpdate })));
    } catch (e) {
      return fail(e.message);
    }
  }
);

server.registerTool(
  "install_plugin",
  {
    title: "Install a Jenkins plugin (requires approval)",
    description: "Install the latest version of a plugin (and its dependencies) by short name, e.g. 'git', 'docker-workflow'. Requires user approval. A Jenkins restart may be needed.",
    inputSchema: {
      plugin: z.string().regex(/^[A-Za-z0-9._-]+$/, "Use the plugin short name, e.g. 'git'"),
      approvalToken: approvalTokenSchema,
    },
  },
  async ({ plugin, approvalToken }) => {
    try {
      const existing = (await jenkins.listPlugins()).find((p) => p.shortName === plugin);
      if (existing) return text(`Plugin "${plugin}" is already installed (version ${existing.version}).`);

      const gate = await requireApproval(server, {
        action: `INSTALL plugin "${plugin}"`,
        args: { plugin },
        approvalToken,
        preview: `Plugin: ${plugin} (latest) plus required dependencies.\nPlugins run with full controller privileges; a restart may be required.`,
      });
      if (!gate.approved) return gate.response;

      await jenkins.installPlugin(plugin);
      return text(`Install of "${plugin}" requested. Check progress at ${JENKINS_URL}/manage/pluginManager/updates/ - a restart may be needed.`);
    } catch (e) {
      return fail(e.message);
    }
  }
);

// ---------------------------------------------------------------- start
const transport = new StdioServerTransport();
await server.connect(transport);
log(`connected, Jenkins at ${JENKINS_URL}, approval mode: ${APPROVAL_MODE}`);
