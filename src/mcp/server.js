import { pathToFileURL } from 'node:url'
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { z } from 'zod'
import {
  analyzeDependencyTree,
  inspectPackage,
  verifyPackage,
} from '../services/verification-worker-client.js'
import { createVerificationHistory } from '../routes/package.routes.js'
import { env } from '../config/env.js'
import {
  determineSandboxEscalation,
  sandboxReasons,
  sandboxTestProfiles,
} from '../services/sandbox-policy.js'
import { investigateSandbox } from '../services/sandbox-manager-client.js'

function structuredResult(report) {
  return {
    content: [{ type: 'text', text: JSON.stringify(report) }],
    structuredContent: report,
  }
}

function saveReport(history, report, type) {
  return history ? history.record(report, { type }) : report
}

export function registerVerificationTool(server, verifier = verifyPackage, history) {
  server.registerTool(
    'verify_dependency',
    {
      title: 'Verify software dependency',
      description: 'Check an npm or PyPI package using official registry metadata, OSV advisories, package-name similarity signals, and GitHub repository metadata. The verdict is evidence-based and is not a guarantee of safety.',
      inputSchema: {
        packageName: z.string().min(1).max(214),
        version: z.string().min(1).max(128).default('latest'),
        ecosystem: z.enum(['npm', 'pypi']),
      },
    },
    async ({ packageName, version, ecosystem }) => {
      const report = await verifier({ packageName, version, ecosystem })
      return structuredResult(saveReport(history, {
        ...report,
        sandboxEscalation: determineSandboxEscalation(report),
      }, 'verification'))
    },
  )
}

export function registerMcpTools(server, {
  verifier = verifyPackage,
  inspector = inspectPackage,
  treeAnalyzer = analyzeDependencyTree,
  sandboxInvestigator = investigateSandbox,
  history,
} = {}) {
  registerVerificationTool(server, verifier, history)

  const sandboxInputSchema = {
    packageName: z.string().min(1).max(214),
    version: z.string().min(1).max(128).refine(
      (version) => !/^(?:latest|(?:\^|~|[<>=*|,\s]))/i.test(version),
      'version must be an exact package version, not a tag or range.',
    ),
    ecosystem: z.enum(['npm', 'pypi']),
    reason: z.enum(sandboxReasons),
    testProfile: z.enum(sandboxTestProfiles),
  }
  const sandboxHandler = async (input) => structuredResult(saveReport(
    history,
    {
      package: input.packageName,
      version: input.version,
      ecosystem: input.ecosystem,
      reason: input.reason,
      testProfile: input.testProfile,
      ...await sandboxInvestigator(input),
    },
    'sandbox-investigation',
  ))

  server.registerTool(
    'investigate_in_sandbox',
    {
      title: 'Request sandbox investigation',
      description: 'Request a bounded, predefined sandbox profile only for a structured escalation reason or an explicit analyst request. Do not request sandbox execution solely because an AI model is uncertain. Arbitrary package commands are not accepted.',
      inputSchema: sandboxInputSchema,
    },
    sandboxHandler,
  )

  server.registerTool(
    'inspect_package',
    {
      title: 'Inspect package archive',
      description: 'Download and statically inspect a registry archive inside the isolated Docker verification worker. It verifies registry integrity and never installs, imports, or executes package code.',
      inputSchema: {
        packageName: z.string().min(1).max(214),
        version: z.string().min(1).max(128).default('latest'),
        ecosystem: z.enum(['npm', 'pypi']),
      },
    },
    async ({ packageName, version, ecosystem }) => {
      const report = await inspector({ packageName, version, ecosystem })
      return structuredResult(saveReport(history, {
        ...report,
        sandboxEscalation: determineSandboxEscalation(report),
      }, 'archive-inspection'))
    },
  )

  server.registerTool(
    'test_package_in_sandbox',
    {
      title: 'Request isolated package test (compatibility alias)',
      description: 'Compatibility alias for investigate_in_sandbox. Requires an exact version, an allowlisted reason, and a predefined testProfile; arbitrary package commands are not accepted.',
      inputSchema: sandboxInputSchema,
    },
    sandboxHandler,
  )

  server.registerTool(
    'analyze_dependency_tree',
    {
      title: 'Analyze dependency tree',
      description: 'Analyze an npm package-lock.json or pinned PyPI requirements.txt inside the worker, including transitive package versions, lockfile integrity, registry freshness, and OSV advisories.',
      inputSchema: {
        ecosystem: z.enum(['npm', 'pypi']),
        format: z.enum(['npm-package-lock', 'requirements']),
        lockfile: z.string().min(1).max(1_000_000),
      },
    },
    async (input) =>
      structuredResult(saveReport(
        history,
        await treeAnalyzer(input),
        'dependency-tree',
      )),
  )

  server.registerTool(
    'get_security_report',
    {
      title: 'Retrieve security report',
      description: 'Retrieve a previously stored report by its reportId and verify its SHA-256 integrity digest.',
      inputSchema: {
        reportId: z.string().uuid(),
      },
    },
    async ({ reportId }) => {
      const report = history?.getById(reportId)
      if (!report) throw new Error('No stored security report exists for that reportId.')
      if (!report.reportIntegrity?.verified) {
        throw new Error('The stored security report failed its integrity check and cannot be returned as trusted evidence.')
      }
      return structuredResult(report)
    },
  )

  server.registerTool(
    'propose_dependency_fix',
    {
      title: 'Propose dependency update',
      description: 'Compare the current version with a candidate version using the verification worker. This creates a read-only proposal and never edits manifests, installs packages, or applies changes.',
      inputSchema: {
        packageName: z.string().min(1).max(214),
        currentVersion: z.string().min(1).max(128),
        candidateVersion: z.string().min(1).max(128).default('latest'),
        ecosystem: z.enum(['npm', 'pypi']),
      },
    },
    async ({ packageName, currentVersion, candidateVersion, ecosystem }) => {
      const current = saveReport(history, await verifier({
        packageName,
        version: currentVersion,
        ecosystem,
      }), 'verification')
      const candidate = saveReport(history, await verifier({
        packageName,
        version: candidateVersion,
        ecosystem,
      }), 'verification')
      const unchanged = current.versionInfo?.resolved === candidate.versionInfo?.resolved
      const proposed = !unchanged && candidate.verdict === 'ALLOW'
      const proposal = saveReport(history, {
        package: packageName,
        ecosystem,
        version: candidate.versionInfo?.resolved ?? candidateVersion,
        status: proposed ? 'PROPOSED' : unchanged ? 'NO_CHANGE' : 'NEEDS_REVIEW',
        currentReportId: current.reportId ?? null,
        candidateReportId: candidate.reportId ?? null,
        currentVerdict: current.verdict,
        candidateVerdict: candidate.verdict,
        requiresHumanApproval: true,
        actionPerformed: false,
        recommendation: proposed
          ? 'Review both reports and approve the manifest change manually; no files or packages were changed.'
          : 'No candidate update cleared the current verification policy; review both reports manually.',
        evidence: [
          { check: 'current-version', detail: `Current version verdict: ${current.verdict}.` },
          { check: 'candidate-version', detail: `Candidate version verdict: ${candidate.verdict}.` },
        ],
      }, 'dependency-fix-proposal')
      return structuredResult(proposal)
    },
  )
}

export function createMcpServer(dependencies = {}) {
  const resolvedDependencies = typeof dependencies === 'function'
    ? { verifier: dependencies }
    : dependencies
  const history = resolvedDependencies.history ?? createVerificationHistory({
    dbPath: env.reportDatabasePath,
  })
  const server = new McpServer({
    name: 'slopsquat-shield',
    version: '1.0.0',
  })
  registerMcpTools(server, { ...resolvedDependencies, history })
  return server
}

export async function startMcpServer() {
  const server = createMcpServer()
  await server.connect(new StdioServerTransport())
  return server
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startMcpServer().catch((error) => {
    console.error(`SlopSquat Shield MCP server failed: ${error.message}`)
    process.exitCode = 1
  })
}
