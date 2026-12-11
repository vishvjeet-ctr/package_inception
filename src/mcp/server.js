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

async function verifyWithAutomaticStaticReview(input, {
  verifier,
  sandboxInvestigator,
  history,
}) {
  const report = await verifier(input)
  const verification = {
    ...report,
    sandboxEscalation: determineSandboxEscalation(report),
  }
  if (report.verdict !== 'NEEDS_REVIEW') {
    return saveReport(history, verification, 'verification')
  }

  const resolvedVersion = report.versionInfo?.resolved
  if (report.versionInfo?.exists !== true || typeof resolvedVersion !== 'string' || !resolvedVersion) {
    return saveReport(history, {
      ...verification,
      reviewPriority: 'URGENT',
      automaticSandboxReview: {
        testProfile: 'STATIC_INSPECTION',
        status: 'NOT_RUN',
        warning: 'An exact published package version could not be confirmed, so sandbox inspection was not started.',
      },
    }, 'verification')
  }

  try {
    const investigation = await sandboxInvestigator({
      ...input,
      version: resolvedVersion,
      reason: 'INCOMPLETE_EVIDENCE',
      testProfile: 'STATIC_INSPECTION',
    })
    const storedInvestigation = saveReport(history, investigation, 'sandbox-investigation')
    return saveReport(history, {
      ...verification,
      reviewPriority: 'URGENT',
      automaticSandboxReview: {
        testProfile: 'STATIC_INSPECTION',
        status: investigation.report?.status ?? investigation.jobStatus ?? 'INCONCLUSIVE',
        jobId: investigation.jobId ?? null,
        reportId: storedInvestigation.reportId ?? null,
        report: investigation.report ?? null,
      },
    }, 'verification')
  } catch (error) {
    return saveReport(history, {
      ...verification,
      reviewPriority: 'URGENT',
      automaticSandboxReview: {
        testProfile: 'STATIC_INSPECTION',
        status: 'NOT_AVAILABLE',
        packageExecution: 'NOT_RUN',
        warning: `Automatic static sandbox inspection could not complete: ${error.message}`,
      },
    }, 'verification')
  }
}

export function registerVerificationTool(
  server,
  verifier = verifyPackage,
  history,
  sandboxInvestigator = investigateSandbox,
) {
  server.registerTool(
    'verify_dependency',
    {
      title: 'Verify software dependency',
      description: 'Check an npm or PyPI package using official registry metadata, OSV advisories, package-name similarity signals, and GitHub repository metadata. A NEEDS_REVIEW result automatically triggers a bounded STATIC_INSPECTION sandbox review when an exact published version is available; package code is not executed. Before adding project dependencies, use verify_dependencies_before_install for the complete package set. A verdict is evidence-based and is not a guarantee of safety.',
      inputSchema: {
        packageName: z.string().min(1).max(214),
        version: z.string().min(1).max(128).default('latest'),
        ecosystem: z.enum(['npm', 'pypi']),
      },
    },
    async ({ packageName, version, ecosystem }) => structuredResult(
      await verifyWithAutomaticStaticReview(
        { packageName, version, ecosystem },
        { verifier, sandboxInvestigator, history },
      ),
    ),
  )
}

function exactVersionSchema() {
  return z.string().min(1).max(128).refine(
    (version) => !/^(?:latest|(?:\^|~|[<>=*|,\s]))/i.test(version),
    'version must be an exact version, not a tag or range.',
  )
}

export function registerMcpTools(server, {
  verifier = verifyPackage,
  inspector = inspectPackage,
  treeAnalyzer = analyzeDependencyTree,
  sandboxInvestigator = investigateSandbox,
  history,
} = {}) {
  registerVerificationTool(server, verifier, history, sandboxInvestigator)

  server.registerTool(
    'verify_dependencies_before_install',
    {
      title: 'Verify dependencies before install',
      description: 'Use this tool whenever a developer asks you to add or install one or more software dependencies. First inspect the project and identify every required npm or PyPI package with an exact version, then verify the complete set here before changing files or installing anything. A NEEDS_REVIEW result automatically triggers a bounded STATIC_INSPECTION sandbox review when an exact published version is available; the urgent review details are included in that package report and no package code is executed. Install exact versions only when installRecommendation is INSTALL_EXACT_VERSIONS (every report must be ALLOW); otherwise do not install any of them and explain the reports. This tool only verifies; the calling agent performs any project changes. ALLOW covers only configured checks and is not a safety guarantee.',
      inputSchema: {
        dependencies: z.array(z.object({
          packageName: z.string().min(1).max(214),
          version: exactVersionSchema(),
          ecosystem: z.enum(['npm', 'pypi']),
        })).min(1).max(25),
      },
    },
    async ({ dependencies }) => {
      const reports = []
      for (const dependency of dependencies) {
        reports.push(await verifyWithAutomaticStaticReview(dependency, {
          verifier,
          sandboxInvestigator,
          history,
        }))
      }

      const installRecommendation = reports.every((report) => report.verdict === 'ALLOW')
        ? 'INSTALL_EXACT_VERSIONS'
        : 'DO_NOT_INSTALL'
      return structuredResult({
        installRecommendation,
        reports,
        limitations: [
          'This tool verifies dependencies but does not install packages or edit project files.',
          'ALLOW covers only the configured checks and is not a guarantee of safety.',
        ],
      })
    },
  )

  const sandboxInputSchema = {
    packageName: z.string().min(1).max(214),
    version: exactVersionSchema(),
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
      description: 'Request a bounded, predefined sandbox profile for an explicit analyst request. NEEDS_REVIEW package verification already triggers STATIC_INSPECTION automatically when an exact published version is available. Package code execution is not performed by that automatic review. Arbitrary package commands are not accepted.',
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
