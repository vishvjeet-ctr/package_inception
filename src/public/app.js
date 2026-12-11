const main = document.querySelector('#page-content')
const mcpPageTemplate = main.innerHTML
const statusMessage = document.querySelector('#status-message')
const pageNames = {
  overview: 'Overview',
  scans: 'Security scans',
  packages: 'Package explorer',
  dependencies: 'Dependency analysis',
  sandbox: 'Sandbox investigations',
  reports: 'Security reports',
  mcp: 'MCP connections',
  'api-keys': 'API keys',
  usage: 'Usage & activity',
  documentation: 'Documentation',
  settings: 'General settings',
}
const terminalJobStatuses = new Set(['COMPLETED', 'FAILED', 'CANCELLED', 'TIMED_OUT'])
let currentPage = 'overview'
let toastTimer

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character])
}

function showStatus(message, isError = false) {
  window.clearTimeout(toastTimer)
  statusMessage.textContent = message
  statusMessage.classList.toggle('is-error', isError)
  statusMessage.classList.add('is-visible')
  toastTimer = window.setTimeout(() => statusMessage.classList.remove('is-visible'), 3500)
}

async function apiRequest(path, { method = 'GET', body, timeoutMs = 20_000 } = {}) {
  let response
  try {
    response = await fetch(path, {
      method,
      headers: body === undefined ? {} : { 'content-type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(timeoutMs),
    })
  } catch (error) {
    const message = error.name === 'TimeoutError' || error.name === 'AbortError'
      ? 'The API request timed out. Try again.'
      : 'The API is unavailable. Check that the local services are running.'
    throw new Error(message)
  }

  let result
  try {
    result = await response.json()
  } catch {
    throw new Error('The API returned an invalid response.')
  }
  if (!response.ok) {
    throw new Error(result.error || `The API request failed (${response.status}).`)
  }
  return result
}

function errorPanel(error, retryPage = currentPage) {
  return `<div class="state-card error-state">
    <span class="state-symbol">!</span>
    <h2>Could not load this view</h2>
    <p>${escapeHtml(error.message)}</p>
    <button class="button button-dark" type="button" data-retry="${escapeHtml(retryPage)}">Try again</button>
  </div>`
}

function emptyPanel(title, description) {
  return `<div class="empty-state"><span class="empty-mark">○</span><strong>${escapeHtml(title)}</strong><span>${escapeHtml(description)}</span></div>`
}

function verdictBadge(verdict) {
  const known = ['ALLOW', 'BLOCK', 'NEEDS_REVIEW'].includes(verdict) ? verdict : 'UNKNOWN'
  return `<span class="verdict-badge verdict-${known.toLowerCase()}"><span></span>${escapeHtml(known.replaceAll('_', ' '))}</span>`
}

function statusBadge(status) {
  const safe = /^[A-Z0-9_]{1,80}$/.test(status ?? '') ? status : 'UNKNOWN'
  return `<span class="status-badge status-${safe.toLowerCase()}">${escapeHtml(safe.replaceAll('_', ' '))}</span>`
}

function formatDate(value) {
  const date = new Date(value)
  return Number.isNaN(date.valueOf())
    ? '—'
    : new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(date)
}

function sectionHeading(eyebrow, title, description, action = '') {
  return `<section class="page-heading">
    <div><span class="eyebrow">${escapeHtml(eyebrow)}</span><h1>${escapeHtml(title)}</h1><p>${escapeHtml(description)}</p></div>
    ${action}
  </section>`
}

function reportRows(reports, emptyTitle = 'No reports yet', emptyDescription = 'Run a package verification to create your first security report.') {
  if (!reports.length) return emptyPanel(emptyTitle, emptyDescription)
  return `<div class="table-wrap"><table class="data-table">
    <thead><tr><th>PACKAGE</th><th>VERSION</th><th>TYPE</th><th>VERDICT / STATUS</th><th>INTEGRITY</th><th>DATE</th><th></th></tr></thead>
    <tbody>${reports.map((report) => `<tr>
      <td><strong class="package-name">${escapeHtml(report.package)}</strong><small>${escapeHtml(report.ecosystem)}</small></td>
      <td class="mono">${escapeHtml(report.version)}</td>
      <td>${escapeHtml((report.reportType || 'verification').replaceAll('-', ' '))}</td>
      <td>${report.verdict ? verdictBadge(report.verdict) : statusBadge(report.analysisStatus ?? 'UNKNOWN')}</td>
      <td>${report.reportIntegrity ? statusBadge(report.reportIntegrity.verified ? 'VERIFIED' : 'FAILED') : statusBadge('UNKNOWN')}</td>
      <td class="date-cell">${escapeHtml(formatDate(report.reportCreatedAt))}</td>
      <td><button class="table-action" type="button" data-report="${escapeHtml(report.reportId)}">View</button></td>
    </tr>`).join('')}</tbody>
  </table></div>`
}

function metricCard(label, value, note, icon) {
  return `<article class="metric-card"><span class="metric-icon">${icon}</span><span class="metric-label">${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong><small>${escapeHtml(note)}</small></article>`
}

function activityBars(reports) {
  const days = []
  for (let offset = 6; offset >= 0; offset -= 1) {
    const date = new Date()
    date.setHours(0, 0, 0, 0)
    date.setDate(date.getDate() - offset)
    const count = reports.filter((report) => {
      const created = new Date(report.reportCreatedAt)
      return created.toDateString() === date.toDateString()
    }).length
    days.push({ label: new Intl.DateTimeFormat(undefined, { weekday: 'short' }).format(date), count })
  }
  const max = Math.max(1, ...days.map(({ count }) => count))
  return `<div class="activity-chart" role="img" aria-label="Recent report activity for the last seven days">${days.map(({ label, count }) => `
    <div class="activity-day"><div class="activity-bar-track"><span class="activity-bar" style="height:${count ? Math.max(8, (count / max) * 100) : 0}%"></span></div><span>${escapeHtml(label)}</span><small>${count}</small></div>
  `).join('')}</div>`
}

async function renderOverview() {
  main.innerHTML = `<div class="loading-state"><span class="spinner"></span> Loading saved security reports…</div>`
  const data = await apiRequest('/api/packages/reports?limit=100')
  const reports = data.reports
  const recent = reports.slice(0, 5)
  const recentBlocked = reports.filter(({ verdict }) => verdict === 'BLOCK').slice(0, 5)
  const blocked = data.verdictCounts?.BLOCK ?? 0
  const review = data.verdictCounts?.NEEDS_REVIEW ?? 0
  const allowed = data.verdictCounts?.ALLOW ?? 0
  const advisories = reports.reduce((sum, report) => sum + (report.vulnerabilityCount ?? 0), 0)
  const savedReports = Number(data.total) || reports.length
  const health = await apiRequest('/health')
  let jobResult = null
  let sandboxError = health.services?.sandboxManager?.message
  if (health.services?.sandboxManager?.status === 'available') {
    try {
      jobResult = await apiRequest('/api/sandbox/jobs')
    } catch (error) {
      sandboxError = error.message
    }
  }
  const completedJobs = (jobResult?.jobs ?? []).filter(({ status }) => status === 'COMPLETED').length
  const completedJobsValue = jobResult ? completedJobs : '—'
  main.innerHTML = `${sectionHeading('SECURITY OVERVIEW', 'Your package security, at a glance.', 'A live view of reports saved by this local installation.', '<a class="button button-dark" href="#scans">＋ Verify a package</a>')}
    <div class="notice-banner"><span class="notice-dot"></span><span>Package and verdict totals are derived from retained report records (${escapeHtml(savedReports)} reports, up to 5,000). Advisory totals and activity chart use the latest ${reports.length} reports loaded.</span></div>
    <section class="metrics-grid" aria-label="Security metrics">
      ${metricCard('Packages analyzed', data.uniquePackages ?? 0, 'Distinct package identities in retained reports', '▤')}
      ${metricCard('Blocked', blocked, 'Across retained reports', '⊘')}
      ${metricCard('Needs review', review, 'Across retained reports', '◷')}
      ${metricCard('Allowed', allowed, 'Across retained reports', '✓')}
      ${metricCard('Advisories reported', advisories, 'Across loaded reports', '⌁')}
      ${metricCard('Sandbox jobs completed', completedJobsValue, jobResult ? 'Current manager history' : sandboxError ?? 'Sandbox manager unavailable', '⬡')}
    </section>
    <div class="overview-grid">
      <section class="panel activity-panel"><div class="panel-heading"><div><h2>Report activity</h2><p>Saved reports by day · last 7 days</p></div><span class="panel-period">7 DAYS</span></div>
        ${activityBars(reports)}
        <p class="chart-note">Activity is derived from saved report timestamps, not request logs.</p>
      </section>
      <section class="panel verdict-panel"><div class="panel-heading"><div><h2>Recent verdicts</h2><p>Latest ${reports.length} saved reports</p></div></div>
        ${reports.length ? `<div class="verdict-summary">
          <div>${verdictBadge('BLOCK')}<strong>${reports.filter(({ verdict }) => verdict === 'BLOCK').length}</strong></div>
          <div>${verdictBadge('NEEDS_REVIEW')}<strong>${reports.filter(({ verdict }) => verdict === 'NEEDS_REVIEW').length}</strong></div>
          <div>${verdictBadge('ALLOW')}<strong>${reports.filter(({ verdict }) => verdict === 'ALLOW').length}</strong></div>
        </div>` : emptyPanel('No report data yet', 'Run a package check to populate this summary.')}
      </section>
    </div>
    <section class="panel recent-panel"><div class="panel-heading"><div><h2>Recent investigations</h2><p>Reports stored in the shared local report database</p></div><a class="text-link" href="#reports">All reports <span>→</span></a></div>
      ${reportRows(recent, 'No investigations yet', 'Start with a package verification or analyze a supported lockfile.')}
    </section>`
  main.insertAdjacentHTML('beforeend', `<section class="panel recent-panel"><div class="panel-heading"><div><h2>Recently blocked</h2><p>Blocked package reports from the latest 100 records</p></div></div>
    ${reportRows(recentBlocked, 'No blocked reports in this range', 'No BLOCK verdict appears in the latest loaded reports. This does not imply all packages were checked.')}</section>`)
}

function reportDetailContent(report) {
  const checks = Object.entries(report.checks ?? {})
  const vulnerabilities = Array.isArray(report.vulnerabilities) ? report.vulnerabilities : []
  const dependencyAdvisoryCount = (report.dependencies ?? []).reduce(
    (count, dependency) => count + (dependency.advisories?.length ?? 0),
    0,
  )
  const advisoryCount = report.reportType === 'dependency-tree'
    ? dependencyAdvisoryCount
    : vulnerabilities.length
  const evidence = Array.isArray(report.evidence) ? report.evidence : []
  const warnings = Array.isArray(report.warnings) ? report.warnings : []
  const metadata = report.metadata && typeof report.metadata === 'object' ? report.metadata : {}
  const staticFindings = report.staticInspection?.findings ?? []
  const details = [
    ['Registry', report.registry],
    ['Version and freshness', report.versionInfo],
    ['Package metadata', metadata],
    ['Typosquatting assessment', report.typosquatting],
    ['Repository verification', report.repository],
    ['Static inspection', report.staticInspection],
    ['Vulnerabilities and advisories', vulnerabilities],
    ['Evidence', evidence],
    ['Warnings', warnings],
    ['Limitations', report.limitations ?? []],
  ]
  if (report.reportType === 'dependency-tree') {
    details.splice(1, 0, ['Dependency summary', {
      dependencyCount: report.dependencyCount,
      directDependencyCount: report.directDependencyCount,
      transitiveDependencyCount: report.transitiveDependencyCount,
      analysisStatus: report.analysisStatus,
    }])
    details.push(['Dependencies', report.dependencies ?? []])
  }
  if (report.sandboxReport || report.sandboxAssessment) {
    details.push(['Sandbox investigation', report.sandboxReport ?? report.sandboxAssessment])
  }

  return `<div class="detail-hero">
    <div><span class="eyebrow">${escapeHtml((report.reportType ?? 'verification').replaceAll('-', ' ').toUpperCase())} REPORT</span>
      <h1>${escapeHtml(report.package ?? 'Dependency analysis')} <span class="mono detail-version">${escapeHtml(report.version ?? '')}</span></h1>
      <p>${escapeHtml(report.ecosystem ?? 'mixed')} · ${escapeHtml(formatDate(report.reportCreatedAt))} · Report <code>${escapeHtml(report.reportId)}</code></p>
    </div><div class="detail-verdict">${report.verdict ? verdictBadge(report.verdict) : statusBadge(report.analysisStatus)}</div>
  </div>
  <div class="detail-toolbar">
    <button class="button button-light" type="button" data-back>← Back to reports</button>
    <button class="button button-light" type="button" data-download-report="${escapeHtml(report.reportId)}">Download JSON</button>
    <button class="button button-light" type="button" data-copy-report="${escapeHtml(report.reportId)}">Copy report ID</button>
    <span class="integrity-note">${report.reportIntegrity ? `Integrity ${report.reportIntegrity.verified ? 'verified' : 'FAILED'} · SHA-256` : 'Integrity status unavailable'}</span>
  </div>
  <div class="report-summary-grid">
    <article class="panel summary-card"><span>RISK LEVEL</span><strong>${escapeHtml(report.riskLevel ?? report.analysisStatus ?? 'Not provided')}</strong></article>
    <article class="panel summary-card"><span>ADVISORIES</span><strong>${advisoryCount}</strong></article>
    <article class="panel summary-card"><span>CHECKS RECORDED</span><strong>${checks.length}</strong></article>
    <article class="panel summary-card"><span>STATIC FINDINGS</span><strong>${Array.isArray(staticFindings) ? staticFindings.length : 0}</strong></article>
  </div>
  ${report.recommendation ? `<div class="recommendation-card"><strong>Recommendation</strong><p>${escapeHtml(report.recommendation)}</p></div>` : ''}
  <section class="panel report-checks"><div class="panel-heading"><div><h2>Checks and evidence</h2><p>Details are taken from the saved backend report.</p></div></div>
    ${checks.length ? `<div class="check-list">${checks.map(([name, value]) => `<details class="check-detail">
      <summary><span>${escapeHtml(name.replaceAll(/([A-Z])/g, ' $1').replaceAll('_', ' '))}</span>${statusBadge(value)}</summary>
      <pre>${escapeHtml(JSON.stringify(report[name] ?? value, null, 2))}</pre>
    </details>`).join('')}</div>` : emptyPanel('No check details recorded', 'This report did not include named checks.')}
    ${details.map(([title, value]) => `<details class="evidence-detail"><summary>${escapeHtml(title)} <span class="detail-count">${Array.isArray(value) ? value.length : ''}</span></summary><pre>${escapeHtml(JSON.stringify(value ?? null, null, 2))}</pre></details>`).join('')}
  </section>`
}

async function showReport(reportId) {
  main.innerHTML = `<div class="loading-state"><span class="spinner"></span> Loading report and verifying its integrity…</div>`
  try {
    const report = await apiRequest(`/api/packages/reports/${encodeURIComponent(reportId)}`)
    main.innerHTML = reportDetailContent(report)
    main.focus()
  } catch (error) {
    main.innerHTML = errorPanel(error, 'reports')
  }
}

async function renderReportsPage({
  title = 'Security reports',
  eyebrow = 'EVIDENCE LIBRARY',
  description = 'Browse persisted reports and check each report’s SHA-256 integrity.',
  packageExplorer = false,
} = {}) {
  main.innerHTML = `<div class="loading-state"><span class="spinner"></span> Loading reports…</div>`
  const data = await apiRequest('/api/packages/reports?limit=100')
  const reports = data.reports
  const pageSize = 20
  let page = 0
  main.innerHTML = `${sectionHeading(eyebrow, title, description)}
    <section class="panel list-panel">
      <div class="list-toolbar">
        <label class="search-field"><span>⌕</span><input id="report-search" type="search" placeholder="Search package or report ID" aria-label="Search reports"></label>
        <select id="report-filter" aria-label="Filter reports"><option value="">All verdicts</option><option>BLOCK</option><option>NEEDS_REVIEW</option><option>ALLOW</option></select>
        ${packageExplorer ? '<select id="ecosystem-filter" aria-label="Filter ecosystem"><option value="">All ecosystems</option><option value="npm">npm</option><option value="pypi">PyPI</option><option value="mixed">Dependency tree</option></select>' : ''}
        <select id="report-sort" aria-label="Sort reports"><option value="newest">Newest first</option><option value="oldest">Oldest first</option></select>
        <span class="result-count" id="report-count"></span>
      </div>
      <div id="report-table">${reportRows(reports)}</div>
      <div class="pagination"><button class="button button-light" type="button" id="page-previous">← Previous</button><span id="page-label"></span><button class="button button-light" type="button" id="page-next">Next →</button></div>
      <p class="table-footnote">Showing the latest 100 of ${escapeHtml(data.total)} retained records at most; use search and filters within this loaded range. Reports are local and capped at 5,000 records. JSON download is supported; PDF export is not implemented.</p>
    </section>`
  const search = document.querySelector('#report-search')
  const filter = document.querySelector('#report-filter')
  const ecosystemFilter = document.querySelector('#ecosystem-filter')
  const sort = document.querySelector('#report-sort')
  const table = document.querySelector('#report-table')
  const count = document.querySelector('#report-count')
  const pageLabel = document.querySelector('#page-label')
  const previous = document.querySelector('#page-previous')
  const next = document.querySelector('#page-next')
  function applyFilters() {
    const query = search.value.trim().toLowerCase()
    const verdict = filter.value
    const ecosystem = ecosystemFilter?.value ?? ''
    const filtered = reports.filter((report) =>
      (!verdict || report.verdict === verdict) &&
      (!ecosystem || report.ecosystem === ecosystem) &&
      (!query || `${report.package} ${report.reportId} ${report.ecosystem}`.toLowerCase().includes(query)),
    )
    filtered.sort((left, right) => {
      const direction = sort.value === 'oldest' ? 1 : -1
      return direction * left.reportCreatedAt.localeCompare(right.reportCreatedAt)
    })
    const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize))
    page = Math.min(page, pageCount - 1)
    count.textContent = `${filtered.length} match${filtered.length === 1 ? '' : 'es'}`
    pageLabel.textContent = `${filtered.length ? page + 1 : 0} / ${filtered.length ? pageCount : 0}`
    previous.disabled = page === 0
    next.disabled = page >= pageCount - 1
    table.innerHTML = reportRows(filtered.slice(page * pageSize, (page + 1) * pageSize), 'No matching reports', 'Try another search or verdict filter.')
  }
  search.addEventListener('input', applyFilters)
  filter.addEventListener('change', applyFilters)
  ecosystemFilter?.addEventListener('change', applyFilters)
  sort.addEventListener('change', applyFilters)
  previous.addEventListener('click', () => { page -= 1; applyFilters() })
  next.addEventListener('click', () => { page += 1; applyFilters() })
  applyFilters()
}

function renderCheckRows(report) {
  const checks = report.checks ?? {}
  const evidence = report.evidence ?? []
  return `<div class="check-grid">${Object.entries(checks).map(([name, status]) => {
    const related = evidence.filter((item) => item.check?.toLowerCase() === name.toLowerCase())
    return `<details class="check-detail">
      <summary><span>${escapeHtml(name.replaceAll(/([A-Z])/g, ' $1').replaceAll('_', ' '))}</span>${statusBadge(status)}</summary>
      <pre>${escapeHtml(JSON.stringify(related.length ? related : { status, detail: 'No additional evidence was included for this check.' }, null, 2))}</pre>
    </details>`
  }).join('')}</div>`
}

function verificationResult(report) {
  const vulnerabilities = report.vulnerabilities ?? []
  const similar = report.typosquatting?.matches ?? []
  const findings = report.staticInspection?.findings ?? []
  return `<section class="panel result-panel">
    <div class="result-header"><div><span class="eyebrow">VERIFICATION RESULT</span><h2>${escapeHtml(report.package)} <span class="mono">${escapeHtml(report.version)}</span></h2><p>${escapeHtml(report.ecosystem)} · ${escapeHtml(report.riskLevel ?? 'Risk level not provided')}</p></div>${verdictBadge(report.verdict)}</div>
    ${report.recommendation ? `<div class="recommendation-card"><strong>Recommendation</strong><p>${escapeHtml(report.recommendation)}</p></div>` : ''}
    <div class="result-facts">
      <div><span>Registry</span><strong>${escapeHtml(report.registry?.status ?? 'Not reported')}</strong></div>
      <div><span>Resolved version</span><strong>${escapeHtml(report.versionInfo?.resolved ?? report.version ?? 'Not reported')}</strong></div>
      <div><span>Latest version</span><strong>${escapeHtml(report.versionInfo?.latest ?? 'Not reported')}</strong></div>
      <div><span>Advisories</span><strong>${vulnerabilities.length}</strong></div>
      <div><span>Similar package signals</span><strong>${similar.length}</strong></div>
      <div><span>Static metadata findings</span><strong>${findings.length}</strong></div>
    </div>
    ${renderCheckRows(report)}
    ${vulnerabilities.length ? `<div class="finding-list"><h3>Vulnerability records</h3>${vulnerabilities.map((vulnerability) => `<article class="finding-card"><strong>${escapeHtml(vulnerability.id ?? 'Advisory')}</strong><span>${escapeHtml(vulnerability.severity ?? 'Severity not provided')}</span><p>${escapeHtml(vulnerability.summary ?? 'No summary provided by the source.')}</p></article>`).join('')}</div>` : ''}
    ${(report.warnings ?? []).length ? `<div class="warning-box"><strong>Warnings</strong><ul>${report.warnings.map((warning) => `<li>${escapeHtml(warning)}</li>`).join('')}</ul></div>` : ''}
    ${(report.limitations ?? []).length ? `<details class="evidence-detail"><summary>Limitations</summary><pre>${escapeHtml(JSON.stringify(report.limitations, null, 2))}</pre></details>` : ''}
    ${report.reportId ? `<div class="result-footer">Saved report <code>${escapeHtml(report.reportId)}</code> · integrity ${report.reportIntegrity?.verified ? 'verified' : 'not verified'} <button class="text-link" type="button" data-report="${escapeHtml(report.reportId)}">Open full report →</button></div>` : ''}
  </section>`
}

function renderScansPage() {
  main.innerHTML = `${sectionHeading('PACKAGE VERIFICATION', 'Security scans', 'Verify an npm or PyPI package against registry, advisory, repository, and static metadata signals.')}
    <div class="scan-layout">
      <form class="panel scan-form" id="scan-form">
        <div class="panel-heading"><div><h2>Verify a package</h2><p>Verification runs through the isolated worker. Package code is not executed.</p></div></div>
        <label class="form-field">Package name<input name="packageName" required maxlength="214" placeholder="e.g. express" autocomplete="off"></label>
        <div class="form-row">
          <label class="form-field">Ecosystem<select name="ecosystem"><option value="npm">npm</option><option value="pypi">PyPI</option></select></label>
          <label class="form-field">Version<input name="version" maxlength="128" placeholder="latest"></label>
        </div>
        <button class="button button-accent" type="submit">Run verification <span>→</span></button>
        <p class="form-note">An ALLOW verdict only means the configured checks passed; it is not a safety guarantee.</p>
      </form>
      <div class="scan-aside">
        <div class="panel"><span class="eyebrow">WHAT IS CHECKED</span><h3>Evidence, not guesses.</h3><ul class="feature-list"><li>Official registry identity and version</li><li>OSV vulnerability advisories</li><li>Package name similarity signals</li><li>Repository and metadata checks</li><li>Static install-script metadata</li></ul></div>
        <div class="notice-banner"><span>ⓘ</span><span>Static metadata checks do not download or run package code. Use the bounded sandbox page only when a separate investigation is needed.</span></div>
      </div>
    </div>
    <div id="scan-result" aria-live="polite"></div>`
  document.querySelector('#scan-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = event.currentTarget
    const submit = form.querySelector('[type="submit"]')
    const result = document.querySelector('#scan-result')
    const formData = new FormData(form)
    const input = {
      packageName: String(formData.get('packageName')).trim(),
      ecosystem: formData.get('ecosystem'),
      version: String(formData.get('version')).trim() || 'latest',
    }
    if (!input.packageName) {
      form.elements.packageName.setCustomValidity('Enter a package name.')
      form.reportValidity()
      return
    }
    form.elements.packageName.setCustomValidity('')
    submit.disabled = true
    submit.innerHTML = '<span class="spinner spinner-dark"></span> Checking package…'
    result.innerHTML = '<div class="loading-state"><span class="spinner"></span> Checking official registry and security evidence…</div>'
    try {
      const report = await apiRequest('/api/packages/verify', {
        method: 'POST',
        body: input,
        timeoutMs: 60_000,
      })
      result.innerHTML = verificationResult(report)
      showStatus('Verification complete. Review the evidence and limitations.')
    } catch (error) {
      result.innerHTML = `<div class="state-card error-state"><strong>Verification could not be completed</strong><p>${escapeHtml(error.message)}</p></div>`
      showStatus(error.message, true)
    } finally {
      submit.disabled = false
      submit.innerHTML = 'Run verification <span>→</span>'
    }
  })
}

async function renderPackagesPage() {
  await renderReportsPage({
    title: 'Package explorer',
    eyebrow: 'PACKAGE HISTORY',
    description: 'Search, filter, and sort packages in saved reports. Select a row to inspect the full evidence.',
    packageExplorer: true,
  })
}

function dependencyTable(report) {
  const dependencies = report.dependencies ?? []
  if (!dependencies.length) return emptyPanel('No dependency entries', 'The analysis report did not include package rows.')
  return `<div class="table-wrap dependency-table-wrap"><table class="data-table">
    <thead><tr><th>DEPENDENCY</th><th>VERSION</th><th>SCOPE</th><th>INTEGRITY</th><th>ADVISORIES</th><th>FRESHNESS</th></tr></thead>
    <tbody>${dependencies.map((dependency) => `<tr>
      <td><strong class="package-name">${escapeHtml(dependency.name)}</strong><small>${escapeHtml(dependency.path)}</small></td>
      <td class="mono">${escapeHtml(dependency.version)}</td>
      <td>${dependency.direct ? 'Direct' : 'Transitive'}</td>
      <td>${statusBadge(dependency.integrityPresent ? 'PRESENT' : 'MISSING')}</td>
      <td>${Array.isArray(dependency.advisories) ? dependency.advisories.map((item) => escapeHtml(item.id)).join(', ') || 'None reported' : escapeHtml(dependency.advisoryStatus ?? 'Not checked')}</td>
      <td>${statusBadge(dependency.freshness?.status ?? 'UNKNOWN')}</td>
    </tr>`).join('')}</tbody>
  </table></div>`
}

function renderDependencyResult(report) {
  return `<section class="panel result-panel">
    <div class="result-header"><div><span class="eyebrow">DEPENDENCY ANALYSIS</span><h2>${escapeHtml(report.ecosystem)} lockfile</h2><p>Analysis status is evidence-based and does not infer vulnerabilities from freshness alone.</p></div>${statusBadge(report.analysisStatus ?? report.verdict ?? 'UNKNOWN')}</div>
    <div class="result-facts">
      <div><span>Total dependencies</span><strong>${escapeHtml(report.dependencyCount ?? 0)}</strong></div>
      <div><span>Direct</span><strong>${escapeHtml(report.directDependencyCount ?? 0)}</strong></div>
      <div><span>Transitive</span><strong>${escapeHtml(report.transitiveDependencyCount ?? 0)}</strong></div>
      <div><span>Advisory findings</span><strong>${(report.dependencies ?? []).reduce((count, item) => count + (item.advisories?.length ?? 0), 0)}</strong></div>
    </div>
    ${renderCheckRows(report)}
    ${dependencyTable(report)}
    ${(report.warnings ?? []).length ? `<div class="warning-box"><strong>Warnings</strong><ul>${report.warnings.map((warning) => `<li>${escapeHtml(warning)}</li>`).join('')}</ul></div>` : ''}
    ${(report.limitations ?? []).length ? `<details class="evidence-detail"><summary>Limitations</summary><pre>${escapeHtml(JSON.stringify(report.limitations, null, 2))}</pre></details>` : ''}
    ${report.reportId ? `<div class="result-footer">Saved report <code>${escapeHtml(report.reportId)}</code> · integrity ${report.reportIntegrity?.verified ? 'verified' : 'not verified'} <button class="text-link" type="button" data-report="${escapeHtml(report.reportId)}">Open full report →</button></div>` : ''}
  </section>`
}

function renderDependenciesPage() {
  main.innerHTML = `${sectionHeading('LOCKFILE INTELLIGENCE', 'Dependency analysis', 'Analyze supported lockfiles for exact-version advisories, registry freshness, and integrity metadata.')}
    <section class="panel upload-panel">
      <div class="panel-heading"><div><h2>Analyze a lockfile</h2><p>File contents are sent to the local API and then checked by the verification worker.</p></div><span class="file-limit">MAX 1 MB</span></div>
      <form id="dependency-form">
        <label class="drop-zone" for="lockfile-input"><span class="upload-mark">↑</span><strong>Choose a lockfile</strong><span>Supported: npm package-lock.json v2/v3 or pinned PyPI requirements.txt</span><input id="lockfile-input" name="lockfile" type="file" accept=".json,.txt" required></label>
        <div class="supported-files"><span>Not currently supported: pnpm-lock.yaml, yarn.lock, poetry.lock</span><span>Up to 100 pinned dependencies</span></div>
        <button class="button button-accent" type="submit">Analyze dependencies <span>→</span></button>
      </form>
      <div id="dependency-result" aria-live="polite"></div>
    </section>`
  document.querySelector('#dependency-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const file = document.querySelector('#lockfile-input').files[0]
    const result = document.querySelector('#dependency-result')
    const button = event.currentTarget.querySelector('[type="submit"]')
    if (!file) return
    const name = file.name.toLowerCase()
    const ecosystem = name === 'package-lock.json' ? 'npm' : name === 'requirements.txt' ? 'pypi' : null
    if (!ecosystem) {
      result.innerHTML = '<div class="state-card error-state"><strong>Unsupported lockfile</strong><p>Choose package-lock.json or requirements.txt. Other formats are not implemented by the backend.</p></div>'
      return
    }
    if (file.size > 1_000_000) {
      result.innerHTML = '<div class="state-card error-state"><strong>Lockfile is too large</strong><p>The analyzer accepts files up to 1 MB.</p></div>'
      return
    }
    button.disabled = true
    button.textContent = 'Analyzing…'
    result.innerHTML = '<div class="loading-state"><span class="spinner"></span> Checking pinned dependencies against registry and advisory data…</div>'
    try {
      const lockfile = await file.text()
      const report = await apiRequest('/api/packages/dependency-tree', {
        method: 'POST',
        body: { ecosystem, format: ecosystem === 'npm' ? 'npm-package-lock' : 'requirements', lockfile },
        timeoutMs: 180_000,
      })
      result.innerHTML = renderDependencyResult(report)
      showStatus('Dependency analysis complete.')
    } catch (error) {
      result.innerHTML = `<div class="state-card error-state"><strong>Analysis could not be completed</strong><p>${escapeHtml(error.message)}</p></div>`
    } finally {
      button.disabled = false
      button.innerHTML = 'Analyze dependencies <span>→</span>'
    }
  })
}

function sandboxJobRows(jobs) {
  if (!jobs.length) return emptyPanel('No sandbox jobs found', 'Jobs started through this manager will appear here while they remain in its in-memory history.')
  return `<div class="table-wrap"><table class="data-table">
    <thead><tr><th>PACKAGE</th><th>VERSION</th><th>PROFILE</th><th>JOB STATUS</th><th>CREATED</th><th></th></tr></thead>
    <tbody>${jobs.map((job) => `<tr>
      <td><strong class="package-name">${escapeHtml(job.packageName)}</strong><small>${escapeHtml(job.ecosystem)}</small></td>
      <td class="mono">${escapeHtml(job.version)}</td><td>${escapeHtml(job.profile)}</td><td>${statusBadge(job.status)}</td>
      <td class="date-cell">${escapeHtml(formatDate(job.createdAt))}</td><td><button class="table-action" type="button" data-job="${escapeHtml(job.jobId)}">Details</button></td>
    </tr>`).join('')}</tbody>
  </table></div>`
}

async function renderSandboxPage() {
  main.innerHTML = `${sectionHeading('ISOLATED INVESTIGATION', 'Sandbox investigations', 'Request a fixed, bounded profile and inspect its explicit observations, findings, and limitations.')}
    <div class="notice-banner"><span>ⓘ</span><span>Static inspection never executes package code. Dynamic npm profiles require the optional preconfigured immutable sandbox image; unsupported profiles return NOT_AVAILABLE. A completed job is not a safe verdict.</span></div>
    <section class="panel sandbox-form-panel"><div class="panel-heading"><div><h2>Start an investigation</h2><p>The exact version is verified before it is sent to the sandbox manager.</p></div></div>
      <form id="sandbox-form">
        <div class="form-row sandbox-fields">
          <label class="form-field">Package name<input name="packageName" maxlength="214" placeholder="e.g. express" required></label>
          <label class="form-field">Version<input name="version" maxlength="128" placeholder="Exact version, e.g. 5.1.0" required></label>
          <label class="form-field">Ecosystem<select name="ecosystem"><option value="npm">npm</option><option value="pypi">PyPI</option></select></label>
        </div>
        <div class="form-row sandbox-fields">
          <label class="form-field">Investigation reason<select name="reason"><option>EXPLICIT_ANALYST_REQUEST</option><option>SUSPICIOUS_INSTALL_SCRIPT</option><option>SUSPICIOUS_SOURCE_CODE</option><option>CONFLICTING_EVIDENCE</option><option>INSTALL_TIME_BEHAVIOUR</option><option>ADVISORY_REACHABILITY</option><option>INCOMPLETE_EVIDENCE</option></select></label>
          <label class="form-field">Fixed profile<select name="testProfile"><option value="STATIC_INSPECTION">STATIC_INSPECTION — no package execution</option><option value="INSTALL_BEHAVIOUR">INSTALL_BEHAVIOUR — isolated npm harness</option><option value="IMPORT_SMOKE_TEST">IMPORT_SMOKE_TEST — isolated npm harness</option></select></label>
        </div>
        <button class="button button-accent" type="submit">Request investigation <span>→</span></button>
      </form>
      <div id="sandbox-result" aria-live="polite"></div>
    </section>
    <section class="panel list-panel"><div class="panel-heading"><div><h2>Recent jobs</h2><p>Current in-memory manager history; entries are not persisted across manager restarts.</p></div><button class="button button-light" type="button" id="refresh-jobs">Refresh</button></div><div id="sandbox-jobs"><div class="loading-state"><span class="spinner"></span> Loading jobs…</div></div></section>`

  const jobsContainer = document.querySelector('#sandbox-jobs')
  async function loadJobs() {
    jobsContainer.innerHTML = '<div class="loading-state"><span class="spinner"></span> Loading jobs…</div>'
    try {
      const data = await apiRequest('/api/sandbox/jobs')
      jobsContainer.innerHTML = sandboxJobRows(data.jobs ?? [])
      jobsContainer.insertAdjacentHTML('beforeend', `<p class="table-footnote">${escapeHtml(data.total ?? 0)} current jobs in manager memory. Detailed reports are available after completion.</p>`)
    } catch (error) {
      jobsContainer.innerHTML = `<div class="inline-error">${escapeHtml(error.message)}</div>`
    }
  }
  document.querySelector('#refresh-jobs').addEventListener('click', loadJobs)
  await loadJobs()

  jobsContainer.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-job]')
    if (!button) return
    const result = document.querySelector('#sandbox-result')
    result.innerHTML = '<div class="loading-state"><span class="spinner"></span> Loading job and report…</div>'
    try {
      const job = await apiRequest(`/api/sandbox/jobs/${encodeURIComponent(button.dataset.job)}`)
      let report = null
      if (job.reportAvailable) report = await apiRequest(`/api/sandbox/jobs/${encodeURIComponent(job.jobId)}/report`)
      result.innerHTML = sandboxJobDetail(job, report)
    } catch (error) {
      result.innerHTML = `<div class="inline-error">${escapeHtml(error.message)}</div>`
    }
  })

  document.querySelector('#sandbox-form').addEventListener('submit', async (event) => {
    event.preventDefault()
    const form = event.currentTarget
    const formData = new FormData(form)
    const input = Object.fromEntries(formData.entries())
    input.packageName = String(input.packageName).trim()
    input.version = String(input.version).trim()
    const result = document.querySelector('#sandbox-result')
    const button = form.querySelector('[type="submit"]')
    if (/^(latest|\^|~|[<>=*|,\s])/.test(input.version)) {
      form.elements.version.setCustomValidity('Enter an exact package version, not a tag or range.')
      form.reportValidity()
      return
    }
    form.elements.version.setCustomValidity('')
    if (input.testProfile !== 'STATIC_INSPECTION' &&
        !window.confirm('This fixed npm profile may execute package lifecycle or import behavior only inside the configured disposable sandbox. Continue?')) {
      return
    }
    button.disabled = true
    button.textContent = 'Submitting…'
    result.innerHTML = '<div class="loading-state"><span class="spinner"></span> Verifying the exact version before job submission…</div>'
    try {
      const accepted = await apiRequest('/api/sandbox/jobs', { method: 'POST', body: input, timeoutMs: 60_000 })
      result.innerHTML = `<div class="job-status-card"><strong>Job accepted</strong><span>${escapeHtml(accepted.jobId)}</span>${statusBadge(accepted.status)}</div>`
      await loadJobs()
      const finished = await waitForSandboxJob(accepted.jobId, result)
      if (finished) await loadJobs()
    } catch (error) {
      result.innerHTML = `<div class="state-card error-state"><strong>Investigation could not be started</strong><p>${escapeHtml(error.message)}</p></div>`
    } finally {
      button.disabled = false
      button.innerHTML = 'Request investigation <span>→</span>'
    }
  })
}

function sandboxJobDetail(job, report) {
  if (!report) {
    return `<div class="job-status-card"><div><strong>${escapeHtml(job.packageName)}@${escapeHtml(job.version)}</strong><p>${escapeHtml(job.profile)} · Created ${escapeHtml(formatDate(job.createdAt))}</p></div>${statusBadge(job.status)}
      <p class="form-note">No report is available yet. Job status does not represent a security verdict or successful dynamic observation.</p></div>`
  }
  const observations = report.observations ?? {}
  const execution = observations.packageExecution ?? observations.execution ??
    observations.profileResult ?? (report.status === 'NOT_AVAILABLE' ? 'NOT_RUN' : 'NOT_REPORTED')
  const monitoring = typeof observations.behaviorMonitoring === 'object'
    ? observations.behaviorMonitoring.comprehensiveMonitoring ?? 'NOT_AVAILABLE'
    : observations.behaviorMonitoring ?? observations.comprehensiveMonitoring ?? 'NOT_REPORTED'
  const integrity = report.reportIntegrity?.verified
  return `<article class="panel sandbox-report">
    <div class="result-header"><div><span class="eyebrow">SANDBOX JOB · ${escapeHtml(job.jobId)}</span><h2>${escapeHtml(job.packageName)} <span class="mono">${escapeHtml(job.version)}</span></h2><p>${escapeHtml(job.profile)} · Job ${escapeHtml(job.status)} · Report ${escapeHtml(report.status ?? 'not reported')}</p></div>${verdictBadge(report.verdict ?? 'NEEDS_REVIEW')}</div>
    <div class="sandbox-observations">
      <div><span>Static inspection</span>${statusBadge(observations.staticInspection ?? 'NOT_REPORTED')}</div>
      <div><span>Package execution</span>${statusBadge(execution)}</div>
      <div><span>Behavior monitoring</span>${statusBadge(typeof monitoring === 'string' ? monitoring : 'SEE_DETAILS')}</div>
      <div><span>Report integrity</span>${statusBadge(integrity === true ? 'VERIFIED' : integrity === false ? 'FAILED' : 'NOT_AVAILABLE')}</div>
    </div>
    ${report.recommendation ? `<div class="recommendation-card"><strong>Recommendation</strong><p>${escapeHtml(report.recommendation)}</p></div>` : ''}
    <details class="evidence-detail" open><summary>Observations and structured evidence</summary><pre>${escapeHtml(JSON.stringify({ observations, findings: report.findings, warnings: report.warnings, limitations: report.limitations, verificationVerdict: report.verificationVerdict, advisoryStatus: report.advisoryStatus }, null, 2))}</pre></details>
  </article>`
}

async function waitForSandboxJob(jobId, resultElement) {
  const deadline = Date.now() + 120_000
  let job
  while (Date.now() < deadline) {
    job = await apiRequest(`/api/sandbox/jobs/${encodeURIComponent(jobId)}`)
    if (terminalJobStatuses.has(job.status)) break
    resultElement.innerHTML = `<div class="job-status-card"><strong>Investigation in progress</strong>${statusBadge(job.status)}<p>Job ${escapeHtml(jobId)} · status refreshes automatically.</p></div>`
    await new Promise((resolve) => window.setTimeout(resolve, 2000))
  }
  if (!job || !terminalJobStatuses.has(job.status)) {
    resultElement.innerHTML = `<div class="job-status-card"><strong>Still running</strong><p>Job ${escapeHtml(jobId)} continues in the manager. Refresh the job list to check again.</p></div>`
    return false
  }
  const report = job.reportAvailable
    ? await apiRequest(`/api/sandbox/jobs/${encodeURIComponent(jobId)}/report`)
    : null
  resultElement.innerHTML = sandboxJobDetail(job, report)
  return true
}

async function renderOverviewPage() {
  try {
    await renderOverview()
  } catch (error) {
    main.innerHTML = errorPanel(error, 'overview')
  }
}

const clientConfigs = {
  generic: { label: 'Any MCP client', language: 'JSON CONFIG', file: 'mcpServers', hint: 'Add this server to your agent’s MCP configuration.' },
  cursor: { label: 'Cursor', language: 'CURSOR CONFIG', file: '.cursor/mcp.json', hint: 'Add this server to your project’s .cursor/mcp.json file.' },
  claude: { label: 'Claude Code', language: 'POWERSHELL', file: 'terminal', hint: 'Run this in PowerShell to add the server to your local Claude Code config.' },
  antigravity: { label: 'Antigravity', language: 'JSON CONFIG', file: 'mcp_config.json', hint: 'Add this server entry to your user-level mcp_config.json file.' },
}

function mcpConfig(client, endpoint, token) {
  if (client === 'claude') {
    const escapedEndpoint = endpoint.replaceAll("'", "''")
    return [
      `$env:SLOPSQUAT_MCP_TOKEN = "${token}"`,
      'claude mcp add --scope local --transport http `',
      '  --header "Authorization: Bearer $env:SLOPSQUAT_MCP_TOKEN" `',
      `  slopsquat-shield '${escapedEndpoint}'`,
    ].join('\n')
  }
  const server = client === 'antigravity'
    ? { serverUrl: endpoint, headers: { Authorization: `Bearer ${token}` }, timeoutSeconds: 180 }
    : { url: endpoint, headers: { Authorization: `Bearer ${token}` } }
  return JSON.stringify({ mcpServers: { 'slopsquat-shield': server } }, null, 2)
}

function mcpConfigPreview(client, endpoint) {
  if (client === 'claude') {
    const escapedEndpoint = endpoint.replaceAll("'", "''")
    return [
      '$env:SLOPSQUAT_MCP_TOKEN = "<paste MCP_BEARER_TOKEN>"',
      'claude mcp add --scope local --transport http `',
      '  --header "Authorization: Bearer $env:SLOPSQUAT_MCP_TOKEN" `',
      `  slopsquat-shield '${escapedEndpoint}'`,
    ].join('\n')
  }
  const server = client === 'antigravity'
    ? { serverUrl: endpoint, headers: { Authorization: 'Bearer <paste MCP_BEARER_TOKEN>' }, timeoutSeconds: 180 }
    : { url: endpoint, headers: { Authorization: 'Bearer <paste MCP_BEARER_TOKEN>' } }
  return JSON.stringify({ mcpServers: { 'slopsquat-shield': server } }, null, 2)
}

function bindMcpPage() {
  const endpointInput = document.querySelector('#endpoint')
  const tokenInput = document.querySelector('#token')
  const configOutput = document.querySelector('#config-output')
  const copyConfigButton = document.querySelector('#copy-config')
  const copyCaption = document.querySelector('#copy-caption')
  const configPanel = document.querySelector('#config-panel')
  const setupHint = document.querySelector('#setup-hint')
  const codeLanguage = document.querySelector('#code-language')
  const codeFile = document.querySelector('#code-file')
  let selectedClient = 'generic'

  function readEndpoint() {
    const endpoint = new URL(endpointInput.value.trim())
    if (!['http:', 'https:'].includes(endpoint.protocol) || endpoint.username || endpoint.password) {
      throw new Error('Enter a valid HTTP or HTTPS MCP URL without embedded credentials.')
    }
    return endpoint.toString().replace(/\/$/, '')
  }
  function readToken() {
    const token = tokenInput.value.trim()
    if (!/^[A-Za-z0-9._~-]{32,256}$/.test(token)) {
      throw new Error('Enter the 32–256 character MCP bearer token from .env.')
    }
    return token
  }
  function updateConfig() {
    const settings = clientConfigs[selectedClient]
    codeLanguage.textContent = settings.language
    codeFile.textContent = settings.file
    setupHint.textContent = settings.hint
    configPanel.setAttribute('aria-labelledby', `tab-${selectedClient}`)
    try {
      const endpoint = readEndpoint()
      endpointInput.setCustomValidity('')
      readToken()
      tokenInput.setCustomValidity('')
      configOutput.textContent = mcpConfigPreview(selectedClient, endpoint)
      copyConfigButton.disabled = false
      copyCaption.textContent = 'Ready to paste into your agent.'
    } catch (error) {
      const endpointValid = (() => {
        try { readEndpoint(); return true } catch { return false }
      })()
      endpointInput.setCustomValidity(endpointValid ? '' : error.message)
      tokenInput.setCustomValidity(endpointValid ? error.message : '')
      configOutput.textContent = endpointValid
        ? 'Paste your MCP bearer token to generate the config.'
        : 'Enter a valid MCP endpoint to prepare the setup.'
      copyConfigButton.disabled = true
      copyCaption.textContent = error.message
    }
  }

  document.querySelectorAll('.client-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      selectedClient = tab.dataset.client
      document.querySelectorAll('.client-tab').forEach((item) => {
        const selected = item === tab
        item.setAttribute('aria-selected', String(selected))
        item.tabIndex = selected ? 0 : -1
      })
      updateConfig()
    })
  })
  document.querySelector('#copy-endpoint').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(readEndpoint())
      showStatus('MCP URL copied.')
    } catch (error) {
      showStatus(error.message || 'Clipboard access is unavailable.', true)
    }
  })
  copyConfigButton.addEventListener('click', async () => {
    if (!window.confirm('This setup includes your bearer token. Copy it only into a private agent config; never commit or share it. Continue?')) return
    try {
      await navigator.clipboard.writeText(mcpConfig(selectedClient, readEndpoint(), readToken()))
      showStatus('Agent setup copied.')
    } catch (error) {
      showStatus(error.message || 'Clipboard access is unavailable.', true)
    }
  })
  document.querySelector('#toggle-token').addEventListener('click', (event) => {
    const button = event.currentTarget
    const visible = tokenInput.type === 'password'
    tokenInput.type = visible ? 'text' : 'password'
    button.setAttribute('aria-pressed', String(visible))
    button.setAttribute('aria-label', visible ? 'Hide bearer token' : 'Show bearer token')
    button.lastChild.textContent = visible ? ' Hide' : ' Show'
  })
  endpointInput.addEventListener('input', updateConfig)
  tokenInput.addEventListener('input', updateConfig)
  document.querySelector('.connect-grid').insertAdjacentHTML('afterend', `<section class="mcp-extras">
    <article class="panel mcp-status-panel"><div class="mcp-status-indicator"></div><div><strong>Connection status: not tested</strong><p>A browser-safe MCP handshake endpoint is not implemented. Verify the connection in your selected agent after applying its setup.</p></div></article>
    <article class="panel mcp-tools-panel"><div class="panel-heading"><div><h2>Available MCP tools</h2><p>Tools registered by the authenticated Streamable HTTP MCP server.</p></div><span class="status-badge status-available">8 TOOLS</span></div>
      <div class="mcp-tool-list">
        <div><code>verify_dependency</code><span>Check registry and advisory signals; automatically run static sandbox inspection for NEEDS_REVIEW.</span></div>
        <div><code>verify_dependencies_before_install</code><span>Verify the full exact-version set; automatically inspect NEEDS_REVIEW packages and stop installation unless every check is ALLOW.</span></div>
        <div><code>inspect_package</code><span>Inspect an integrity-verified archive without execution.</span></div>
        <div><code>analyze_dependency_tree</code><span>Analyze npm lockfiles or pinned PyPI requirements.</span></div>
        <div><code>investigate_in_sandbox</code><span>Request an allowlisted, bounded investigation profile.</span></div>
        <div><code>test_package_in_sandbox</code><span>Compatibility alias for sandbox investigations.</span></div>
        <div><code>get_security_report</code><span>Retrieve and verify a saved report by ID.</span></div>
        <div><code>propose_dependency_fix</code><span>Compare candidate versions; proposals require human approval.</span></div>
      </div>
      <p class="form-hint">When asked to add dependencies, your agent should inspect the project, call <code>verify_dependencies_before_install</code> for the complete package set, then install exact versions only when the result recommends it. The MCP server verifies packages; the agent makes project changes.</p>
    </article>
  </section>`)
  updateConfig()
}

function unsupportedPage(name, description, endpoint) {
  main.innerHTML = `${sectionHeading('BACKEND CAPABILITY', name, description)}
    <section class="panel unsupported-panel"><span class="unsupported-icon">↗</span><h2>This feature is not available in the current backend</h2>
      <p>${escapeHtml(endpoint)}</p><p>No fake metrics or sample credentials are shown here. This view will become functional after the corresponding authenticated backend API is implemented.</p></section>`
}

function renderDocumentationPage() {
  main.innerHTML = `${sectionHeading('GUIDES & REFERENCE', 'Documentation', 'Quick links for the features currently available in this local installation.')}
    <div class="docs-grid">
      <article class="panel docs-card"><span class="eyebrow">GET STARTED</span><h2>Connect an MCP agent</h2><p>Open MCP connections to copy the endpoint and generate a configuration for a compatible client. The bearer token is held only in the page memory.</p><a class="button button-light" href="#mcp">Open MCP setup →</a></article>
      <article class="panel docs-card"><span class="eyebrow">VERIFY</span><h2>Package checks</h2><p>Security scans use official registry metadata, OSV advisory data, package-name signals, repository metadata, and static metadata checks.</p><a class="button button-light" href="#scans">Verify a package →</a></article>
      <article class="panel docs-card"><span class="eyebrow">LOCKFILES</span><h2>Supported analysis formats</h2><p>The backend currently accepts npm package-lock.json v2/v3 and pinned PyPI requirements.txt files. pnpm, yarn, and poetry formats are not implemented.</p><a class="button button-light" href="#dependencies">Analyze dependencies →</a></article>
      <article class="panel docs-card"><span class="eyebrow">REPORTS</span><h2>Integrity and limitations</h2><p>Reports include a SHA-256 digest that detects payload changes. An ALLOW result covers only the completed checks and is not proof of package safety.</p><a class="button button-light" href="#reports">Browse reports →</a></article>
    </div>`
}

async function renderSettingsPage() {
  main.innerHTML = `${sectionHeading('LOCAL CONFIGURATION', 'General settings', 'This installation is a local service without user accounts or workspace-management endpoints.')}
    <section class="panel settings-panel"><div class="panel-heading"><div><h2>Service status</h2><p>Read-only health status from the API.</p></div></div><div id="settings-health" class="loading-state"><span class="spinner"></span> Checking service…</div></section>
    <section class="panel settings-panel"><div class="panel-heading"><div><h2>Security boundaries</h2><p>Configuration is controlled by the local environment and Docker Compose.</p></div></div>
      <ul class="feature-list"><li>MCP bearer authentication is configured on the MCP server.</li><li>Manager and worker credentials are not exposed to the browser.</li><li>Reports are stored in the shared local SQLite volume.</li><li>User profiles, team membership, and role-based access are not implemented.</li></ul></section>`
  const health = document.querySelector('#settings-health')
  try {
    const result = await apiRequest('/health')
    const manager = result.services?.sandboxManager ?? { status: 'not_checked' }
    health.innerHTML = `<div class="health-row"><strong>API</strong>${statusBadge(result.services?.api === 'available' ? 'AVAILABLE' : 'UNAVAILABLE')}<span>${escapeHtml(result.services?.gemini === 'configured' ? 'Gemini configured' : 'Gemini not configured')}</span></div><div class="health-row"><strong>Verification worker</strong>${statusBadge(result.services?.verificationWorker ?? 'UNKNOWN')}</div><div class="health-row"><strong>Sandbox manager</strong>${statusBadge(manager.status?.toUpperCase() ?? 'UNKNOWN')}<span>${escapeHtml(manager.message ?? '')}</span></div>`
  } catch (error) {
    health.innerHTML = `<div class="inline-error">${escapeHtml(error.message)}</div>`
  }
}

async function renderPage(page) {
  currentPage = pageNames[page] ? page : 'overview'
  document.querySelector('#current-page-name').textContent = pageNames[currentPage]
  document.title = `${pageNames[currentPage]} · SlopSquat Shield`
  document.querySelectorAll('[data-page]').forEach((link) => {
    if (link.tagName !== 'A') return
    if (link.dataset.page === currentPage) link.setAttribute('aria-current', 'page')
    else link.removeAttribute('aria-current')
  })
  document.querySelector('.app-shell').classList.remove('mobile-open')
  document.querySelector('#mobile-menu').setAttribute('aria-expanded', 'false')
  main.setAttribute('aria-busy', 'false')

  if (currentPage === 'mcp') {
    main.innerHTML = mcpPageTemplate
    bindMcpPage()
    return
  }
  if (currentPage === 'scans') return renderScansPage()
  if (currentPage === 'dependencies') return renderDependenciesPage()
  if (currentPage === 'documentation') return renderDocumentationPage()
  if (currentPage === 'api-keys') return unsupportedPage('API keys', 'Manage programmatic credentials for the API.', 'No API-key generation, hashing, revocation, or authentication endpoints are implemented.')
  if (currentPage === 'usage') return unsupportedPage('Usage & activity', 'Inspect request volume and operational activity.', 'No analytics or activity-log endpoint is implemented; request totals cannot be derived from the report store.')
  if (currentPage === 'settings') return renderSettingsPage()
  if (currentPage === 'sandbox') {
    try { return await renderSandboxPage() } catch (error) { main.innerHTML = errorPanel(error); return }
  }
  if (currentPage === 'packages' || currentPage === 'reports') {
    try {
      return currentPage === 'packages'
        ? await renderPackagesPage()
        : await renderReportsPage()
    } catch (error) {
      main.innerHTML = errorPanel(error)
      return
    }
  }
  return renderOverviewPage()
}

main.addEventListener('click', async (event) => {
  const reportButton = event.target.closest('[data-report]')
  if (reportButton) {
    await showReport(reportButton.dataset.report)
    return
  }
  const downloadButton = event.target.closest('[data-download-report]')
  if (downloadButton) {
    try {
      const report = await apiRequest(`/api/packages/reports/${encodeURIComponent(downloadButton.dataset.downloadReport)}`)
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })
      const anchor = document.createElement('a')
      anchor.href = URL.createObjectURL(blob)
      anchor.download = `slopsquat-report-${report.reportId}.json`
      anchor.click()
      URL.revokeObjectURL(anchor.href)
      showStatus('JSON report downloaded.')
    } catch (error) {
      showStatus(error.message, true)
    }
    return
  }
  const copyButton = event.target.closest('[data-copy-report]')
  if (copyButton) {
    try {
      await navigator.clipboard.writeText(copyButton.dataset.copyReport)
      showStatus('Report ID copied.')
    } catch {
      showStatus('Clipboard access is unavailable.', true)
    }
    return
  }
  if (event.target.closest('[data-back]')) {
    location.hash = '#reports'
    return
  }
  const retry = event.target.closest('[data-retry]')
  if (retry) await renderPage(retry.dataset.retry)
})

document.querySelector('#mobile-menu').addEventListener('click', (event) => {
  const shell = document.querySelector('.app-shell')
  const open = !shell.classList.contains('mobile-open')
  shell.classList.toggle('mobile-open', open)
  event.currentTarget.setAttribute('aria-expanded', String(open))
})
document.querySelector('#sidebar-scrim').addEventListener('click', () => {
  document.querySelector('.app-shell').classList.remove('mobile-open')
  document.querySelector('#mobile-menu').setAttribute('aria-expanded', 'false')
})
document.querySelector('#sidebar-toggle').addEventListener('click', () => {
  document.querySelector('.app-shell').classList.toggle('sidebar-collapsed')
})
window.addEventListener('hashchange', () => {
  void renderPage(location.hash.slice(1) || 'overview')
})
document.querySelector('#api-status').innerHTML = '<span class="live-dot"></span> Checking API'
apiRequest('/health').then((health) => {
  document.querySelector('#api-status').innerHTML = `<span class="live-dot ${health.services?.api === 'available' ? '' : 'offline'}"></span> API ${health.services?.api === 'available' ? 'online' : 'unavailable'}`
}).catch(() => {
  document.querySelector('#api-status').innerHTML = '<span class="live-dot offline"></span> API unavailable'
})
void renderPage(location.hash.slice(1) || 'overview')
